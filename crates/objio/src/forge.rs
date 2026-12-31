//! Native sc-forge WAL store (ADR-0068). Only the manifest can be replaced.
use crate::{Bucket, Error, Fetched, ObjectMeta, Result};
use std::cell::RefCell;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::process::{Command, Stdio};

const LIMIT: usize = 64 << 20;

/// Shared with watch and MCP. Never carry credentials, query or fragment in a remote.
pub fn forge_api(repo: &str) -> Result<String> {
    let bad =
        || Error::Backend("expected https://host/owner/repo (HTTP only on 127.0.0.1:PORT)".into());
    let (scheme, rest) = repo.split_once("://").ok_or_else(bad)?;
    let (host, project) = rest.split_once('/').ok_or_else(bad)?;
    let local = scheme == "http"
        && host
            .strip_prefix("127.0.0.1:")
            .is_some_and(|p| p.parse::<u16>().is_ok_and(|port| port != 0));
    if (!local && scheme != "https")
        || host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b))
        || project.split('/').count() != 2
        || !project.split('/').all(|s| {
            !matches!(s, "" | "." | "..")
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        })
    {
        return Err(bad());
    }
    Ok(format!("{scheme}://{host}/api/v1/repos/{project}"))
}

/// Files this connection already downloaded, so that one command does not fetch them again.
/// Callers still decode and verify the bytes on every use. Only files named by a hash, and an index
/// named by its pack, are kept: the manifest changes, and a restored forge can reuse the number of a
/// log entry or checkpoint.
#[derive(Default)]
struct Kept {
    files: HashMap<String, (Vec<u8>, String)>,
    bytes: usize,
}

impl Kept {
    /// All kept files together, names included. What does not fit is downloaded again.
    const TOTAL: usize = 64 << 20;
    /// One file, so a large pack does not take the room of many small ones.
    const EACH: usize = 4 << 20;

    fn keep(&mut self, key: &str, bytes: &[u8], tag: &str) {
        let named_by_hash = match key.split_once('/') {
            // An index is named by its pack, so its own hash says nothing.
            Some(("packs", name)) => {
                name.ends_with(".idx") || name.strip_suffix(".pack") == Some(tag)
            }
            Some(("attest", name)) => name == tag,
            _ => false,
        };
        let size = Self::size(key, bytes, tag);
        if named_by_hash
            && bytes.len() <= Self::EACH
            && self.bytes + size <= Self::TOTAL
            && !self.files.contains_key(key)
        {
            self.bytes += size;
            self.files.insert(key.into(), (bytes.into(), tag.into()));
        }
    }

    fn size(key: &str, bytes: &[u8], tag: &str) -> usize {
        key.len() + bytes.len() + tag.len()
    }

    fn forget(&mut self, key: &str) {
        if let Some((bytes, tag)) = self.files.remove(key) {
            self.bytes -= Self::size(key, &bytes, &tag);
        }
    }
}

pub struct ForgeBucket {
    api: String,
    token: String,
    kept: RefCell<Kept>,
}

impl ForgeBucket {
    pub fn open(repo: &str) -> Result<Self> {
        let api = forge_api(repo)?;
        // A remote in an untrusted checkout must never select the token's destination.
        if std::env::var("SC_FORGE_REPO").as_deref() != Ok(repo) {
            return Err(Error::Backend(
                "SC_FORGE_REPO must match the sc+forge:: repository URL".into(),
            ));
        }
        let token = std::env::var("SC_FORGE_TOKEN")
            .ok()
            .filter(|s| s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| Error::Backend("set SC_FORGE_TOKEN to a forge token".into()))?;
        Ok(Self {
            api,
            token,
            kept: RefCell::default(),
        })
    }

    fn request(
        &self,
        key: &str,
        body: Option<&[u8]>,
        expected: Option<&str>,
    ) -> Result<(u16, Vec<u8>)> {
        crate::validate_key(key)?;
        let mut url = format!("{}/sc/native/{}", self.api, hex::encode(key));
        if let Some(tag) = expected {
            if tag.len() != 64 || !tag.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(Error::Backend("invalid manifest tag".into()));
            }
            url.push_str("?expected=");
            url.push_str(tag);
        }
        let mut cmd = Command::new("curl");
        // curl 8.3+ expands the environment variable internally. stdin is binary data.
        cmd.env("SC_FORGE_TOKEN", &self.token).args([
            "--disable",
            "--globoff",
            "--silent",
            "--max-time",
            "35",
            "--variable",
            "%SC_FORGE_TOKEN",
            "--expand-header",
            "Authorization: token {{SC_FORGE_TOKEN}}",
            "--write-out",
            "%{http_code}",
        ]);
        if self.api.starts_with("http://") {
            cmd.args(["--noproxy", "*"]);
        }
        if body.is_some() {
            cmd.args([
                "--request",
                "PUT",
                "--data-binary",
                "@-",
                "--header",
                "Content-Type: application/octet-stream",
            ]);
        }
        let mut child = cmd
            .arg(url)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut input = child.stdin.take().unwrap();
        let sent = input.write_all(body.unwrap_or_default());
        drop(input);
        // Bound chunked responses independently of curl version and Content-Length.
        let mut bytes = Vec::new();
        let read = child
            .stdout
            .take()
            .unwrap()
            .take(LIMIT as u64 + 4)
            .read_to_end(&mut bytes);
        let status = child.wait()?;
        sent?;
        read?;
        if !status.success() || bytes.len() < 3 || bytes.len() > LIMIT + 3 {
            return Err(Error::Backend(
                "forge transfer failed (requires curl >=8.3, max 64 MiB per object)".into(),
            ));
        }
        let end = bytes.len() - 3;
        let code = std::str::from_utf8(&bytes[end..])
            .ok()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| Error::Backend("missing forge status".into()))?;
        bytes.truncate(end);
        Ok((code, bytes))
    }

    /// Always asks the forge.
    fn download(&self, key: &str, cached: Option<&str>) -> Result<Fetched> {
        match self.request(key, None, None)? {
            (204, _) => Ok(Fetched::Absent),
            (200, bytes) => {
                let tag = blake3::hash(&bytes).to_hex().to_string();
                if Some(tag.as_str()) == cached {
                    Ok(Fetched::Unchanged)
                } else {
                    self.kept.borrow_mut().keep(key, &bytes, &tag);
                    Ok(Fetched::New { bytes, tag })
                }
            }
            (code, _) => Err(Error::Backend(format!("forge GET HTTP {code}"))),
        }
    }
}

fn unsupported<T>() -> Result<T> {
    Err(Error::Backend(
        "native forge stores do not support compaction over HTTP. Stop sc-forge and use sc forge-storage".into(),
    ))
}

impl Bucket for ForgeBucket {
    fn check_compaction(&self) -> Result<()> {
        unsupported()
    }

    fn get(&self, key: &str, cached: Option<&str>) -> Result<Fetched> {
        if cached.is_none() {
            if let Some((bytes, tag)) = self.kept.borrow().files.get(key) {
                return Ok(Fetched::New {
                    bytes: bytes.clone(),
                    tag: tag.clone(),
                });
            }
        }
        self.download(key, cached)
    }

    fn put_new(&self, key: &str, bytes: &[u8]) -> Result<bool> {
        Ok(self.put_if_tag(key, bytes, None)?.is_some())
    }

    fn put_if_tag(
        &self,
        key: &str,
        bytes: &[u8],
        expected: Option<&str>,
    ) -> Result<Option<String>> {
        if bytes.len() > LIMIT {
            return Err(Error::TooLarge);
        }
        // Whoever loses a write compares with what the forge holds now, not with an earlier copy.
        self.kept.borrow_mut().forget(key);
        match self.request(key, Some(bytes), expected)?.0 {
            201 => Ok(Some(blake3::hash(bytes).to_hex().to_string())),
            412 => Ok(None),
            413 => Err(Error::TooLarge),
            code => Err(Error::Backend(format!("forge PUT HTTP {code}"))),
        }
    }

    // A push asks this right before it commits, so a kept copy is no answer.
    fn exists(&self, key: &str) -> Result<bool> {
        Ok(!matches!(self.download(key, None)?, Fetched::Absent))
    }
    fn list(&self, _: &str) -> Result<Vec<String>> {
        unsupported()
    }
    fn list_meta(&self, _: &str) -> Result<Vec<ObjectMeta>> {
        unsupported()
    }
    fn delete(&self, _: &str) -> Result<()> {
        unsupported()
    }
}

#[test]
fn repository_boundary() {
    assert_eq!(
        forge_api("https://host:123/org/my-repo").unwrap(),
        "https://host:123/api/v1/repos/org/my-repo"
    );
    assert!(forge_api("http://127.0.0.1:8080/a/b").is_ok());
    for repo in [
        "http://host/a/b",
        "http://127.0.0.1/a/b",
        "https://u@host/a/b",
        "https://host/../b",
        "https://host/a/%2e",
        "https://host/a/b?c",
        "https://host/a/b/c",
    ] {
        assert!(forge_api(repo).is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::sync::{Arc, Mutex};

    type Files = Arc<Mutex<HashMap<String, Vec<u8>>>>;

    /// A forge that answers GETs from `Files` and lists the keys it was asked for.
    fn forge() -> (ForgeBucket, Files, Arc<Mutex<Vec<String>>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let bucket = ForgeBucket {
            api: format!("http://{}", listener.local_addr().unwrap()),
            token: "0".repeat(40),
            kept: RefCell::default(),
        };
        let (files, asked) = (Files::default(), Arc::new(Mutex::new(Vec::new())));
        let (serve, log) = (files.clone(), asked.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut lines = BufReader::new(stream.try_clone().unwrap()).lines();
                let first = lines.next().unwrap().unwrap();
                while !lines.next().unwrap().unwrap().is_empty() {}
                let path = first.split(' ').nth(1).unwrap();
                let name = hex::decode(path.rsplit('/').next().unwrap()).unwrap();
                let key = String::from_utf8(name).unwrap();
                let body = serve.lock().unwrap().get(&key).cloned();
                log.lock().unwrap().push(key);
                let code = if body.is_some() {
                    "200 OK"
                } else {
                    "204 No Content"
                };
                let body = body.unwrap_or_default();
                write!(
                    stream,
                    "HTTP/1.1 {code}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                )
                .unwrap();
                stream.write_all(&body).unwrap();
            }
        });
        (bucket, files, asked)
    }

    /// The feature needs curl 8.3 or newer, the rest of the workspace does not.
    fn no_curl() -> bool {
        let mut curl = Command::new("curl");
        curl.args(["--disable", "--variable", "a=b", "--version"]);
        let old = !curl.output().is_ok_and(|o| o.status.success());
        if old {
            eprintln!("curl 8.3 or newer not available; skipping");
        }
        old
    }

    fn read(b: &ForgeBucket, key: &str) -> Option<Vec<u8>> {
        match b.get(key, None).unwrap() {
            Fetched::New { bytes, .. } => Some(bytes),
            _ => None,
        }
    }

    #[test]
    fn only_files_that_never_change_are_downloaded_once() {
        if no_curl() {
            return;
        }
        let (b, files, asked) = forge();
        let hash = blake3::hash(b"body").to_hex();
        let once = ["packs/H.pack", "packs/H.idx", "attest/H"].map(|k| k.replace('H', &hash));
        let always = [
            "manifest",
            "log/00000000000000000001",
            "checkpoints/00000000000000000001",
        ];
        let wrong = format!("packs/{}.pack", "0".repeat(64));
        for key in once
            .iter()
            .map(String::as_str)
            .chain(always)
            .chain([wrong.as_str()])
        {
            assert_eq!(read(&b, key), None);
            files.lock().unwrap().insert(key.into(), b"body".to_vec());
            assert_eq!(read(&b, key).unwrap(), b"body", "an absence is not kept");
            files.lock().unwrap().insert(key.into(), b"other".to_vec());
            let kept = once.iter().any(|k| k == key);
            let want: &[u8] = if kept { b"body" } else { b"other" };
            assert_eq!(read(&b, key).unwrap(), want, "{key}");
            let times = asked.lock().unwrap().iter().filter(|k| *k == key).count();
            assert_eq!(times, if kept { 2 } else { 3 }, "{key}");
        }
        // After a write of its own, a client reads the file again.
        assert!(
            b.put_if_tag(&once[2], b"body", None).is_err(),
            "no PUT here"
        );
        assert_eq!(read(&b, &once[2]).unwrap(), b"other");
        // The last look before a commit must see that a pack is gone.
        assert!(b.exists(&once[0]).unwrap());
        files.lock().unwrap().clear();
        assert!(!b.exists(&once[0]).unwrap());
    }

    #[test]
    fn kept_files_stay_within_their_limits() {
        let mut kept = Kept::default();
        let idx = |i: usize| format!("packs/{i:064}.idx");
        kept.keep(&idx(0), &vec![0; Kept::EACH + 1], "");
        assert!(kept.files.is_empty());
        // Names count too, or many empty files would not.
        let file = vec![0; Kept::EACH - idx(0).len()];
        let full = Kept::TOTAL / Kept::EACH;
        for i in 0..=full {
            kept.keep(&idx(i), &file, "");
        }
        assert_eq!((kept.files.len(), kept.bytes), (full, Kept::TOTAL));
        kept.forget(&idx(0));
        kept.forget(&idx(0));
        let one_less = Kept::TOTAL - Kept::EACH;
        assert_eq!((kept.files.len(), kept.bytes), (full - 1, one_less));
    }
}

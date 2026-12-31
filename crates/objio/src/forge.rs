//! Native sc-forge WAL store (ADR-0068). Only the manifest can be replaced.
use crate::{Bucket, Error, Fetched, ObjectMeta, Result};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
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
/// log entry or checkpoint. A log entry fetched ahead is handed out once, and only until the manifest
/// is read or written again.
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

    fn is_log(key: &str) -> bool {
        key.starts_with("log/")
    }

    /// `ahead`: fetched before anyone asked. Returns whether the file was kept.
    fn keep(&mut self, key: &str, bytes: &[u8], tag: &str, ahead: bool) -> bool {
        let named_by_hash = match key.split_once('/') {
            // An index is named by its pack, so its own hash says nothing.
            Some(("packs", name)) => {
                name.ends_with(".idx") || name.strip_suffix(".pack") == Some(tag)
            }
            Some(("attest", name)) => name == tag,
            _ => false,
        };
        let size = Self::size(key, bytes, tag);
        let fits = bytes.len() <= Self::EACH && self.bytes + size <= Self::TOTAL;
        if !fits || !(named_by_hash || ahead && Self::is_log(key)) || self.files.contains_key(key) {
            return false;
        }
        self.bytes += size;
        self.files.insert(key.into(), (bytes.into(), tag.into()));
        true
    }

    fn take(&mut self, key: &str) -> Option<(Vec<u8>, String)> {
        let found = self.files.get(key).cloned();
        if Self::is_log(key) {
            self.forget(key);
        }
        found
    }

    fn forget_log(&mut self) {
        let log: Vec<_> = self
            .files
            .keys()
            .filter(|k| Self::is_log(k))
            .cloned()
            .collect();
        log.iter().for_each(|k| self.forget(k));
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

    fn curl(&self, write_out: &str) -> Command {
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
            write_out,
        ]);
        if self.api.starts_with("http://") {
            cmd.args(["--noproxy", "*"]);
        }
        cmd
    }

    /// Several GETs over one connection, in order: `(status, body)` per key. `None` when anything is
    /// off or the answers exceed `room`, and the caller then asks for each file by itself. Empty when
    /// one of the files is too large to keep.
    fn batch(&self, keys: &[&String], room: usize) -> Option<Vec<(u16, Vec<u8>)>> {
        // curl writes this line after each body, so the output is read from its end.
        let mut child = self
            .curl("\n%{http_code} %{size_download}\n")
            // A file too large to keep would only be downloaded twice.
            .args(["--fail-early", "--max-filesize", &Kept::EACH.to_string()])
            .args(
                keys.iter()
                    .map(|k| format!("{}/sc/native/{}", self.api, hex::encode(k))),
            )
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .ok()?;
        let mut out = Vec::new();
        let read = child
            .stdout
            .take()?
            .take(room as u64 + 1)
            .read_to_end(&mut out);
        if read.is_err() || out.len() > room {
            let _ = child.kill();
        }
        match child.wait().ok()?.code() {
            Some(0) if out.len() <= room => {}
            Some(63) => return Some(Vec::new()),
            _ => return None,
        }
        let mut files = Vec::with_capacity(keys.len());
        for _ in keys {
            let rest = out.strip_suffix(b"\n")?;
            let line = rest.iter().rposition(|b| *b == b'\n')?;
            let (code, size) = std::str::from_utf8(&rest[line + 1..])
                .ok()?
                .split_once(' ')?;
            let (code, size) = (code.parse().ok()?, size.parse().ok()?);
            out.truncate(line);
            files.push((code, out.split_off(line.checked_sub(size)?)));
        }
        files.reverse();
        out.is_empty().then_some(files)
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
        let mut cmd = self.curl("%{http_code}");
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
                    self.kept.borrow_mut().keep(key, &bytes, &tag, false);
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
        if key == "manifest" {
            self.kept.borrow_mut().forget_log();
        }
        if cached.is_none() {
            if let Some((bytes, tag)) = self.kept.borrow_mut().take(key) {
                return Ok(Fetched::New { bytes, tag });
            }
        }
        self.download(key, cached)
    }

    fn prefetch(&self, keys: &[String]) {
        // What an earlier call fetched and nobody read is not fresh for this one.
        self.kept.borrow_mut().forget_log();
        let mut seen = HashSet::new();
        let mut missing: Vec<&String> = keys.iter().filter(|k| seen.insert(*k)).collect();
        missing.retain(|k| {
            crate::validate_key(k).is_ok() && !self.kept.borrow().files.contains_key(*k)
        });
        // One file gains nothing.
        for part in missing.chunks(64).filter(|p| p.len() > 1) {
            let room = Kept::TOTAL - self.kept.borrow().bytes;
            if room < Kept::EACH {
                return;
            }
            let Some(files) = self.batch(part, room) else {
                return;
            };
            let mut kept = self.kept.borrow_mut();
            for (key, (code, bytes)) in part.iter().zip(files) {
                let tag = blake3::hash(&bytes).to_hex();
                match code {
                    // `get` asks again, so an absence is never remembered.
                    204 => {}
                    200 if kept.keep(key, &bytes, &tag, true) => {}
                    _ => return,
                }
            }
        }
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
        if key == "manifest" {
            self.kept.borrow_mut().forget_log();
        }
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

    /// A forge that answers GETs from `Files`. It lists the keys it was asked for, with an empty
    /// line for every new connection.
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
                log.lock().unwrap().push(String::new());
                let mut lines = BufReader::new(stream.try_clone().unwrap()).lines();
                while let Some(Ok(first)) = lines.next() {
                    while lines.next().is_some_and(|l| l.is_ok_and(|l| !l.is_empty())) {}
                    let path = first.split(' ').nth(1).unwrap();
                    let name = hex::decode(path.rsplit('/').next().unwrap()).unwrap();
                    let key = String::from_utf8(name).unwrap();
                    let body = serve.lock().unwrap().get(&key).cloned();
                    log.lock().unwrap().push(key);
                    let head = match &body {
                        Some(b) => format!("200 OK\r\ncontent-length: {}", b.len()),
                        None => "204 No Content".into(),
                    };
                    let mut answer = format!("HTTP/1.1 {head}\r\n\r\n").into_bytes();
                    answer.extend(body.unwrap_or_default());
                    if stream.write_all(&answer).is_err() || first.starts_with("PUT") {
                        break;
                    }
                }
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
    fn files_fetched_ahead_share_a_connection_and_a_log_entry_is_used_once() {
        if no_curl() {
            return;
        }
        let (b, files, asked) = forge();
        let count = |key: &str| asked.lock().unwrap().iter().filter(|k| *k == key).count();
        let log = |i: u64| format!("log/{i:020}");
        // A body can look like the line curl writes after each file.
        let bodies: Vec<Vec<u8>> = [
            &b"one"[..],
            b"\n200 3\n",
            b"three\n200 0\n",
            b"",
            b"\n",
            b"x\n204 0\n\n200 99999\n",
        ]
        .map(Vec::from)
        .into();
        let packs: Vec<String> = bodies
            .iter()
            .map(|b| format!("packs/{}.pack", blake3::hash(b).to_hex()))
            .collect();
        for (key, body) in packs.iter().zip(&bodies) {
            files.lock().unwrap().insert(key.clone(), body.clone());
        }
        // The history can name a pack twice.
        let mut names = packs.clone();
        names.insert(1, packs[0].clone());
        b.prefetch(&names);
        assert_eq!((count(""), asked.lock().unwrap().len()), (1, 7));
        for (key, body) in packs.iter().zip(&bodies) {
            assert_eq!(read(&b, key).as_ref(), Some(body));
        }
        assert_eq!(
            asked.lock().unwrap().len(),
            7,
            "nothing was asked for again"
        );

        // A log entry is used once, and never across a look at the manifest.
        let slots = [1, 2, 3].map(log);
        for key in &slots {
            files.lock().unwrap().insert(key.clone(), b"old".to_vec());
        }
        b.prefetch(&slots);
        files
            .lock()
            .unwrap()
            .insert(slots[0].clone(), b"new".to_vec());
        files
            .lock()
            .unwrap()
            .insert(slots[1].clone(), b"new".to_vec());
        assert_eq!(read(&b, &slots[0]).unwrap(), b"old");
        assert_eq!(read(&b, &slots[0]).unwrap(), b"new");
        assert_eq!(read(&b, "manifest"), None);
        assert_eq!(read(&b, &slots[1]).unwrap(), b"new");

        // A missing file is asked for again. The one after it is not.
        b.prefetch(&[log(4), slots[2].clone()]);
        assert_eq!(read(&b, &log(4)), None);
        assert_eq!(read(&b, &slots[2]).unwrap(), b"old");
        assert_eq!((count(&log(4)), count(&slots[2])), (2, 2));

        // Without room, nothing is asked for ahead.
        let before = asked.lock().unwrap().len();
        let used = std::mem::replace(&mut b.kept.borrow_mut().bytes, Kept::TOTAL);
        b.prefetch(&slots);
        b.kept.borrow_mut().bytes = used;
        assert_eq!(asked.lock().unwrap().len(), before);
        assert!(b.batch(&[&slots[0], &slots[2]], 10).is_none());

        // A file too large to keep ends the batch before it is sent, and `get` still reads it.
        let large = vec![7; Kept::EACH + 1];
        let big = format!("packs/{}.pack", blake3::hash(&large).to_hex());
        files.lock().unwrap().insert(big.clone(), large.clone());
        b.prefetch(&[slots[0].clone(), big.clone(), slots[1].clone()]);
        assert_eq!(count(&slots[1]), 2, "the batch stopped at the large file");
        assert_eq!(read(&b, &big).as_ref(), Some(&large));

        // It costs only its own batch.
        let small: Vec<String> = (0..65u8)
            .map(|i| {
                let body = vec![i, 1];
                let key = format!("packs/{}.pack", blake3::hash(&body).to_hex());
                files.lock().unwrap().insert(key.clone(), body);
                key
            })
            .collect();
        let larger = vec![8; Kept::EACH + 1];
        let first = format!("packs/{}.pack", blake3::hash(&larger).to_hex());
        files.lock().unwrap().insert(first.clone(), larger);
        let all: Vec<String> = std::iter::once(first).chain(small.clone()).collect();
        b.prefetch(&all);
        let fetched = |k: &&String| b.kept.borrow().files.contains_key(*k);
        assert_eq!(small.iter().filter(fetched).count(), 2);

        // A second look ahead does not reuse a log entry the first one left behind.
        b.prefetch(&slots);
        files
            .lock()
            .unwrap()
            .insert(slots[2].clone(), b"newest".to_vec());
        b.prefetch(&slots);
        assert_eq!(read(&b, &slots[2]).unwrap(), b"newest");

        // Neither the manifest nor a checkpoint is ever kept, whoever asks.
        let never = [
            "manifest".to_string(),
            "checkpoints/00000000000000000001".into(),
        ];
        for key in &never {
            files.lock().unwrap().insert(key.clone(), b"v1".to_vec());
        }
        b.prefetch(&never);
        for key in &never {
            files.lock().unwrap().insert(key.clone(), b"v2".to_vec());
            assert_eq!(read(&b, key).unwrap(), b"v2");
        }
    }

    #[test]
    fn kept_files_stay_within_their_limits() {
        let mut kept = Kept::default();
        let idx = |i: usize| format!("packs/{i:064}.idx");
        assert!(!kept.keep(&idx(0), &vec![0; Kept::EACH + 1], "", false));
        assert!(kept.files.is_empty());
        // Names count too, or many empty files would not.
        let file = vec![0; Kept::EACH - idx(0).len()];
        let full = Kept::TOTAL / Kept::EACH;
        for i in 0..=full {
            assert_eq!(kept.keep(&idx(i), &file, "", false), i < full);
        }
        assert_eq!((kept.files.len(), kept.bytes), (full, Kept::TOTAL));
        kept.forget(&idx(0));
        kept.forget(&idx(0));
        let one_less = Kept::TOTAL - Kept::EACH;
        assert_eq!((kept.files.len(), kept.bytes), (full - 1, one_less));
    }
}

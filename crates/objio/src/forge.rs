//! Native sc-forge WAL store (ADR-0068). Only the manifest can be replaced.
use crate::{Bucket, Error, Fetched, ObjectMeta, Result};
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

pub struct ForgeBucket {
    api: String,
    token: String,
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
        Ok(Self { api, token })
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
        match self.request(key, None, None)? {
            (204, _) => Ok(Fetched::Absent),
            (200, bytes) => {
                let tag = blake3::hash(&bytes).to_hex().to_string();
                if Some(tag.as_str()) == cached {
                    Ok(Fetched::Unchanged)
                } else {
                    Ok(Fetched::New { bytes, tag })
                }
            }
            (code, _) => Err(Error::Backend(format!("forge GET HTTP {code}"))),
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
        match self.request(key, Some(bytes), expected)?.0 {
            201 => Ok(Some(blake3::hash(bytes).to_hex().to_string())),
            412 => Ok(None),
            413 => Err(Error::TooLarge),
            code => Err(Error::Backend(format!("forge PUT HTTP {code}"))),
        }
    }

    fn exists(&self, key: &str) -> Result<bool> {
        Ok(!matches!(self.get(key, None)?, Fetched::Absent))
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

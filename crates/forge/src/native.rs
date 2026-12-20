//! Private repository WAL. The client owns the format, keys and branch policy.
use crate::http::{error, Resp};
use crate::routes::Ctx;
use scl_core::{fsutil, ObjectId};
use std::fs;
use std::io::{self, Read};
use std::path::Path;

const MAX_BYTES: usize = 64 << 20;
// Bound buffered replies even when clients are slow or the operator lowers the PUT limit.
static READS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);

fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

// Keep the encoded name on disk. Neither a decoded slash nor a user path reaches Git.
fn valid_key(encoded: &str) -> bool {
    if encoded.len() > 2 * ("packs/".len() + 64 + ".pack".len())
        || encoded.bytes().any(|b| b.is_ascii_uppercase())
    {
        return false;
    }
    let Some(key) = hex::decode(encoded)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
    else {
        return false;
    };
    match key.split_once('/') {
        None => key == "manifest",
        Some(("log" | "checkpoints", seq)) => {
            seq.len() == 20 && seq.bytes().all(|b| b.is_ascii_digit()) && seq.parse::<u64>().is_ok()
        }
        Some(("packs", file)) => {
            matches!(file.split_once('.'), Some((hash, "pack" | "idx")) if digest(hash))
        }
        _ => false,
    }
}

fn read(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let mut file = match fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let len = file.metadata()?.len();
    if len == 0 || len > MAX_BYTES as u64 {
        return Err(io::Error::other("invalid native object size"));
    }
    let mut bytes = vec![0; len as usize];
    file.read_exact(&mut bytes)?;
    Ok(Some(bytes))
}

pub(crate) fn object(ctx: &mut Ctx) -> Resp {
    let a = match crate::repo_api::acc(ctx) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let key = ctx.param("key");
    let app = ctx.app;
    if !valid_key(key) {
        return error(&app.base, 400, "invalid native object key");
    }
    let repo = app.life.repo_dir(a.repo.id);
    let dir = repo.join(".sc-native");
    let path = dir.join(key);
    let expected = match ctx.req.query.as_str() {
        "" => None,
        query if ctx.req.method == "PUT" && key == hex::encode("manifest") => {
            let Some(tag) = query.strip_prefix("expected=").filter(|s| digest(s)) else {
                return error(&app.base, 400, "invalid manifest tag");
            };
            Some(tag)
        }
        _ => return error(&app.base, 400, "unexpected native object query"),
    };
    let busy = || error(&app.base, 503, "too many native reads, try again");
    if ctx.req.method == "GET" {
        let Ok(slot) = READS.try_acquire() else {
            return busy();
        };
        return crate::repo_api::read_locked(ctx, a, |_| match read(&path) {
            Ok(Some(body)) => Resp {
                status: 200,
                body,
                hold: Some(Box::new(slot)),
                ..Resp::no_content()
            }
            .with("content-type", "application/octet-stream".into())
            .with("x-content-type-options", "nosniff".into()),
            Ok(None) if repo.is_dir() => Resp::no_content(),
            Ok(None) => app.internal(&"missing repository directory"),
            Err(e) => app.internal(&e),
        })
        .with("cache-control", "no-store".into());
    }
    let bytes = &ctx.req.body;
    if bytes.is_empty() {
        return error(&app.base, 400, "empty native object");
    }
    if bytes.len() > MAX_BYTES {
        return error(&app.base, 413, "native object too large");
    }
    // The write gate covers both the precondition and durable publication.
    crate::repo_api::write_locked(ctx, a, || {
        let matches = match expected {
            None => path.try_exists().map(|exists| !exists),
            Some(tag) => {
                let Ok(_slot) = READS.try_acquire() else {
                    return busy();
                };
                read(&path).map(|old| old.is_some_and(|b| ObjectId::of(&b).to_hex() == tag))
            }
        };
        match matches {
            Err(e) => return app.internal(&e),
            Ok(false) => return error(&app.base, 412, "native object precondition failed"),
            Ok(true) => {}
        }
        let need = bytes.len() as u64 + 8192;
        let Some(_held) = app.transports.reserve_disk(&app.data_dir, need) else {
            return error(&app.base, 507, "insufficient storage");
        };
        let Ok(_claim) = app.claim_storage(ctx.conn, a.repo.owner_id, need) else {
            return error(&app.base, 507, "insufficient storage");
        };
        let write = || {
            if !dir.try_exists()? {
                fs::create_dir(&dir)?;
                fsutil::fsync_dir(&repo)?;
            }
            fsutil::atomic_write_durable_owner_only(&path, bytes)
        };
        match write() {
            Ok(()) => Resp {
                status: 201,
                ..Resp::no_content()
            },
            Err(e) => app.internal(&e),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_canonical_wal_keys() {
        let hash = "ab".repeat(32);
        for key in [
            "manifest",
            "log/00000000000000000001",
            "checkpoints/18446744073709551615",
            &format!("packs/{hash}.pack"),
            &format!("packs/{hash}.idx"),
        ] {
            assert!(valid_key(&hex::encode(key)));
        }
        for key in [
            "../config",
            "log/1",
            "log/18446744073709551616",
            "log/+0000000000000000001",
            "packs/1.idx",
            &format!("packs/{hash}.pack/.."),
            &format!("packs/{}.pack", hash.to_uppercase()),
        ] {
            assert!(!valid_key(&hex::encode(key)));
        }
        assert!(!valid_key("ff"));
        assert!(!valid_key(&hex::encode_upper("manifest")));
    }
}

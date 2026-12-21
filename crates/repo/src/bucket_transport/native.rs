//! Offline maintenance of the forge's flat, hex-keyed WAL (ADR-0069).
use super::{BucketSource, BucketTransport, CompactOptions, CompactReport};
use crate::error::{Error, Result};
use crate::walfmt::{idx_key, pack_key};
use scl_core::native::{decode_key, MAX_BYTES};
use scl_core::pack::verify_indexed_pack;
use scl_core::{fsutil, ObjectId};
use scl_objio::{Bucket, Fetched, ObjectMeta, Result as BucketResult};
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

pub struct StorageReport {
    pub files: usize,
    pub bytes: u64,
    pub live_packs: usize,
    pub after_bytes: u64,
    pub compact: CompactReport,
}

/// Only operate on existing stores under the same exclusive lock as sc-forge.
pub fn forge_storage(data: &Path, id: NonZeroU64, apply: bool) -> Result<StorageReport> {
    let lock = data.join(".lock");
    if !lock.symlink_metadata()?.is_file() {
        return Err(Error::Wal("invalid forge lock".into()));
    }
    let guard = fs::File::options().write(true).open(lock)?;
    guard
        .try_lock()
        .map_err(|e| Error::Wal(format!("stop sc-forge and retry: {e}")))?;
    let _lock = crate::lock::AdvisoryLock(guard);
    let mut dir = data.to_owned();
    for part in ["repos", &format!("{id}.git"), ".sc-native"] {
        dir.push(part);
        if !dir.symlink_metadata()?.is_dir() {
            return Err(Error::Wal("invalid native storage directory".into()));
        }
    }
    let bucket = Native(dir);
    let before = bucket.list_meta("")?;
    let transport = BucketTransport::from_bucket(Box::new(bucket))?;
    let now = SystemTime::now();
    let opts = CompactOptions {
        now: Some(now),
        dry_run: !apply,
        group_bytes: 16 << 20,
        ..CompactOptions::default()
    };
    let mut excluded = BTreeSet::new();
    let live_packs = verify(&transport, &mut excluded)?;
    // Snapshot the off-chain slots before the merge changes the checkpoint.
    // Previously committed history below it stays subject to the normal cutoff.
    let mut abandoned = BTreeSet::new();
    {
        let view = transport.view.borrow();
        let v = view.as_ref().expect("verified manifest");
        for m in &before {
            if now.duration_since(m.modified).unwrap_or_default() < opts.prune_expire {
                continue;
            }
            let Some((kind, seq)) = m.key.split_once('/') else {
                continue;
            };
            let Ok(seq) = seq.parse::<u64>() else {
                continue;
            };
            if seq > v.manifest.checkpoint_seq
                && (kind == "checkpoints" || v.tail.binary_search(&seq).is_err())
            {
                abandoned.insert(m.key.clone());
            }
        }
    }
    let compact = transport.compact_with(&opts, &excluded, Some(&abandoned))?;
    let bytes = before.iter().map(|m| m.size).sum();
    let after_bytes = if apply {
        transport.bucket.list_meta("")?.iter().map(|m| m.size).sum()
    } else {
        bytes
    };
    Ok(StorageReport {
        files: before.len(),
        bytes,
        live_packs,
        after_bytes,
        compact,
    })
}

// Verify even packs the merge planner would leave alone. A writer controls both
// the index and the manifest, including the names of supposedly immutable packs.
fn verify(transport: &BucketTransport, excluded: &mut BTreeSet<String>) -> Result<usize> {
    let (packs, tips) = {
        let view = transport.view.borrow();
        let v = view
            .as_ref()
            .ok_or_else(|| Error::Wal("missing native manifest".into()))?;
        (
            v.pack_sizes.keys().cloned().collect::<Vec<_>>(),
            v.refs.values().copied().collect::<Vec<_>>(),
        )
    };
    for hash in &packs {
        let read = |key: &str| -> Result<Vec<u8>> {
            match transport.bucket.get(key, None)? {
                Fetched::New { bytes, .. } => Ok(bytes),
                _ => Err(Error::Wal("missing native pack or index".into())),
            }
        };
        let body = read(&pack_key(hash))?;
        if ObjectId::of(&body).to_hex() != *hash {
            return Err(Error::Wal("native pack digest mismatch".into()));
        }
        let decoded = verify_indexed_pack(&body, &read(&idx_key(hash))?)?;
        // The compactor spills between source packs. Keep very compressible
        // sources out of its in-memory merge buffer.
        if decoded > MAX_BYTES as u64 {
            excluded.insert(hash.clone());
        }
    }
    let reachable = crate::reachable::reachable_objects(&mut BucketSource(transport), &tips)?;
    let view = transport.view.borrow();
    let view = view
        .as_ref()
        .ok_or_else(|| Error::Wal("missing native manifest".into()))?;
    if reachable.iter().any(|id| !view.index.contains_key(id)) {
        return Err(Error::Wal("missing reachable native object".into()));
    }
    Ok(packs.len())
}

// Private to forge_storage. The data lock serializes every operation, including
// the precondition and durable rename, against the service and other operators.
struct Native(PathBuf);

impl Native {
    fn path(&self, key: &str) -> BucketResult<PathBuf> {
        let encoded = hex::encode(key);
        if decode_key(&encoded).is_none() {
            return Err(io::Error::other("invalid native key").into());
        }
        Ok(self.0.join(encoded))
    }

    fn write(&self, key: &str, bytes: &[u8]) -> BucketResult<()> {
        if bytes.is_empty() || bytes.len() > MAX_BYTES {
            return Err(io::Error::other("invalid native object size").into());
        }
        Ok(fsutil::atomic_write_durable_owner_only(
            &self.path(key)?,
            bytes,
        )?)
    }
}

impl Bucket for Native {
    fn get(&self, key: &str, cached: Option<&str>) -> BucketResult<Fetched> {
        let bytes = match fs::read(self.path(key)?) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Fetched::Absent),
            Err(e) => return Err(e.into()),
        };
        let tag = ObjectId::of(&bytes).to_hex();
        Ok(if cached == Some(&tag) {
            Fetched::Unchanged
        } else {
            Fetched::New { bytes, tag }
        })
    }

    fn put_new(&self, key: &str, bytes: &[u8]) -> BucketResult<bool> {
        if self.exists(key)? {
            if key.starts_with("packs/") && fs::read(self.path(key)?)? != bytes {
                return Err(io::Error::other("conflicting native pack or index").into());
            }
            return Ok(false);
        }
        self.write(key, bytes)?;
        Ok(true)
    }

    fn put_if_tag(
        &self,
        key: &str,
        bytes: &[u8],
        expected: Option<&str>,
    ) -> BucketResult<Option<String>> {
        if key != "manifest" || !matches!(self.get(key, expected)?, Fetched::Unchanged) {
            return Ok(None);
        }
        self.write(key, bytes)?;
        Ok(Some(ObjectId::of(bytes).to_hex()))
    }

    fn exists(&self, key: &str) -> BucketResult<bool> {
        Ok(self.path(key)?.try_exists()?)
    }

    fn list(&self, prefix: &str) -> BucketResult<Vec<String>> {
        Ok(self.list_meta(prefix)?.into_iter().map(|m| m.key).collect())
    }

    fn list_meta(&self, prefix: &str) -> BucketResult<Vec<ObjectMeta>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.0)? {
            let entry = entry?;
            let md = entry.metadata()?;
            if !md.is_file() {
                return Err(io::Error::other("unexpected native directory entry").into());
            }
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.ends_with(".tmp") {
                continue;
            }
            let key = decode_key(&name).ok_or_else(|| io::Error::other("unknown native file"))?;
            if md.len() == 0 || md.len() > MAX_BYTES as u64 {
                return Err(io::Error::other("invalid native object size").into());
            }
            if key.starts_with(prefix) {
                out.push(ObjectMeta {
                    key,
                    size: md.len(),
                    modified: md.modified()?,
                });
            }
        }
        out.sort_unstable_by(|a, b| a.key.cmp(&b.key));
        Ok(out)
    }

    fn delete(&self, key: &str) -> BucketResult<()> {
        if key == "manifest" {
            return Err(io::Error::other("cannot remove manifest").into());
        }
        fs::remove_file(self.path(key)?)?;
        Ok(fsutil::fsync_dir(&self.0)?)
    }
}

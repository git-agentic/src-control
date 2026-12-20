//! Optional admission budget across all live repositories of an owner.
//! Git may expand a pack or generate extra objects. Use filesystem quotas for a hard limit.
use crate::routes::App;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};

#[derive(Default)]
pub(crate) struct Owners(Mutex<HashMap<i64, Weak<Budget>>>);

#[derive(Default)]
struct Budget {
    scan: Mutex<()>,
    // Child teardown must never block a runtime thread behind a directory scan.
    held: AtomicU64,
}

pub(crate) struct Claim {
    pool: Arc<Budget>,
    bytes: u64,
}

impl Drop for Claim {
    fn drop(&mut self) {
        self.pool.held.fetch_sub(self.bytes, Ordering::Release);
    }
}

impl Owners {
    fn pool(&self, owner: i64) -> Arc<Budget> {
        let mut pools = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pool) = pools.get(&owner).and_then(Weak::upgrade) {
            return pool;
        }
        pools.retain(|_, pool| pool.strong_count() > 0);
        let pool = Arc::default();
        pools.insert(owner, Arc::downgrade(&pool));
        pool
    }
}

impl App {
    /// Keep the claim through publication or child teardown. A write may be counted
    /// both on disk and in flight, so a busy owner can retry after it finishes.
    pub(crate) fn claim_storage(
        &self,
        conn: &rusqlite::Connection,
        owner: i64,
        bytes: u64,
    ) -> Result<Option<Claim>, ()> {
        let limit = self.transports.cfg.owner_bytes;
        if limit == 0 {
            return Ok(None);
        }
        let pool = self.owners.pool(owner);
        let scan = pool.scan.lock().unwrap_or_else(|e| e.into_inner());
        let mut left = limit.saturating_sub(pool.held.load(Ordering::Acquire));
        if left < bytes {
            return Err(());
        }
        let mut stmt = conn
            .prepare("SELECT id FROM repos WHERE owner_id=?1 AND state='live'")
            .map_err(|_| ())?;
        let ids = stmt
            .query_map([owner], |r| r.get::<_, i64>(0))
            .map_err(|_| ())?;
        for id in ids {
            let root = self.life.repo_dir(id.map_err(|_| ())?);
            // A concurrent repack or push can remove a path after read_dir.
            left = match remaining(&root, left, bytes) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => remaining(&root, left, bytes),
                result => result,
            }
            .map_err(|_| ())?;
            if left < bytes {
                return Err(());
            }
        }
        pool.held.fetch_add(bytes, Ordering::Relaxed);
        drop(scan);
        Ok(Some(Claim { pool, bytes }))
    }
}

fn remaining(root: &std::path::Path, mut left: u64, need: u64) -> std::io::Result<u64> {
    let mut dirs = vec![root.to_owned()];
    while let Some(dir) = dirs.pop() {
        for entry in dir.read_dir()? {
            let entry = entry?;
            let meta = entry.metadata()?;
            if meta.is_dir() {
                dirs.push(entry.path());
            } else {
                left = left.saturating_sub(meta.len());
                if left < need {
                    return Ok(left);
                }
            }
        }
    }
    Ok(left)
}

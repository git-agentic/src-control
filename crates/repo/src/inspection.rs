//! Query-scoped access to an existing repository, without a writable store.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::path::Path;

use scl_core::{FileMode, Object, ObjectId, Snapshot, Store};

use crate::{layout::Layout, lock::AdvisoryLock, signatures, Error, Result, SigStatus};

/// Read-only access for one query. Only the result returned by [Self::query]
/// is validated. Do not publish intermediate results from the callback.
pub struct Inspection {
    layout: Layout,
    store: RefCell<Store>,
}

impl Inspection {
    /// Inspect exactly this root. Cooperating readers share both locks. A
    /// writer or serve-side index update can instead cause a retryable error.
    pub fn query<T, E: From<Error>>(
        root: &Path,
        read: impl FnOnce(&Self) -> std::result::Result<T, E>,
    ) -> std::result::Result<T, E> {
        let layout = Layout::at(root);
        if !layout.dot_sc.is_dir() {
            return Err(Error::NotARepo.into());
        }
        let writer = layout.dot_sc.join("inspection.lock");
        let index = layout.dot_sc.join("index.lock");
        let writer_guard = shared(&writer)?;
        let index_guard = shared(&index)?;
        if layout.lock_path().try_exists().map_err(Error::from)? {
            return Err(Error::InspectionBusy.into());
        }
        let store = Store::open_existing(layout.objects_dir(), crate::repo::default_budget())
            .map_err(Error::from)?;
        let result = read(&Self {
            layout,
            store: RefCell::new(store),
        });
        // Neither lock file is ever removed. On older or unsigned repos
        // either can be absent. Its first creation proves a possible race,
        // even if the entire write finished during the callback.
        if (writer_guard.is_none() && writer.try_exists().map_err(Error::from)?)
            || (index_guard.is_none() && index.try_exists().map_err(Error::from)?)
        {
            return Err(Error::InspectionBusy.into());
        }
        result
    }

    /// Paths for reading local and remote refs and public trust configuration.
    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    /// Read a native object without filling gaps from a remote.
    pub fn get(&self, id: &ObjectId) -> scl_core::Result<Object> {
        self.store.borrow_mut().get(id)
    }

    /// Read a snapshot, rejecting other object kinds.
    pub fn snapshot(&self, id: &ObjectId) -> scl_core::Result<Snapshot> {
        self.store.borrow_mut().get_snapshot(id)
    }

    /// Check local availability without reading blob bytes.
    pub fn contains(&self, id: &ObjectId) -> bool {
        self.store.borrow().contains(id)
    }

    /// Size a blob before loading it for display.
    pub fn blob_size(&self, id: &ObjectId) -> scl_core::Result<usize> {
        self.store.borrow().blob_size(id)
    }

    /// List file metadata without opening protected content.
    pub fn files(&self, root: ObjectId) -> Result<BTreeMap<String, (ObjectId, FileMode, u8)>> {
        crate::worktree::tree_file_entries_with_perms(&mut self.store.borrow_mut(), root)
    }

    /// Return attachment metadata only when no pending decision could change it.
    pub fn transcripts(&self) -> Result<Vec<(ObjectId, ObjectId)>> {
        if self.layout.transcript_pending_path().try_exists()? {
            return Err(Error::UnsupportedProvenance);
        }
        crate::transcripts::load(&self.layout)
    }

    /// Verify indexed signatures without silently treating legacy data as unsigned.
    pub fn sig_status(
        &self,
        id: &ObjectId,
        trust: &HashMap<[u8; 32], String>,
    ) -> Result<SigStatus> {
        if !self.layout.signatures_path().try_exists()?
            && self.layout.signatures_legacy_path().try_exists()?
        {
            return Err(Error::UnsupportedProvenance);
        }
        let sigs = signatures::signatures_for(&self.layout, &mut self.store.borrow_mut(), id)?;
        Ok(signatures::status_from(
            &sigs,
            id,
            trust,
            scl_crypto::verify_snapshot_sig,
        ))
    }
}

fn shared(path: &Path) -> Result<Option<AdvisoryLock>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    match file.try_lock_shared() {
        Ok(()) => Ok(Some(AdvisoryLock(file))),
        Err(std::fs::TryLockError::WouldBlock) => Err(Error::InspectionBusy),
        Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{lock::with_index_lock, Repo};
    use std::fs;

    #[test]
    fn readers_overlap_and_exclude_writers_and_index_updates() -> Result<()> {
        let root = std::env::temp_dir().join(format!("scl-inspect-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let layout = Repo::init(&root)?.layout().clone();
        with_index_lock(&layout, || Ok(()))?;
        Inspection::query(&root, |_| -> Result<()> {
            std::thread::scope(|scope| {
                scope
                    .spawn(|| {
                        Inspection::query(&root, |_| -> Result<()> {
                            assert!(matches!(Repo::open(&root), Err(Error::Locked(_))));
                            Ok(())
                        })
                    })
                    .join()
                    .unwrap()
            })
        })?;
        with_index_lock(&layout, || {
            assert!(matches!(
                Inspection::query(&root, |_| Ok(())),
                Err(Error::InspectionBusy)
            ));
            Ok(())
        })?;
        drop(Repo::open(&root)?);
        fs::remove_dir_all(&root)?;
        assert!(!root.exists());
        Ok(())
    }

    #[test]
    fn first_write_invalidates_a_query_without_lock_files() -> Result<()> {
        let root = std::env::temp_dir().join(format!("scl-inspect-first-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let layout = Repo::init(&root)?.layout().clone();
        let writer = layout.dot_sc.join("inspection.lock");
        let index = layout.dot_sc.join("index.lock");
        fs::remove_file(&writer)?;
        Inspection::query(&root, |_| -> Result<()> { Ok(()) })?;
        assert!(!writer.exists() && !index.exists());
        let result = Inspection::query(&root, |_| -> Result<()> {
            drop(Repo::open(&root)?);
            Ok(())
        });
        assert!(matches!(result, Err(Error::InspectionBusy)));
        let result = Inspection::query(&root, |_| with_index_lock(&layout, || Ok(())));
        assert!(matches!(result, Err(Error::InspectionBusy)));
        fs::write(layout.lock_path(), "999999999\n")?;
        assert!(matches!(
            Inspection::query(&root, |_| Ok(())),
            Err(Error::InspectionBusy)
        ));
        assert_eq!(fs::read_to_string(layout.lock_path())?, "999999999\n");
        fs::remove_file(layout.lock_path())?;
        fs::remove_dir_all(layout.objects_dir())?;
        assert!(Inspection::query(&root, |_| -> Result<()> { Ok(()) }).is_err());
        assert!(!layout.objects_dir().exists());
        fs::remove_dir_all(&root)?;
        assert!(!root.exists());
        Ok(())
    }
}

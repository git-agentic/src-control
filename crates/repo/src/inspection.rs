//! Query-scoped access to an existing repository, without a writable store.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::path::Path;

use scl_core::{FileMode, Object, ObjectId, Snapshot, Store};

use crate::{layout::Layout, lock::AdvisoryLock, signatures, Error, Result, SigStatus};

/// Read-only access for one query. Only the result returned by [Self::query]
/// is validated. Do not publish intermediate results from the callback.
pub struct Inspection {
    layout: Layout,
    store: RefCell<Store>,
    missing: RefCell<HashSet<ObjectId>>,
    signatures: RefCell<signatures::SignatureLookup>,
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
        let result = (|| {
            let store = Store::open_existing(layout.objects_dir(), crate::repo::default_budget())
                .map_err(Error::from)?;
            let inspection = Self {
                layout,
                store: RefCell::new(store),
                missing: RefCell::default(),
                signatures: RefCell::default(),
            };
            let value = read(&inspection)?;
            // Serve can add loose blobs before it locks the indexes. Reject
            // a mixed result without holding up ingestion for the whole pack.
            let store = inspection.store.into_inner();
            if inspection
                .missing
                .into_inner()
                .iter()
                .any(|id| store.contains(id))
            {
                return Err(Error::InspectionBusy.into());
            }
            Ok(value)
        })();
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
        let present = self.store.borrow().contains(id);
        if !present {
            self.missing.borrow_mut().insert(*id);
        }
        present
    }

    /// Size a blob before loading it for display.
    pub fn blob_size(&self, id: &ObjectId) -> scl_core::Result<usize> {
        let size = self.store.borrow().blob_size(id);
        if matches!(size, Err(scl_core::Error::NotFound(_))) {
            self.missing.borrow_mut().insert(*id);
        }
        size
    }

    /// List file metadata without opening protected content.
    pub fn files(&self, root: ObjectId) -> Result<BTreeMap<String, (ObjectId, FileMode, u8)>> {
        crate::worktree::tree_file_entries_with_perms(&mut self.store.borrow_mut(), root)
    }

    /// Look up one file without visiting sibling subtrees. As with `files`,
    /// a missing tree is NotFound even on a partial clone, never a deletion.
    pub fn file(&self, root: ObjectId, path: &str) -> Result<Option<(ObjectId, FileMode, u8)>> {
        crate::worktree::check_tree_entry_path(path)?;
        crate::worktree::tree_entry_at(&mut self.store.borrow_mut(), root, path, false)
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
        let sigs = self.signatures.borrow_mut().signatures_for(
            &self.layout,
            &mut self.store.borrow_mut(),
            id,
        )?;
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
    fn a_blob_published_during_a_partial_read_invalidates_the_result() -> Result<()> {
        use crate::transport::{LocalTransport, Transport};
        let root = std::env::temp_dir().join(format!("scl-inspect-fill-{}", std::process::id()));
        let layout = Repo::init(&root)?.layout().clone();
        with_index_lock(&layout, || Ok(()))?;
        let remote = LocalTransport::open(&root)?;
        let blob = Object::blob(b"arrived".to_vec());
        let id = blob.id();
        let result = Inspection::query(&root, |reader| -> Result<_> {
            let first = reader.contains(&id);
            // Ingest publishes loose objects before taking the index lock.
            remote.put_object(&id, &blob.encode())?;
            Ok((first, reader.contains(&id)))
        });
        assert!(matches!(result, Err(Error::InspectionBusy)), "{result:?}");
        assert!(Inspection::query(&root, |reader| -> Result<_> {
            Ok(reader.contains(&id))
        })?);
        fs::remove_dir_all(&root)?;
        assert!(!root.exists());
        Ok(())
    }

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

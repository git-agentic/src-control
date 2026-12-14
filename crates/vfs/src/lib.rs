//! `scl-vfs` — in-memory virtual worktree engine.
//!
//! A [`Worktree`] is a mutable, copy-on-write view over an immutable base
//! snapshot. Forking allocates only a small overlay; base blob bytes are shared
//! through the store and never duplicated, so forking N agents off one snapshot
//! is O(N) in overlay size, not repo size. Content lives only in RAM and touches
//! disk solely on an explicit [`Worktree::checkout`].

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use scl_core::{
    EntryKind, FileMode, Object, ObjectId, Protection, Secret, Snapshot, Store, StoreStats, Tree,
    TreeEntry,
};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Core(#[from] scl_core::Error),
    #[error("path not found: {0}")]
    NotFound(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// A snapshot would hold `file` as a file and also `child` beneath it as a
    /// directory (#278). Raised before any tree object is written.
    #[error("{file} would be both a file and a directory in one snapshot (it is also the parent of {child}); a protected or out-of-view path that is absent from this checkout cannot be swapped between file and directory, so remove the conflicting path or restore the missing one")]
    FileDirCollision { file: String, child: String },
}
pub type Result<T> = std::result::Result<T, Error>;

/// Lay `mode`'s executable bit onto the file at `path`, the one place every
/// checkout-style write sets modes so the filesystem round-trips EXEC/FILE.
/// EXEC adds an execute bit wherever the file already has a read bit (the
/// umask-respecting default stays, read bits never widen); FILE clears execute
/// bits. setuid/setgid/sticky are always cleared, as git does by recreating the
/// file. A no-op off unix. A filesystem that refuses the chmod (no mode bits,
/// or not our file) is not an error, but warns once per process because status
/// ignores modes and the next commit would record EXEC as FILE.
pub fn apply_file_mode(path: &Path, mode: FileMode) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let cur = std::fs::metadata(path)?.permissions().mode();
        let mut want = if mode.0 & 0o111 != 0 {
            cur | ((cur & 0o444) >> 2)
        } else {
            cur & !0o111
        };
        want &= !0o7000;
        if want != cur {
            match std::fs::set_permissions(path, std::fs::Permissions::from_mode(want)) {
                Err(e)
                    if e.kind() == std::io::ErrorKind::Unsupported
                        || e.kind() == std::io::ErrorKind::PermissionDenied =>
                {
                    warn_chmod_swallowed(path, &e);
                }
                Err(e) => return Err(e),
                Ok(()) => {}
            }
        }
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
    Ok(())
}

#[cfg(unix)]
fn warn_chmod_swallowed(path: &Path, err: &std::io::Error) {
    static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        eprintln!(
            "warning: could not set the file mode on {} ({err}); the on-disk executable bit \
             may differ from the recorded mode, and the next commit may record the file's \
             on-disk mode instead (this warning is shown once)",
            path.display()
        );
    }
}

/// A shared object store plus the operations that fork worktrees from it.
#[derive(Clone)]
pub struct Repo {
    store: Arc<Mutex<Store>>,
}

impl Repo {
    pub fn new(store: Store) -> Self {
        Repo {
            store: Arc::new(Mutex::new(store)),
        }
    }

    pub fn store(&self) -> Arc<Mutex<Store>> {
        self.store.clone()
    }

    pub fn stats(&self) -> StoreStats {
        self.store.lock().unwrap().stats()
    }

    /// Insert a snapshot's full file set and return its snapshot id. Useful for
    /// seeding a repo without going through Git.
    pub fn commit_files(
        &self,
        files: &[(String, Vec<u8>, FileMode)],
        author: &str,
        message: &str,
    ) -> Result<ObjectId> {
        let mut map: BTreeMap<String, (ObjectId, FileMode)> = BTreeMap::new();
        {
            let mut store = self.store.lock().unwrap();
            for (path, bytes, mode) in files {
                let id = store.put(Object::blob(bytes.clone()))?;
                map.insert(normalize(path), (id, *mode));
            }
        }
        let root = self.build_tree(&map)?;
        let snap = Object::Snapshot(Snapshot {
            root,
            parents: vec![],
            author: author.into(),
            timestamp: 0,
            message: message.into(),
            secrets: BTreeMap::new(),
            protection: Protection::default(),
        });
        Ok(self.store.lock().unwrap().put(snap)?)
    }

    /// Put each file's blob and build the directory trees, returning the root
    /// tree id. Does not create a snapshot. Used by the persistent repo layer to
    /// snapshot a working directory.
    pub fn write_tree(&self, files: &[(String, Vec<u8>, FileMode)]) -> Result<ObjectId> {
        let mut map: BTreeMap<String, (ObjectId, FileMode)> = BTreeMap::new();
        {
            let mut store = self.store.lock().unwrap();
            for (path, bytes, mode) in files {
                let id = store.put(Object::blob(bytes.clone()))?;
                map.insert(normalize(path), (id, *mode));
            }
        }
        self.build_tree(&map)
    }

    /// Like `write_tree`, but each file carries an explicit `perms` byte (e.g.
    /// `scl_core::PROTECTED` for encrypted blobs). Used by the persistent repo
    /// layer to commit working trees that include encrypted protected paths (P7).
    pub fn write_tree_with_perms(
        &self,
        files: &[(String, Vec<u8>, FileMode, u8)],
    ) -> Result<ObjectId> {
        let mut map: BTreeMap<String, (ObjectId, FileMode, u8)> = BTreeMap::new();
        {
            let mut store = self.store.lock().unwrap();
            for (path, bytes, mode, perms) in files {
                let id = store.put(Object::blob(bytes.clone()))?;
                map.insert(normalize(path), (id, *mode, *perms));
            }
        }
        self.build_root(&map, &BTreeMap::new())
    }

    /// Like [`write_tree_with_perms`][Self::write_tree_with_perms], and also
    /// places `carried` subtrees verbatim: each `(path, entry)` is inserted at
    /// `path` with its id, mode and perms untouched and nothing below it read.
    /// Ancestor directories are built from `files` and the carried paths
    /// together. A carried path that is also a file, or the ancestor of one, is
    /// a collision `build_root` refuses with [`Error::FileDirCollision`].
    pub fn write_tree_with_carried(
        &self,
        files: &[(String, Vec<u8>, FileMode, u8)],
        carried: &[(String, TreeEntry)],
    ) -> Result<ObjectId> {
        let mut map: BTreeMap<String, (ObjectId, FileMode, u8)> = BTreeMap::new();
        {
            let mut store = self.store.lock().unwrap();
            for (path, bytes, mode, perms) in files {
                let id = store.put(Object::blob(bytes.clone()))?;
                map.insert(normalize(path), (id, *mode, *perms));
            }
        }
        let carried: BTreeMap<String, TreeEntry> = carried
            .iter()
            .map(|(p, e)| (normalize(p), e.clone()))
            .collect();
        self.build_root(&map, &carried)
    }

    /// Fork an in-memory worktree from a base snapshot. Cheap: allocates only an
    /// empty overlay; no file content is copied.
    pub fn fork(&self, snapshot: ObjectId, label: impl Into<String>) -> Result<Worktree> {
        let snap = self.store.lock().unwrap().get_snapshot(&snapshot)?;
        Ok(Worktree {
            store: self.store.clone(),
            base_snapshot: snapshot,
            base_root: snap.root,
            overlay: BTreeMap::new(),
            secrets: snap.secrets,
            protection: snap.protection,
            label: label.into(),
        })
    }

    /// Recursively build directory trees bottom-up from a flat path->(blob, mode)
    /// map, inserting each tree object, and return the root tree id. All entries
    /// get `perms = 0`; protected (encrypted) entries go through
    /// `write_tree_with_perms` instead.
    fn build_tree(&self, files: &BTreeMap<String, (ObjectId, FileMode)>) -> Result<ObjectId> {
        let with_perms: BTreeMap<String, (ObjectId, FileMode, u8)> = files
            .iter()
            .map(|(p, (id, mode))| (p.clone(), (*id, *mode, 0u8)))
            .collect();
        self.build_root(&with_perms, &BTreeMap::new())
    }

    /// The one entry to tree assembly: refuses a path that is both a file and
    /// the parent directory of another (#278) before any tree object is
    /// written, then builds the root. Within ONE snapshot only; a path may
    /// change kind between commits.
    fn build_root(
        &self,
        files: &BTreeMap<String, (ObjectId, FileMode, u8)>,
        carried: &BTreeMap<String, TreeEntry>,
    ) -> Result<ObjectId> {
        check_file_dir_collisions(
            files
                .keys()
                .map(String::as_str)
                .chain(carried.keys().map(String::as_str)),
        )?;
        check_new_paths(
            files
                .keys()
                .map(String::as_str)
                .chain(carried.keys().map(String::as_str)),
        )?;
        self.build_subtree_inner(files, carried, "")
    }

    /// The single tree builder: reads each blob entry's `perms` byte from the map
    /// (e.g. `scl_core::PROTECTED` for encrypted blobs); subtree (directory)
    /// entries always use `perms: 0`.
    fn build_subtree_inner(
        &self,
        files: &BTreeMap<String, (ObjectId, FileMode, u8)>,
        carried: &BTreeMap<String, TreeEntry>,
        prefix: &str,
    ) -> Result<ObjectId> {
        // Partition entries directly under `prefix` into files vs subdirectories.
        let mut entries: Vec<TreeEntry> = Vec::new();
        let mut subdirs: BTreeMap<String, ()> = BTreeMap::new();

        for (path, (id, mode, perms)) in files {
            let Some(rest) = strip_prefix_dir(path, prefix) else {
                continue;
            };
            match rest.split_once('/') {
                None => entries.push(TreeEntry {
                    name: rest.to_string(),
                    kind: EntryKind::Blob,
                    id: *id,
                    mode: *mode,
                    perms: *perms,
                }),
                Some((dir, _)) => {
                    subdirs.insert(dir.to_string(), ());
                }
            }
        }
        for (path, entry) in carried {
            let Some(rest) = strip_prefix_dir(path, prefix) else {
                continue;
            };
            match rest.split_once('/') {
                None => entries.push(TreeEntry {
                    name: rest.to_string(),
                    ..entry.clone()
                }),
                Some((dir, _)) => {
                    subdirs.insert(dir.to_string(), ());
                }
            }
        }
        for dir in subdirs.keys() {
            let child_prefix = if prefix.is_empty() {
                format!("{dir}/")
            } else {
                format!("{prefix}{dir}/")
            };
            let sub_id = self.build_subtree_inner(files, carried, &child_prefix)?;
            entries.push(TreeEntry {
                name: dir.clone(),
                kind: EntryKind::Tree,
                id: sub_id,
                mode: FileMode(0o755),
                perms: 0,
            });
        }
        let tree = Object::Tree(Tree::new(entries));
        Ok(self.store.lock().unwrap().put(tree)?)
    }
}

/// Error if any path is a proper ancestor directory of another path in the set
/// (a name that would be a blob and a tree at once). Sorted order puts every
/// descendant of `p` after other names (`a`, `a-b`, `a/c`), so checking
/// neighbours is not enough; look each ancestor up instead. Public so the
/// private-branch tree builder, which assembles sealed trees itself, applies
/// the same rule (#278).
pub fn check_file_dir_collisions<'a>(paths: impl IntoIterator<Item = &'a str>) -> Result<()> {
    let mut set = std::collections::BTreeSet::new();
    for p in paths {
        // The same path twice (a built file and a carried entry): the tree
        // would hold two entries of one name. Reported with `file == child`.
        if !set.insert(p) {
            return Err(Error::FileDirCollision {
                file: p.to_string(),
                child: p.to_string(),
            });
        }
    }
    for p in &set {
        for (i, _) in p.match_indices('/') {
            if set.contains(&p[..i]) {
                return Err(Error::FileDirCollision {
                    file: p[..i].to_string(),
                    child: (*p).to_string(),
                });
            }
        }
    }
    Ok(())
}

/// Refuse a path a snapshot must not carry: traversal components, a NUL, or
/// the `.sc` control directory under any alias (see
/// [`scl_core::check_tree_path`]). Checked before any tree object is written,
/// so a new snapshot can never hold what every checkout refuses. The Windows
/// rule is not applied: `:` and `\` are legal names on unix. Public so the
/// private-branch tree builder applies the same rule.
pub fn check_new_paths<'a>(paths: impl IntoIterator<Item = &'a str>) -> Result<()> {
    check_paths(paths, false)
}

fn check_paths<'a>(paths: impl IntoIterator<Item = &'a str>, windows: bool) -> Result<()> {
    for p in paths {
        scl_core::check_tree_path(p, windows).map_err(|reason| scl_core::Error::UnsafePath {
            path: p.to_string(),
            reason,
        })?;
    }
    Ok(())
}

/// A copy-on-write overlay entry.
enum Overlay {
    Written(Arc<[u8]>, FileMode),
    Removed,
}

// Keep base blobs lazy and dirty bytes in the overlay until commit.
enum EffectiveFile<'a> {
    Base(ObjectId, FileMode),
    Written(&'a Arc<[u8]>, FileMode),
}

/// A mutable in-RAM view over an immutable base snapshot.
pub struct Worktree {
    store: Arc<Mutex<Store>>,
    base_snapshot: ObjectId,
    base_root: ObjectId,
    overlay: BTreeMap<String, Overlay>,
    /// Committed-secret registry inherited from the base snapshot, plus local
    /// add/revoke edits. `name -> Secret object id`.
    secrets: std::collections::BTreeMap<String, ObjectId>,
    /// Encrypted-path policy carried from the base snapshot (P7).
    protection: Protection,
    label: String,
}

impl Worktree {
    pub fn label(&self) -> &str {
        &self.label
    }

    pub fn base_snapshot(&self) -> ObjectId {
        self.base_snapshot
    }

    /// Read a file. Overlay wins over the base snapshot.
    pub fn read(&self, path: &str) -> Result<Arc<[u8]>> {
        let path = normalize(path);
        match self.overlay.get(&path) {
            Some(Overlay::Written(b, _)) => return Ok(b.clone()),
            Some(Overlay::Removed) => return Err(Error::NotFound(path)),
            None => {}
        }
        let id = self
            .resolve_base(&path)?
            .ok_or_else(|| Error::NotFound(path.clone()))?;
        self.read_blob(id, &path)
    }

    fn read_blob(&self, id: ObjectId, path: &str) -> Result<Arc<[u8]>> {
        match self.store.lock().unwrap().get(&id)? {
            Object::Blob(b) => Ok(b),
            _ => Err(Error::NotFound(path.to_owned())),
        }
    }

    /// Stage a write into the overlay (in RAM, pinned — never spilled).
    pub fn write(&mut self, path: &str, bytes: impl Into<Vec<u8>>, mode: FileMode) {
        let arc: Arc<[u8]> = Arc::from(bytes.into().into_boxed_slice());
        self.overlay
            .insert(normalize(path), Overlay::Written(arc, mode));
    }

    /// Tombstone a path in the overlay.
    pub fn remove(&mut self, path: &str) {
        self.overlay.insert(normalize(path), Overlay::Removed);
    }

    /// Store a sealed secret and register it by name (overwriting any prior
    /// secret with the same name). Overwriting a name only updates the registry
    /// pointer; the previous content-addressed Secret object remains in the store.
    pub fn put_secret(&mut self, secret: Secret) -> Result<ObjectId> {
        let name = secret.name.clone();
        let id = self.store.lock().unwrap().put(Object::Secret(secret))?;
        self.secrets.insert(name, id);
        Ok(id)
    }

    /// Drop a secret from the registry.
    pub fn remove_secret(&mut self, name: &str) {
        self.secrets.remove(name);
    }

    /// The committed-secret registry as `(name, id)` pairs.
    pub fn list_secrets(&self) -> Vec<(String, ObjectId)> {
        self.secrets.iter().map(|(k, v)| (k.clone(), *v)).collect()
    }

    /// The Secret object id registered under `name`, if any.
    pub fn secret_id(&self, name: &str) -> Option<ObjectId> {
        self.secrets.get(name).copied()
    }

    pub fn exists(&self, path: &str) -> bool {
        let path = normalize(path);
        match self.overlay.get(&path) {
            Some(Overlay::Written(..)) => true,
            Some(Overlay::Removed) => false,
            None => self.resolve_base(&path).ok().flatten().is_some(),
        }
    }

    /// The effective file set: base ∪ overlay-writes − overlay-removals.
    pub fn list(&self) -> Result<Vec<String>> {
        Ok(self.effective_files()?.into_keys().collect())
    }

    fn effective_files(&self) -> Result<BTreeMap<String, EffectiveFile<'_>>> {
        let mut files = BTreeMap::new();
        for (p, id, mode) in self.walk_base()? {
            files.insert(p, EffectiveFile::Base(id, mode));
        }
        for (p, ov) in &self.overlay {
            match ov {
                Overlay::Written(bytes, mode) => {
                    files.insert(p.clone(), EffectiveFile::Written(bytes, *mode));
                }
                Overlay::Removed => {
                    files.remove(p);
                }
            }
        }
        Ok(files)
    }

    /// Bytes of dirty overlay content held in this worktree (not counted against
    /// the store's blob budget until flushed by a commit).
    pub fn overlay_footprint(&self) -> usize {
        self.overlay
            .values()
            .map(|o| match o {
                Overlay::Written(b, _) => b.len(),
                Overlay::Removed => 0,
            })
            .sum()
    }

    /// Flush the effective file set into the store as a new snapshot.
    pub fn commit(&self, author: &str, message: &str) -> Result<ObjectId> {
        let mut map: BTreeMap<String, (ObjectId, FileMode)> = BTreeMap::new();
        // Base files first.
        for (path, id, mode) in self.walk_base()? {
            map.insert(path, (id, mode));
        }
        // Apply overlay.
        {
            let mut store = self.store.lock().unwrap();
            for (path, ov) in &self.overlay {
                match ov {
                    Overlay::Written(b, mode) => {
                        let id = store.put(Object::Blob(b.clone()))?;
                        map.insert(path.clone(), (id, *mode));
                    }
                    Overlay::Removed => {
                        map.remove(path);
                    }
                }
            }
        }
        let repo = Repo {
            store: self.store.clone(),
        };
        let root = repo.build_tree(&map)?;
        let snap = Object::Snapshot(Snapshot {
            root,
            parents: vec![self.base_snapshot],
            author: author.into(),
            timestamp: 0,
            message: message.into(),
            secrets: self.secrets.clone(),
            protection: self.protection.clone(),
        });
        Ok(self.store.lock().unwrap().put(snap)?)
    }

    /// Materialize the effective file set to a real directory on disk. This is
    /// the only operation in the engine that writes files; the caller owns the
    /// destination and is responsible for removing it.
    pub fn checkout(&self, dest: &Path) -> Result<usize> {
        // Refuse before the first write: a base tree may come from a peer.
        let files = self.effective_files()?;
        check_paths(files.keys().map(String::as_str), cfg!(windows))?;
        std::fs::create_dir_all(dest)?;
        let count = files.len();
        for (path, file) in files {
            let (bytes, mode) = match file {
                EffectiveFile::Base(id, mode) => (self.read_blob(id, &path)?, mode),
                EffectiveFile::Written(bytes, mode) => (bytes.clone(), mode),
            };
            let full = dest.join(&path);
            if let Some(parent) = full.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&full, &bytes[..])?;
            apply_file_mode(&full, mode)?;
        }
        Ok(count)
    }

    // ---- base snapshot traversal -------------------------------------------

    /// Resolve a path to its blob id in the base snapshot, if present.
    fn resolve_base(&self, path: &str) -> Result<Option<ObjectId>> {
        let mut store = self.store.lock().unwrap();
        let mut tree_id = self.base_root;
        let comps: Vec<&str> = path.split('/').filter(|c| !c.is_empty()).collect();
        for (i, comp) in comps.iter().enumerate() {
            let tree = store.get_tree(&tree_id)?;
            let Some(entry) = tree.get(comp) else {
                return Ok(None);
            };
            let last = i == comps.len() - 1;
            match entry.kind {
                EntryKind::Blob if last => return Ok(Some(entry.id)),
                EntryKind::Tree if !last => tree_id = entry.id,
                _ => return Ok(None),
            }
        }
        Ok(None)
    }

    /// Flatten the base snapshot into (path, blob id, mode) triples.
    fn walk_base(&self) -> Result<Vec<(String, ObjectId, FileMode)>> {
        let mut out = Vec::new();
        let mut store = self.store.lock().unwrap();
        walk(&mut store, self.base_root, String::new(), &mut out)?;
        Ok(out)
    }
}

fn walk(
    store: &mut Store,
    tree_id: ObjectId,
    prefix: String,
    out: &mut Vec<(String, ObjectId, FileMode)>,
) -> Result<()> {
    let tree = store.get_tree(&tree_id)?;
    for e in tree.entries {
        // Flattening must not turn a single malformed name into a valid path.
        if e.name.contains('/') {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "tree entry name contains a slash",
            )
            .into());
        }
        let path = if prefix.is_empty() {
            e.name.clone()
        } else {
            format!("{prefix}/{}", e.name)
        };
        match e.kind {
            EntryKind::Blob => out.push((path, e.id, e.mode)),
            EntryKind::Tree => walk(store, e.id, path, out)?,
        }
    }
    Ok(())
}

fn normalize(path: &str) -> String {
    path.trim_start_matches("./")
        .split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .collect::<Vec<_>>()
        .join("/")
}

/// If `path` lies under directory `prefix` (which is "" or ends with '/'),
/// return the remainder; otherwise None.
fn strip_prefix_dir<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    if prefix.is_empty() {
        Some(path)
    } else {
        path.strip_prefix(prefix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use scl_core::StoreConfig;

    fn repo() -> Repo {
        Repo::new(Store::new(StoreConfig::default()))
    }

    #[test]
    fn a_path_cannot_be_both_file_and_directory_in_one_snapshot() {
        let r = repo();
        let f = |p: &str| (p.to_string(), b"x".to_vec(), FileMode::FILE, 0u8);
        // Not adjacent in sorted order: `a`, `a-b`, `a/c`.
        let err = r
            .write_tree_with_perms(&[f("a"), f("a-b"), f("a/c")])
            .unwrap_err();
        assert!(
            matches!(&err, Error::FileDirCollision { file, child } if file == "a" && child == "a/c"),
            "{err:?}"
        );
        assert!(r
            .write_tree(&[
                ("x/y".into(), vec![], FileMode::FILE),
                ("x".into(), vec![], FileMode::FILE)
            ])
            .is_err());
        // A carried entry collides with a built file the same way.
        let carried = TreeEntry {
            name: String::new(),
            kind: EntryKind::Blob,
            id: Object::blob(b"c".to_vec()).id(),
            mode: FileMode::FILE,
            perms: scl_core::PROTECTED,
        };
        assert!(r
            .write_tree_with_carried(&[f("s/x")], &[("s".into(), carried.clone())])
            .is_err());
        // The same path as a built file and a carried entry is a collision too.
        assert!(r
            .write_tree_with_carried(&[f("s")], &[("s".into(), carried)])
            .is_err());
        // Siblings that merely share a name prefix are fine.
        assert!(r
            .write_tree_with_perms(&[f("a"), f("a-b"), f("a.b/c"), f("ab/c")])
            .is_ok());
    }

    #[test]
    fn write_tree_with_carried_places_subtrees_verbatim_beside_built_ones() {
        let r = repo();
        // A subtree the store has never seen: only its entry is placed.
        let absent = Object::blob(b"never stored".to_vec()).id();
        let carried = TreeEntry {
            name: "ignored".into(),
            kind: EntryKind::Tree,
            id: absent,
            mode: FileMode(0o700),
            perms: 3,
        };
        let root = r
            .write_tree_with_carried(
                &[
                    ("a.txt".into(), b"a".to_vec(), FileMode::FILE, 0),
                    ("dir/b.txt".into(), b"b".to_vec(), FileMode::FILE, 0),
                ],
                &[
                    ("dir/sub".into(), carried.clone()),
                    ("top".into(), carried.clone()),
                    ("only/deep/er".into(), carried),
                ],
            )
            .unwrap();
        let store = r.store();
        let mut s = store.lock().unwrap();
        let t = s.get_tree(&root).unwrap();
        let names: Vec<&str> = t.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["a.txt", "dir", "only", "top"]);
        let top = t.get("top").unwrap();
        assert_eq!((top.id, top.mode, top.perms), (absent, FileMode(0o700), 3));
        let dir = s.get_tree(&t.get("dir").unwrap().id).unwrap();
        let dn: Vec<&str> = dir.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(
            dn,
            vec!["b.txt", "sub"],
            "built and carried share a directory"
        );
        assert_eq!(dir.get("sub").unwrap().id, absent);
        let only = s.get_tree(&t.get("only").unwrap().id).unwrap();
        let deep = s.get_tree(&only.get("deep").unwrap().id).unwrap();
        assert_eq!(deep.get("er").unwrap().id, absent);
    }

    fn seed(repo: &Repo) -> ObjectId {
        repo.commit_files(
            &[
                ("README.md".into(), b"hello".to_vec(), FileMode::FILE),
                (
                    "src/main.rs".into(),
                    b"fn main() {}".to_vec(),
                    FileMode::FILE,
                ),
                ("src/lib.rs".into(), b"// lib".to_vec(), FileMode::FILE),
            ],
            "seed",
            "init",
        )
        .unwrap()
    }

    #[test]
    fn fork_reads_base_content() {
        let r = repo();
        let snap = seed(&r);
        let wt = r.fork(snap, "agent-0").unwrap();
        assert_eq!(&wt.read("README.md").unwrap()[..], b"hello");
        assert_eq!(&wt.read("src/main.rs").unwrap()[..], b"fn main() {}");
        let mut files = wt.list().unwrap();
        files.sort();
        assert_eq!(files, vec!["README.md", "src/lib.rs", "src/main.rs"]);
    }

    #[test]
    fn parallel_forks_are_isolated() {
        let r = repo();
        let snap = seed(&r);
        let mut a = r.fork(snap, "a").unwrap();
        let mut b = r.fork(snap, "b").unwrap();
        a.write("README.md", b"changed-by-a".to_vec(), FileMode::FILE);
        b.remove("src/lib.rs");
        // Each worktree sees only its own edits.
        assert_eq!(&a.read("README.md").unwrap()[..], b"changed-by-a");
        assert_eq!(&b.read("README.md").unwrap()[..], b"hello");
        assert!(a.exists("src/lib.rs"));
        assert!(!b.exists("src/lib.rs"));
    }

    #[test]
    fn checkout_materializes_then_can_be_removed() {
        let r = repo();
        let snap = seed(&r);
        let mut wt = r.fork(snap, "a").unwrap();
        wt.write("src/new.txt", b"fresh", FileMode::FILE);
        wt.write("README.md", b"edited", FileMode::FILE);
        wt.remove("src/lib.rs");
        let before = r.stats();
        let dest = std::env::temp_dir().join(format!("scl-co-{}", std::process::id()));
        let n = wt.checkout(&dest).unwrap();
        assert_eq!(n, 3);
        assert_eq!(
            wt.list().unwrap(),
            ["README.md", "src/main.rs", "src/new.txt"]
        );
        assert_eq!(
            std::fs::read(dest.join("src/main.rs")).unwrap(),
            b"fn main() {}"
        );
        assert_eq!(std::fs::read(dest.join("src/new.txt")).unwrap(), b"fresh");
        assert_eq!(std::fs::read(dest.join("README.md")).unwrap(), b"edited");
        assert!(!dest.join("src/lib.rs").exists());
        assert_eq!(r.stats(), before, "dirty files must stay out of the store");
        std::fs::remove_dir_all(&dest).unwrap();
        assert!(!dest.exists());
    }

    #[cfg(unix)]
    #[test]
    fn checkout_restores_exec_bit_and_not_on_plain_files() {
        use std::os::unix::fs::PermissionsExt;
        let r = repo();
        let snap = r
            .commit_files(
                &[
                    ("run.sh".into(), b"#!/bin/sh\n".to_vec(), FileMode::EXEC),
                    ("plain.txt".into(), b"x".to_vec(), FileMode::FILE),
                ],
                "t",
                "m",
            )
            .unwrap();
        let mut wt = r.fork(snap, "a").unwrap();
        wt.write("plain.txt", b"now executable", FileMode::EXEC);
        wt.write("sub/plain", b"plain", FileMode::FILE);
        let dest = std::env::temp_dir().join(format!("scl-co-exec-{}", std::process::id()));
        wt.checkout(&dest).unwrap();
        let mode = |p: &str| {
            std::fs::metadata(dest.join(p))
                .unwrap()
                .permissions()
                .mode()
        };
        assert_ne!(mode("run.sh") & 0o111, 0);
        assert_ne!(mode("plain.txt") & 0o111, 0);
        assert_eq!(mode("sub/plain") & 0o111, 0);
        std::fs::remove_dir_all(&dest).unwrap();
        assert!(!dest.exists());
    }

    #[test]
    fn commit_overlay_produces_new_snapshot() {
        let r = repo();
        let snap = seed(&r);
        let mut wt = r.fork(snap, "a").unwrap();
        wt.write("README.md", b"v2".to_vec(), FileMode::FILE);
        let new_snap = wt.commit("a", "update readme").unwrap();
        assert_ne!(new_snap, snap);
        let wt2 = r.fork(new_snap, "verifier").unwrap();
        assert_eq!(&wt2.read("README.md").unwrap()[..], b"v2");
    }

    #[test]
    fn write_tree_then_fork_reads_files() {
        let r = repo();
        let root = r
            .write_tree(&[
                ("a.txt".into(), b"A".to_vec(), FileMode::FILE),
                ("dir/b.txt".into(), b"B".to_vec(), FileMode::FILE),
            ])
            .unwrap();
        let snap = {
            let store_arc = r.store();
            let mut store = store_arc.lock().unwrap();
            store
                .put(Object::Snapshot(scl_core::Snapshot {
                    root,
                    parents: vec![],
                    author: "t".into(),
                    timestamp: 0,
                    message: "m".into(),
                    secrets: std::collections::BTreeMap::new(),
                    protection: Default::default(),
                }))
                .unwrap()
        };
        let wt = r.fork(snap, "v").unwrap();
        assert_eq!(&wt.read("a.txt").unwrap()[..], b"A");
        assert_eq!(&wt.read("dir/b.txt").unwrap()[..], b"B");
    }

    #[test]
    fn secrets_carry_through_fork_and_commit_but_never_check_out() {
        use scl_core::{Secret, WrappedKey};
        let r = repo();
        let snap = seed(&r);
        let mut wt = r.fork(snap, "setup").unwrap();
        wt.put_secret(Secret {
            name: "DB_URL".into(),
            nonce: vec![0; 24],
            ciphertext: vec![1, 2, 3, 4],
            wrapped_keys: vec![WrappedKey {
                recipient_id: "rid".into(),
                wrapped_dek: vec![7; 80],
            }],
        })
        .unwrap();
        let snap2 = wt.commit("setup", "add secret").unwrap();

        // Registry survives a fresh fork.
        let wt2 = r.fork(snap2, "consumer").unwrap();
        assert_eq!(wt2.list_secrets().len(), 1);
        assert!(wt2.secret_id("DB_URL").is_some());

        // The secret is NOT a file: absent from list() and from checkout.
        assert!(!wt2.list().unwrap().iter().any(|p| p.contains("DB_URL")));
        let dest = std::env::temp_dir().join(format!("scl-secret-co-{}", std::process::id()));
        let n = wt2.checkout(&dest).unwrap();
        // Checked-out file count equals the visible file set: secrets excluded.
        assert_eq!(n, wt2.list().unwrap().len());
        assert!(!dest.join("DB_URL").exists());
        std::fs::remove_dir_all(&dest).unwrap();
        assert!(!dest.exists());
    }

    #[test]
    fn a_new_snapshot_refuses_control_dir_aliases_and_nul() {
        let r = repo();
        let f = |p: &str| (p.to_string(), b"x".to_vec(), FileMode::FILE, 0u8);
        for bad in [".sc/recipients.toml", "a/.SC/b", "sc~1", ".sc.", "a\0b"] {
            let err = r.write_tree_with_perms(&[f("ok.txt"), f(bad)]).unwrap_err();
            assert!(
                matches!(&err, Error::Core(scl_core::Error::UnsafePath { .. })),
                "{bad:?}: {err:?}"
            );
        }
        // `:` and `\` are legal unix names, and `.scignore` is not `.sc`.
        assert!(r
            .write_tree_with_perms(&[f("a:b"), f("a\\b"), f(".scignore")])
            .is_ok());
    }

    #[test]
    fn checkout_rejects_malformed_entries_before_writing() {
        assert!(matches!(
            checkout_error(".sc"),
            Error::Core(scl_core::Error::UnsafePath { .. })
        ));
        assert!(matches!(
            checkout_error("one/two"),
            Error::Io(e) if e.kind() == std::io::ErrorKind::InvalidData
        ));
    }

    fn checkout_error(directory: &str) -> Error {
        let r = repo();
        let store = r.store();
        let snap = {
            let mut s = store.lock().unwrap();
            let blob = s.put(Object::blob(b"planted".to_vec())).unwrap();
            let entry = |name: &str, kind, id| scl_core::TreeEntry {
                name: name.into(),
                kind,
                id,
                mode: FileMode::FILE,
                perms: 0,
            };
            let sub = s
                .put(Object::Tree(Tree::new(vec![entry(
                    "recipients.toml",
                    EntryKind::Blob,
                    blob,
                )])))
                .unwrap();
            let root = s
                .put(Object::Tree(Tree::new(vec![
                    entry(directory, EntryKind::Tree, sub),
                    entry("a.txt", EntryKind::Blob, blob),
                ])))
                .unwrap();
            s.put(Object::Snapshot(Snapshot {
                root,
                parents: vec![],
                author: "t".into(),
                timestamp: 0,
                message: "planted".into(),
                secrets: Default::default(),
                protection: Protection::default(),
            }))
            .unwrap()
        };
        let mut wt = r.fork(snap, "evil").unwrap();
        // Sort a valid file before the planted path to catch per-file validation.
        wt.write("!first", b"safe", FileMode::FILE);
        let dest = std::env::temp_dir().join(format!("scl-planted-co-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dest);
        let err = wt.checkout(&dest).unwrap_err();
        assert!(!dest.exists(), "nothing is written, not even the directory");
        err
    }
}

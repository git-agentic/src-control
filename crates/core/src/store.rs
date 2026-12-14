//! Content-addressed object store with a bounded memory budget.
//!
//! Trees, snapshots, and secrets are small and always kept resident. Blob
//! content is bounded by a configurable byte budget; when an insert would
//! exceed it, the coldest reconstructible blobs are evicted (LRU). What happens
//! to an evicted blob depends on the [`Backend`]:
//!
//! - **Ephemeral, no spill** ([`SpillPolicy::Disallow`]): an over-budget insert
//!   fails loudly with [`Error::BudgetExceeded`] rather than thrashing.
//! - **Ephemeral, spill** ([`SpillPolicy::SpillTo`]): evicted blobs are written
//!   to a content-addressed temp directory and rehydrated on demand; that
//!   directory is removed on `Drop`, so a session leaves zero residual files.
//! - **Persistent** ([`Backend::Persistent`]): every object is written through
//!   to a durable objects directory on `put`; eviction merely drops the RAM copy
//!   (disk is authoritative) and a read-miss rehydrates from disk. The directory
//!   is never removed on `Drop`.

use std::collections::HashMap;
use std::path::PathBuf;

use crate::error::{Error, Result};
use crate::id::ObjectId;
use crate::object::{Object, TAG_BLOB};

/// zstd level for on-disk object payloads. 3 is the zstd default: fast, solid
/// ratio. The level is a storage detail — it never affects the content address,
/// which is BLAKE3 of the *decompressed* canonical bytes.
const COMPRESSION_LEVEL: i32 = 3;

/// What to do when the blob budget is exhausted (ephemeral mode only).
#[derive(Clone, Debug)]
pub enum SpillPolicy {
    /// Never spill: an over-budget insert returns `BudgetExceeded`.
    Disallow,
    /// Spill evicted blobs to this directory (created lazily, removed on drop).
    SpillTo(PathBuf),
}

/// Where objects live. Ephemeral is the Phase 1 RAM-first store; Persistent
/// write-throughs every object to a durable `.sc/objects/` directory.
#[derive(Clone, Debug)]
pub enum Backend {
    /// RAM + optional ephemeral spill; the spill dir is removed on `Drop`.
    Ephemeral(SpillPolicy),
    /// RAM + write-through to this objects directory; never removed on `Drop`.
    Persistent(PathBuf),
}

#[derive(Clone, Debug)]
pub struct StoreConfig {
    /// Maximum resident blob bytes. Trees/snapshots/secrets are not counted.
    pub budget_bytes: usize,
    /// Where objects live and what eviction does: RAM-only/spill (ephemeral) or
    /// durable write-through (persistent). See [`Backend`].
    pub backend: Backend,
}

impl Default for StoreConfig {
    fn default() -> Self {
        StoreConfig {
            budget_bytes: 512 * 1024 * 1024,
            backend: Backend::Ephemeral(SpillPolicy::Disallow),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StoreStats {
    pub resident_blob_bytes: usize,
    pub budget_bytes: usize,
    pub resident_objects: usize,
    pub spilled_blobs: usize,
    pub evictions: u64,
    pub rehydrations: u64,
}

struct Resident {
    obj: Object,
    blob_size: usize,
    last_used: u64,
}

/// Where a packed object lives: which pack file and its record offset.
#[derive(Clone)]
struct PackLoc {
    pack_path: PathBuf,
    offset: u64,
}

/// The object store. Cheap to share base content across many worktrees because
/// blob bytes live behind `Arc`.
pub struct Store {
    cfg: StoreConfig,
    resident: HashMap<ObjectId, Resident>,
    /// Blobs evicted to spill, with their byte size for budget re-admission.
    spilled: HashMap<ObjectId, usize>,
    /// id -> pack location, union over all loaded packs (persistent only).
    pack_index: HashMap<ObjectId, PackLoc>,
    clock: u64,
    resident_blob_bytes: usize,
    spill_dir_ready: bool,
    evictions: u64,
    rehydrations: u64,
}

impl Store {
    pub fn new(cfg: StoreConfig) -> Self {
        Store {
            cfg,
            resident: HashMap::new(),
            spilled: HashMap::new(),
            pack_index: HashMap::new(),
            clock: 0,
            resident_blob_bytes: 0,
            spill_dir_ready: false,
            evictions: 0,
            rehydrations: 0,
        }
    }

    pub fn with_budget(budget_bytes: usize) -> Self {
        Store::new(StoreConfig {
            budget_bytes,
            ..Default::default()
        })
    }

    /// Open (or create) a persistent store backed by `objects_dir`.
    pub fn open_persistent(objects_dir: impl Into<PathBuf>, budget_bytes: usize) -> Result<Self> {
        let dir = objects_dir.into();
        std::fs::create_dir_all(&dir)?;
        Self::open_existing(dir, budget_bytes)
    }

    /// Open an existing persistent store without creating missing directories.
    pub fn open_existing(dir: PathBuf, budget_bytes: usize) -> Result<Self> {
        if !std::fs::metadata(&dir)?.is_dir() {
            return Err(std::io::Error::from(std::io::ErrorKind::NotADirectory).into());
        }
        let mut store = Store::new(StoreConfig {
            budget_bytes,
            backend: Backend::Persistent(dir),
        });
        store.reload_packs()?;
        Ok(store)
    }

    fn persistent_dir(&self) -> Option<&PathBuf> {
        match &self.cfg.backend {
            Backend::Persistent(p) => Some(p),
            Backend::Ephemeral(_) => None,
        }
    }

    pub fn stats(&self) -> StoreStats {
        StoreStats {
            resident_blob_bytes: self.resident_blob_bytes,
            budget_bytes: self.cfg.budget_bytes,
            resident_objects: self.resident.len(),
            spilled_blobs: self.spilled.len(),
            evictions: self.evictions,
            rehydrations: self.rehydrations,
        }
    }

    fn tick(&mut self) -> u64 {
        self.clock += 1;
        self.clock
    }

    /// Insert an object, returning its content address. Idempotent. In
    /// persistent mode the object is durably written before returning.
    pub fn put(&mut self, obj: Object) -> Result<ObjectId> {
        let id = obj.id();
        if self.resident.contains_key(&id) || self.spilled.contains_key(&id) {
            return Ok(id);
        }
        // Persistent: an object already durable on disk (e.g. evicted from RAM)
        // is a no-op. Re-admitting it here would double-count its bytes against
        // the budget; instead leave it on disk and let `get` rehydrate on demand.
        if self.persistent_dir().is_some() && self.existing_loose_path(&id).is_some() {
            // Already durable on disk (e.g. evicted from RAM); don't re-admit.
            return Ok(id);
        }
        // Persistent: write-through (idempotent) before admitting to RAM.
        if self.persistent_dir().is_some() {
            self.write_object_file(&id, &obj.encode())?;
        }
        let blob_size = obj.blob_size();
        if blob_size > 0 {
            self.ensure_capacity(blob_size)?;
            self.resident_blob_bytes += blob_size;
        }
        let t = self.tick();
        self.resident.insert(
            id,
            Resident {
                obj,
                blob_size,
                last_used: t,
            },
        );
        Ok(id)
    }

    /// Fetch an object, rehydrating from the backend on a miss.
    pub fn get(&mut self, id: &ObjectId) -> Result<Object> {
        if let Some(r) = self.resident.get_mut(id) {
            r.last_used = {
                self.clock += 1;
                self.clock
            };
            return Ok(r.obj.clone());
        }
        // Ephemeral spill rehydrate (blobs only).
        if let Some(&size) = self.spilled.get(id) {
            let obj = self.read_spill(id)?;
            self.ensure_capacity(size)?;
            self.spilled.remove(id);
            self.resident_blob_bytes += size;
            self.rehydrations += 1;
            let t = self.tick();
            self.resident.insert(
                *id,
                Resident {
                    obj: obj.clone(),
                    blob_size: size,
                    last_used: t,
                },
            );
            return Ok(obj);
        }
        // Persistent backend: load any object kind from disk (loose, else pack).
        if self.persistent_dir().is_some() {
            let obj = match self.existing_loose_path(id) {
                Some(_) => self.read_object_file(id)?,
                None => self.read_pack_object(id)?,
            };
            let blob_size = obj.blob_size();
            if blob_size > 0 {
                self.ensure_capacity(blob_size)?;
                self.resident_blob_bytes += blob_size;
            }
            self.rehydrations += 1;
            let t = self.tick();
            self.resident.insert(
                *id,
                Resident {
                    obj: obj.clone(),
                    blob_size,
                    last_used: t,
                },
            );
            return Ok(obj);
        }
        Err(Error::NotFound(*id))
    }

    pub fn contains(&self, id: &ObjectId) -> bool {
        if self.resident.contains_key(id) || self.spilled.contains_key(id) {
            return true;
        }
        self.existing_loose_path(id).is_some() || self.pack_index.contains_key(id)
    }

    /// The kind name of a stored object (see [`Object::kind_name`]), read from
    /// its first encoded byte without loading the rest or admitting it to the
    /// cache, so asking about a large blob is cheap. It does not verify the
    /// object's hash (reads do); ingest already did.
    pub fn peek_kind(&self, id: &ObjectId) -> Result<&'static str> {
        use std::io::{BufReader, Read, Seek, SeekFrom};
        const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];
        if let Some(resident) = self.resident.get(id) {
            return Ok(resident.obj.kind_name());
        }
        if self.spilled.contains_key(id) {
            return Ok("blob");
        }
        let mut first = [0_u8; 1];
        if let Some(path) = self.existing_loose_path(id) {
            let mut file = std::fs::File::open(&path)?;
            let mut prefix = [0_u8; 4];
            let n = file.read(&mut prefix)?;
            if n == prefix.len() && prefix == ZSTD_MAGIC {
                let mut decoder =
                    zstd::stream::read::Decoder::new(BufReader::new(std::fs::File::open(&path)?))?;
                decoder.read_exact(&mut first)?;
            } else if n > 0 {
                first[0] = prefix[0];
            } else {
                return Err(Error::Malformed(format!("object {id} is empty")));
            }
        } else if let Some(loc) = self.pack_index.get(id) {
            let mut file = std::fs::File::open(&loc.pack_path)?;
            file.seek(SeekFrom::Start(loc.offset))?;
            let mut len_buf = [0_u8; 4];
            file.read_exact(&mut len_buf)?;
            let len = u32::from_le_bytes(len_buf) as u64;
            let mut decoder = zstd::stream::read::Decoder::new(BufReader::new(file.take(len)))?;
            decoder.read_exact(&mut first)?;
        } else {
            return Err(Error::NotFound(*id));
        }
        Object::kind_name_of_tag(first[0])
            .ok_or_else(|| Error::Malformed(format!("object {id} has an unknown kind tag")))
    }

    /// Whether the object is on disk right now, ignoring the resident cache
    /// and any spill: a loose file, or a pack this store has indexed that
    /// still exists. A stat per call, so it is cheap enough to confirm each id
    /// a long check relied on once the repo lock is held (a gc prune can
    /// delete an unreferenced object a cached read still returns).
    pub fn contains_on_disk(&self, id: &ObjectId) -> bool {
        self.existing_loose_path(id).is_some()
            || self
                .pack_index
                .get(id)
                .is_some_and(|loc| loc.pack_path.is_file())
    }

    /// Return a blob's logical byte length without admitting its contents to
    /// the resident object cache. Persistent payloads are verified while they
    /// are streamed through a fixed-size buffer, allowing callers to enforce
    /// tighter read limits before materializing blob bytes.
    pub fn blob_size(&self, id: &ObjectId) -> Result<usize> {
        if let Some(resident) = self.resident.get(id) {
            return match &resident.obj {
                Object::Blob(bytes) => Ok(bytes.len()),
                _ => Err(Error::WrongKind(*id, "blob")),
            };
        }
        if let Some(size) = self.spilled.get(id) {
            return Ok(*size);
        }

        if let Some(path) = self.existing_loose_path(id) {
            use std::io::{BufReader, Read};

            const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];
            let mut file = std::fs::File::open(&path)?;
            let mut prefix = [0_u8; 4];
            let read = file.read(&mut prefix)?;
            drop(file);
            if read == prefix.len() && prefix == ZSTD_MAGIC {
                let decoder =
                    zstd::stream::read::Decoder::new(BufReader::new(std::fs::File::open(path)?))?;
                return measure_blob(decoder, id);
            }
            return measure_blob(BufReader::new(std::fs::File::open(path)?), id);
        }

        if let Some(loc) = self.pack_index.get(id) {
            use std::io::{BufReader, Read, Seek, SeekFrom};

            let mut file = std::fs::File::open(&loc.pack_path)?;
            file.seek(SeekFrom::Start(loc.offset))?;
            let mut len_buf = [0_u8; 4];
            file.read_exact(&mut len_buf)?;
            let compressed_len = u32::from_le_bytes(len_buf) as u64;
            let decoder =
                zstd::stream::read::Decoder::new(BufReader::new(file.take(compressed_len)))?;
            return measure_blob(decoder, id);
        }

        Err(Error::NotFound(*id))
    }

    // ---- typed convenience helpers -----------------------------------------

    pub fn get_tree(&mut self, id: &ObjectId) -> Result<crate::object::Tree> {
        match self.get(id)? {
            Object::Tree(t) => Ok(t),
            _ => Err(Error::WrongKind(*id, "tree")),
        }
    }

    pub fn get_snapshot(&mut self, id: &ObjectId) -> Result<crate::object::Snapshot> {
        match self.get(id)? {
            Object::Snapshot(s) => Ok(s),
            _ => Err(Error::WrongKind(*id, "snapshot")),
        }
    }

    pub fn get_secret(&mut self, id: &ObjectId) -> Result<crate::object::Secret> {
        match self.get(id)? {
            Object::Secret(s) => Ok(s),
            _ => Err(Error::WrongKind(*id, "secret")),
        }
    }

    // ---- eviction ----------------------------------------------------------

    /// Called only on a resident miss, so every counted byte is a candidate.
    fn ensure_capacity(&mut self, needed: usize) -> Result<()> {
        let budget = self.cfg.budget_bytes;
        if needed <= budget - self.resident_blob_bytes {
            return Ok(());
        }
        let exceeded = |available| Error::BudgetExceeded {
            needed,
            available,
            budget,
        };
        if matches!(self.cfg.backend, Backend::Ephemeral(SpillPolicy::Disallow)) {
            return Err(exceeded(self.resident_blob_bytes));
        }

        // Keep the common single eviction allocation-free.
        let victim = self
            .resident
            .iter()
            .filter(|(_, r)| r.blob_size > 0)
            .min_by_key(|(_, r)| r.last_used)
            .map(|(id, _)| *id)
            .ok_or_else(|| exceeded(self.resident_blob_bytes))?;
        self.evict(&victim)?;
        if needed <= budget - self.resident_blob_bytes {
            return Ok(());
        }

        // Order the remaining candidates once instead of rescanning per victim.
        let mut victims: Vec<_> = self
            .resident
            .iter()
            .filter(|(_, r)| r.blob_size > 0)
            .map(|(id, r)| (r.last_used, *id))
            .collect();
        victims.sort_unstable_by_key(|&(used, _)| used);
        for (_, id) in victims {
            self.evict(&id)?;
            if needed <= budget - self.resident_blob_bytes {
                return Ok(());
            }
        }
        Err(exceeded(self.resident_blob_bytes))
    }

    fn evict(&mut self, id: &ObjectId) -> Result<()> {
        match &self.cfg.backend {
            Backend::Ephemeral(SpillPolicy::Disallow) => unreachable!("checked before eviction"),
            Backend::Ephemeral(SpillPolicy::SpillTo(_)) => self.evict_to_spill(id),
            Backend::Persistent(_) => {
                self.drop_resident_blob(id);
                Ok(())
            }
        }
    }

    fn evict_to_spill(&mut self, id: &ObjectId) -> Result<()> {
        let r = self.resident.get(id).expect("victim resident");
        let bytes = match &r.obj {
            Object::Blob(b) => b.clone(),
            _ => unreachable!("only blobs are evicted"),
        };
        let size = r.blob_size;
        self.write_spill(id, &bytes)?;
        self.resident.remove(id);
        self.resident_blob_bytes -= size;
        self.spilled.insert(*id, size);
        self.evictions += 1;
        Ok(())
    }

    // ---- spill backend ------------------------------------------------------

    fn spill_dir(&self) -> Option<&PathBuf> {
        match &self.cfg.backend {
            Backend::Ephemeral(SpillPolicy::SpillTo(p)) => Some(p),
            _ => None,
        }
    }

    /// Persistent eviction: drop the RAM copy; the durable file is authoritative.
    fn drop_resident_blob(&mut self, id: &ObjectId) {
        if let Some(r) = self.resident.remove(id) {
            self.resident_blob_bytes -= r.blob_size;
            self.evictions += 1;
        }
    }

    /// The sharded loose path `objects/<aa>/<rest>` for `id`, or `None` in
    /// ephemeral mode (which has no persistent objects dir).
    fn loose_path(&self, id: &ObjectId) -> Option<PathBuf> {
        let dir = self.persistent_dir()?;
        let hex = id.to_hex();
        Some(dir.join(&hex[..2]).join(&hex[2..]))
    }

    /// The legacy flat path `objects/<hex>` (pre-P8 repos), or `None` in ephemeral.
    fn flat_path(&self, id: &ObjectId) -> Option<PathBuf> {
        Some(self.persistent_dir()?.join(id.to_hex()))
    }

    /// The on-disk loose file for `id` if one exists (sharded preferred, then the
    /// legacy flat location), or `None`.
    fn existing_loose_path(&self, id: &ObjectId) -> Option<PathBuf> {
        if let Some(p) = self.loose_path(id) {
            if p.exists() {
                return Some(p);
            }
        }
        if let Some(p) = self.flat_path(id) {
            if p.exists() {
                return Some(p);
            }
        }
        None
    }

    /// Remove a loose object file (sharded or legacy flat) **and** drop any RAM /
    /// spill-map copy, so the object is truly gone unless a pack still holds it (in
    /// which case `get` rehydrates from the pack on demand). Without the RAM drop,
    /// `contains`/`get` would keep serving a pruned object from cache within a
    /// process. Absent on disk is success. Never removes packed objects — pack
    /// removal is `delete_pack`'s job.
    pub fn delete(&mut self, id: &ObjectId) -> Result<()> {
        if let Some(p) = self.existing_loose_path(id) {
            match std::fs::remove_file(&p) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(Error::Io(e)),
            }
        }
        if let Some(r) = self.resident.remove(id) {
            self.resident_blob_bytes -= r.blob_size;
        }
        self.spilled.remove(id);
        Ok(())
    }

    /// mtime of `id`'s loose file (sharded or flat), or `None` if not loose.
    pub fn loose_mtime(&self, id: &ObjectId) -> Result<Option<std::time::SystemTime>> {
        match self.existing_loose_path(id) {
            Some(p) => Ok(Some(std::fs::metadata(&p)?.modified()?)),
            None => Ok(None),
        }
    }

    /// Every loose object id under the persistent objects dir: sharded
    /// `<aa>/<rest>` plus legacy flat `<hex>`. Skips `pack/`, tmp files, and any
    /// name that isn't a 64-char hex id. Empty in ephemeral mode.
    pub fn list_loose(&self) -> Result<Vec<ObjectId>> {
        let mut out = Vec::new();
        let Some(dir) = self.persistent_dir() else {
            return Ok(out);
        };
        let entries = match std::fs::read_dir(dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(Error::Io(e)),
        };
        for e in entries {
            let e = e?;
            let name = e.file_name().to_string_lossy().into_owned();
            let ft = e.file_type()?;
            if ft.is_dir() {
                // A 2-hex shard directory; its children are the id's remaining hex.
                if name.len() != 2 || !name.bytes().all(|b| b.is_ascii_hexdigit()) {
                    continue; // e.g. "pack"
                }
                for c in std::fs::read_dir(e.path())? {
                    let c = c?;
                    let rest = c.file_name().to_string_lossy().into_owned();
                    if let Ok(id) = format!("{name}{rest}").parse::<ObjectId>() {
                        out.push(id);
                    }
                }
            } else if let Ok(id) = name.parse::<ObjectId>() {
                out.push(id); // legacy flat file
            }
        }
        Ok(out)
    }

    /// Write `zstd(encode())` to the sharded `objects/<aa>/<rest>` idempotently
    /// (tmp + rename). Creates the shard directory.
    fn write_object_file(&mut self, id: &ObjectId, bytes: &[u8]) -> Result<()> {
        let path = self.loose_path(id).expect("persistent backend");
        if path.exists() {
            return Ok(());
        }
        let shard = path.parent().expect("sharded path has a parent");
        std::fs::create_dir_all(shard)?;
        let compressed =
            zstd::encode_all(std::io::Cursor::new(bytes), COMPRESSION_LEVEL).map_err(Error::Io)?;
        crate::fsutil::atomic_write_durable(&path, &compressed)?;
        Ok(())
    }

    /// Read + verify + decode a loose object. Tries the sharded path then the
    /// legacy flat path; tries zstd-decompress then falls back to treating the
    /// bytes as a raw (pre-P8 uncompressed) canonical encoding. Either way the
    /// final canonical bytes are BLAKE3-verified against `id`.
    fn read_object_file(&self, id: &ObjectId) -> Result<Object> {
        let path = self.existing_loose_path(id).ok_or(Error::NotFound(*id))?;
        let raw = std::fs::read(&path)?;
        let canonical = match zstd::decode_all(std::io::Cursor::new(&raw)) {
            Ok(d) => d,
            Err(_) => raw, // legacy uncompressed loose file
        };
        if ObjectId::of(&canonical) != *id {
            return Err(Error::Malformed(format!(
                "object {id} failed hash verification on read"
            )));
        }
        Object::decode(&canonical)
    }

    fn ensure_spill_dir(&mut self) -> Result<()> {
        if !self.spill_dir_ready {
            if let Some(dir) = self.spill_dir() {
                std::fs::create_dir_all(dir)?;
                self.spill_dir_ready = true;
            }
        }
        Ok(())
    }

    fn write_spill(&mut self, id: &ObjectId, bytes: &[u8]) -> Result<()> {
        self.ensure_spill_dir()?;
        let path = self.spill_dir().unwrap().join(id.to_hex());
        // Content-addressed name => idempotent; skip if already written.
        if !path.exists() {
            std::fs::write(path, bytes)?;
        }
        Ok(())
    }

    /// `objects/pack` directory, or `None` in ephemeral mode.
    fn pack_dir(&self) -> Option<PathBuf> {
        Some(self.persistent_dir()?.join("pack"))
    }

    /// Rescan `objects/pack/*.idx`, rebuilding the in-memory id->location map.
    pub fn reload_packs(&mut self) -> Result<()> {
        self.pack_index.clear();
        let Some(pack_dir) = self.pack_dir() else {
            return Ok(());
        };
        let entries = match std::fs::read_dir(&pack_dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(Error::Io(e)),
        };
        for e in entries {
            let e = e?;
            let path = e.path();
            if path.extension().and_then(|x| x.to_str()) != Some("idx") {
                continue;
            }
            let pack_path = path.with_extension("pack");
            if !pack_path.exists() {
                continue; // orphan idx; ignore
            }
            let idx_bytes = std::fs::read(&path)?;
            for ie in crate::pack::parse_index(&idx_bytes)? {
                self.pack_index.entry(ie.id).or_insert(PackLoc {
                    pack_path: pack_path.clone(),
                    offset: ie.offset,
                });
            }
        }
        Ok(())
    }

    /// Returns `true` if `id` is present in a loaded pack index.
    pub fn is_packed(&self, id: &ObjectId) -> bool {
        self.pack_index.contains_key(id)
    }

    /// Every object id currently resolvable from a loaded pack index.
    /// Companion to [`Store::list_loose`] — together they enumerate every
    /// object the persistent backend can resolve without a network fetch.
    pub fn packed_ids(&self) -> Vec<ObjectId> {
        self.pack_index.keys().copied().collect()
    }

    /// Every object id currently held in RAM: not evictable (trees,
    /// snapshots, secrets, signatures — always resident) plus any blob not
    /// yet evicted, in EITHER backend. This is the only enumeration that
    /// finds objects in an ephemeral (in-memory-only, no `persistent_dir`)
    /// store — `list_loose`/`packed_ids` are both empty there by
    /// definition. Also covers spilled blobs, which still answer `contains`
    /// via rehydration.
    pub fn resident_ids(&self) -> Vec<ObjectId> {
        self.resident
            .keys()
            .copied()
            .chain(self.spilled.keys().copied())
            .collect()
    }

    /// Every object id resolvable in this store: RAM-resident, loose
    /// (sharded or legacy flat), and packed, deduped. A full-store
    /// enumeration is O(store) — callers that only need reachable-from-roots
    /// should prefer `reachable::reachable_objects` instead; this is for
    /// callers that deliberately need objects a graph walk cannot find (e.g.
    /// P22 signature objects, which are leaves referenced by no
    /// tree/snapshot).
    pub fn all_ids(&self) -> Result<Vec<ObjectId>> {
        let mut set: std::collections::BTreeSet<ObjectId> =
            self.resident_ids().into_iter().collect();
        set.extend(self.list_loose()?);
        set.extend(self.packed_ids());
        Ok(set.into_iter().collect())
    }

    /// Hashes (file stems) of currently-loaded packs.
    pub fn pack_hashes(&self) -> Vec<String> {
        let mut set: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for loc in self.pack_index.values() {
            if let Some(stem) = loc.pack_path.file_stem().and_then(|s| s.to_str()) {
                set.insert(stem.to_string());
            }
        }
        set.into_iter().collect()
    }

    /// Read a packed object: seek to its record and decompress+verify+decode.
    fn read_pack_object(&self, id: &ObjectId) -> Result<Object> {
        let loc = self.pack_index.get(id).ok_or(Error::NotFound(*id))?;
        // Read just the record: 4-byte length prefix then the compressed payload.
        use std::io::{Read, Seek, SeekFrom};
        let mut f = std::fs::File::open(&loc.pack_path)?;
        f.seek(SeekFrom::Start(loc.offset))?;
        let mut len_buf = [0u8; 4];
        f.read_exact(&mut len_buf)?;
        let len = u32::from_le_bytes(len_buf) as usize;
        let mut payload = vec![0u8; len];
        f.read_exact(&mut payload)?;
        // Reuse the pure reader by framing the record as a 1-record slice.
        let mut framed = Vec::with_capacity(4 + len);
        framed.extend_from_slice(&len_buf);
        framed.extend_from_slice(&payload);
        crate::pack::read_object_at(&framed, 0, id)
    }

    /// Read every named object's canonical bytes, write a `<hash>.pack`/`.idx`
    /// under `objects/pack/`, refresh the index, and return the pack hash.
    pub fn write_pack(&mut self, ids: &[ObjectId]) -> Result<String> {
        let mut objects: Vec<(ObjectId, Vec<u8>)> = Vec::with_capacity(ids.len());
        for id in ids {
            objects.push((*id, self.get(id)?.encode()));
        }
        let (pack_bytes, idx_bytes) = crate::pack::build_pack(&objects)?;
        let hash = hex::encode(blake3::hash(&pack_bytes).as_bytes());
        let pack_dir = self.pack_dir().expect("persistent backend");
        std::fs::create_dir_all(&pack_dir)?;
        write_atomic(&pack_dir.join(format!("{hash}.pack")), &pack_bytes)?;
        write_atomic(&pack_dir.join(format!("{hash}.idx")), &idx_bytes)?;
        self.reload_packs()?;
        Ok(hash)
    }

    /// Remove a pack's `.pack` + `.idx` and forget its index entries.
    pub fn delete_pack(&mut self, hash: &str) -> Result<()> {
        if let Some(pack_dir) = self.pack_dir() {
            for ext in ["pack", "idx"] {
                let p = pack_dir.join(format!("{hash}.{ext}"));
                match std::fs::remove_file(&p) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(Error::Io(e)),
                }
            }
        }
        self.reload_packs()
    }

    fn read_spill(&self, id: &ObjectId) -> Result<Object> {
        let path = self
            .spill_dir()
            .ok_or(Error::NotFound(*id))?
            .join(id.to_hex());
        // Spill files hold RAW blob bytes (not `encode()` output), so reconstruct
        // the blob and verify its content address rather than hashing the bytes
        // directly.
        let bytes = std::fs::read(path)?;
        let obj = Object::blob(bytes);
        if obj.id() != *id {
            return Err(Error::Malformed(format!(
                "spill object {id} failed hash verification"
            )));
        }
        Ok(obj)
    }
}

fn measure_blob(mut reader: impl std::io::Read, id: &ObjectId) -> Result<usize> {
    let mut hasher = blake3::Hasher::new();
    let mut total = 0_usize;
    let mut first = None;
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        if first.is_none() {
            first = Some(buffer[0]);
        }
        total = total
            .checked_add(read)
            .ok_or_else(|| Error::Malformed("object length overflow".into()))?;
        hasher.update(&buffer[..read]);
    }
    let actual = ObjectId::from_bytes(*hasher.finalize().as_bytes());
    if actual != *id {
        return Err(Error::Malformed(format!(
            "object {id} failed hash verification on read"
        )));
    }
    if first != Some(TAG_BLOB) {
        return Err(Error::WrongKind(*id, "blob"));
    }
    total
        .checked_sub(1)
        .ok_or_else(|| Error::Malformed("blob has no canonical payload".into()))
}

impl Drop for Store {
    fn drop(&mut self) {
        // Remove the spill directory so a session leaves zero residual files.
        if self.spill_dir_ready {
            if let Some(dir) = self.spill_dir() {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }
}

/// Durable atomic write (fsync file, rename, fsync dir) — see [`crate::fsutil`].
fn write_atomic(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    Ok(crate::fsutil::atomic_write_durable(path, bytes)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `peek_kind` names a stored object's kind from disk alone, loose or
    /// packed, without loading it.
    #[test]
    fn peek_kind_reads_the_kind_byte_from_disk() {
        let dir = std::env::temp_dir().join(format!("scl-peek-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let objs = [
            Object::blob(vec![7; 100_000]),
            Object::Tree(crate::object::Tree::default()),
            Object::Sealed(crate::object::SealedObj {
                payload: std::sync::Arc::from(vec![1, 2, 3].into_boxed_slice()),
            }),
        ];
        let mut st = Store::open_persistent(&dir, 1 << 20).unwrap();
        for o in &objs {
            st.put(o.clone()).unwrap();
        }
        // A fresh store has nothing resident, so this is the disk path.
        let fresh = Store::open_persistent(&dir, 1 << 20).unwrap();
        for o in &objs {
            assert_eq!(fresh.peek_kind(&o.id()).unwrap(), o.kind_name());
        }
        assert!(fresh.peek_kind(&ObjectId::of(b"absent")).is_err());
        // The same from a pack, once the loose files are gone.
        let ids: Vec<ObjectId> = objs.iter().map(Object::id).collect();
        st.write_pack(&ids).unwrap();
        for id in &ids {
            st.delete(id).unwrap();
        }
        let packed = Store::open_persistent(&dir, 1 << 20).unwrap();
        for o in &objs {
            assert_eq!(packed.peek_kind(&o.id()).unwrap(), o.kind_name());
        }
        drop((st, fresh, packed));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn blob(n: usize, fill: u8) -> Object {
        Object::blob(vec![fill; n])
    }

    #[test]
    fn dedup_returns_same_id_and_counts_once() {
        let mut s = Store::with_budget(1024);
        let a = s.put(blob(100, 1)).unwrap();
        let b = s.put(blob(100, 1)).unwrap();
        assert_eq!(a, b);
        assert_eq!(s.stats().resident_blob_bytes, 100);
    }

    #[test]
    fn over_budget_without_spill_errors() {
        let mut s = Store::with_budget(150);
        s.put(blob(100, 1)).unwrap();
        let err = s.put(blob(100, 2)).unwrap_err();
        assert!(matches!(
            err,
            Error::BudgetExceeded {
                needed: 100,
                available: 100,
                budget: 150
            }
        ));
        assert_eq!(s.stats().resident_blob_bytes, 100);
        assert_eq!(s.stats().evictions, 0);
    }

    #[test]
    fn large_insert_spills_only_the_coldest_blobs() {
        let dir = temp_objects_dir("batch");
        let mut s = Store::new(StoreConfig {
            budget_bytes: 100,
            backend: Backend::Ephemeral(SpillPolicy::SpillTo(dir.clone())),
        });
        let tree = s.put(Object::Tree(Tree::new(vec![]))).unwrap();
        let hot = s.put(blob(40, 1)).unwrap();
        let cold = s.put(blob(10, 2)).unwrap();
        let next = s.put(blob(20, 3)).unwrap();
        let warm = s.put(blob(30, 4)).unwrap();
        s.get(&hot).unwrap();
        s.put(blob(55, 5)).unwrap();
        assert_eq!(s.stats().resident_blob_bytes, 95);
        assert_eq!(s.stats().evictions, 3);
        assert!(s.resident.contains_key(&tree));
        assert!(s.resident.contains_key(&hot));
        for id in [cold, next, warm] {
            assert!(s.spilled.contains_key(&id));
            assert_eq!(s.get(&id).unwrap().id(), id);
            assert!(s.stats().resident_blob_bytes <= 100);
        }
        drop(s);
        assert!(!dir.exists());
    }

    #[test]
    fn oversized_insert_exhausts_candidates_before_reporting_available_bytes() {
        let dir = temp_objects_dir("oversized");
        let mut s = Store::open_persistent(&dir, 100).unwrap();
        let first = s.put(blob(50, 1)).unwrap();
        s.put(blob(50, 2)).unwrap();
        assert!(matches!(
            s.put(blob(101, 3)),
            Err(Error::BudgetExceeded {
                needed: 101,
                available: 0,
                budget: 100
            })
        ));
        assert_eq!(s.stats().evictions, 2);
        assert_eq!(s.stats().resident_blob_bytes, 0);
        assert_eq!(s.get(&first).unwrap().id(), first);
        drop(s);
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(!dir.exists());
    }

    #[test]
    fn lru_eviction_with_spill_roundtrips() {
        let dir = std::env::temp_dir().join(format!("scl-spill-test-{}", std::process::id()));
        let mut s = Store::new(StoreConfig {
            budget_bytes: 150,
            backend: Backend::Ephemeral(SpillPolicy::SpillTo(dir.clone())),
        });
        let a = s.put(blob(100, 0xAA)).unwrap();
        // Touch nothing; insert b -> a is coldest and must spill.
        let _b = s.put(blob(100, 0xBB)).unwrap();
        assert_eq!(s.stats().spilled_blobs, 1);
        assert_eq!(s.stats().evictions, 1);
        // Fetch a back -> rehydrates from spill, content intact.
        let got = s.get(&a).unwrap();
        match got {
            Object::Blob(b) => assert!(b.iter().all(|&x| x == 0xAA)),
            _ => panic!("wrong kind"),
        }
        assert_eq!(s.stats().rehydrations, 1);
        drop(s);
        assert!(!dir.exists(), "spill dir must be removed on drop");
    }

    use crate::object::{Object, Snapshot, Tree};
    use std::collections::BTreeMap;

    fn temp_objects_dir(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("scl-persist-{tag}-{}", std::process::id()))
    }

    #[test]
    fn persistent_put_then_reopen_reads_all_kinds() {
        let dir = temp_objects_dir("reopen");
        let _ = std::fs::remove_dir_all(&dir);
        let blob_id;
        let snap_id;
        {
            let mut s = Store::open_persistent(&dir, 1024).unwrap();
            blob_id = s.put(Object::blob(b"hello".to_vec())).unwrap();
            let root = s.put(Object::Tree(Tree::new(vec![]))).unwrap();
            snap_id = s
                .put(Object::Snapshot(Snapshot {
                    root,
                    parents: vec![],
                    author: "a".into(),
                    timestamp: 0,
                    message: "m".into(),
                    secrets: BTreeMap::new(),
                    protection: Default::default(),
                }))
                .unwrap();
        } // store dropped; nothing deleted
          // Reopen on the same dir: resident cache is empty, must load from disk.
        let mut s2 = Store::open_persistent(&dir, 1024).unwrap();
        assert_eq!(
            &s2.get(&blob_id).unwrap().encode(),
            &Object::blob(b"hello".to_vec()).encode()
        );
        assert!(matches!(s2.get(&snap_id).unwrap(), Object::Snapshot(_)));
        drop(s2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn persistent_blob_size_streams_without_rehydrating() {
        let dir = temp_objects_dir("blob-size");
        let _ = std::fs::remove_dir_all(&dir);
        let id = {
            let mut store = Store::open_persistent(&dir, 8 * 1024 * 1024).unwrap();
            store.put(blob(5 * 1024 * 1024, 0xAB)).unwrap()
        };

        let store = Store::open_persistent(&dir, 8 * 1024 * 1024).unwrap();
        assert_eq!(store.stats().resident_blob_bytes, 0);
        assert_eq!(store.blob_size(&id).unwrap(), 5 * 1024 * 1024);
        assert_eq!(store.stats().resident_blob_bytes, 0);

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn persistent_corrupt_object_fails_hash_verify() {
        let dir = temp_objects_dir("corrupt");
        let _ = std::fs::remove_dir_all(&dir);
        let id;
        {
            let mut s = Store::open_persistent(&dir, 1024).unwrap();
            id = s.put(Object::blob(b"data".to_vec())).unwrap();
        }
        // Corrupt the file on disk.
        let hex = id.to_hex();
        std::fs::write(dir.join(&hex[..2]).join(&hex[2..]), b"tampered").unwrap();
        let mut s2 = Store::open_persistent(&dir, 1024).unwrap();
        assert!(matches!(s2.get(&id), Err(Error::Malformed(_))));
        drop(s2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn persistent_eviction_drops_ram_but_reloads_from_disk() {
        let dir = temp_objects_dir("evict");
        let _ = std::fs::remove_dir_all(&dir);
        let mut s = Store::open_persistent(&dir, 150).unwrap();
        let a = s.put(Object::blob(vec![0xAA; 100])).unwrap();
        let _b = s.put(Object::blob(vec![0xBB; 100])).unwrap(); // forces a to evict from RAM
        assert!(s.stats().evictions >= 1);
        // a is gone from RAM but on disk; get reloads it.
        match s.get(&a).unwrap() {
            Object::Blob(b) => assert!(b.iter().all(|&x| x == 0xAA)),
            _ => panic!("wrong kind"),
        }
        drop(s);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn persistent_writes_sharded_compressed_and_reads_back() {
        let dir = temp_objects_dir("shard");
        let _ = std::fs::remove_dir_all(&dir);
        let mut s = Store::open_persistent(&dir, 1 << 20).unwrap();
        let id = s
            .put(Object::blob(b"hello sharded world".to_vec()))
            .unwrap();
        // File lives at objects/<aa>/<rest>, NOT objects/<hex>.
        let hex = id.to_hex();
        let sharded = dir.join(&hex[..2]).join(&hex[2..]);
        assert!(sharded.exists(), "expected sharded path {sharded:?}");
        assert!(!dir.join(&hex).exists(), "must not write flat path");
        // Payload is compressed, not the raw canonical bytes.
        let on_disk = std::fs::read(&sharded).unwrap();
        assert_ne!(
            on_disk,
            Object::blob(b"hello sharded world".to_vec()).encode()
        );
        // Reopen (empty RAM cache) and read back through decompress+verify.
        let mut s2 = Store::open_persistent(&dir, 1 << 20).unwrap();
        assert_eq!(
            s2.get(&id).unwrap().encode(),
            Object::blob(b"hello sharded world".to_vec()).encode()
        );
        drop((s, s2));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reads_legacy_flat_uncompressed_object() {
        let dir = temp_objects_dir("legacy");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Simulate a pre-P8 repo: raw canonical bytes at flat objects/<hex>.
        let obj = Object::blob(b"legacy".to_vec());
        let id = obj.id();
        std::fs::write(dir.join(id.to_hex()), obj.encode()).unwrap();
        let mut s = Store::open_persistent(&dir, 1 << 20).unwrap();
        assert!(s.contains(&id));
        assert_eq!(s.get(&id).unwrap().encode(), obj.encode());
        drop(s);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn write_pack_then_read_after_loose_deleted() {
        let dir = temp_objects_dir("pack");
        let _ = std::fs::remove_dir_all(&dir);
        let mut s = Store::open_persistent(&dir, 1 << 20).unwrap();
        let a = s.put(Object::blob(b"packed-a".to_vec())).unwrap();
        let b = s.put(Object::blob(b"packed-b".to_vec())).unwrap();
        let hash = s.write_pack(&[a, b]).unwrap();
        assert!(s.pack_hashes().contains(&hash));
        assert!(s.is_packed(&a) && s.is_packed(&b));
        // Delete the loose copies; the object must still be readable from the pack.
        s.delete(&a).unwrap();
        s.delete(&b).unwrap();
        assert!(s.list_loose().unwrap().is_empty());
        // Reopen so RAM cache is cold: read must come from the pack.
        let mut s2 = Store::open_persistent(&dir, 1 << 20).unwrap();
        assert_eq!(
            s2.get(&a).unwrap().encode(),
            Object::blob(b"packed-a".to_vec()).encode()
        );
        assert!(s2.contains(&b));
        drop((s, s2));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn all_ids_covers_both_loose_and_packed() {
        let dir = temp_objects_dir("allids");
        let _ = std::fs::remove_dir_all(&dir);
        let mut s = Store::open_persistent(&dir, 1 << 20).unwrap();
        let loose = s.put(Object::blob(b"stays-loose".to_vec())).unwrap();
        let packed = s.put(Object::blob(b"gets-packed".to_vec())).unwrap();
        s.write_pack(&[packed]).unwrap();
        s.delete(&packed).unwrap(); // loose copy gone; only the pack has it now

        let ids = s.all_ids().unwrap();
        assert!(ids.contains(&loose), "loose object must be enumerated");
        assert!(ids.contains(&packed), "packed object must be enumerated");
        // No duplicates even though write_pack momentarily has both copies.
        let unique: std::collections::BTreeSet<_> = ids.iter().collect();
        assert_eq!(unique.len(), ids.len());

        drop(s);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn delete_pack_forgets_its_objects() {
        let dir = temp_objects_dir("delpack");
        let _ = std::fs::remove_dir_all(&dir);
        let mut s = Store::open_persistent(&dir, 1 << 20).unwrap();
        let a = s.put(Object::blob(b"x".to_vec())).unwrap();
        let hash = s.write_pack(&[a]).unwrap();
        s.delete(&a).unwrap(); // drop loose copy; only the pack has it now
        assert!(s.contains(&a));
        s.delete_pack(&hash).unwrap();
        assert!(!s.is_packed(&a));
        assert!(!s.contains(&a));
        drop(s);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn persistent_reput_of_evicted_object_does_not_double_count() {
        let dir = temp_objects_dir("reput");
        let _ = std::fs::remove_dir_all(&dir);
        let mut s = Store::open_persistent(&dir, 150).unwrap();
        let a = s.put(Object::blob(vec![0xAA; 100])).unwrap();
        let _b = s.put(Object::blob(vec![0xBB; 100])).unwrap(); // evicts a from RAM
                                                                // After eviction only b is resident.
        assert_eq!(s.stats().resident_blob_bytes, 100);
        // Re-putting a (already durable on disk) must not re-admit + double-count.
        let a2 = s.put(Object::blob(vec![0xAA; 100])).unwrap();
        assert_eq!(a, a2);
        assert_eq!(
            s.stats().resident_blob_bytes,
            100,
            "re-put of an on-disk object must not re-admit to RAM"
        );
        // a is still readable (rehydrated from disk); this evicts b in turn.
        match s.get(&a).unwrap() {
            Object::Blob(b) => assert!(b.iter().all(|&x| x == 0xAA)),
            _ => panic!("wrong kind"),
        }
        assert_eq!(s.stats().resident_blob_bytes, 100);
        drop(s);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

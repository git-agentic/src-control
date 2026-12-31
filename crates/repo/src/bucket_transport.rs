//! A [`Transport`] over an object-store bucket (P36a): immutable packs +
//! parent-linked log entries, one CAS'd manifest as the sole commit point.
//! See ADR-0046 and docs/superpowers/specs/2026-08-26-wal-bucket-backend-design.md.

use crate::error::{Error, Result};
use crate::transport::{ObjectProbe, Transport};
use crate::walfmt::{
    checkpoint_key, idx_key, log_key, pack_key, Checkpoint, LogEntry, Manifest, RefUpdate, MAX_LIST,
};
use scl_core::pack::{parse_index, read_object_at_bounded, IndexEntry, PackWriter};
use scl_core::{Object, ObjectId};
use scl_objio::{Bucket, Fetched};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::io::Write;
use std::time::{Duration, Instant};

mod compact;
mod review;
pub use review::{CheckOutput, PrivateCheck};
mod trust;
pub use trust::{
    compare_trust, forge_trust, forge_trust_status, import_trust, rotate_publishers, trust_status,
    TrustBundle, TrustStatus,
};
mod native;
pub use native::{forge_storage, StorageReport};
#[cfg(test)]
mod git_push_tests;
#[cfg(test)]
mod git_remote_tests;
#[cfg(test)]
mod git_serve_tests;
pub use compact::{CompactOptions, CompactReport};

/// How many times a read restarts from a fresh manifest after an object the
/// view names has vanished (ADR-0057). Each restart needs the manifest to have
/// moved, so a handful is plenty: one per compaction that lands mid-read.
const MAX_RESTARTS: u32 = 8;

/// How long `has_object` trusts a manifest probe that found the remote empty
/// before it probes again (one per pushed object otherwise). Only the per-object
/// probe uses it; every other read re-reads the manifest.
const ABSENT_MEMO: Duration = Duration::from_secs(2);

/// Reconstructed state of the WAL at one manifest tag: the manifest itself,
/// the flattened branch tips after replaying the parent chain oldest-first,
/// and a lookup from object id to the pack that holds it.
struct WalView {
    /// The bucket's `ETag`/content-hash for the manifest this view was built
    /// from — handed back to `Bucket::get` on the next `refresh` so an
    /// unchanged manifest costs one conditional GET, not a full rebuild.
    tag: String,
    manifest: Manifest,
    /// Log slots replayed above the checkpoint, excluding abandoned claims.
    tail: Vec<u64>,
    /// branch -> tip, after replaying the parent chain oldest-first.
    refs: BTreeMap<String, ObjectId>,
    /// object id -> (pack hash, offset, length), from every on-chain pack's idx.
    index: BTreeMap<ObjectId, (std::sync::Arc<str>, u64, u64)>,
    /// Every on-chain pack hash in chain order (checkpoint fold first, then
    /// the tail) — retained so a checkpoint fold (`maybe_fold_checkpoint`)
    /// is a pure copy: it never needs to re-walk the log or re-derive the
    /// pack list, just snapshot this field into the new checkpoint object.
    packs: Vec<String>,
    /// pack hash -> the pack body length its idx declares ([`declared_pack_len`]),
    /// parsed per idx (not from `index`, where the last pack wins an id). A
    /// planning hint only: it lets compaction size packs on a Git carrier
    /// without downloading them, and the idx is writer-controlled.
    pack_sizes: BTreeMap<String, u64>,
}

/// A [`Transport`] whose object graph and refs live entirely in an
/// object-storage bucket (S3-compatible or a local directory), read through
/// the parent-linked WAL log format `walfmt` defines. Readers walk the log
/// backward from the manifest's `head_seq` via `parent_seq` links, stopping
/// at `checkpoint_seq` (seeded from the checkpoint object it names, P36b) —
/// a cold start no longer replays to `0`, only the tail past the last fold.
/// A log entry's own claimed `seq` is never trusted for reachability, only
/// for self-consistency (it must match the slot it was read from and its
/// parent must strictly precede it, down to `checkpoint_seq`). An entry not
/// on that chain (e.g. a losing racer's orphaned append) is invisible to
/// every read method here, by
/// construction.
pub struct BucketTransport {
    trust: Option<trust::Trust>,
    bucket: Box<dyn Bucket>,
    view: RefCell<Option<Box<WalView>>>,
    /// Body bytes of the most recently used pack (walk locality: `get_pack`
    /// and repeated `get_object` calls tend to hit the same pack back to
    /// back, so caching the last one avoids re-fetching it byte for byte).
    pack_cache: RefCell<Option<(String, Vec<u8>)>>,
    /// Objects staged by `put_object`, flushed into one pack the next time
    /// `update_ref` is called (mirrors `LocalTransport`'s contract: `put_pack`
    /// writes objects up front, but `put_object` callers stage one at a time
    /// and expect the ref move to be what makes them durable-and-visible).
    staged: RefCell<Vec<(ObjectId, Vec<u8>)>>,
    /// Hashes of packs already uploaded (via `put_pack` or a `put_object`
    /// flush) that the *next* `update_ref` call's log entry must reference.
    /// `update_ref` takes this field's contents at the top of the call into
    /// a call-local copy — it survives that one call's internal CAS retries,
    /// but never leaks into a later, unrelated `update_ref` call on the same
    /// (possibly long-lived, e.g. `wire::serve`-hosted) transport regardless
    /// of whether this call succeeds or fails.
    pending_packs: RefCell<Vec<String>>,
    /// What was received since the last `update_ref`: not yet on the manifest
    /// chain, so not in `view.index`, but what the ref rule must be able to
    /// read. Taken, like `pending_packs`, at the top of each `update_ref`.
    pending_objects: RefCell<PendingObjects>,
    /// Signature and transcript objects found in each scanned pack, keyed by
    /// pack hash (#229). Packs are immutable, so an entry never goes stale;
    /// it spares a long-lived `serve --store` session from re-reading every
    /// pack body on each `get_pack`.
    leaf_cache: RefCell<BTreeMap<String, Vec<Leaf>>>,
    /// Set whenever a read finds an object the manifest chain names absent
    /// (ADR-0057): the signal for `refresh`/`restarting` to re-read the
    /// manifest and tell a compaction that moved on (restart) from a corrupt
    /// bucket (fail closed).
    saw_absent: Cell<bool>,
    /// When the last manifest read found no manifest at all; cleared by any
    /// other read result and by a successful manifest CAS. Consulted only by
    /// `has_object`, which answers "absent" from it for [`ABSENT_MEMO`].
    absent_at: Cell<Option<Instant>>,
    /// Tag of the manifest the in-progress `refresh_once` is building from, so
    /// a failed attempt can say which manifest it failed on.
    attempt_tag: RefCell<Option<String>>,
    /// Opened from an `sc+git::` URL: a Git host reports no trustworthy object
    /// age, so compaction keeps its own record of when it first saw each object
    /// (`compact/sightings`) and deletes with leases (ADR-0057 addendum).
    git_carrier: bool,
    /// Set by [`BucketTransport::open_for_serve`] on a `sc+git::` store whose
    /// operator did not pass `--allow-private-branches`: objects of the
    /// sealed-branch kinds (`transport::is_sealed_branch_object`) are refused at
    /// ingest and a ref may not point at a manifest, so no private-branch
    /// ciphertext reaches the Git host through this server (ADR-0060).
    refuse_sealed: bool,
}

/// A leaf object a pack holds that no tree or snapshot references, so the
/// reachability walk cannot find it (#229). Only the fields the sender seam
/// needs are kept.
#[derive(Clone)]
enum Leaf {
    /// A signature `id` over `target` (a snapshot, transcript or tombstone).
    Signature { id: ObjectId, target: ObjectId },
    /// A transcript or drop tombstone `id` attached to `snapshot`.
    Transcript {
        id: ObjectId,
        snapshot: ObjectId,
        tombstone: bool,
    },
}

/// Untrusted-length guard (P28 parity): refuse any WAL metadata value —
/// manifest, log entry, idx — larger than the default 256 MiB before
/// decoding. Fixed at the default, not the operator's object cap: this is
/// metadata, not an object, and a lowered cap would make a bucket with a
/// large pack index unreadable (idx entries are 48 bytes each). The check runs
/// after the bucket GET has buffered the value, so unlike the frame and pack
/// guards it bounds decode work, not the download. Pack bodies are exempt
/// from this particular guard (they may legitimately exceed it), but are not
/// unguarded: `object_bytes` reads a pack body via
/// `scl_core::pack::read_object_at_bounded` (not the unbounded
/// `read_object_at` — that path is reserved for `Store`'s own
/// already-verified on-disk packs per ADR-0039's explicit trust split),
/// which caps both the compressed record length and the decompressed output
/// at the live object cap, mirroring `parse_pack_reader`'s bounded decode. A
/// hostile bucket pack therefore cannot mount a decompression-bomb DoS
/// against `get_object`/`get_pack`.
fn capped(what: &str, bytes: Vec<u8>) -> Result<Vec<u8>> {
    capped_to(what, bytes, scl_core::DEFAULT_MAX_OBJECT_SIZE)
}

/// All pack indexes of one remote together, about 11 million objects. Each index
/// is capped on its own, but a hostile remote can name many. Someone who knows
/// the remote is that large raises it with `SC_MAX_INDEX_BYTES`.
const MAX_INDEX_BYTES: usize = 512 << 20;

fn max_index_bytes() -> Result<usize> {
    match std::env::var("SC_MAX_INDEX_BYTES") {
        Ok(v) => v.parse().map_err(|_| {
            Error::InvalidArgument("SC_MAX_INDEX_BYTES must be a number of bytes".into())
        }),
        Err(_) => Ok(MAX_INDEX_BYTES),
    }
}

fn index_budget(left: usize, next: usize) -> Result<usize> {
    left.checked_sub(next).ok_or_else(|| {
        Error::Wal(
            "pack indexes of this remote are too large to load; if it really holds more than \
             about 11 million objects, raise SC_MAX_INDEX_BYTES (default 536870912)"
                .into(),
        )
    })
}

fn capped_to(what: &str, bytes: Vec<u8>, max: usize) -> Result<Vec<u8>> {
    if bytes.len() > max {
        return Err(Error::Wal(format!(
            "{what} exceeds the {max}-byte metadata limit"
        )));
    }
    Ok(bytes)
}

/// Bytes of pack body an idx describes: the end of its furthest record, which
/// starts at `offset` with a 4-byte length prefix (`scl_core::pack`), or the
/// 8-byte header of an empty pack. The idx is writer-controlled, so this is a
/// hint for planning, never a bound: arithmetic that overflows saturates, so a
/// hostile idx can only make a pack look large (never a merge candidate).
fn declared_pack_len(entries: &[IndexEntry]) -> u64 {
    entries
        .iter()
        .map(|e| {
            e.offset
                .checked_add(4)
                .and_then(|end| end.checked_add(e.length))
                .unwrap_or(u64::MAX)
        })
        .max()
        .unwrap_or(8)
}

/// Fold a checkpoint once the log tail exceeds this many entries past the
/// last checkpoint (spec: "default 64 entries, one tunable constant").
const CHECKPOINT_INTERVAL: u64 = 64;

/// True when a checkpoint fold of `nrefs` refs and `npacks` packs would
/// exceed `walfmt::MAX_LIST` on either axis — i.e. would write a checkpoint
/// object `Checkpoint::decode` then refuses to read back. Pure predicate
/// (no bucket I/O) so `maybe_fold_checkpoint`'s guard can be unit-tested
/// directly against the exact boundary `Checkpoint::decode` enforces,
/// without constructing a real 65536+-ref/pack `WalView` end to end.
fn fold_would_overflow(nrefs: usize, npacks: usize) -> bool {
    nrefs > MAX_LIST || npacks > MAX_LIST
}

/// Which bucket backend a [`BucketUrl`] names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BucketScheme {
    /// `sc+wal://` — a local directory used as the test/demo backend.
    Wal,
    /// `sc+s3://` — an S3-compatible object store.
    S3,
    /// `sc+git::<git-url>` — `refs/sc/*` inside any Git repository.
    Git,
    /// Native WAL hosted alongside Git in a private sc-forge repository.
    Forge,
}

/// Whether `url` belongs to the bucket transport: `sc+wal://`, `sc+s3://`, or
/// anything under the reserved `sc+git:` or `sc+forge:` prefix. The prefix is reserved on
/// purpose: a near miss such as `sc+git:/x` is routed here, where
/// [`BucketUrl::parse`] refuses it, instead of falling through to a local path
/// or the Git mirror bridge.
pub fn is_bucket_url(url: &str) -> bool {
    url.starts_with("sc+wal://") || url.starts_with("sc+s3://") || is_hosted_bucket_url(url)
}

/// Whether `url` is under the reserved `sc+git:` prefix (valid or not),
/// whatever its letter case: `SC+GIT::x` is a near miss that [`BucketUrl::parse`]
/// refuses, never a local path.
pub fn is_git_bucket_url(url: &str) -> bool {
    url.as_bytes()
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"sc+git:"))
}

/// Hosted stores expose branch metadata to every repository reader.
pub fn is_hosted_bucket_url(url: &str) -> bool {
    is_git_bucket_url(url) || is_forge_bucket_url(url)
}

fn is_forge_bucket_url(url: &str) -> bool {
    url.get(..9)
        .is_some_and(|s| s.eq_ignore_ascii_case("sc+forge:"))
}

/// The private-branch gate for hosted remotes (ADR-0044 reason 4, reversed
/// only under this opt-in): a private branch published to a host exposes
/// its name, recipient ids and sizes to every reader of the repository, and the
/// ciphertext stays there for good. Pure, so it runs before any bucket I/O.
/// Remotes of any other kind are unaffected. The URL is shown redacted.
pub fn check_private_push_allowed(url: &str, allowed: bool, branch: &str) -> Result<()> {
    if allowed || !is_hosted_bucket_url(url) {
        return Ok(());
    }
    let host = if is_git_bucket_url(url) {
        "Git"
    } else {
        "forge"
    };
    Err(Error::InvalidArgument(format!(
        "branch {branch} is private and this remote is a {host} repository ({}): pushing it \
         makes the branch name, recipient ids and sizes readable by everyone who can read the \
         {host} repository, and the ciphertext stays there after any later revoke. Nothing was \
         uploaded. To accept that for an existing remote, run \
         `sc remote set <name> --allow-private-branches` (new remotes: `sc remote add <name> \
         <url> --allow-private-branches` or `sc clone <url> <dst> --allow-private-branches`)",
        scl_objio::redact(url)
    )))
}

/// A parsed `sc+wal://<dir>`, `sc+s3://<bucket>/<prefix…>` or
/// hosted (`sc+git::` or `sc+forge::`) remote URL.
/// `sc+wal` treats everything after the scheme as a directory path (so
/// `sc+wal:///abs/path` and `sc+wal://rel/path` both work); `sc+s3` splits
/// the first path component off as the bucket name and keeps the remainder
/// (possibly empty) as the key prefix; `sc+git` keeps everything after `::`
/// verbatim as the Git URL in `bucket` (the objio backend validates it).
#[derive(Debug)]
pub struct BucketUrl {
    pub scheme: BucketScheme,
    pub bucket: String,
    pub prefix: String,
}

impl BucketUrl {
    /// Parse a bucket URL; anything malformed is `InvalidArgument` with a
    /// message naming the URL, so `remote add` can fail fast — including
    /// embedded CR/LF, which would otherwise smuggle extra "lines" into
    /// anything that later logs or shells out with the raw URL.
    pub fn parse(url: &str) -> Result<BucketUrl> {
        if is_forge_bucket_url(url) {
            let inner = url.strip_prefix("sc+forge::").ok_or_else(|| {
                Error::InvalidArgument("expected sc+forge::https://host/owner/repo".into())
            })?;
            scl_objio::forge_api(inner).map_err(|e| Error::InvalidArgument(e.to_string()))?;
            return Ok(BucketUrl {
                scheme: BucketScheme::Forge,
                bucket: inner.into(),
                prefix: String::new(),
            });
        }
        // Every message shows the URL redacted: it can carry credentials.
        let shown = scl_objio::redact(url);
        if url.chars().any(|c| c == '\r' || c == '\n') {
            return Err(Error::InvalidArgument(format!("bad bucket url: {shown}")));
        }
        if is_git_bucket_url(url) {
            let inner = url.strip_prefix("sc+git::").ok_or_else(|| {
                Error::InvalidArgument(format!(
                    "bad bucket url: {shown} (the form is lowercase sc+git::<git-url>, with two colons)"
                ))
            })?;
            scl_objio::GitBucket::validate_url(inner)
                .map_err(|e| Error::InvalidArgument(format!("bad bucket url: {shown}: {e}")))?;
            return Ok(BucketUrl {
                scheme: BucketScheme::Git,
                bucket: inner.to_string(),
                prefix: String::new(),
            });
        }
        let (scheme, rest) = if let Some(r) = url.strip_prefix("sc+wal://") {
            (BucketScheme::Wal, r)
        } else if let Some(r) = url.strip_prefix("sc+s3://") {
            (BucketScheme::S3, r)
        } else {
            return Err(Error::InvalidArgument(format!(
                "not an sc+wal://, sc+s3:// or sc+git:: url: {shown}"
            )));
        };
        if rest.is_empty() {
            return Err(Error::InvalidArgument(format!("bad bucket url: {shown}")));
        }
        Ok(match scheme {
            BucketScheme::Wal => BucketUrl {
                scheme,
                bucket: rest.to_string(),
                prefix: String::new(),
            },
            BucketScheme::S3 => {
                let (bucket, prefix) = rest.split_once('/').unwrap_or((rest, ""));
                if bucket.is_empty() {
                    return Err(Error::InvalidArgument(format!("bad bucket url: {shown}")));
                }
                BucketUrl {
                    scheme,
                    bucket: bucket.to_string(),
                    prefix: prefix.trim_matches('/').to_string(),
                }
            }
            BucketScheme::Git | BucketScheme::Forge => unreachable!("handled above"),
        })
    }
}

impl BucketTransport {
    /// Open the right bucket backend for a bucket URL (`sc+wal://` opens a
    /// local-directory test/demo backend, `sc+s3://` opens the real
    /// S3-compatible backend, `sc+git::` stores `refs/sc/*` in a Git
    /// repository, `sc+forge::` uses the forge REST API), then wrap it as a `Transport` the same way
    /// [`BucketTransport::from_bucket`] does.
    pub fn open(url: &str) -> Result<BucketTransport> {
        let parsed = BucketUrl::parse(url)?;
        let bucket: Box<dyn Bucket> = match parsed.scheme {
            BucketScheme::Wal => Box::new(scl_objio::DirBucket::open(&parsed.bucket)?),
            BucketScheme::S3 => {
                Box::new(scl_objio::S3Bucket::open(&parsed.bucket, &parsed.prefix)?)
            }
            BucketScheme::Forge => Box::new(scl_objio::ForgeBucket::open(&parsed.bucket)?),
            BucketScheme::Git => Box::new(scl_objio::GitBucket::open(&parsed.bucket)?),
        };
        if parsed.scheme == BucketScheme::Forge {
            return Self::with_trust(
                bucket,
                false,
                Some(trust::Trust::open(&parsed.bucket, false)?),
            );
        }
        BucketTransport::build(bucket, parsed.scheme == BucketScheme::Git)
    }

    /// Open the store behind `sc serve --store` (ADR-0060). For `sc+wal://` and
    /// `sc+s3://` this is [`BucketTransport::open`]. For `sc+git::` the Git
    /// cache lives under `scratch` (the serve home's `.sc/tmp/`), on unix every
    /// fetch call runs under a supervisor that leads its own process group and
    /// kills it when the call ends (a stuck `ssh`, `git-remote-https` or any
    /// helper that stays in the group dies with git), and private-branch
    /// objects are refused unless `allow_private_branches` is set: a Git host
    /// shows the branch name, recipient ids and sizes to every reader and keeps
    /// the ciphertext, so the opt-in belongs to the operator, not to a client.
    pub fn open_for_serve(
        url: &str,
        scratch: &std::path::Path,
        allow_private_branches: bool,
    ) -> Result<BucketTransport> {
        let parsed = BucketUrl::parse(url)?;
        if parsed.scheme == BucketScheme::Forge {
            return Err(Error::InvalidArgument(
                "sc+forge:: does not support serve --store".into(),
            ));
        }
        if parsed.scheme != BucketScheme::Git {
            return Self::open(url);
        }
        let bucket = Box::new(scl_objio::GitBucket::open_in(&parsed.bucket, scratch)?);
        let mut t = Self::build(bucket, true)?;
        t.refuse_sealed = !allow_private_branches;
        Ok(t)
    }

    /// The refusal for private-branch objects on a gated `sc+git::` store. The
    /// text names the server-side flag; it never shows the store URL. It does
    /// not claim that the whole push uploaded nothing: public objects of the same
    /// push may already sit on the host as an orphan pack.
    fn sealed_refusal() -> Error {
        Error::InvalidArgument(
            "this server stores into a Git repository (sc+git::) and was not started with \
             --allow-private-branches, so it refuses private-branch objects: a Git host shows \
             the branch name, recipient ids and sizes to everyone who can read the repository \
             and keeps the ciphertext after any later revoke. No private-branch object was \
             uploaded. The operator can restart `sc serve` with --allow-private-branches"
                .into(),
        )
    }

    /// Open a transport directly over an already-constructed bucket backend.
    /// Fails only if the initial `refresh` (a conditional GET of the
    /// manifest plus a walk of its parent chain) errors — an entirely empty
    /// bucket is a valid, successfully-opened remote with no refs yet.
    ///
    /// A Git carrier must be opened with [`BucketTransport::open`] and an
    /// `sc+git::` URL, not through here: this constructor cannot tell the
    /// bucket is one, so `compact` takes the plain-backend path (bucket
    /// modification times and unleased deletes), which a Git host cannot make
    /// safe. It stays public for tests and for callers with their own backend.
    pub fn from_bucket(bucket: Box<dyn Bucket>) -> Result<BucketTransport> {
        Self::build(bucket, false)
    }

    fn build(bucket: Box<dyn Bucket>, git_carrier: bool) -> Result<BucketTransport> {
        Self::with_trust(bucket, git_carrier, None)
    }

    fn with_trust(
        bucket: Box<dyn Bucket>,
        git_carrier: bool,
        trust: Option<trust::Trust>,
    ) -> Result<Self> {
        let t = BucketTransport {
            trust,
            bucket,
            view: RefCell::new(None),
            pack_cache: RefCell::new(None),
            staged: RefCell::new(Vec::new()),
            pending_packs: RefCell::new(Vec::new()),
            pending_objects: RefCell::new(PendingObjects::default()),
            leaf_cache: RefCell::new(BTreeMap::new()),
            saw_absent: Cell::new(false),
            absent_at: Cell::new(None),
            attempt_tag: RefCell::new(None),
            git_carrier,
            refuse_sealed: false,
        };
        t.refresh()?;
        Ok(t)
    }

    /// One conditional GET of the manifest; on change, rebuild refs + index
    /// by walking parent links from `head_seq` down to `checkpoint_seq`
    /// (P36b) — seeded from that checkpoint's own `refs`/`packs` rather than
    /// replayed from `0` — then folding the tail entries on top (seq numbers
    /// are claims; the chain is the truth — off-chain entries are garbage).
    ///
    /// A compaction (ADR-0057) can delete log entries, checkpoints or packs
    /// between reading the manifest and reading what it names. When that
    /// happens the manifest has necessarily moved on, so the read restarts from
    /// the new one; if the same manifest fails twice with a key absent, the
    /// bucket is corrupt and the error stands.
    fn refresh(&self) -> Result<()> {
        let mut failed_on: Option<String> = None;
        for _ in 0..MAX_RESTARTS {
            self.saw_absent.set(false);
            *self.attempt_tag.borrow_mut() = None;
            match self.refresh_once() {
                Err(e) if self.saw_absent.get() => {
                    let tag = self.attempt_tag.borrow_mut().take();
                    if tag.is_none() || tag == failed_on {
                        return Err(e);
                    }
                    failed_on = tag;
                }
                r => return r,
            }
        }
        self.refresh_once()
    }

    /// Record that a key the chain names is absent and build the error for it.
    fn gone(&self, msg: String) -> Error {
        self.saw_absent.set(true);
        Error::Wal(msg)
    }

    /// Run a read against the current view; if it finds a named object gone
    /// (a compaction deleted it), re-read the manifest and run it again. An unchanged manifest means the absence is real: fail closed.
    fn restarting<T>(&self, mut f: impl FnMut() -> Result<T>) -> Result<T> {
        for _ in 0..MAX_RESTARTS {
            self.saw_absent.set(false);
            let before = self.view.borrow().as_ref().map(|v| v.tag.clone());
            match f() {
                Err(e) if self.saw_absent.get() => {
                    // A conditional read: `Unchanged` keeps the view and its tag.
                    self.refresh()?;
                    let after = self.view.borrow().as_ref().map(|v| v.tag.clone());
                    if before == after {
                        return Err(e);
                    }
                }
                r => return r,
            }
        }
        f()
    }

    fn refresh_once(&self) -> Result<()> {
        let cached_tag = self.view.borrow().as_ref().map(|v| v.tag.clone());
        match self.bucket.get("manifest", cached_tag.as_deref())? {
            Fetched::Unchanged => {
                self.absent_at.set(None);
                Ok(())
            }
            Fetched::Absent => {
                if let Some(t) = &self.trust {
                    t.check_empty()?;
                }
                *self.view.borrow_mut() = None;
                self.absent_at.set(Some(Instant::now()));
                Ok(())
            }
            Fetched::New { bytes, tag } => {
                self.absent_at.set(None);
                self.build_view(bytes, tag)
            }
        }
    }

    /// Install the view for manifest `bytes` read at `tag` (or just written
    /// there): walk the log chain and idx files it names and replace `view`.
    fn build_view(&self, bytes: Vec<u8>, tag: String) -> Result<()> {
        *self.attempt_tag.borrow_mut() = Some(tag.clone());
        let bytes = capped("manifest", bytes)?;
        let manifest = Manifest::decode(&bytes)?;
        let stop = manifest.checkpoint_seq;
        // Seed from the checkpoint when the manifest names one. The
        // checkpoint is untrusted input like everything else here.
        let (mut refs, mut packs): (BTreeMap<String, ObjectId>, Vec<String>) = if stop != 0 {
            let ck_bytes = match self.bucket.get(&checkpoint_key(stop), None)? {
                Fetched::New { bytes, .. } => capped("checkpoint", bytes)?,
                _ => {
                    return Err(self.gone(format!(
                        "checkpoint {stop} referenced by manifest but absent"
                    )))
                }
            };
            let ck = Checkpoint::decode(&ck_bytes)?;
            if ck.seq != stop {
                return Err(Error::Wal(format!(
                    "checkpoint at {stop} claims seq {}",
                    ck.seq
                )));
            }
            let mut refs = BTreeMap::new();
            for (branch, id) in &ck.refs {
                crate::refs::validate_branch_name(branch)?;
                refs.insert(branch.clone(), *id);
            }
            (refs, ck.packs)
        } else {
            (BTreeMap::new(), Vec::new())
        };
        // Slots are mostly consecutive, so ask for the newest ones together. The walk below still
        // follows the parent links and asks for whatever this guess missed.
        let newest = manifest
            .head_seq
            .saturating_sub(2 * CHECKPOINT_INTERVAL - 1);
        let first = newest.max(stop.saturating_add(1));
        let tail: Vec<String> = (first..=manifest.head_seq).map(log_key).collect();
        self.bucket.prefetch(&tail);
        let mut entries = Vec::new();
        let mut seq = manifest.head_seq;
        while seq != stop {
            if seq < stop {
                return Err(Error::Wal(format!(
                    "log chain bypasses checkpoint {stop} (reached {seq})"
                )));
            }
            let Fetched::New { bytes, .. } = self.bucket.get(&log_key(seq), None)? else {
                return Err(self.gone(format!("log entry {seq} referenced by chain but absent")));
            };
            let e = LogEntry::decode(&capped("log entry", bytes)?)?;
            if e.seq != seq {
                return Err(Error::Wal(format!(
                    "log entry at {} claims seq {}",
                    seq, e.seq
                )));
            }
            if e.parent_seq >= e.seq {
                return Err(Error::Wal(format!(
                    "log entry {} has non-decreasing parent {}",
                    e.seq, e.parent_seq
                )));
            }
            seq = e.parent_seq;
            entries.push(e);
        }
        entries.reverse(); // oldest first
        for e in &entries {
            for u in &e.updates {
                crate::refs::validate_branch_name(&u.branch)?;
                refs.insert(u.branch.clone(), u.new);
            }
            for hash in &e.packs {
                packs.push(hash.clone());
            }
        }
        // Index build: over the FULL cumulative pack list (checkpoint
        // packs + tail packs), fetching each idx exactly as today.
        let mut index = BTreeMap::new();
        let mut pack_sizes = BTreeMap::new();
        let mut left = max_index_bytes()?;
        let names: Vec<String> = packs.iter().map(|h| idx_key(h)).collect();
        self.bucket.prefetch(&names);
        for hash in &packs {
            let Fetched::New { bytes, .. } = self.bucket.get(&idx_key(hash), None)? else {
                return Err(self.gone(format!("pack {hash} on chain but idx absent")));
            };
            let bytes = capped("pack idx", bytes)?;
            left = index_budget(left, bytes.len())?;
            let entries = parse_index(&bytes)?;
            pack_sizes.insert(hash.clone(), declared_pack_len(&entries));
            let pack: std::sync::Arc<str> = hash.as_str().into();
            for IndexEntry { id, offset, length } in entries {
                index.insert(id, (pack.clone(), offset, length));
            }
        }
        // Packs a compaction retired will never be asked about again.
        {
            let live: std::collections::HashSet<&String> = packs.iter().collect();
            self.leaf_cache.borrow_mut().retain(|h, _| live.contains(h));
        }
        if let Some(t) = &self.trust {
            t.check(self.bucket.as_ref(), &manifest, &refs)?;
        }
        *self.view.borrow_mut() = Some(Box::new(WalView {
            tag,
            manifest,
            tail: entries.iter().map(|e| e.seq).collect(),
            refs,
            index,
            packs,
            pack_sizes,
        }));
        Ok(())
    }

    /// Canonical `encode()` bytes of one object, fetched via its pack
    /// (downloaded once per distinct pack hash and cached for walk locality).
    fn object_bytes(&self, id: &ObjectId) -> Result<Vec<u8>> {
        self.restarting(|| self.object_bytes_once(id))
    }

    fn object_bytes_once(&self, id: &ObjectId) -> Result<Vec<u8>> {
        let (hash, offset, _len) = {
            let view = self.view.borrow();
            let view = view
                .as_ref()
                .ok_or_else(|| Error::Wal("bucket remote is empty".into()))?;
            view.index
                .get(id)
                .cloned()
                .ok_or(Error::CorruptObject(*id))?
        };
        let mut cache = self.pack_cache.borrow_mut();
        if cache.as_ref().map(|(h, _)| h.as_str()) != Some(&*hash) {
            let Fetched::New { bytes, .. } = self.bucket.get(&pack_key(&hash), None)? else {
                return Err(self.gone(format!("pack {hash} on chain but body absent")));
            };
            *cache = Some((hash.to_string(), bytes));
        }
        let (_, pack) = cache.as_ref().unwrap();
        Ok(read_object_at_bounded(pack, offset, id, scl_core::max_object_size())?.encode())
    }

    /// Signature and transcript objects of one on-chain pack, found by
    /// decoding its records (the idx carries no object kind). Reads through
    /// `parse_pack_reader`, so it keeps the untrusted-source guards (hash
    /// check, `MAX_OBJECT_SIZE` caps); peak RAM is the pack body plus one
    /// decoded object. Does not touch `pack_cache`, which the reachability
    /// walk and the pack writer rely on for locality.
    fn pack_leaves(&self, hash: &str) -> Result<Vec<Leaf>> {
        if let Some(hit) = self.leaf_cache.borrow().get(hash) {
            return Ok(hit.clone());
        }
        let Fetched::New { bytes, .. } = self.bucket.get(&pack_key(hash), None)? else {
            return Err(self.gone(format!("pack {hash} on chain but body absent")));
        };
        let mut leaves = Vec::new();
        scl_core::pack::parse_pack_reader(std::io::Cursor::new(&bytes[..]), |id, obj| {
            match obj {
                Object::Signature(s) => leaves.push(Leaf::Signature {
                    id,
                    target: s.snapshot,
                }),
                Object::Transcript(t) => leaves.push(Leaf::Transcript {
                    id,
                    snapshot: t.snapshot,
                    tombstone: t.dropped_id().is_some(),
                }),
                _ => {}
            }
            Ok(())
        })?;
        self.leaf_cache
            .borrow_mut()
            .insert(hash.to_string(), leaves.clone());
        Ok(leaves)
    }

    /// The bucket-side sender seam (#229, ADR-0038/ADR-0046): the ids of
    /// every transcript and signature `LocalTransport::build_pack_tempfile`
    /// would over-send for a transfer whose snapshots are `snaps` — transcripts
    /// and signed drop tombstones attached to them, and signatures over
    /// snapshots, transcripts and tombstones. A bucket keeps no
    /// `.sc/transcripts` or `.sc/signatures` index, so it is rebuilt from the
    /// packs the manifest chain names; whatever a pusher uploaded is served.
    /// An unsigned tombstone is withheld, as on `LocalTransport`. Whether a
    /// tombstone is honored is the receiver's call (`index_incoming`).
    fn leaf_ids_for(&self, snaps: &std::collections::BTreeSet<ObjectId>) -> Result<Vec<ObjectId>> {
        self.restarting(|| self.leaf_ids_for_once(snaps))
    }

    fn leaf_ids_for_once(
        &self,
        snaps: &std::collections::BTreeSet<ObjectId>,
    ) -> Result<Vec<ObjectId>> {
        let packs = match self.view.borrow().as_ref() {
            Some(v) => v.packs.clone(),
            None => return Ok(Vec::new()),
        };
        // target -> signature ids; (snapshot, id, tombstone) per transcript.
        // Drop the walk's cached pack body first so the scan never holds two.
        *self.pack_cache.borrow_mut() = None;
        let mut sigs: BTreeMap<ObjectId, Vec<ObjectId>> = BTreeMap::new();
        let mut transcripts: Vec<(ObjectId, ObjectId, bool)> = Vec::new();
        for hash in &packs {
            for leaf in self.pack_leaves(hash)? {
                match leaf {
                    Leaf::Signature { id, target } => sigs.entry(target).or_default().push(id),
                    Leaf::Transcript {
                        id,
                        snapshot,
                        tombstone,
                    } => transcripts.push((snapshot, id, tombstone)),
                }
            }
        }
        let mut out: std::collections::BTreeSet<ObjectId> = std::collections::BTreeSet::new();
        for (snapshot, id, tombstone) in transcripts {
            if snaps.contains(&snapshot) && (!tombstone || sigs.contains_key(&id)) {
                out.insert(id);
            }
        }
        // A transcript's own signature is keyed by the transcript id, so the
        // targets are the snapshots plus the transcripts chosen above.
        let chosen = out.clone();
        for (target, ids) in &sigs {
            if snaps.contains(target) || chosen.contains(target) {
                out.extend(ids.iter().copied());
            }
        }
        Ok(out.into_iter().collect())
    }

    /// Upload one pack (+ its idx) content-addressed by BLAKE3 of the pack
    /// bytes, so two callers who happen to pack the identical object set
    /// converge on the same key. `put_new`'s "key already exists" outcome is
    /// success here, not a conflict — identical content, nothing to redo.
    fn upload_pack(&self, objects: &[(ObjectId, Vec<u8>)]) -> Result<String> {
        let (pack, idx) = scl_core::pack::build_pack(objects)?;
        let hash = hex::encode(blake3::hash(&pack).as_bytes());
        // One batch (one push on a Git carrier). `false` = already present.
        self.bucket.put_new_batch(&[
            (pack_key(&hash).as_str(), pack.as_slice()),
            (idx_key(&hash).as_str(), idx.as_slice()),
        ])?;
        Ok(hash)
    }

    /// The forge or its proxy can impose a smaller limit than the client.
    /// Split only on a size refusal and stage nothing until every part lands.
    fn upload_pending(&self, objects: &[(ObjectId, Vec<u8>)]) -> Result<()> {
        let mut todo = vec![objects];
        let mut hashes = Vec::new();
        while let Some(part) = todo.pop() {
            match self.upload_pack(part) {
                Ok(hash) => hashes.push(hash),
                Err(Error::ObjIo(scl_objio::Error::TooLarge)) if part.len() > 1 => {
                    let (left, right) = part.split_at(part.len() / 2);
                    todo.extend([right, left]);
                }
                Err(Error::ObjIo(scl_objio::Error::TooLarge)) if part.len() == 1 => {
                    return Err(Error::InvalidArgument(format!(
                        "single object {} exceeds the native forge upload limit (maximum 64 MiB packed)", part[0].0
                    )));
                }
                Err(e) => return Err(e),
            }
        }
        let mut pending = self.pending_packs.borrow_mut();
        if pending.len() + hashes.len() > MAX_LIST {
            return Err(Error::Wal("too many packs for one push".into()));
        }
        pending.extend(hashes);
        Ok(())
    }

    /// Pack and upload everything `put_object` has staged since the last
    /// flush, recording the resulting pack hash as pending. A no-op when
    /// nothing is staged (the common case for a `put_pack`-only caller).
    fn flush_staged(&self) -> Result<()> {
        let staged = std::mem::take(&mut *self.staged.borrow_mut());
        if staged.is_empty() {
            return Ok(());
        }
        // On upload failure (a real bucket can fail transiently: network,
        // 5xx, auth), put the objects back rather than dropping them — a
        // caller that retries `update_ref` must still see them staged, or
        // they'd be silently lost (CLAUDE.md: never silently drop data).
        match self.upload_pending(&staged) {
            Ok(()) => Ok(()),
            Err(e) => {
                *self.staged.borrow_mut() = staged;
                Err(e)
            }
        }
    }

    /// Fail if a pack this push is about to commit has vanished from the bucket
    /// (a compaction swept it as an unreferenced orphan after an unusually long
    /// gap, ADR-0057). Committing a log entry that names a deleted pack would
    /// corrupt the remote; failing lets the caller retry the push, which
    /// re-uploads. One batched existence check of every pack and idx (read rights
    /// only: pushers need no list or delete rights).
    /// Called right before the manifest CAS.
    fn ensure_packs_present(&self, hashes: &[String]) -> Result<()> {
        let keys: Vec<String> = hashes
            .iter()
            .flat_map(|h| [pack_key(h), idx_key(h)])
            .collect();
        let refs: Vec<&str> = keys.iter().map(String::as_str).collect();
        let present = self.bucket.exists_batch(&refs)?;
        if let Some(i) = present.iter().position(|p| !p) {
            return Err(Error::Remote(format!(
                "pack {} was removed from the bucket before this push committed \
                 (bucket compaction swept it); retry the push",
                hashes[i / 2]
            )));
        }
        Ok(())
    }

    /// Opportunistic, coordinator-free checkpoint fold. Called after a
    /// successful commit; every failure path is deliberately non-fatal —
    /// the checkpoint is derived data any reader can rebuild from the log,
    /// a lost CAS just means a racing pusher's fold (or push) won, and the
    /// next over-threshold push retries. The push that triggered this has
    /// already durably landed.
    fn maybe_fold_checkpoint(&self) -> Result<()> {
        let (head_seq, checkpoint_seq, head_branch, tag, refs, packs, attestation) = {
            let view = self.view.borrow();
            let Some(v) = view.as_ref() else {
                return Ok(());
            };
            (
                v.manifest.head_seq,
                v.manifest.checkpoint_seq,
                v.manifest.head_branch.clone(),
                v.tag.clone(),
                v.refs
                    .iter()
                    .map(|(b, id)| (b.clone(), *id))
                    .collect::<Vec<_>>(),
                v.packs.clone(),
                v.manifest.attestation,
            )
        };
        if head_seq - checkpoint_seq <= CHECKPOINT_INTERVAL {
            return Ok(());
        }
        // Two pushers landing identical packs (e.g. two racers whose staged
        // objects happened to build the same pack bytes) leave duplicate
        // hashes in the cumulative `packs` list; don't copy the duplicates
        // forward into every future checkpoint. Order-preserving: chain
        // order (oldest first) has no semantic meaning here, but there's no
        // reason to churn it either.
        let mut seen = std::collections::HashSet::new();
        let packs: Vec<String> = packs
            .into_iter()
            .filter(|h| seen.insert(h.clone()))
            .collect();
        if fold_would_overflow(refs.len(), packs.len()) {
            // A fold at or under `walfmt::MAX_LIST` on both axes round-trips
            // through `Checkpoint::decode` cleanly. One that overflows would
            // write a checkpoint object that decode then REFUSES to read
            // back — bricking the remote: every subsequent `refresh` by any
            // reader (every client and every `serve` instance, including
            // this same process) fails closed on `Manifest.checkpoint_seq`
            // naming an undecodable checkpoint, with no way back short of
            // hand-editing the bucket. Skip the fold instead — it is
            // best-effort by design (see the doc above) — and let every
            // reader keep doing the slower but correct full-tail walk back
            // to the last checkpoint that DID fit. Durable relief is
            // `compact` (ADR-0057), which merges small packs so the pack
            // axis fits again. The ref axis is live state and is not relieved.
            return Ok(());
        }
        let ck = Checkpoint {
            seq: head_seq,
            refs,
            packs,
        };
        // Claim the object first (idempotent), then point the manifest at
        // it. `put_new`'s discarded `bool` (already-existed vs. freshly
        // written) is safe to ignore here: two racing folds off the SAME
        // head hold byte-identical views (same refs, same deduped packs,
        // same `head_seq`), so a colliding claim is content-identical, not
        // a conflict — there is nothing to redo either way.
        self.bucket
            .put_new(&checkpoint_key(head_seq), &ck.encode())?;
        let manifest = Manifest {
            attestation,
            head_seq,
            checkpoint_seq: head_seq,
            head_branch,
        };
        // CAS from the tag our fresh post-commit view carries. A loss means
        // someone advanced the WAL meanwhile — their problem to fold later.
        if self
            .bucket
            .put_if_tag("manifest", &manifest.encode(), Some(&tag))?
            .is_some()
        {
            self.refresh()?;
        }
        Ok(())
    }
}

/// `ObjectSource` over the bucket for reachability walks (`get_pack`'s
/// want/have closures).
struct BucketSource<'a>(&'a BucketTransport);
impl crate::reachable::ObjectSource for BucketSource<'_> {
    fn get(&mut self, id: &ObjectId) -> Result<Object> {
        let bytes = self.0.object_bytes(id)?;
        Ok(Object::decode(&bytes)?)
    }
}

/// Objects received but not yet committed to the manifest chain, as the ref
/// rule sees them (structure decoded, blobs and the like by kind only).
#[derive(Default)]
struct PendingObjects {
    nodes: BTreeMap<ObjectId, crate::ref_guard::Node>,
}

impl PendingObjects {
    fn note(&mut self, id: ObjectId, obj: Object) {
        self.nodes.insert(id, crate::ref_guard::Node::of(obj));
    }

    fn extend(&mut self, other: PendingObjects) {
        self.nodes.extend(other.nodes);
    }
}

/// The objects a ref move is judged against: this call's pending ones, then
/// what the manifest chain names.
struct RefView<'a> {
    bucket: &'a BucketTransport,
    pending: &'a PendingObjects,
}

impl RefView<'_> {
    fn on_chain(&self, id: &ObjectId) -> bool {
        let view = self.bucket.view.borrow();
        view.as_ref().is_some_and(|v| v.index.contains_key(id))
    }
}

impl crate::ref_guard::RefObjects for RefView<'_> {
    fn node(&mut self, id: &ObjectId) -> Result<Option<crate::ref_guard::Node>> {
        if let Some(n) = self.pending.nodes.get(id) {
            return Ok(Some(n.clone()));
        }
        if !self.on_chain(id) {
            return Ok(None);
        }
        let obj = Object::decode(&self.bucket.object_bytes(id)?)?;
        Ok(Some(crate::ref_guard::Node::of(obj)))
    }
}

/// Attempts `update_ref` makes at the manifest CAS before it gives up (the
/// documented "rerun the push" outcome).
const MAX_CAS_RETRIES: u32 = 16;

/// Pause before CAS attempt number `attempt` (1-based after the first try):
/// "full jitter" exponential backoff, uniform in `[0, min(2ms << attempt, 250ms))`.
/// Every lost CAS means a rival landed, so a fleet that retries in lockstep
/// keeps colliding and an unlucky writer burns its whole budget while all its
/// rivals succeed (#271). Randomness comes from `RandomState`'s per-instance
/// keys: no RNG dependency, and the writers' draws differ.
fn cas_backoff(attempt: u32) -> std::time::Duration {
    use std::hash::BuildHasher;
    let ceiling_us = (2_000u64 << attempt.min(16)).min(250_000);
    let draw = std::collections::hash_map::RandomState::new().hash_one(attempt);
    std::time::Duration::from_micros(draw % ceiling_us)
}

impl Transport for BucketTransport {
    fn list_refs(&self) -> Result<Vec<(String, ObjectId)>> {
        self.refresh()?;
        Ok(self
            .view
            .borrow()
            .as_ref()
            .map(|v| v.refs.iter().map(|(b, id)| (b.clone(), *id)).collect())
            .unwrap_or_default())
    }

    fn head_branch(&self) -> Result<String> {
        self.refresh()?;
        self.view
            .borrow()
            .as_ref()
            .map(|v| v.manifest.head_branch.clone())
            .ok_or_else(|| Error::Remote("bucket remote is empty (no manifest)".into()))
    }

    fn push_inventory(&mut self, branch: &str) -> Result<(Option<ObjectId>, ObjectProbe<'_>)> {
        if let Some(t) = &self.trust {
            t.check_push()?;
        }
        self.refresh()?;
        let view = self.view.get_mut().as_ref();
        let tip = view.and_then(|v| v.refs.get(branch).copied());
        Ok((
            tip,
            Box::new(move |id| Ok(view.is_some_and(|v| v.index.contains_key(id)))),
        ))
    }

    fn has_object(&self, id: &ObjectId) -> Result<bool> {
        let recently_absent = self.view.borrow().is_none()
            && self
                .absent_at
                .get()
                .is_some_and(|t| t.elapsed() < ABSENT_MEMO);
        if !recently_absent {
            self.refresh()?;
        }
        Ok(self
            .view
            .borrow()
            .as_ref()
            .is_some_and(|v| v.index.contains_key(id)))
    }

    fn get_object(&self, id: &ObjectId) -> Result<Vec<u8>> {
        self.refresh()?;
        self.object_bytes(id)
    }

    fn get_pack(
        &self,
        wants: &[ObjectId],
        haves: &[ObjectId],
        filter: Option<&crate::promisor::PackFilter>,
        out: &mut dyn Write,
    ) -> Result<()> {
        if filter.is_some() {
            return Err(Error::InvalidArgument(
                "partial clone from bucket remotes is not supported yet; clone via a served remote"
                    .into(),
            ));
        }
        self.refresh()?;
        // The scan for signatures and transcripts below reads every pack once. For a large one the
        // extra connection does not matter, and it would crowd out many small ones.
        if let Some(v) = self.view.borrow().as_ref() {
            let known = self.leaf_cache.borrow();
            let packs: Vec<String> = v
                .pack_sizes
                .iter()
                .filter(|(h, size)| **size <= 256 << 10 && !known.contains_key(*h))
                .map(|(h, _)| pack_key(h))
                .collect();
            self.bucket.prefetch(&packs);
        }
        let mut src = BucketSource(self);
        // haves the bucket doesn't know can't shrink the pack — skip them.
        let known_haves: Vec<ObjectId> = {
            let view = self.view.borrow();
            haves
                .iter()
                .copied()
                .filter(|h| view.as_ref().is_some_and(|v| v.index.contains_key(h)))
                .collect()
        };
        let have_set = crate::reachable::reachable_objects(&mut src, &known_haves)?;
        let want_set = crate::reachable::reachable_objects(&mut src, wants)?;
        // Sender seam (#229): signatures and transcripts are leaves no walk
        // reaches. Over-send them for every snapshot in play, never
        // subtracting any via `have_set`, exactly as `LocalTransport` does.
        let snaps: std::collections::BTreeSet<ObjectId> =
            want_set.union(&have_set).copied().collect();
        let leaf_ids = self.leaf_ids_for(&snaps)?;
        let mut ids: Vec<ObjectId> = want_set.difference(&have_set).copied().collect();
        if leaf_ids.is_empty() {
            // The set difference is already unique. Group reads for the one-pack cache.
            if let Some(view) = self.view.borrow().as_ref() {
                ids.sort_by_cached_key(|id| {
                    view.index.get(id).map(|(hash, offset, _)| (hash, *offset))
                });
            }
        } else {
            // Keep the existing ID order for signatures, transcripts and signed drops.
            ids.extend(leaf_ids.into_iter().filter(|id| !have_set.contains(id)));
            ids.sort();
            ids.dedup();
        }
        let mut writer = PackWriter::new(out, ids.len() as u32)?;
        for id in &ids {
            let bytes = self.object_bytes(id)?;
            writer.write_object(id, &bytes)?;
        }
        writer.finish()?; // idx discarded — transfer needs the body only
        Ok(())
    }

    fn put_object(&self, id: &ObjectId, bytes: &[u8]) -> Result<()> {
        if ObjectId::of(bytes) != *id {
            return Err(Error::CorruptObject(*id));
        }
        let obj = Object::decode(bytes)?;
        if obj.id() != *id {
            return Err(Error::CorruptObject(*id)); // decodes, but not canonically
        }
        // Before staging: a refused object is never held, flushed or uploaded.
        if self.refuse_sealed && crate::transport::is_sealed_branch_object(&obj) {
            return Err(Self::sealed_refusal());
        }
        self.pending_objects.borrow_mut().note(*id, obj);
        self.staged.borrow_mut().push((*id, bytes.to_vec()));
        Ok(())
    }

    fn put_pack(&self, src: &mut dyn std::io::Read) -> Result<Vec<ObjectId>> {
        // Never trust a live incoming stream (P25/ADR-0039 pattern): verify
        // every record's hash as it streams in via the bounded reader parser,
        // then rebuild our own pack from the verified objects rather than
        // uploading the caller's bytes verbatim. `build_pack`'s output is
        // pinned byte-stable for a given object set (core), so the rebuilt
        // pack still content-addresses identically for identical input.
        let mut objects: Vec<(ObjectId, Vec<u8>)> = Vec::new();
        let mut received = PendingObjects::default();
        let mut sealed = false;
        let parsed = scl_core::pack::parse_pack_reader(src, |id, obj| {
            // Stop at the first sealed-branch object on a gated store, before
            // anything is uploaded (the callback cannot return our own error
            // type, so the flag says why the parse was aborted).
            if self.refuse_sealed && crate::transport::is_sealed_branch_object(&obj) {
                sealed = true;
                return Err(scl_core::Error::PackCorrupt(
                    "private-branch object refused".into(),
                ));
            }
            // The upload below re-encodes each object; bytes that decode but
            // are not canonical would be stored under an id they do not hash
            // to, and every later read would fail verification.
            let bytes = obj.encode();
            if ObjectId::of(&bytes) != id {
                return Err(scl_core::Error::PackCorrupt(format!(
                    "object {id} is not in canonical encoding"
                )));
            }
            received.note(id, obj);
            objects.push((id, bytes));
            Ok(())
        });
        if sealed {
            return Err(Self::sealed_refusal());
        }
        parsed?;
        self.upload_pending(&objects)?;
        let ids = objects.into_iter().map(|(id, _)| id).collect();
        // Only after the upload: a failed one must not leave ids that no pack holds.
        self.pending_objects.borrow_mut().extend(received);
        Ok(ids)
    }

    fn update_ref(
        &self,
        branch: &str,
        id: &ObjectId,
        expected_old: Option<&ObjectId>,
    ) -> Result<()> {
        self.commit_refs(branch, id, expected_old, None, None)
    }
}

impl BucketTransport {
    fn commit_refs(
        &self,
        branch: &str,
        id: &ObjectId,
        expected_old: Option<&ObjectId>,
        observed: Option<&str>,
        merge: Option<RefUpdate>,
    ) -> Result<()> {
        crate::refs::validate_branch_name(branch)?;
        // Everything staged since the last flush becomes one more pending
        // pack before we even look at the manifest, so a retry below never
        // has to re-stage or re-upload it.
        self.flush_staged()?;
        // From here, the packs this call may commit are call-local: take them
        // out of the shared field entirely rather than clearing it only on
        // the success paths. A long-lived transport (e.g. `wire::serve` keeps
        // one instance per session) can see this call fail — NonFastForward,
        // or CAS exhaustion — and then be reused for an unrelated ref update;
        // if `pending_packs` were only cleared on success, that later,
        // unrelated call would commit a log entry citing packs this call
        // never landed, violating the invariant that a log entry's `packs`
        // list is exactly the packs its own ref updates need. Every exit from
        // this function — success, failure, or the loop below — simply lets
        // `pending` go out of scope; the packs themselves stay uploaded in
        // the bucket regardless (content-addressed, inert orphan garbage if
        // never referenced — correct per spec; `compact` sweeps it later, ADR-0057).
        let pending: Vec<String> = std::mem::take(&mut *self.pending_packs.borrow_mut());
        let pending_objects = std::mem::take(&mut *self.pending_objects.borrow_mut());
        // The ref rule's verdict for one current tip and the tips it trusted; a
        // CAS retry that finds the same tip, with those tips still in place,
        // need not repeat the walk (objects only accumulate). The commit itself
        // is a CAS on the manifest the check read, so the tips it trusted are
        // still tips when it lands, and compaction never deletes what the
        // chain names.
        let mut checked_against: Option<(Option<ObjectId>, std::collections::BTreeSet<ObjectId>)> =
            None;
        for attempt in 0..MAX_CAS_RETRIES {
            if attempt > 0 {
                std::thread::sleep(cas_backoff(attempt));
            }
            self.refresh()?;
            let (current, prev_tag, head_seq, checkpoint_seq, head_branch) = {
                let view = self.view.borrow();
                match view.as_ref() {
                    Some(v) => (
                        v.refs.get(branch).copied(),
                        Some(v.tag.clone()),
                        v.manifest.head_seq,
                        v.manifest.checkpoint_seq,
                        v.manifest.head_branch.clone(),
                    ),
                    None => (None, None, 0, 0, branch.to_string()),
                }
            };
            if observed.is_some() && observed != prev_tag.as_deref() {
                return Err(Error::Remote(
                    "forge changed during review, refresh and retry".into(),
                ));
            }
            // Trait doc: setting the ref to the value it already has
            // succeeds regardless of `expected_old` — check this before the
            // fast-forward comparison below.
            if current.as_ref() == Some(id) {
                return Ok(());
            }
            if current.as_ref() != expected_old {
                return Err(Error::NonFastForward);
            }
            // The pushing client checks fast-forward too, but a writer need not
            // be our client (`sc serve --store`, or a direct bucket writer):
            // the shared ref rule (kind, ancestry, connectivity) runs here,
            // over this call's pending objects and the chain.
            let tips: std::collections::BTreeSet<ObjectId> = self
                .view
                .borrow()
                .as_ref()
                .map(|v| v.refs.values().copied().collect())
                .unwrap_or_default();
            let still_valid = checked_against
                .as_ref()
                .is_some_and(|(c, trusted)| *c == current && trusted.is_subset(&tips));
            if !still_valid {
                let mut objects = RefView {
                    bucket: self,
                    pending: &pending_objects,
                };
                let trusted = crate::ref_guard::check_ref_move(&mut objects, &tips, current, *id)?;
                // A manifest tip is a private branch: refused on a gated store
                // even when its objects are already on the chain (put by a direct
                // writer), so an existing private branch cannot be advanced or
                // re-pointed through this server without the opt-in.
                if self.refuse_sealed {
                    use crate::ref_guard::RefObjects as _;
                    if let Some(crate::ref_guard::Node::Manifest(_)) = objects.node(id)? {
                        return Err(Self::sealed_refusal());
                    }
                }
                checked_against = Some((current, trusted));
            }
            let mut updates = vec![RefUpdate {
                branch: branch.into(),
                old: current,
                new: *id,
            }];
            if let Some(extra) = &merge {
                crate::refs::validate_branch_name(&extra.branch)?;
                if observed.is_none()
                    || extra.branch == branch
                    || self
                        .view
                        .borrow()
                        .as_ref()
                        .and_then(|v| v.refs.get(&extra.branch).copied())
                        != extra.old
                {
                    return Err(Error::Remote("private target changed".into()));
                }
                crate::ref_guard::check_ref_move(
                    &mut RefView {
                        bucket: self,
                        pending: &pending_objects,
                    },
                    &tips,
                    extra.old,
                    extra.new,
                )?;
                updates.push(extra.clone());
            }
            let attestation = {
                let view = self.view.borrow();
                if let Some(t) = &self.trust {
                    t.sign(
                        self.bucket.as_ref(),
                        view.as_deref(),
                        &head_branch,
                        &updates,
                    )?
                } else if view
                    .as_ref()
                    .is_some_and(|v| v.manifest.attestation.is_some())
                {
                    return Err(Error::Wal(
                        "signed refs require a native forge client".into(),
                    ));
                } else {
                    None
                }
            };
            // Claim a log slot for this attempt. `put_new` on `log/<seq>` is
            // the claim: if another writer already landed that seq, we didn't
            // win it and try the next one — the entry we didn't win becomes
            // permanent off-chain garbage (never referenced by any manifest,
            // never read by `refresh`), which is fine, it costs one object.
            let entry = LogEntry {
                seq: 0, // overwritten per candidate in the claim loop below
                parent_seq: head_seq,
                packs: pending.clone(),
                updates,
            };
            let mut try_seq = head_seq + 1;
            let seq = loop {
                let mut candidate = entry.clone();
                candidate.seq = try_seq;
                if self
                    .bucket
                    .put_new(&log_key(try_seq), &candidate.encode())?
                {
                    break try_seq;
                }
                try_seq += 1;
            };
            let manifest = Manifest {
                attestation,
                head_seq: seq,
                checkpoint_seq,
                head_branch,
            };
            // Last look before the commit point, to keep the window in which a
            // concurrent sweep could still remove a pack as small as possible.
            self.ensure_packs_present(&pending)?;
            let _enrollment = match (&self.trust, &prev_tag) {
                (Some(t), None) => t.guard_first_publish()?,
                _ => None,
            };
            if let Some(new_tag) =
                self.bucket
                    .put_if_tag("manifest", &manifest.encode(), prev_tag.as_deref())?
            {
                if let (Some(t), Some(id)) = (&self.trust, attestation) {
                    t.advance(id)?;
                }
                // Committed. The manifest we wrote is the current one at the tag
                // the CAS returned, so build the view from it instead of reading
                // it back; if that fails, fall back to a plain re-read.
                self.absent_at.set(None);
                // An empty tag (an S3-compatible host that sent no ETag) is no
                // tag to build a view on.
                if new_tag.is_empty() || self.build_view(manifest.encode(), new_tag).is_err() {
                    self.refresh()?;
                }
                let _ = self.maybe_fold_checkpoint(); // best-effort by design (see its doc)
                return Ok(());
            }
            // Lost the manifest CAS: someone else's append won the race. Our
            // just-claimed log entry is now off-chain garbage too (it chains
            // from a parent that's no longer the head). Loop back to
            // `refresh()`: if this branch's tip moved off `expected_old` we
            // hit `NonFastForward` above; otherwise (a different branch or an
            // unrelated pack landed) we retry with a fresh entry claimed
            // under the new parent — `pending` (this call's local copy)
            // still lists our packs, so nothing is re-uploaded.
        }
        Err(Error::Remote(format!(
            "manifest cas contention: gave up after {MAX_CAS_RETRIES} attempts"
        )))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn capped_metadata_guard_is_the_fixed_default_not_the_live_cap() {
        // calloc'd zeros: no resident memory for the oversized value.
        let at = vec![0u8; scl_core::DEFAULT_MAX_OBJECT_SIZE];
        assert!(capped("idx", at).is_ok());
        let over = vec![0u8; scl_core::DEFAULT_MAX_OBJECT_SIZE + 1];
        let err = capped("idx", over).unwrap_err();
        assert!(format!("{err}").contains("metadata limit"), "got {err}");
    }

    #[test]
    fn pack_indexes_share_one_memory_budget() {
        let half = MAX_INDEX_BYTES / 2;
        let left = index_budget(MAX_INDEX_BYTES, half).unwrap();
        assert_eq!(index_budget(left, half).unwrap(), 0);
        assert!(index_budget(left, half + 1).is_err());
    }

    #[test]
    fn capped_to_rejects_above_a_lowered_cap_and_accepts_at_a_raised_one() {
        let v = vec![0u8; scl_core::MIN_MAX_OBJECT_SIZE + 1];
        let err = capped_to("manifest", v.clone(), scl_core::MIN_MAX_OBJECT_SIZE).unwrap_err();
        assert!(format!("{err}").contains("metadata limit"), "got {err}");
        assert!(capped_to("manifest", v.clone(), scl_core::MIN_MAX_OBJECT_SIZE + 1).is_ok());
        assert!(capped_to("manifest", v, scl_core::MAX_MAX_OBJECT_SIZE).is_ok());
    }

    use super::*;
    use crate::test_support::{fake_commit, put_fake};
    use crate::transport::Transport;
    use crate::walfmt::{
        checkpoint_key, idx_key, log_key, pack_key, Checkpoint, LogEntry, Manifest, RefUpdate,
    };
    use scl_core::ObjectId;
    use scl_objio::{Bucket, DirBucket};

    /// Build pack+idx bytes for the given objects (reuses core's builder).
    fn pack_of(objects: &[(ObjectId, Vec<u8>)]) -> (String, Vec<u8>, Vec<u8>) {
        let (pack, idx) = scl_core::pack::build_pack(objects).unwrap();
        let hash = hex::encode(blake3::hash(&pack).as_bytes());
        (hash, pack, idx)
    }

    /// A minimal one-commit object set: blob → tree → snapshot, exactly as a
    /// real repo would store them. Reuse the object constructors the repo
    /// crate already uses in its own tests (see sync.rs tests for the
    /// canonical way to mint a commit); returns (tip, objects). `tag`
    /// disambiguates the scratch repo path between the two call sites below
    /// — both share this process id, and `cargo test` runs tests on parallel
    /// threads within one process by default, so a bare pid-keyed path would
    /// let two callers race on the same directory (house pattern: see
    /// `transport.rs`'s `tmp_remote(tag)`).
    fn tiny_history(tag: &str) -> (ObjectId, Vec<(ObjectId, Vec<u8>)>) {
        let root = std::env::temp_dir().join(format!("scl-bt-hist-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let repo = crate::repo::Repo::init(&root).unwrap();
        std::fs::write(root.join("f.txt"), b"hello wal").unwrap();
        let tip = repo.commit("t", "c1").unwrap();
        let store_arc = repo.vfs().store();
        let mut store = store_arc.lock().unwrap();
        let ids = crate::reachable::reachable_objects(&mut *store, &[tip]).unwrap();
        let objects = ids
            .iter()
            .map(|id| (*id, store.get(id).unwrap().encode()))
            .collect();
        drop(store);
        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
        assert!(!root.exists());
        (tip, objects)
    }

    /// Like `tiny_history`, but with caller-chosen file content. `tiny_history`
    /// hardcodes content/author/message, so two calls close enough in time to
    /// land the same commit-timestamp second produce byte-identical Snapshot
    /// objects (same root, same empty parents) — fine for the read-half tests
    /// above, which only need *a* valid history, but wrong for a test that
    /// needs two genuinely distinct object sets (and thus distinct pack
    /// hashes) to tell "referenced" apart from "coincidentally identical".
    fn tiny_history_distinct(tag: &str, content: &[u8]) -> (ObjectId, Vec<(ObjectId, Vec<u8>)>) {
        let root = std::env::temp_dir().join(format!("scl-bt-hist-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let repo = crate::repo::Repo::init(&root).unwrap();
        std::fs::write(root.join("f.txt"), content).unwrap();
        let tip = repo.commit("t", "c1").unwrap();
        let store_arc = repo.vfs().store();
        let mut store = store_arc.lock().unwrap();
        let ids = crate::reachable::reachable_objects(&mut *store, &[tip]).unwrap();
        let objects = ids
            .iter()
            .map(|id| (*id, store.get(id).unwrap().encode()))
            .collect();
        drop(store);
        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
        assert!(!root.exists());
        (tip, objects)
    }

    #[test]
    fn reads_refs_objects_and_packs_from_a_hand_built_wal() {
        let broot = std::env::temp_dir().join(format!("scl-bt-read-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&broot);
        let bucket = DirBucket::open(&broot).unwrap();

        let (tip, objects) = tiny_history("read");
        let (hash, pack, idx) = pack_of(&objects);
        assert!(bucket.put_new(&pack_key(&hash), &pack).unwrap());
        assert!(bucket.put_new(&idx_key(&hash), &idx).unwrap());
        let entry = LogEntry {
            seq: 1,
            parent_seq: 0,
            packs: vec![hash.clone()],
            updates: vec![RefUpdate {
                branch: "main".into(),
                old: None,
                new: tip,
            }],
        };
        assert!(bucket.put_new(&log_key(1), &entry.encode()).unwrap());
        let m = Manifest {
            attestation: None,
            head_seq: 1,
            checkpoint_seq: 0,
            head_branch: "main".into(),
        };
        bucket
            .put_if_tag("manifest", &m.encode(), None)
            .unwrap()
            .unwrap();

        let t = BucketTransport::from_bucket(Box::new(DirBucket::open(&broot).unwrap())).unwrap();
        assert_eq!(t.list_refs().unwrap(), vec![("main".to_string(), tip)]);
        assert_eq!(t.head_branch().unwrap(), "main");
        assert!(t.has_object(&tip).unwrap());
        let bytes = t.get_object(&tip).unwrap();
        assert_eq!(ObjectId::of(&bytes), tip);
        // get_pack: full closure with no haves reproduces every object
        let mut out = Vec::new();
        t.get_pack(&[tip], &[], None, &mut out).unwrap();
        let got = scl_core::pack::parse_pack(&out).unwrap();
        assert_eq!(got.len(), objects.len());
        // filter is refused loudly, not ignored
        let filt = vec!["src/".to_string()];
        assert!(t
            .get_pack(
                &[tip],
                &[],
                crate::promisor::PackFilter::new(&filt, None).as_ref(),
                &mut Vec::new()
            )
            .is_err());
        // ... and so is a size-only filter (ADR-0055): "filter active" is
        // `prefixes || blob_limit`, not "prefixes non-empty".
        assert!(t
            .get_pack(
                &[tip],
                &[],
                crate::promisor::PackFilter::new(&[], Some(1024)).as_ref(),
                &mut Vec::new()
            )
            .is_err());
        drop(t);
        std::fs::remove_dir_all(&broot).unwrap();
        assert!(!broot.exists());
    }

    #[test]
    fn empty_bucket_lists_no_refs_and_head_branch_errors() {
        let broot = std::env::temp_dir().join(format!("scl-bt-empty-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&broot);
        let t = BucketTransport::from_bucket(Box::new(DirBucket::open(&broot).unwrap())).unwrap();
        assert_eq!(t.list_refs().unwrap(), Vec::<(String, ObjectId)>::new());
        assert!(t.head_branch().is_err());
        drop(t);
        std::fs::remove_dir_all(&broot).unwrap();
        assert!(!broot.exists());
    }

    #[test]
    fn off_chain_log_entries_are_ignored() {
        // manifest head=1; a stray log/2 (orphan from a crashed/losing pusher)
        // must not affect refs.
        let broot = std::env::temp_dir().join(format!("scl-bt-orphan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&broot);
        let bucket = DirBucket::open(&broot).unwrap();
        let (tip, objects) = tiny_history("orphan");
        let (hash, pack, idx) = pack_of(&objects);
        bucket.put_new(&pack_key(&hash), &pack).unwrap();
        bucket.put_new(&idx_key(&hash), &idx).unwrap();
        let e1 = LogEntry {
            seq: 1,
            parent_seq: 0,
            packs: vec![hash],
            updates: vec![RefUpdate {
                branch: "main".into(),
                old: None,
                new: tip,
            }],
        };
        bucket.put_new(&log_key(1), &e1.encode()).unwrap();
        let orphan = LogEntry {
            seq: 2,
            parent_seq: 1,
            packs: vec![],
            updates: vec![RefUpdate {
                branch: "evil".into(),
                old: None,
                new: tip,
            }],
        };
        bucket.put_new(&log_key(2), &orphan.encode()).unwrap();
        let m = Manifest {
            attestation: None,
            head_seq: 1,
            checkpoint_seq: 0,
            head_branch: "main".into(),
        };
        bucket
            .put_if_tag("manifest", &m.encode(), None)
            .unwrap()
            .unwrap();

        let t = BucketTransport::from_bucket(Box::new(DirBucket::open(&broot).unwrap())).unwrap();
        assert_eq!(t.list_refs().unwrap(), vec![("main".to_string(), tip)]);
        drop(t);
        std::fs::remove_dir_all(&broot).unwrap();
        assert!(!broot.exists());
    }

    #[test]
    fn push_via_trait_round_trips_into_a_fresh_bucket() {
        let broot = std::env::temp_dir().join(format!("scl-bt-write-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&broot);
        let t = BucketTransport::from_bucket(Box::new(DirBucket::open(&broot).unwrap())).unwrap();

        let (tip, objects) = tiny_history("write");
        // exactly what sync::push does: pack, then CAS'd ref update
        let (pack, _idx) = scl_core::pack::build_pack(&objects).unwrap();
        let ids = t.put_pack(&mut std::io::Cursor::new(pack)).unwrap();
        assert_eq!(ids.len(), objects.len());
        t.update_ref("main", &tip, None).unwrap();

        // a second transport sees it
        let t2 = BucketTransport::from_bucket(Box::new(DirBucket::open(&broot).unwrap())).unwrap();
        assert_eq!(t2.list_refs().unwrap(), vec![("main".to_string(), tip)]);
        assert_eq!(t2.head_branch().unwrap(), "main");
        assert!(t2.has_object(&tip).unwrap());
        drop((t, t2));
        std::fs::remove_dir_all(&broot).unwrap();
        assert!(!broot.exists());
    }

    #[test]
    fn update_ref_honors_expected_old_semantics() {
        let broot = std::env::temp_dir().join(format!("scl-bt-cas-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&broot);
        let t = BucketTransport::from_bucket(Box::new(DirBucket::open(&broot).unwrap())).unwrap();
        let (tip, objects) = tiny_history("cas");
        let (pack, _) = scl_core::pack::build_pack(&objects).unwrap();
        t.put_pack(&mut std::io::Cursor::new(pack)).unwrap();
        t.update_ref("main", &tip, None).unwrap();
        // stale expected_old (None while the branch exists) => NonFastForward
        let other = ObjectId::of(b"not the tip");
        assert!(matches!(
            t.update_ref("main", &other, None),
            Err(Error::NonFastForward)
        ));
        // setting to the value it already has succeeds regardless of expected_old (trait doc)
        t.update_ref("main", &tip, None).unwrap();
        t.update_ref("main", &tip, Some(&other)).unwrap();
        drop(t);
        std::fs::remove_dir_all(&broot).unwrap();
        assert!(!broot.exists());
    }

    /// `sc serve --store` and direct bucket writers get the same server-side
    /// ref rules as `LocalTransport` (`ref_guard`), including over objects that
    /// are only in a pending pack.
    #[test]
    fn update_ref_enforces_the_ref_rules() {
        let broot = std::env::temp_dir().join(format!("scl-bt-ff-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&broot);
        let t = BucketTransport::from_bucket(Box::new(DirBucket::open(&broot).unwrap())).unwrap();
        crate::test_support::ref_rules_hold(&t);
        drop(t);
        std::fs::remove_dir_all(&broot).unwrap();
    }

    /// A pack record that decodes but is not in canonical encoding would be
    /// re-encoded by the upload and stored under an id it does not hash to, so
    /// later reads fail verification. The whole pack is refused instead.
    #[test]
    fn put_pack_refuses_a_non_canonical_record() {
        let broot = std::env::temp_dir().join(format!("scl-bt-noncanon-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&broot);
        let t = BucketTransport::from_bucket(Box::new(DirBucket::open(&broot).unwrap())).unwrap();
        // A snapshot whose secrets registry is written out of order: it decodes
        // into a sorted map, so re-encoding gives different bytes.
        let (id_a, id_b) = (ObjectId::of(b"a"), ObjectId::of(b"b"));
        let mut snap = scl_core::Snapshot {
            root: ObjectId::of(b"root"),
            parents: vec![],
            author: "t".into(),
            timestamp: 0,
            message: "m".into(),
            secrets: Default::default(),
            protection: Default::default(),
        };
        snap.secrets.insert("a".into(), id_a);
        snap.secrets.insert("b".into(), id_b);
        let canonical = Object::Snapshot(snap).encode();
        let entry = |name: &[u8], id: &ObjectId| {
            let mut e = (name.len() as u32).to_be_bytes().to_vec();
            e.extend_from_slice(name);
            e.extend_from_slice(id.as_bytes());
            e
        };
        let (ea, eb) = (entry(b"a", &id_a), entry(b"b", &id_b));
        let pos = canonical
            .windows(ea.len() + eb.len())
            .position(|w| w[..ea.len()] == ea[..] && w[ea.len()..] == eb[..])
            .expect("secrets section in the encoding");
        let mut raw = canonical.clone();
        raw[pos..pos + ea.len()].copy_from_slice(&eb);
        raw[pos + ea.len()..pos + ea.len() + eb.len()].copy_from_slice(&ea);
        assert_ne!(raw, canonical);
        let decoded = Object::decode(&raw).expect("non-canonical bytes still decode");
        assert_eq!(decoded.encode(), canonical, "setup: decoding normalizes");

        let (pack, _) = scl_core::pack::build_pack(&[(ObjectId::of(&raw), raw)]).unwrap();
        let err = t.put_pack(&mut std::io::Cursor::new(pack)).unwrap_err();
        assert!(err.to_string().contains("canonical"), "{err}");
        // Nothing was uploaded for it.
        assert!(t.pending_packs.borrow().is_empty());
        drop(t);
        std::fs::remove_dir_all(&broot).unwrap();
    }

    #[test]
    fn put_object_stages_and_update_ref_commits_them() {
        let broot = std::env::temp_dir().join(format!("scl-bt-stage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&broot);
        let t = BucketTransport::from_bucket(Box::new(DirBucket::open(&broot).unwrap())).unwrap();
        let (tip, objects) = tiny_history("stage");
        for (id, bytes) in &objects {
            t.put_object(id, bytes).unwrap();
        }
        // corrupt bytes are rejected at staging time
        assert!(t.put_object(&tip, b"garbage").is_err());
        t.update_ref("main", &tip, None).unwrap();
        let t2 = BucketTransport::from_bucket(Box::new(DirBucket::open(&broot).unwrap())).unwrap();
        assert!(t2.has_object(&tip).unwrap());
        drop((t, t2));
        std::fs::remove_dir_all(&broot).unwrap();
        assert!(!broot.exists());
    }

    #[test]
    fn abandoned_pending_packs_do_not_leak_into_a_later_unrelated_update_ref() {
        // Regression for a review finding: `pending_packs` must not survive
        // a failed `update_ref` call into a later, unrelated `update_ref` on
        // the same (long-lived, e.g. `wire::serve`-hosted) transport
        // instance — the WAL's per-entry invariant is that a log entry's
        // `packs` list is exactly the packs its own ref updates need.
        let broot = std::env::temp_dir().join(format!("scl-bt-noleak-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&broot);
        let t = BucketTransport::from_bucket(Box::new(DirBucket::open(&broot).unwrap())).unwrap();

        // Land "main" -> tip1 normally, so a later push to "main" can fail
        // fast-forward.
        let (tip1, objects1) = tiny_history_distinct("noleak-main", b"main content");
        let (pack1, _) = scl_core::pack::build_pack(&objects1).unwrap();
        t.put_pack(&mut std::io::Cursor::new(pack1)).unwrap();
        t.update_ref("main", &tip1, None).unwrap();

        // Stage a second, unrelated pack, then attempt an update to "main"
        // that must fail NonFastForward *with pending packs non-empty* — the
        // exact condition the existing tests never exercised (they only hit
        // NonFastForward with nothing pending).
        let (_tip2, objects2) = tiny_history_distinct("noleak-abandoned", b"abandoned content");
        let (pack2, _) = scl_core::pack::build_pack(&objects2).unwrap();
        let abandoned_hash = hex::encode(blake3::hash(&pack2).as_bytes());
        t.put_pack(&mut std::io::Cursor::new(pack2)).unwrap();
        let bogus = ObjectId::of(b"not the real tip");
        assert!(matches!(
            t.update_ref("main", &bogus, None),
            Err(Error::NonFastForward)
        ));

        // A different, unrelated branch, on the SAME instance, with its own
        // freshly-staged pack — this call must succeed and must commit only
        // its own pack, never the one abandoned by the failed call above.
        let (tip3, objects3) = tiny_history_distinct("noleak-other", b"other content");
        let (pack3, _) = scl_core::pack::build_pack(&objects3).unwrap();
        let other_hash = hex::encode(blake3::hash(&pack3).as_bytes());
        t.put_pack(&mut std::io::Cursor::new(pack3)).unwrap();
        t.update_ref("other", &tip3, None).unwrap();

        // Decode the committed head log entry straight from the bucket and
        // check its `packs` list directly, independent of the transport's
        // own (already-passing) read half.
        let inspect = DirBucket::open(&broot).unwrap();
        let Fetched::New { bytes, .. } = inspect.get("manifest", None).unwrap() else {
            panic!("manifest must exist after two successful update_ref calls")
        };
        let manifest = Manifest::decode(&bytes).unwrap();
        let Fetched::New { bytes, .. } = inspect.get(&log_key(manifest.head_seq), None).unwrap()
        else {
            panic!("head log entry must exist")
        };
        let head_entry = LogEntry::decode(&bytes).unwrap();
        assert!(
            !head_entry.packs.contains(&abandoned_hash),
            "committed entry must not reference the pack abandoned by the failed call"
        );
        assert_eq!(
            head_entry.packs,
            vec![other_hash],
            "committed entry must reference exactly this call's own pack"
        );

        drop(t);
        std::fs::remove_dir_all(&broot).unwrap();
        assert!(!broot.exists());
    }

    #[test]
    fn clone_push_fetch_round_trip_over_sc_wal_url() {
        let pid = std::process::id();
        let broot = std::env::temp_dir().join(format!("scl-bt-e2e-bucket-{pid}"));
        let a_root = std::env::temp_dir().join(format!("scl-bt-e2e-a-{pid}"));
        let b_root = std::env::temp_dir().join(format!("scl-bt-e2e-b-{pid}"));
        for d in [&broot, &a_root, &b_root] {
            let _ = std::fs::remove_dir_all(d);
        }
        std::fs::create_dir_all(&a_root).unwrap();
        let url = format!("sc+wal://{}", broot.display());

        // A: init, commit, add bucket remote, push (creates the bucket repo)
        let a = crate::repo::Repo::init(&a_root).unwrap();
        std::fs::write(a_root.join("f.txt"), b"one").unwrap();
        let tip1 = a.commit("t", "c1").unwrap();
        a.remote_add("origin", &url).unwrap();
        assert_eq!(a.push("origin").unwrap(), tip1);

        // B: clone from the bucket
        let b = crate::repo::Repo::clone_url(&url, &b_root).unwrap();
        assert_eq!(b.head_tip().unwrap(), Some(tip1));
        assert_eq!(std::fs::read(b_root.join("f.txt")).unwrap(), b"one");

        // B commits and pushes; A fetches and sees it
        std::fs::write(b_root.join("g.txt"), b"two").unwrap();
        let tip2 = b.commit("t", "c2").unwrap();
        b.push("origin").unwrap();
        drop(b);
        let fetched = a.fetch("origin").unwrap();
        assert!(fetched.iter().any(|(br, id)| br == "main" && *id == tip2));

        // stale push from A (still at tip1 + its own commit) => NonFastForward
        std::fs::write(a_root.join("h.txt"), b"three").unwrap();
        a.commit("t", "c3").unwrap();
        assert!(matches!(a.push("origin"), Err(Error::NonFastForward)));
        drop(a);
        for d in [&broot, &a_root, &b_root] {
            std::fs::remove_dir_all(d).unwrap();
        }
    }

    #[test]
    fn bucket_url_parses_and_rejects() {
        let u = BucketUrl::parse("sc+s3://mybucket/team/repo").unwrap();
        assert!(matches!(u.scheme, BucketScheme::S3));
        assert_eq!(u.bucket, "mybucket");
        assert_eq!(u.prefix, "team/repo");
        let u = BucketUrl::parse("sc+s3://mybucket").unwrap();
        assert_eq!(u.prefix, "");
        let u = BucketUrl::parse("sc+wal:///tmp/x").unwrap();
        assert!(matches!(u.scheme, BucketScheme::Wal));
        assert!(BucketUrl::parse("sc+s3://").is_err());
        assert!(BucketUrl::parse("sc+s3://b\nad/x").is_err());
        assert!(BucketUrl::parse("http://nope").is_err());
    }

    /// P36a acceptance proof #1: two threads race `update_ref("main", ..)`
    /// from the same `expected_old`, targeting different (fake) tips. The
    /// bucket's `put_if_tag` CAS is the only serialization point — exactly
    /// one racer must win and the other must see a clean `NonFastForward`,
    /// never a deadlock, a double-commit, or a corrupt manifest.
    #[test]
    fn racing_pushes_same_branch_one_wins_one_gets_non_fast_forward() {
        let pid = std::process::id();
        let broot = std::env::temp_dir().join(format!("scl-bt-race-{pid}"));
        let _ = std::fs::remove_dir_all(&broot);
        // seed: one commit on main
        let t0 = BucketTransport::from_bucket(Box::new(DirBucket::open(&broot).unwrap())).unwrap();
        let (base, objects) = tiny_history("race-seed");
        let (pack, _) = scl_core::pack::build_pack(&objects).unwrap();
        t0.put_pack(&mut std::io::Cursor::new(pack)).unwrap();
        t0.update_ref("main", &base, None).unwrap();
        drop(t0);

        // two threads race an update from the same expected_old to different tips.
        // A barrier forces both threads into `update_ref` at the same instant —
        // without it, the OS could simply run racer-a to completion before
        // racer-b's thread is even scheduled, and the (1, 1) result below
        // would hold trivially with the manifest CAS never actually contended.
        let mk_tip = |tag: &[u8]| fake_commit(std::str::from_utf8(tag).unwrap(), Some(base));
        let gate = std::sync::Barrier::new(2);
        let finished = std::sync::atomic::AtomicBool::new(false);
        let status = crate::test_support::Status::default();
        let results: Vec<Result<()>> = std::thread::scope(|s| {
            // A racer that panics before the gate would leave its peer waiting.
            let _finish = crate::test_support::Stop(&finished, true);
            crate::test_support::watchdog(
                s,
                &finished,
                &status,
                std::time::Duration::from_secs(120),
            );
            let handles: Vec<_> = [b"racer-a".as_slice(), b"racer-b".as_slice()]
                .into_iter()
                .map(|tag| {
                    let broot = broot.clone();
                    let gate = &gate;
                    s.spawn(move || {
                        let t = BucketTransport::from_bucket(Box::new(
                            DirBucket::open(&broot).unwrap(),
                        ))
                        .unwrap();
                        let obj = mk_tip(tag);
                        let tip = obj.id();
                        put_fake(&t, &obj);
                        gate.wait();
                        t.update_ref("main", &tip, Some(&base))
                    })
                })
                .collect();
            let joined: Vec<_> = handles.into_iter().map(|h| h.join()).collect();
            joined.into_iter().map(|r| r.unwrap()).collect()
        });
        let wins = results.iter().filter(|r| r.is_ok()).count();
        let nffs = results
            .iter()
            .filter(|r| matches!(r, Err(Error::NonFastForward)))
            .count();
        assert_eq!(
            (wins, nffs),
            (1, 1),
            "exactly one winner and one clean refusal: {results:?}"
        );
        std::fs::remove_dir_all(&broot).unwrap();
        assert!(!broot.exists());
    }

    /// `n` threads push to `n` distinct branches at the same instant with no
    /// external coordinator. Contention is at the manifest-CAS level only
    /// (every push races the same `manifest` key even though the branches
    /// don't conflict), so every push must land via the retry loop. A
    /// watchdog turns a worker stuck at the gate (a peer panicked before it)
    /// into a diagnosed abort.
    fn fleet_lands(tag: &str, n: usize) {
        use crate::test_support::{note, watchdog, Status, Stop};
        use std::sync::atomic::AtomicBool;
        let broot = std::env::temp_dir().join(format!("scl-bt-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&broot);
        // A barrier forces all threads to call `update_ref` at essentially
        // the same instant — without it, short-lived threads could finish
        // one at a time with the OS never actually overlapping them, and
        // "all land" would hold even against a broken retry loop that was
        // never exercised under real contention.
        let gate = std::sync::Barrier::new(n);
        let finished = AtomicBool::new(false);
        let status = Status::default();
        std::thread::scope(|s| {
            let _finish = Stop(&finished, true);
            watchdog(s, &finished, &status, std::time::Duration::from_secs(120));
            let workers: Vec<_> = (0..n)
                .map(|i| {
                    let (broot, gate, status) = (broot.clone(), &gate, &status);
                    s.spawn(move || {
                        note(status, format!("writer-{i:03}"), "setup".into());
                        let t = BucketTransport::from_bucket(Box::new(
                            DirBucket::open(&broot).unwrap(),
                        ))
                        .unwrap();
                        let obj = fake_commit(&format!("agent-{i}"), None);
                        put_fake(&t, &obj);
                        note(status, format!("writer-{i:03}"), "at the gate".into());
                        gate.wait();
                        note(status, format!("writer-{i:03}"), "update_ref".into());
                        t.update_ref(&format!("work-{i}"), &obj.id(), None)
                            .unwrap_or_else(|e| panic!("writer {i} of {n}: {e}"));
                        note(status, format!("writer-{i:03}"), "landed".into());
                    })
                })
                .collect();
            // Join every worker before `_finish` drops: the watchdog must keep
            // running until the last one is done, or a worker stuck at the gate
            // (its peer panicked) hangs the scope with no diagnostic.
            let results: Vec<_> = workers.into_iter().map(|h| h.join()).collect();
            for r in results {
                r.unwrap();
            }
        });
        let t = BucketTransport::from_bucket(Box::new(DirBucket::open(&broot).unwrap())).unwrap();
        let refs = t.list_refs().unwrap();
        assert_eq!(refs.len(), n, "all {n} agent branches present: {refs:?}");
        drop(t);
        std::fs::remove_dir_all(&broot).unwrap();
        assert!(!broot.exists());
    }

    /// P36a acceptance proof #2: 8 threads, 8 distinct branches.
    #[test]
    fn fleet_hammer_distinct_branches_all_land_without_coordinator() {
        fleet_lands("fleet", 8);
    }

    /// The #271 measurement: 48 simultaneous pushers, more than the 16-attempt
    /// budget. Passes on an idle machine; heavy load can still exhaust the
    /// budget (documented in ADR-0046), so it is not part of the default run.
    /// `cargo test -p scl-repo wide_fleet -- --ignored`
    #[test]
    #[ignore = "stress: load-dependent by design"]
    fn wide_fleet_of_48_pushers_lands_on_an_idle_machine() {
        fleet_lands("fleet-wide", 48);
    }

    #[test]
    fn reviewed_write_refuses_intervening_source_push() {
        let root = std::env::temp_dir().join(format!("scl-review-{}", scl_crypto::random_hex(12)));
        let client =
            || BucketTransport::from_bucket(Box::new(DirBucket::open(&root).unwrap())).unwrap();
        let t = client();
        let base = fake_commit("base", None);
        put_fake(&t, &base);
        t.update_ref("target", &base.id(), None).unwrap();
        t.update_ref("source", &base.id(), None).unwrap();
        let seen = t.view.borrow().as_ref().unwrap().tag.clone();
        let peer = client();
        let moved = fake_commit("moved", Some(base.id()));
        put_fake(&peer, &moved);
        peer.update_ref("source", &moved.id(), Some(&base.id()))
            .unwrap();
        let squash = fake_commit("merge", Some(base.id()));
        put_fake(&t, &squash);
        let update = RefUpdate {
            branch: "target".into(),
            old: Some(base.id()),
            new: squash.id(),
        };
        let err = t
            .commit_refs("journal", &squash.id(), None, Some(&seen), Some(update))
            .unwrap_err();
        assert!(err.to_string().contains("forge changed"));
        let refs: BTreeMap<_, _> = peer.list_refs().unwrap().into_iter().collect();
        assert_eq!(refs["target"], base.id());
        assert!(!refs.contains_key("journal"));
        std::fs::remove_dir_all(root).unwrap();
    }

    /// A bucket whose manifest CAS loses the first `lose` attempts (as if a
    /// rival landed each time) and then behaves like the real thing.
    struct LoseCas {
        inner: DirBucket,
        lose: std::sync::atomic::AtomicU32,
        lost: std::sync::atomic::AtomicU32,
    }
    impl Bucket for LoseCas {
        fn get(&self, key: &str, cached: Option<&str>) -> scl_objio::Result<scl_objio::Fetched> {
            self.inner.get(key, cached)
        }
        fn put_new(&self, key: &str, bytes: &[u8]) -> scl_objio::Result<bool> {
            self.inner.put_new(key, bytes)
        }
        fn put_if_tag(
            &self,
            key: &str,
            bytes: &[u8],
            expected: Option<&str>,
        ) -> scl_objio::Result<Option<String>> {
            use std::sync::atomic::Ordering::SeqCst;
            if key == "manifest" && self.lost.load(SeqCst) < self.lose.load(SeqCst) {
                self.lost.fetch_add(1, SeqCst);
                return Ok(None);
            }
            self.inner.put_if_tag(key, bytes, expected)
        }
        fn list(&self, prefix: &str) -> scl_objio::Result<Vec<String>> {
            self.inner.list(prefix)
        }
        fn list_meta(&self, prefix: &str) -> scl_objio::Result<Vec<scl_objio::ObjectMeta>> {
            self.inner.list_meta(prefix)
        }
        fn exists(&self, key: &str) -> scl_objio::Result<bool> {
            self.inner.exists(key)
        }
        fn delete(&self, key: &str) -> scl_objio::Result<()> {
            self.inner.delete(key)
        }
    }

    /// The CAS retry budget is exact and bounded (#271): losing 15 manifest
    /// CASes in a row still lands on the 16th attempt, and losing all 16
    /// gives the documented "rerun the push" error, never a further try.
    /// Deterministic: the losses are injected, so machine load cannot move
    /// the outcome (a real fleet's losses depend on scheduling).
    #[test]
    fn the_cas_retry_budget_is_exactly_sixteen_attempts() {
        use std::sync::atomic::AtomicU32;
        for (lose, lands) in [(15u32, true), (16, false)] {
            let broot =
                std::env::temp_dir().join(format!("scl-bt-budget-{lose}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&broot);
            let t = BucketTransport::from_bucket(Box::new(LoseCas {
                inner: DirBucket::open(&broot).unwrap(),
                lose: AtomicU32::new(lose),
                lost: AtomicU32::new(0),
            }))
            .unwrap();
            let obj = fake_commit("budget", None);
            put_fake(&t, &obj);
            let res = t.update_ref("main", &obj.id(), None);
            if lands {
                res.unwrap();
                assert_eq!(t.list_refs().unwrap().len(), 1, "lose {lose}");
            } else {
                let e = res.unwrap_err().to_string();
                assert!(e.contains("gave up after 16 attempts"), "lose {lose}: {e}");
            }
            drop(t);
            std::fs::remove_dir_all(&broot).unwrap();
        }
    }

    /// The pause between CAS attempts is jittered, grows with the attempt, and
    /// stays under its cap, so total backoff for one push is bounded.
    #[test]
    fn cas_backoff_is_bounded_and_grows_to_its_cap() {
        let max_us = |attempt| {
            (0..200)
                .map(|_| cas_backoff(attempt).as_micros())
                .max()
                .unwrap()
        };
        assert!(max_us(1) < 4_000);
        assert!(max_us(8) > 4_000, "the ceiling must grow with the attempt");
        assert!(max_us(3) < 16_000);
        assert!(max_us(15) < 250_000);
        let total: std::time::Duration = (1..MAX_CAS_RETRIES).map(|_| cas_backoff(15)).sum();
        assert!(total < std::time::Duration::from_secs(4), "{total:?}");
        let draws: std::collections::HashSet<_> = (0..50).map(|_| cas_backoff(8)).collect();
        assert!(draws.len() > 1, "backoff must be jittered");
    }

    /// P36a acceptance proof #3: a pusher that died after writing its pack +
    /// log entry, but before the manifest CAS, leaves debris that must be
    /// invisible to every reader (the manifest never points at it) — and a
    /// later, live push must step over the claimed seq rather than colliding
    /// with it.
    #[test]
    fn crash_debris_before_the_cas_is_invisible_and_later_pushes_step_over_it() {
        let pid = std::process::id();
        let broot = std::env::temp_dir().join(format!("scl-bt-crash-{pid}"));
        let _ = std::fs::remove_dir_all(&broot);
        let bucket = DirBucket::open(&broot).unwrap();
        let t = BucketTransport::from_bucket(Box::new(DirBucket::open(&broot).unwrap())).unwrap();
        let (tip, objects) = tiny_history("crash-seed");
        let (pack, _) = scl_core::pack::build_pack(&objects).unwrap();
        t.put_pack(&mut std::io::Cursor::new(pack)).unwrap();
        t.update_ref("main", &tip, None).unwrap();

        // simulate a pusher that died after pack + log entry, before the CAS:
        let orphan_obj = Object::blob(b"never committed".to_vec());
        let (opack, oidx) =
            scl_core::pack::build_pack(&[(orphan_obj.id(), orphan_obj.encode())]).unwrap();
        let ohash = hex::encode(blake3::hash(&opack).as_bytes());
        bucket.put_new(&pack_key(&ohash), &opack).unwrap();
        bucket.put_new(&idx_key(&ohash), &oidx).unwrap();
        bucket
            .put_new(
                &log_key(2),
                &LogEntry {
                    seq: 2,
                    parent_seq: 1,
                    packs: vec![ohash],
                    updates: vec![RefUpdate {
                        branch: "doomed".into(),
                        old: None,
                        new: orphan_obj.id(),
                    }],
                }
                .encode(),
            )
            .unwrap();

        // invisible to readers…
        let t2 = BucketTransport::from_bucket(Box::new(DirBucket::open(&broot).unwrap())).unwrap();
        assert_eq!(t2.list_refs().unwrap(), vec![("main".to_string(), tip)]);
        assert!(!t2.has_object(&orphan_obj.id()).unwrap());
        // …and a live push steps over the claimed seq 2 (lands at 3+) and works.
        let next = fake_commit("after crash", None);
        put_fake(&t2, &next);
        t2.update_ref("recovered", &next.id(), None).unwrap();
        let t3 = BucketTransport::from_bucket(Box::new(DirBucket::open(&broot).unwrap())).unwrap();
        let refs = t3.list_refs().unwrap();
        assert!(refs.contains(&("recovered".to_string(), next.id())));
        assert!(!refs.iter().any(|(b, _)| b == "doomed"));

        // Prove the "steps over" part directly, not just its visible effect:
        // the live push's claim loop must have found `log/2` already taken
        // by the orphan (a real collision) and landed at seq 3+ instead of
        // silently overwriting it — inspect the bucket straight, independent
        // of the transport's own (already-passing) read half.
        let inspect = DirBucket::open(&broot).unwrap();
        let Fetched::New { bytes, .. } = inspect.get("manifest", None).unwrap() else {
            panic!("manifest must exist after the live push")
        };
        let manifest = Manifest::decode(&bytes).unwrap();
        assert!(
            manifest.head_seq >= 3,
            "live push must claim a seq past the crashed pusher's seq 2, got {}",
            manifest.head_seq
        );
        let Fetched::New { bytes, .. } = inspect.get(&log_key(2), None).unwrap() else {
            panic!(
                "the orphan's log/2 entry must still be present, untouched, as off-chain garbage"
            )
        };
        let untouched = LogEntry::decode(&bytes).unwrap();
        assert_eq!(
            untouched.updates,
            vec![RefUpdate {
                branch: "doomed".into(),
                old: None,
                new: orphan_obj.id(),
            }],
            "the live push must never overwrite the claimed-but-uncommitted log/2 slot"
        );

        drop((t, t2, t3));
        std::fs::remove_dir_all(&broot).unwrap();
        assert!(!broot.exists());
    }

    fn walkdir_files(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
        let mut out = Vec::new();
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    out.extend(walkdir_files(&path));
                } else {
                    out.push(path);
                }
            }
        }
        out
    }

    /// True if `marker` appears as a contiguous byte run anywhere under `dir`.
    fn any_bucket_file_contains(dir: &std::path::Path, marker: &[u8]) -> bool {
        walkdir_files(dir).into_iter().any(|p| {
            std::fs::read(&p)
                .map(|bytes| bytes.windows(marker.len()).any(|w| w == marker))
                .unwrap_or(false)
        })
    }

    /// Pins the headline security claim bucket-specifically: sealed content
    /// pushed to a `sc+wal://` bucket remote must never appear in plaintext
    /// among the raw files the bucket backend writes to disk. `protect`
    /// convergently encrypts matching working-tree files before `commit`
    /// snapshots them, so the pushed pack/log/manifest bytes should carry
    /// only ciphertext for `secret/a.txt` — walk every file the DirBucket
    /// wrote and assert the plaintext marker appears nowhere.
    ///
    /// Alongside the protected file, an unprotected `public.txt` carrying a
    /// second, distinct marker is committed and pushed too. That marker
    /// MUST be found by the exact same walk-and-search: without that
    /// positive control, a negative result on the secret marker would be
    /// equally consistent with "sealing worked" and with "the search can't
    /// see plaintext in bucket files at all" (e.g. because pack bodies are
    /// compressed, or the walk misses the relevant files) — either of which
    /// would make the assertion vacuous.
    #[test]
    fn protected_content_ciphertext_never_appears_in_bucket_files() {
        let pid = std::process::id();
        let broot = std::env::temp_dir().join(format!("scl-bt-protect-bucket-{pid}"));
        let a_root = std::env::temp_dir().join(format!("scl-bt-protect-a-{pid}"));
        for d in [&broot, &a_root] {
            let _ = std::fs::remove_dir_all(d);
        }
        std::fs::create_dir_all(&a_root).unwrap();
        let url = format!("sc+wal://{}", broot.display());

        let a = crate::repo::Repo::init(&a_root).unwrap();
        let (_alice_sk, alice_pk) = scl_crypto::generate_keypair();
        a.protect("secret/", &[alice_pk], None).unwrap();
        std::fs::create_dir_all(a_root.join("secret")).unwrap();
        let secret_marker = b"SC-PLAINTEXT-MARKER-3b8f1c2a9d47";
        let public_marker = b"SC-PUBLIC-CONTROL-MARKER-7e91a0c5";
        std::fs::write(a_root.join("secret/a.txt"), secret_marker).unwrap();
        std::fs::write(a_root.join("public.txt"), public_marker).unwrap();
        a.commit("me", "protect secret/a.txt, add public.txt")
            .unwrap();
        a.remote_add("origin", &url).unwrap();
        a.push("origin").unwrap();
        drop(a);

        // Positive control first: if this fails, the walk-and-search can't
        // see plaintext in bucket files at all, and the negative assertion
        // below would be meaningless.
        assert!(
            any_bucket_file_contains(&broot, public_marker),
            "positive control failed: unprotected public.txt's marker was not \
             found anywhere under the bucket root, so this search method \
             cannot detect plaintext in bucket files — the negative assertion \
             below would be vacuous"
        );
        assert!(
            !any_bucket_file_contains(&broot, secret_marker),
            "plaintext marker for protected secret/a.txt leaked into a bucket file"
        );

        std::fs::remove_dir_all(&broot).unwrap();
        std::fs::remove_dir_all(&a_root).unwrap();
        assert!(!broot.exists() && !a_root.exists());
    }

    /// Hand-build a WAL with `n` single-branch pushes; returns (bucket root,
    /// final tip per branch map as Vec sorted, all pack hashes in order).
    /// Each push i creates branch "b-<i>" pointing at a distinct object.
    fn hand_built_wal(
        tag: &str,
        n: u64,
    ) -> (std::path::PathBuf, Vec<(String, ObjectId)>, Vec<String>) {
        let broot = std::env::temp_dir().join(format!("scl-bt-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&broot);
        let bucket = DirBucket::open(&broot).unwrap();
        let mut refs = Vec::new();
        let mut packs = Vec::new();
        for i in 1..=n {
            let obj = Object::blob(format!("wal-entry-{i}").into_bytes());
            let id = obj.id();
            let (hash, pack, idx) = pack_of(&[(id, obj.encode())]);
            bucket.put_new(&pack_key(&hash), &pack).unwrap();
            bucket.put_new(&idx_key(&hash), &idx).unwrap();
            let entry = LogEntry {
                seq: i,
                parent_seq: i - 1,
                packs: vec![hash.clone()],
                updates: vec![RefUpdate {
                    branch: format!("b-{i}"),
                    old: None,
                    new: id,
                }],
            };
            bucket.put_new(&log_key(i), &entry.encode()).unwrap();
            refs.push((format!("b-{i}"), id));
            packs.push(hash);
        }
        let m = Manifest {
            attestation: None,
            head_seq: n,
            checkpoint_seq: 0,
            head_branch: "b-1".into(),
        };
        bucket
            .put_if_tag("manifest", &m.encode(), None)
            .unwrap()
            .unwrap();
        refs.sort();
        (broot, refs, packs)
    }

    #[test]
    fn view_via_checkpoint_equals_full_replay_and_skips_folded_entries() {
        let (broot, expected_refs, packs) = hand_built_wal("ckpt-eq", 6);
        let bucket = DirBucket::open(&broot).unwrap();
        // fold through seq 4 by hand
        let full =
            BucketTransport::from_bucket(Box::new(DirBucket::open(&broot).unwrap())).unwrap();
        let full_refs = full.list_refs().unwrap();
        let ck = Checkpoint {
            seq: 4,
            refs: expected_refs
                .iter()
                .filter(|(b, _)| {
                    let i: u64 = b.strip_prefix("b-").unwrap().parse().unwrap();
                    i <= 4
                })
                .cloned()
                .collect(),
            packs: packs[..4].to_vec(),
        };
        bucket.put_new(&checkpoint_key(4), &ck.encode()).unwrap();
        let Fetched::New { bytes, tag } = bucket.get("manifest", None).unwrap() else {
            panic!()
        };
        let mut m = Manifest::decode(&bytes).unwrap();
        m.checkpoint_seq = 4;
        bucket
            .put_if_tag("manifest", &m.encode(), Some(&tag))
            .unwrap()
            .unwrap();

        // DELETE the folded log entries: a checkpoint-aware reader must not
        // need them. (Direct file removal = simulated compaction.)
        for seq in 1..=4u64 {
            std::fs::remove_file(broot.join(log_key(seq))).unwrap();
        }
        let t = BucketTransport::from_bucket(Box::new(DirBucket::open(&broot).unwrap())).unwrap();
        assert_eq!(t.list_refs().unwrap(), full_refs);
        // objects from folded packs still readable (index seeded from checkpoint.packs)
        let (b1, id1) = &expected_refs[0];
        assert!(b1.starts_with("b-"));
        assert!(t.has_object(id1).unwrap());
        drop((t, full));
        std::fs::remove_dir_all(&broot).unwrap();
        assert!(!broot.exists());
    }

    #[test]
    fn corrupt_or_bypassing_checkpoints_fail_closed() {
        let (broot, _refs, packs) = hand_built_wal("ckpt-bad", 3);
        let bucket = DirBucket::open(&broot).unwrap();
        // (a) manifest names a checkpoint that does not exist
        let Fetched::New { bytes, tag } = bucket.get("manifest", None).unwrap() else {
            panic!()
        };
        let mut m = Manifest::decode(&bytes).unwrap();
        m.checkpoint_seq = 2;
        let tag = bucket
            .put_if_tag("manifest", &m.encode(), Some(&tag))
            .unwrap()
            .unwrap();
        assert!(BucketTransport::from_bucket(Box::new(DirBucket::open(&broot).unwrap())).is_err());
        // (b) checkpoint exists but its seq field lies
        let ck = Checkpoint {
            seq: 1,
            refs: vec![],
            packs: packs[..2].to_vec(),
        };
        bucket.put_new(&checkpoint_key(2), &ck.encode()).unwrap();
        assert!(BucketTransport::from_bucket(Box::new(DirBucket::open(&broot).unwrap())).is_err());
        // (c) chain bypasses the checkpoint: entry at seq 3 has parent 1 (< 2)
        let obj_end = {
            // repair (b) first so the error is unambiguously the bypass
            std::fs::remove_file(broot.join(checkpoint_key(2))).unwrap();
            let good = Checkpoint {
                seq: 2,
                refs: vec![],
                packs: packs[..2].to_vec(),
            };
            bucket.put_new(&checkpoint_key(2), &good.encode()).unwrap();
            let bad_entry = LogEntry {
                seq: 3,
                parent_seq: 1,
                packs: vec![],
                updates: vec![],
            };
            std::fs::remove_file(broot.join(log_key(3))).unwrap();
            bucket.put_new(&log_key(3), &bad_entry.encode()).unwrap()
        };
        assert!(obj_end);
        assert!(BucketTransport::from_bucket(Box::new(DirBucket::open(&broot).unwrap())).is_err());
        let _ = tag;
        std::fs::remove_dir_all(&broot).unwrap();
        assert!(!broot.exists());

        // (d) checkpoint's refs carry a branch name the ref grammar rejects
        // ("a/b" is proven invalid by repo.rs's own switch()/validate tests).
        let (broot2, refs2, packs2) = hand_built_wal("ckpt-badname", 2);
        let bucket2 = DirBucket::open(&broot2).unwrap();
        let bad_id = refs2[0].1;
        let Fetched::New { bytes, tag } = bucket2.get("manifest", None).unwrap() else {
            panic!()
        };
        let mut m2 = Manifest::decode(&bytes).unwrap();
        m2.checkpoint_seq = 2;
        bucket2
            .put_if_tag("manifest", &m2.encode(), Some(&tag))
            .unwrap()
            .unwrap();
        let bad_ck = Checkpoint {
            seq: 2,
            refs: vec![("a/b".to_string(), bad_id)],
            packs: packs2,
        };
        bucket2
            .put_new(&checkpoint_key(2), &bad_ck.encode())
            .unwrap();
        assert!(BucketTransport::from_bucket(Box::new(DirBucket::open(&broot2).unwrap())).is_err());
        std::fs::remove_dir_all(&broot2).unwrap();
        assert!(!broot2.exists());
    }

    #[test]
    fn update_ref_preserves_checkpoint_seq_across_a_push() {
        // A push against a bucket that already has a checkpoint must not
        // reset `manifest.checkpoint_seq` back to 0 — that would strand the
        // checkpoint (its packs/refs still readable) while the very next
        // cold `refresh()` walked the *full* chain looking for now-compacted
        // log entries, reproducing the failure the equals test above guards.
        let (broot, _refs, packs) = hand_built_wal("ckpt-carry", 3);
        let bucket = DirBucket::open(&broot).unwrap();
        let ck = Checkpoint {
            seq: 3,
            refs: vec![],
            packs: packs.clone(),
        };
        bucket.put_new(&checkpoint_key(3), &ck.encode()).unwrap();
        let Fetched::New { bytes, tag } = bucket.get("manifest", None).unwrap() else {
            panic!()
        };
        let mut m = Manifest::decode(&bytes).unwrap();
        m.checkpoint_seq = 3;
        bucket
            .put_if_tag("manifest", &m.encode(), Some(&tag))
            .unwrap()
            .unwrap();

        let t = BucketTransport::from_bucket(Box::new(DirBucket::open(&broot).unwrap())).unwrap();
        let obj = fake_commit("carry-push", None);
        let tip = obj.id();
        put_fake(&t, &obj);
        t.update_ref("carried", &tip, None).unwrap();
        drop(t);

        let bucket2 = DirBucket::open(&broot).unwrap();
        let Fetched::New { bytes, .. } = bucket2.get("manifest", None).unwrap() else {
            panic!()
        };
        let after = Manifest::decode(&bytes).unwrap();
        assert_eq!(
            after.checkpoint_seq, 3,
            "checkpoint_seq must survive a push"
        );
        std::fs::remove_dir_all(&broot).unwrap();
        assert!(!broot.exists());
    }

    #[test]
    fn pushes_past_the_interval_fold_a_checkpoint_and_cold_start_uses_it() {
        let pid = std::process::id();
        let broot = std::env::temp_dir().join(format!("scl-bt-fold-{pid}"));
        let _ = std::fs::remove_dir_all(&broot);
        let t = BucketTransport::from_bucket(Box::new(DirBucket::open(&broot).unwrap())).unwrap();
        let n = CHECKPOINT_INTERVAL + 2;
        for i in 0..n {
            let obj = fake_commit(&format!("fold-{i}"), None);
            put_fake(&t, &obj);
            t.update_ref(&format!("w-{i}"), &obj.id(), None).unwrap();
        }
        // the bucket now carries a manifest whose checkpoint_seq > 0 and the
        // matching checkpoints/<seq> object
        let bucket = DirBucket::open(&broot).unwrap();
        let Fetched::New { bytes, .. } = bucket.get("manifest", None).unwrap() else {
            panic!()
        };
        let m = Manifest::decode(&bytes).unwrap();
        assert!(m.checkpoint_seq > 0, "no fold happened after {n} pushes");
        let Fetched::New { bytes, .. } =
            bucket.get(&checkpoint_key(m.checkpoint_seq), None).unwrap()
        else {
            panic!(
                "manifest names checkpoint {} but object absent",
                m.checkpoint_seq
            )
        };
        let ck = Checkpoint::decode(&bytes).unwrap();
        assert_eq!(ck.seq, m.checkpoint_seq);
        assert!(!ck.refs.is_empty() && !ck.packs.is_empty());
        // cold start through it sees all n branches
        let t2 = BucketTransport::from_bucket(Box::new(DirBucket::open(&broot).unwrap())).unwrap();
        assert_eq!(t2.list_refs().unwrap().len(), n as usize);
        drop((t, t2));
        std::fs::remove_dir_all(&broot).unwrap();
        assert!(!broot.exists());
    }

    /// A bucket whose checkpoint writes always fail must not fail pushes.
    struct FoldHostileBucket(DirBucket);
    impl Bucket for FoldHostileBucket {
        fn get(&self, key: &str, tag: Option<&str>) -> scl_objio::Result<Fetched> {
            self.0.get(key, tag)
        }
        fn put_new(&self, key: &str, bytes: &[u8]) -> scl_objio::Result<bool> {
            if key.starts_with("checkpoints/") {
                return Err(scl_objio::Error::Backend(
                    "injected checkpoint write failure".into(),
                ));
            }
            self.0.put_new(key, bytes)
        }
        fn put_if_tag(
            &self,
            key: &str,
            bytes: &[u8],
            tag: Option<&str>,
        ) -> scl_objio::Result<Option<String>> {
            self.0.put_if_tag(key, bytes, tag)
        }
        fn list(&self, prefix: &str) -> scl_objio::Result<Vec<String>> {
            self.0.list(prefix)
        }
        fn list_meta(&self, prefix: &str) -> scl_objio::Result<Vec<scl_objio::ObjectMeta>> {
            self.0.list_meta(prefix)
        }
        fn exists(&self, key: &str) -> scl_objio::Result<bool> {
            self.0.exists(key)
        }
        fn delete(&self, key: &str) -> scl_objio::Result<()> {
            self.0.delete(key)
        }
    }

    #[test]
    fn fold_failure_never_fails_the_push() {
        let pid = std::process::id();
        let broot = std::env::temp_dir().join(format!("scl-bt-foldfail-{pid}"));
        let _ = std::fs::remove_dir_all(&broot);
        let t = BucketTransport::from_bucket(Box::new(FoldHostileBucket(
            DirBucket::open(&broot).unwrap(),
        )))
        .unwrap();
        for i in 0..(CHECKPOINT_INTERVAL + 2) {
            let obj = fake_commit(&format!("foldfail-{i}"), None);
            put_fake(&t, &obj);
            t.update_ref(&format!("w-{i}"), &obj.id(), None).unwrap(); // must all be Ok
        }
        // no checkpoint could land; manifest still says 0 and reads still work
        let t2 = BucketTransport::from_bucket(Box::new(DirBucket::open(&broot).unwrap())).unwrap();
        assert_eq!(
            t2.list_refs().unwrap().len(),
            (CHECKPOINT_INTERVAL + 2) as usize
        );
        drop((t, t2));
        std::fs::remove_dir_all(&broot).unwrap();
        assert!(!broot.exists());
    }

    /// Boundary-exact unit test for the fold guard's pure predicate: it must
    /// agree exactly with `Checkpoint::decode`'s own cap (`nrefs`/`npacks`
    /// each allowed up to and including `MAX_LIST`, refused strictly above
    /// it) — a fold that passes this guard must always be decodable, and a
    /// fold that would overflow must always be caught before it ever reaches
    /// the bucket.
    #[test]
    fn fold_would_overflow_matches_checkpoint_decodes_cap_exactly() {
        assert!(!fold_would_overflow(0, 0));
        assert!(!fold_would_overflow(MAX_LIST, 0));
        assert!(!fold_would_overflow(0, MAX_LIST));
        assert!(!fold_would_overflow(MAX_LIST, MAX_LIST));
        assert!(fold_would_overflow(MAX_LIST + 1, 0));
        assert!(fold_would_overflow(0, MAX_LIST + 1));
        assert!(fold_would_overflow(MAX_LIST + 1, MAX_LIST + 1));
    }

    /// Regression for the "over-cap fold bricks the remote" review finding:
    /// `maybe_fold_checkpoint` must skip the fold (return `Ok`, write
    /// nothing) once the view it would fold exceeds `walfmt::MAX_LIST` on
    /// either axis, rather than writing a checkpoint object
    /// `Checkpoint::decode` then refuses to read back.
    ///
    /// Driving this through real traffic would need 65537+ actual pushes —
    /// far too slow for a unit test, and the boundary case is exercised
    /// precisely above. Instead this hand-builds an over-cap `WalView`
    /// directly (this test module is `bucket_transport::tests`, a
    /// descendant of the defining module, so it may reach `BucketTransport`'s
    /// private `view` field and construct a `WalView` — the same private
    /// types `refresh()` itself builds) and calls the private
    /// `maybe_fold_checkpoint` method directly, proving the guard fires
    /// before any bucket write — no checkpoint object lands and the
    /// manifest is untouched. `pushes_past_the_interval_fold_a_checkpoint_and_cold_start_uses_it`
    /// above is the complementary proof that an ordinary (under-cap) fold
    /// still happens.
    #[test]
    fn fold_is_skipped_and_the_triggering_push_still_succeeds_when_the_view_exceeds_the_cap() {
        let pid = std::process::id();
        let broot = std::env::temp_dir().join(format!("scl-bt-foldcap-{pid}"));
        let _ = std::fs::remove_dir_all(&broot);
        let t = BucketTransport::from_bucket(Box::new(DirBucket::open(&broot).unwrap())).unwrap();

        // Hand-build a view whose ref count exceeds MAX_LIST — the exact
        // shape `refresh()` would eventually produce after enough real
        // pushes, minus actually performing 65537 of them.
        let mut refs = BTreeMap::new();
        for i in 0..=MAX_LIST {
            let branch = format!("b-{i}");
            refs.insert(branch.clone(), ObjectId::of(branch.as_bytes()));
        }
        *t.view.borrow_mut() = Some(Box::new(WalView {
            tag: "fake-tag".to_string(),
            tail: Vec::new(),
            manifest: Manifest {
                attestation: None,
                head_seq: CHECKPOINT_INTERVAL + 100, // well past the fold threshold
                checkpoint_seq: 0,
                head_branch: "main".to_string(),
            },
            refs,
            index: BTreeMap::new(),
            packs: Vec::new(),
            pack_sizes: BTreeMap::new(),
        }));

        // The triggering push's own commit already landed (that's what put
        // this over-cap view in place); the fold itself must be a no-op —
        // best-effort by design — not an error.
        t.maybe_fold_checkpoint().unwrap();

        // Nothing was written: no checkpoint object, and (since we never
        // actually pushed the fake manifest to the bucket, only mutated the
        // in-memory view) the manifest key is still absent.
        let bucket = DirBucket::open(&broot).unwrap();
        assert!(matches!(
            bucket.get("manifest", None).unwrap(),
            Fetched::Absent
        ));
        assert!(
            bucket.list("checkpoints/").unwrap().is_empty(),
            "an over-cap fold must not write any checkpoint object"
        );

        drop(t);
        std::fs::remove_dir_all(&broot).unwrap();
        assert!(!broot.exists());
    }

    // ---- #229: signatures, transcripts and drop tombstones round-trip ----

    /// An origin repo pushed to a fresh `DirBucket`: one snapshot signed by
    /// `identity`, carrying a transcript that is signed too. Returns
    /// (origin, url, snapshot, transcript id, identity, scratch dir).
    fn signed_bucket_origin(
        tag: &str,
    ) -> (
        crate::repo::Repo,
        String,
        ObjectId,
        ObjectId,
        scl_crypto::Identity,
        std::path::PathBuf,
    ) {
        let base = std::env::temp_dir().join(format!("scl-bt-229-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("a")).unwrap();
        let url = format!("sc+wal://{}", base.join("bucket").display());
        let a = crate::repo::Repo::init(base.join("a")).unwrap();
        std::fs::write(base.join("a/f1"), b"one").unwrap();
        let snap = a.commit("t", "c1").unwrap();
        let (_s, identity) = scl_crypto::generate_identity_v2();
        a.sign_snapshot(snap, &identity).unwrap();
        let tid = a
            .attach_transcript(snap, "claude-code", "s1", b"body", &[identity.enc.public()])
            .unwrap();
        a.sign_transcript(tid, &identity).unwrap();
        a.remote_add("origin", &url).unwrap();
        a.push("origin").unwrap();
        (a, url, snap, tid, identity, base)
    }

    fn trust_map(identity: &scl_crypto::Identity) -> std::collections::HashMap<[u8; 32], String> {
        let mut m = std::collections::HashMap::new();
        m.insert(
            identity.signing.as_ref().unwrap().public().to_bytes(),
            "alice".to_string(),
        );
        m
    }

    #[test]
    fn clone_from_a_bucket_delivers_snapshot_and_transcript_signatures_and_transcripts() {
        let (a, url, snap, tid, identity, base) = signed_bucket_origin("clone");
        let b = crate::repo::Repo::clone_url(&url, base.join("b")).unwrap();

        assert_eq!(
            b.sig_status(&snap, &trust_map(&identity)).unwrap(),
            crate::signatures::SigStatus::Trusted("alice".to_string()),
            "a signed snapshot keeps its signature through a bucket"
        );
        assert!(b
            .transcripts_for(&snap)
            .unwrap()
            .iter()
            .any(|(t, _)| *t == tid));
        assert_eq!(b.signatures_for(&tid).unwrap().len(), 1);
        assert_eq!(
            b.open_transcript(&tid, &identity.enc).unwrap().as_slice(),
            b"body"
        );

        drop(a);
        drop(b);
        std::fs::remove_dir_all(&base).unwrap();
        assert!(!base.exists());
    }

    /// #216 x #229: compaction merges the packs the sender seam scans for
    /// signatures, transcripts and tombstones, so a clone after it must still
    /// be served all three.
    #[test]
    fn a_clone_after_compaction_still_gets_signatures_transcripts_and_tombstones() {
        let (a, url, snap, tid, identity, base) = signed_bucket_origin("compact");
        for (i, f) in ["f2", "f3"].iter().enumerate() {
            std::fs::write(base.join("a").join(f), format!("more {i}")).unwrap();
            a.commit("t", &format!("c{}", i + 2)).unwrap();
            a.push("origin").unwrap();
        }
        let compact = || {
            BucketTransport::open(&url)
                .unwrap()
                .compact(&crate::bucket_transport::CompactOptions {
                    prune_expire: std::time::Duration::ZERO,
                    ..Default::default()
                })
                .unwrap()
        };
        let rep = compact();
        assert!(rep.packs_merged >= 3 && rep.packs_deleted >= 3, "{rep:?}");
        let bucket = base.join("bucket");
        let count = |sub: &str| std::fs::read_dir(bucket.join(sub)).unwrap().count();
        assert_eq!(count("packs"), 2, "merged into one pack + idx");

        let b = crate::repo::Repo::clone_url(&url, base.join("b")).unwrap();
        assert_eq!(
            b.sig_status(&snap, &trust_map(&identity)).unwrap(),
            crate::signatures::SigStatus::Trusted("alice".to_string())
        );
        assert!(b
            .transcripts_for(&snap)
            .unwrap()
            .iter()
            .any(|(t, _)| *t == tid));
        assert_eq!(b.signatures_for(&tid).unwrap().len(), 1);

        // A signed drop pushed on top of the compacted bucket, then compacted again.
        crate::transcripts::tests::trust_signer(&a, &identity);
        a.drop_transcript(&tid.to_hex(), Some(&identity)).unwrap();
        std::fs::write(base.join("a/f4"), b"four").unwrap();
        a.commit("t", "c5").unwrap();
        a.push("origin").unwrap();
        compact();
        let tomb = ObjectId::of(
            &Object::Transcript(scl_core::Transcript::drop_tombstone(snap, &tid)).encode(),
        );
        let c = crate::repo::Repo::clone_url(&url, base.join("c")).unwrap();
        assert!(
            c.store_arc().lock().unwrap().contains(&tomb),
            "the tombstone survives compaction and is served"
        );
        crate::transcripts::tests::trust_signer(&b, &identity);
        b.fetch("origin").unwrap();
        assert!(b.transcripts_for(&snap).unwrap().is_empty());

        drop((a, b, c));
        std::fs::remove_dir_all(&base).unwrap();
        assert!(!base.exists());
    }

    #[test]
    fn fetch_from_a_bucket_delivers_a_later_transcript_and_signature() {
        let (a, url, snap, tid, identity, base) = signed_bucket_origin("fetch");
        let b = crate::repo::Repo::clone_url(&url, base.join("b")).unwrap();

        // Origin signs a second commit and attaches a signed transcript to it.
        std::fs::write(base.join("a/f2"), b"two").unwrap();
        let snap2 = a.commit("t", "c2").unwrap();
        a.sign_snapshot(snap2, &identity).unwrap();
        let tid2 = a
            .attach_transcript(snap2, "claude-code", "s2", b"two", &[identity.enc.public()])
            .unwrap();
        a.sign_transcript(tid2, &identity).unwrap();
        a.push("origin").unwrap();

        b.fetch("origin").unwrap();
        assert_eq!(
            b.sig_status(&snap2, &trust_map(&identity)).unwrap(),
            crate::signatures::SigStatus::Trusted("alice".to_string())
        );
        assert!(b
            .transcripts_for(&snap2)
            .unwrap()
            .iter()
            .any(|(t, _)| *t == tid2));
        assert_eq!(b.signatures_for(&tid2).unwrap().len(), 1);
        assert!(b
            .transcripts_for(&snap)
            .unwrap()
            .iter()
            .any(|(t, _)| *t == tid));

        drop(a);
        drop(b);
        std::fs::remove_dir_all(&base).unwrap();
        assert!(!base.exists());
    }

    #[test]
    fn no_transcripts_clone_and_fetch_from_a_bucket_skip_transcripts_but_keep_signatures() {
        let (a, url, snap, tid, identity, base) = signed_bucket_origin("notrans");
        let b = crate::repo::Repo::clone_url_opts(&url, base.join("b"), None, true).unwrap();

        assert_eq!(
            b.sig_status(&snap, &trust_map(&identity)).unwrap(),
            crate::signatures::SigStatus::Trusted("alice".to_string())
        );
        assert!(!b.store_arc().lock().unwrap().contains(&tid));
        assert!(b.transcripts_for(&snap).unwrap().is_empty());
        assert!(b.signatures_for(&tid).unwrap().is_empty());

        // Per command, not persisted: a plain fetch brings it in.
        b.fetch("origin").unwrap();
        assert!(b
            .transcripts_for(&snap)
            .unwrap()
            .iter()
            .any(|(t, _)| *t == tid));

        drop(a);
        drop(b);
        std::fs::remove_dir_all(&base).unwrap();
        assert!(!base.exists());
    }

    #[test]
    fn signed_drop_tombstone_propagates_through_a_bucket_only_to_trusted_signers() {
        let (a, url, snap, tid, identity, base) = signed_bucket_origin("drop");
        let b = crate::repo::Repo::clone_url(&url, base.join("b")).unwrap();
        let c = crate::repo::Repo::clone_url(&url, base.join("c")).unwrap();
        assert_eq!(b.transcripts_for(&snap).unwrap().len(), 1);

        // Origin drops the transcript (signed tombstone) and pushes.
        crate::transcripts::tests::trust_signer(&a, &identity);
        a.drop_transcript(&tid.to_hex(), Some(&identity)).unwrap();
        std::fs::write(base.join("a/f2"), b"two").unwrap();
        let tip = a.commit("t", "c2").unwrap();
        a.push("origin").unwrap();

        // With signatures, a transcript and a signed drop, preserve ID order
        // for the whole transfer, including leaves attached to a held tip.
        let remote = BucketTransport::open(&url).unwrap();
        for haves in [&[][..], &[snap][..]] {
            let mut out = Vec::new();
            remote.get_pack(&[tip], haves, None, &mut out).unwrap();
            let objects = scl_core::pack::parse_pack(&out).unwrap();
            assert!(objects.windows(2).all(|pair| pair[0].0 < pair[1].0));
        }

        // B does not trust the signer: the tombstone is inert, transcript stays.
        b.fetch("origin").unwrap();
        assert_eq!(b.transcripts_for(&snap).unwrap().len(), 1);
        // Once trusted, the next fetch honors the (re-served) tombstone.
        crate::transcripts::tests::trust_signer(&b, &identity);
        b.fetch("origin").unwrap();
        assert!(b.transcripts_for(&snap).unwrap().is_empty());

        // A peer that trusts the signer up front ends in the same state.
        crate::transcripts::tests::trust_signer(&c, &identity);
        c.fetch("origin").unwrap();
        assert!(c.transcripts_for(&snap).unwrap().is_empty());

        // --no-transcripts leaves the tombstone out like any transcript.
        let d = crate::repo::Repo::clone_url_opts(&url, base.join("d"), None, true).unwrap();
        assert!(d.transcripts_for(&snap).unwrap().is_empty());
        assert!(crate::transcripts::load(d.layout()).unwrap().is_empty());
        let tomb = ObjectId::of(
            &Object::Transcript(scl_core::Transcript::drop_tombstone(snap, &tid)).encode(),
        );
        assert!(
            !d.store_arc().lock().unwrap().contains(&tomb),
            "the tombstone object itself is skipped"
        );
        assert!(
            c.store_arc().lock().unwrap().contains(&tomb),
            "a plain fetch from the bucket does receive the tombstone"
        );

        drop(a);
        drop(b);
        drop(c);
        drop(d);
        std::fs::remove_dir_all(&base).unwrap();
        assert!(!base.exists());
    }

    #[test]
    fn a_signature_added_later_to_a_held_snapshot_rides_a_bucket_fetch() {
        // The have side of the over-send: B already holds `snap`, so it sits in
        // the have closure; its retroactive signature must still be served.
        let base = std::env::temp_dir().join(format!("scl-bt-229-retro-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("a")).unwrap();
        let url = format!("sc+wal://{}", base.join("bucket").display());
        let a = crate::repo::Repo::init(base.join("a")).unwrap();
        std::fs::write(base.join("a/f1"), b"one").unwrap();
        let snap = a.commit("t", "c1").unwrap();
        a.remote_add("origin", &url).unwrap();
        a.push("origin").unwrap();
        let b = crate::repo::Repo::clone_url(&url, base.join("b")).unwrap();

        let (_s, identity) = scl_crypto::generate_identity_v2();
        a.sign_snapshot(snap, &identity).unwrap();
        std::fs::write(base.join("a/f2"), b"two").unwrap();
        a.commit("t", "c2").unwrap();
        a.push("origin").unwrap();

        b.fetch("origin").unwrap();
        assert_eq!(
            b.sig_status(&snap, &trust_map(&identity)).unwrap(),
            crate::signatures::SigStatus::Trusted("alice".to_string())
        );

        drop(a);
        drop(b);
        std::fs::remove_dir_all(&base).unwrap();
        assert!(!base.exists());
    }

    #[test]
    fn an_unsigned_drop_tombstone_in_the_bucket_is_not_served() {
        let (a, url, snap, tid, _identity, base) = signed_bucket_origin("unsigned-tomb");
        // A local-only drop (no identity) makes an unsigned tombstone; `push`
        // would never send it, so put it into the bucket by hand.
        let tomb_obj = Object::Transcript(scl_core::Transcript::drop_tombstone(snap, &tid));
        let tomb = ObjectId::of(&tomb_obj.encode());
        std::fs::write(base.join("a/f2"), b"two").unwrap();
        let tip2 = a.commit("t", "c2").unwrap();
        a.push("origin").unwrap();
        let t = BucketTransport::open(&url).unwrap();
        t.put_object(&tomb, &tomb_obj.encode()).unwrap();
        t.update_ref("side", &tip2, None).unwrap();
        assert!(t.has_object(&tomb).unwrap(), "the bucket holds it");

        let b = crate::repo::Repo::clone_url(&url, base.join("b")).unwrap();
        assert!(
            !b.store_arc().lock().unwrap().contains(&tomb),
            "an unsigned tombstone is withheld, as LocalTransport does"
        );
        assert_eq!(b.transcripts_for(&snap).unwrap().len(), 1);

        drop(a);
        drop(b);
        std::fs::remove_dir_all(&base).unwrap();
        assert!(!base.exists());
    }
}

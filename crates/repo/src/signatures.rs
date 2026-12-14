//! Snapshot signatures (P22 provenance): the repo-side `.sc/signatures`
//! index over core's [`scl_core::SignatureObj`] and four-state verification.
//!
//! `crates/core` stays crypto-free — `SignatureObj` is raw bytes. This module
//! owns the only place `scl_core::Object::Signature` meets `scl_crypto`:
//! producing a signature (`sign_snapshot`), storing it in the CAS, indexing
//! it, and verifying it (`sig_status`).
//!
//! Index file `.sc/signatures.v2`: one `<target-hex> <sig-object-hex>
//! <signer-hex>` line per indexed signature, keyed by `(target, signer)`: a
//! signer occupies ONE slot per target (#257), whatever it signs or sends, so
//! the entries over a target are bounded by the distinct signers and honoring
//! a drop is a lookup over the TRUSTED signers only (`SigIndex`), never a
//! scan over signatures from keys an attacker made. Appends dedup on
//! `(target, signer)`. `gc` rewrites the file atomically when it prunes dead
//! entries; every other writer appends. All writers run under the short
//! index lock (`lock::with_index_lock`, ADR-0038 "Index lock", #260).
//!
//! The pre-#257 file `.sc/signatures` (`<target> <sig>` lines, no signer) is
//! left alone, because an older binary reading three columns would skip the
//! lines and drop them on its next rewrite. `migrate_legacy` imports it once
//! into the v2 file, re-verifying every entry.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use scl_core::{Object, ObjectId, SignatureObj};

use crate::error::{Error, Result};
use crate::layout::Layout;
use crate::lock::with_index_lock;
use crate::repo::Repo;

/// Public signing sections of `.sc/recipients.toml`. Other sections are
/// ignored here. The CLI validates those separately in its full file schema.
#[derive(Default, serde::Deserialize)]
pub struct PublicTrustConfig {
    /// Public keys by configured name, including untrusted keys.
    #[serde(default)]
    pub signing: BTreeMap<String, String>,
    /// Names selected for verification.
    pub signers: Option<SignersSection>,
}

/// Keep an absent `[signers]` section distinct from an empty one on CLI rewrites.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct SignersSection {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    trusted: Vec<String>,
}

/// A trusted name that cannot be resolved to a public key.
#[derive(Debug)]
pub enum SignerError {
    Missing(String),
    Invalid(String),
}

impl PublicTrustConfig {
    /// Resolve only selected names in list order. Strict readers stop at the
    /// first error, while transcript processing skips individual failures.
    /// Collecting into a trust map keeps the last name for a repeated key.
    pub fn trusted_keys(
        self,
    ) -> impl Iterator<Item = std::result::Result<([u8; 32], String), SignerError>> {
        self.signers
            .into_iter()
            .flat_map(|s| s.trusted)
            .map(move |name| {
                let Some(encoded) = self.signing.get(&name) else {
                    return Err(SignerError::Missing(name));
                };
                match scl_crypto::SigPublicKey::from_key_string(encoded) {
                    Ok(key) => Ok((key.to_bytes(), name)),
                    Err(_) => Err(SignerError::Invalid(name)),
                }
            })
    }
}

/// Verification status of one snapshot's signatures against a trust map.
///
/// Precedence (checked in this order, and never masked by a "better"
/// outcome found later): any signature that fails to verify (corrupt bytes,
/// wrong key, tampered snapshot id) makes the whole snapshot `Invalid` —
/// even if another signature on the same snapshot is both valid and
/// trusted. Only once every indexed signature verifies do we look at trust:
/// any signer in the trust map makes it `Trusted`; otherwise, having at
/// least one valid signature from an unrecognized signer makes it
/// `Untrusted`; no indexed signatures at all makes it `Unsigned`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum SigStatus {
    Trusted(String),
    Untrusted([u8; 32]),
    Invalid,
    Unsigned,
}

/// One index entry: `(target, signature object, signer)`.
type Entry = (ObjectId, ObjectId, [u8; 32]);

/// Parse one `<target-hex> <sig-hex> <signer-hex>` index line. Returns `None`
/// for a malformed line rather than erroring: the index is a best-effort
/// cache (the CAS objects are the source of truth), so a corrupt line is
/// skipped, not fatal.
fn parse_line(line: &str) -> Option<Entry> {
    let mut parts = line.split_whitespace();
    let target = parts.next()?.parse::<ObjectId>().ok()?;
    let sig = parts.next()?.parse::<ObjectId>().ok()?;
    let signer: [u8; 32] = hex::decode(parts.next()?).ok()?.try_into().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((target, sig, signer))
}

fn read_index(layout: &Layout) -> Result<Vec<Entry>> {
    let path = layout.signatures_path();
    let contents = match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(Error::Io(e)),
    };
    Ok(contents.lines().filter_map(parse_line).collect())
}

/// Rewrite the whole index file atomically (temp file + rename), so a
/// concurrent reader never observes a half-written index. Caller holds the
/// index lock.
fn write_index(layout: &Layout, entries: &[Entry]) -> Result<()> {
    let mut out = String::new();
    for (target, sig, signer) in entries {
        out.push_str(&format!(
            "{} {} {}\n",
            target.to_hex(),
            sig.to_hex(),
            hex::encode(signer)
        ));
    }
    scl_core::fsutil::atomic_write_durable(&layout.signatures_path(), out.as_bytes())?;
    Ok(())
}

/// Index `new`, skipping any `(target, signer)` already present (the first
/// entry keeps the slot, and Ed25519 is deterministic, so a signer has one
/// valid signature per target anyway). One locked read and one appended write
/// for the whole batch: the file is never rewritten here, so a large index
/// (one line per distinct signer a writer made up) costs a read, not a
/// rewrite and fsync of everything, while the lock is held. Imports a
/// pre-#257 index first, so a v2 file is never started while legacy entries
/// are unread.
fn append_entries(layout: &Layout, store: &mut scl_core::Store, new: &[Entry]) -> Result<()> {
    use std::io::Write;
    if new.is_empty() {
        return Ok(());
    }
    migrate_legacy(layout, store)?;
    with_index_lock(layout, || {
        let path = layout.signatures_path();
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => Some(t),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(Error::Io(e)),
        };
        let mut slots: BTreeSet<(ObjectId, [u8; 32])> = text
            .iter()
            .flat_map(|t| t.lines().filter_map(parse_line))
            .map(|(t, _, s)| (t, s))
            .collect();
        let mut out = String::new();
        // A crash or ENOSPC mid-write can leave a line without its newline;
        // start on a fresh line so this one is not merged into the torn tail.
        if text
            .as_ref()
            .is_some_and(|t| !t.is_empty() && !t.ends_with('\n'))
        {
            out.push('\n');
        }
        let mut added = false;
        for (target, sig, signer) in new {
            if slots.insert((*target, *signer)) {
                added = true;
                out.push_str(&format!(
                    "{} {} {}\n",
                    target.to_hex(),
                    sig.to_hex(),
                    hex::encode(signer)
                ));
            }
        }
        if !added {
            return Ok(());
        }
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(&path)?;
        f.write_all(out.as_bytes())?;
        f.sync_data()?;
        if text.is_none() {
            // Make the new directory entry durable too.
            scl_core::fsutil::fsync_dir(&layout.dot_sc)?;
        }
        Ok(())
    })
}

/// Index the signature `sig_id`, just put in `store`, if it is acceptable
/// (see [`acceptable`]): the local signing paths hold the same bar as ingest,
/// so a signature in the wrong domain for its target (a plain transcript
/// signature over a drop tombstone) can never take its signer's slot.
pub(crate) fn append_index(
    layout: &Layout,
    store: &mut scl_core::Store,
    sig_id: ObjectId,
) -> Result<()> {
    let Object::Signature(sig) = store.get(&sig_id)? else {
        return Err(Error::InvalidArgument(format!(
            "{sig_id} is not a signature object"
        )));
    };
    if !acceptable(store, &sig)? {
        return Err(Error::InvalidArgument(format!(
            "signature {sig_id} does not verify for its target {} in its signing domain",
            sig.snapshot
        )));
    }
    append_entries(layout, store, &[(sig.snapshot, sig_id, sig.signer)])
}

/// A failure to read or decode one object, as opposed to an I/O problem that
/// may pass: the object will not become readable by retrying.
fn permanent(e: &Error) -> bool {
    matches!(
        e,
        Error::CorruptObject(_)
            | Error::Core(
                scl_core::Error::NotFound(_)
                    | scl_core::Error::Malformed(_)
                    | scl_core::Error::WrongKind(..)
                    | scl_core::Error::PackCorrupt(_)
                    | scl_core::Error::BadPackIndex(_)
            )
    )
}

/// Whether a pre-#257 index is waiting to be imported. Anything that judges
/// tombstones against the index must not run meanwhile: it would see no
/// signatures and record the trust as judged.
pub(crate) fn migration_pending(layout: &Layout) -> bool {
    layout.signatures_legacy_path().exists() && !layout.signatures_path().exists()
}

/// Import a pre-#257 `.sc/signatures` (no signer column) into the v2 index,
/// once. The signer comes from the signature object, and each entry goes
/// through [`acceptable`] again: an index written before #230 may hold
/// forgeries, and one naming a trusted key would take that signer's slot.
/// Entries whose object is gone or fails are dropped. No-op when there is no
/// legacy file or the v2 file exists. The legacy file stays in place.
pub(crate) fn migrate_legacy(layout: &Layout, store: &mut scl_core::Store) -> Result<()> {
    let legacy = layout.signatures_legacy_path();
    if layout.signatures_path().exists() || !legacy.exists() {
        return Ok(());
    }
    with_index_lock(layout, || {
        if layout.signatures_path().exists() {
            return Ok(());
        }
        let text = match std::fs::read_to_string(&legacy) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(Error::Io(e)),
        };
        let mut slots = BTreeSet::new();
        let mut entries: Vec<Entry> = Vec::new();
        for line in text.lines() {
            let mut p = line.split_whitespace();
            let (Some(target), Some(id), None) = (
                p.next().and_then(|t| t.parse::<ObjectId>().ok()),
                p.next().and_then(|t| t.parse::<ObjectId>().ok()),
                p.next(),
            ) else {
                continue;
            };
            // An object that is gone or will not decode is dropped like any
            // entry that does not verify: one bad object must not stop every
            // index write. A transient I/O error still fails the import.
            let checked = (|| -> Result<Option<[u8; 32]>> {
                let Object::Signature(sig) = store.get(&id)? else {
                    return Ok(None);
                };
                Ok((sig.snapshot == target && acceptable(store, &sig)?).then_some(sig.signer))
            })();
            match checked {
                Ok(Some(signer)) if slots.insert((target, signer)) => {
                    entries.push((target, id, signer));
                }
                Ok(_) => {}
                Err(e) if permanent(&e) => {}
                Err(e) => return Err(e),
            }
        }
        write_index(layout, &entries)
    })
}

/// gc integration: given the reachable object set already computed by
/// `gc::run` (after roots + the merge/pick/rebase decided-root walks, before
/// packing), keep only index entries whose snapshot is still reachable, root
/// each surviving entry's signature object into `reachable` (so the repack
/// keeps it and the loose-object sweep never treats it as dangling), and
/// atomically rewrite the index to drop the rest. Dead signature objects are
/// deliberately NOT rooted here — they fall out of `reachable` and are swept
/// by the same loose-object aging/pruning `gc::run` already applies to every
/// other unreachable object, so a dead entry's signature object is pruned on
/// the same grace-window schedule as anything else.
///
/// Returns the number of dropped entries (0 when nothing needed pruning, in
/// which case the index file is left untouched rather than rewritten).
pub(crate) fn gc_prune(layout: &Layout, reachable: &mut BTreeSet<ObjectId>) -> Result<usize> {
    with_index_lock(layout, || {
        let entries = read_index(layout)?;
        if entries.is_empty() {
            return Ok(0);
        }
        let mut kept = Vec::with_capacity(entries.len());
        for e in &entries {
            if reachable.contains(&e.0) {
                reachable.insert(e.1);
                kept.push(*e);
            }
        }
        let dropped = entries.len() - kept.len();
        if dropped > 0 {
            write_index(layout, &kept)?;
        }
        Ok(dropped)
    })
}

/// Receiver-side seam (Task 3): given a batch of object ids just written to
/// the local store (e.g. by a pull/fetch/clone transfer), detect which of
/// them are `TAG_SIGNATURE` objects and index them. Returns how many were
/// indexed.
///
/// # `NotFound` is a hard error here
///
/// Every caller of this function (`LocalTransport::put_pack`,
/// `sync::transfer_objects`) passes ids it *just wrote* to `store` in the
/// same call — "ids just written" is this seam's contract, not "ids that
/// might exist". A `NotFound` therefore means the caller passed an id that
/// was never actually stored: a genuine bug (e.g. a future caller reusing
/// this function with a stale/unrelated id list), not a benign gap. An
/// earlier draft silently skipped `NotFound` as "not our concern here";
/// that would mask exactly this class of bug at the seam meant to catch it,
/// so it now propagates like any other store error. Callers with a looser
/// contract (ids that may or may not resolve) should filter before calling,
/// not rely on this function to do it silently.
///
/// Production ingest calls [`verify_incoming`] and [`append_accepted`]
/// separately (see `transport::ingest_pack_file_impl`); this is the two in
/// one for tests.
#[cfg(test)]
pub(crate) fn index_incoming(
    layout: &Layout,
    store: &mut scl_core::Store,
    ids: &[ObjectId],
) -> Result<usize> {
    let accepted = verify_incoming(store, ids)?;
    append_entries(layout, store, &accepted)?;
    Ok(accepted.len())
}

/// The verifying half of [`index_incoming`], with no lock and no index write,
/// so a caller can hold the index lock only around the file updates
/// ([`append_accepted`]) and not around one Ed25519 check per signature in a
/// pack a writer chose.
pub(crate) fn verify_incoming(
    store: &mut scl_core::Store,
    ids: &[ObjectId],
) -> Result<Vec<(ObjectId, ObjectId, [u8; 32])>> {
    let mut accepted = Vec::new();
    for id in ids {
        if let Object::Signature(sig) = store.get(id)? {
            // Only a signature that checks out for a target this store holds
            // is indexed (and so forwarded and kept by gc): nothing forged or
            // dangling can take a slot (#230, ADR-0038).
            if acceptable(store, &sig)? {
                accepted.push((sig.snapshot, *id, sig.signer));
            }
        }
    }
    Ok(accepted)
}

/// Index what [`verify_incoming`] accepted.
pub(crate) fn append_accepted(
    layout: &Layout,
    store: &mut scl_core::Store,
    accepted: &[(ObjectId, ObjectId, [u8; 32])],
) -> Result<()> {
    append_entries(layout, store, accepted)
}

/// Whether `sig` may enter the index: its target is held, and the signature
/// verifies under the key it names in the domain its target kind uses. A
/// snapshot takes the snapshot domain; a transcript the transcript domain; a
/// drop tombstone only the domain-separated drop digest (a plain signature
/// over a tombstone id never authorizes a drop). Any other target kind is
/// refused. Trust is not judged here: that is the reader's call.
pub(crate) fn acceptable(store: &mut scl_core::Store, sig: &SignatureObj) -> Result<bool> {
    if !store.contains(&sig.snapshot) {
        return Ok(false);
    }
    let target = sig.snapshot;
    Ok(match store.get(&target)? {
        Object::Snapshot(_) => {
            scl_crypto::verify_snapshot_sig(&sig.signer, target.as_bytes(), &sig.sig)
        }
        Object::Transcript(t) if t.dropped_id().is_some() => scl_crypto::verify_transcript_sig(
            &sig.signer,
            &crate::transcripts::drop_digest(&target),
            &sig.sig,
        ),
        Object::Transcript(_) => {
            scl_crypto::verify_transcript_sig(&sig.signer, target.as_bytes(), &sig.sig)
        }
        _ => false,
    })
}

/// Full-store rebuild of the signature index (Task 3): scan every object the
/// store can resolve (loose + packed — `Store::all_ids`, not a reachability
/// walk, since a `SignatureObj` is a leaf no tree/snapshot references), keep
/// the ones that are `Object::Signature` whose `snapshot` also resolves
/// locally, and atomically rewrite the index to exactly that set (not an
/// append — stale entries from a half-written prior index are dropped too).
///
/// Used by the local clone path: clone's initial transfer is a wholesale
/// copy of every object the sender's `get_pack` chose to include (which, via
/// the sender seam below, already includes every indexed signature for the
/// cloned snapshots). Rebuilding by scanning the freshly-copied store is
/// simpler and no less correct than threading the transfer's exact id list
/// through to `index_incoming` — it doesn't depend on the transfer call site
/// bookkeeping the right ids, only on the objects actually landing on disk.
/// O(store), which is fine for a one-shot clone of a store that size.
///
/// The slow scan and its Ed25519 checks run without the index lock. A
/// serve-path ingest into the same store stores its objects before it
/// appends (under the lock), so under the lock the rebuild lists the store
/// again, after a few unlocked catch-up passes, and verifies only the objects
/// that appeared since, plus the signatures it saw before their target landed
/// (#270): an append made during the scan is covered, and one made after the
/// rewrite lands on top of it. The relisting sees loose objects (what ingest
/// writes), not packs another handle wrote since this store opened.
pub(crate) fn reindex(layout: &Layout, store: &mut scl_core::Store) -> Result<usize> {
    reindex_with(layout, store, || {}, || {})
}

/// [`reindex`] with hooks so a test can interleave an ingest deterministically:
/// `after_scan` runs after the first scan, `before_lock` after the unlocked
/// catch-up passes, so only the locked pass can absorb what it does.
fn reindex_with(
    layout: &Layout,
    store: &mut scl_core::Store,
    after_scan: impl FnOnce(),
    before_lock: impl FnOnce(),
) -> Result<usize> {
    let mut entries: Vec<Entry> = Vec::new();
    let mut waiting: Vec<ObjectId> = Vec::new();
    let mut seen: BTreeSet<ObjectId> = BTreeSet::new();
    scan_new(store, &mut seen, &mut waiting, &mut entries)?;
    after_scan();
    // Catch up on what arrived meanwhile without the lock, so the locked pass
    // below has little left to verify however large a concurrent push was.
    // Bounded: a writer that keeps adding objects cannot postpone the write.
    for _ in 0..CATCH_UP_PASSES {
        if !scan_new(store, &mut seen, &mut waiting, &mut entries)? {
            break;
        }
    }
    before_lock();
    with_index_lock(layout, || {
        scan_new(store, &mut seen, &mut waiting, &mut entries)?;
        // One slot per (target, signer): the lowest signature id keeps it, so
        // the rebuild is deterministic. (Sorted by slot first: equal slots
        // must be adjacent for `dedup_by_key`.)
        entries.sort_by_key(|e| (e.0, e.2, e.1));
        entries.dedup_by_key(|e| (e.0, e.2));
        write_index(layout, &entries)?;
        Ok(entries.len())
    })
}

/// Unlocked catch-up passes `reindex` makes before taking the lock.
const CATCH_UP_PASSES: usize = 4;

/// One pass of [`reindex`]'s scan: judge the objects not in `seen` yet, plus
/// the signatures an earlier pass saw before their target landed (an ingest
/// stores a pack's objects one by one, so a signature can be listed first).
/// Returns whether any new object was listed.
fn scan_new(
    store: &mut scl_core::Store,
    seen: &mut BTreeSet<ObjectId>,
    waiting: &mut Vec<ObjectId>,
    entries: &mut Vec<Entry>,
) -> Result<bool> {
    let new: Vec<ObjectId> = store
        .all_ids()?
        .into_iter()
        .filter(|id| seen.insert(*id))
        .collect();
    let retry = std::mem::take(waiting);
    scan_signatures(store, new.iter().chain(retry.iter()), entries, waiting)?;
    Ok(!new.is_empty())
}

/// Push an entry for each acceptable signature object among `ids`, and note in
/// `waiting` the ones refused only because their target is not held yet.
fn scan_signatures<'a>(
    store: &mut scl_core::Store,
    ids: impl Iterator<Item = &'a ObjectId>,
    entries: &mut Vec<Entry>,
    waiting: &mut Vec<ObjectId>,
) -> Result<()> {
    for id in ids {
        if let Object::Signature(sig) = store.get(id)? {
            if !store.contains(&sig.snapshot) {
                waiting.push(*id);
            } else if acceptable(store, &sig)? {
                entries.push((sig.snapshot, *id, sig.signer));
            }
        }
    }
    Ok(())
}

/// What honoring a drop needs from the index (#257): which targets carry any
/// signature, and, for the signers it asks about, the signature object each
/// holds over a target. Entries by other signers are not retained, so a flood
/// of signatures from keys an attacker made costs a file scan, not memory or
/// verification work.
pub(crate) struct SigIndex {
    signed: std::collections::HashSet<ObjectId>,
    by_signer: std::collections::HashMap<(ObjectId, [u8; 32]), ObjectId>,
}

impl SigIndex {
    /// Whether any signature (by any signer) is indexed over `target`.
    pub(crate) fn is_signed(&self, target: &ObjectId) -> bool {
        self.signed.contains(target)
    }

    /// The signature object `signer` holds over `target`, if it asked about
    /// that signer when loading.
    pub(crate) fn by(&self, target: &ObjectId, signer: &[u8; 32]) -> Option<ObjectId> {
        self.by_signer.get(&(*target, *signer)).copied()
    }
}

/// Read the index once for `targets` (every target when `None`), keeping the
/// per-signer entries of `signers` only.
pub(crate) fn load_sig_index(
    layout: &Layout,
    targets: Option<&BTreeSet<ObjectId>>,
    signers: &std::collections::HashMap<[u8; 32], String>,
) -> Result<SigIndex> {
    let mut out = SigIndex {
        signed: Default::default(),
        by_signer: Default::default(),
    };
    for (target, sig_id, signer) in read_index(layout)? {
        if targets.is_some_and(|t| !t.contains(&target)) {
            continue;
        }
        out.signed.insert(target);
        if signers.contains_key(&signer) {
            out.by_signer.insert((target, signer), sig_id);
        }
    }
    Ok(out)
}

/// Sender-side seam (Task 3): the indexed signature object ids covering any
/// of `snapshots`, deduped and sorted — the set a push/export needs to
/// carry alongside the snapshots themselves so the receiving repo's index
/// stays complete. The index holds one signature per (target, signer), so a
/// target is sent at most one per signer.
pub(crate) fn indexed_signature_ids_for(
    layout: &Layout,
    snapshots: &[ObjectId],
) -> Result<Vec<ObjectId>> {
    let wanted: BTreeSet<ObjectId> = snapshots.iter().copied().collect();
    let mut out: BTreeSet<ObjectId> = BTreeSet::new();
    for (snap, sig_id, _) in read_index(layout)? {
        if wanted.contains(&snap) {
            out.insert(sig_id);
        }
    }
    Ok(out.into_iter().collect())
}

/// Shared four-state precedence over an already-loaded signature list,
/// parameterized on `verify` so both [`Repo::sig_status`] (snapshot domain)
/// and `Repo::transcript_sig_status` (transcript domain, in
/// `transcripts.rs`) apply the identical precedence rule without
/// duplicating it. See [`SigStatus`] for the precedence itself.
pub(crate) fn status_from(
    sigs: &[SignatureObj],
    target: &ObjectId,
    trusted: &std::collections::HashMap<[u8; 32], String>,
    verify: impl Fn(&[u8; 32], &[u8; 32], &[u8; 64]) -> bool,
) -> SigStatus {
    if sigs.is_empty() {
        return SigStatus::Unsigned;
    }
    let mut trusted_name: Option<String> = None;
    let mut untrusted_signer: Option<[u8; 32]> = None;
    for s in sigs {
        let valid = verify(&s.signer, target.as_bytes(), &s.sig);
        if !valid {
            // Precedence: any invalid signature wins immediately, never
            // masked by a valid/trusted one found earlier or later.
            return SigStatus::Invalid;
        }
        match trusted.get(&s.signer) {
            Some(name) if trusted_name.is_none() => trusted_name = Some(name.clone()),
            None if untrusted_signer.is_none() => untrusted_signer = Some(s.signer),
            _ => {}
        }
    }
    if let Some(name) = trusted_name {
        return SigStatus::Trusted(name);
    }
    if let Some(signer) = untrusted_signer {
        return SigStatus::Untrusted(signer);
    }
    unreachable!("sigs is non-empty and every signature is valid, so one of the two branches above must have set a value")
}

impl Repo {
    /// Sign `snapshot` with `identity`'s signing half: build the
    /// [`SignatureObj`], put it in the CAS, and append it to the
    /// `.sc/signatures` index. Idempotent — Ed25519 signing is
    /// deterministic, so the same signer signing the same snapshot twice
    /// produces byte-identical `SignatureObj` content, hence the same
    /// content-addressed object id, hence `put` is a no-op dedup and
    /// `append_index` skips the duplicate line.
    ///
    /// Errors with [`Error::InvalidArgument`] if `identity` is a v1
    /// (encryption-only) identity with no signing half.
    ///
    /// Deliberately carries none of the merge/pick/rebase in-progress
    /// guards `commit`/`secret_add`/etc. use: those guards protect operations
    /// that create commits or move branch refs, so a stopped merge/pick/
    /// rebase has a pending ref move that a naive concurrent op could
    /// clobber. Signing writes neither — one CAS `put` plus an index
    /// append — so there is no ref state for it to race with or corrupt.
    pub fn sign_snapshot(
        &self,
        snapshot: ObjectId,
        identity: &scl_crypto::Identity,
    ) -> Result<ObjectId> {
        if self.manifest_at(&snapshot)?.is_some() {
            return Err(Error::PrivateUnsupported("sc sign".into()));
        }
        let signing = identity.signing.as_ref().ok_or_else(|| {
            Error::InvalidArgument(
                "identity has no signing half (v1 identity); signing requires a v2 (scl-id-) \
                 identity"
                    .into(),
            )
        })?;
        let signer = signing.public().to_bytes();
        let sig = scl_crypto::sign_snapshot_id(signing, snapshot.as_bytes());
        let sig_obj = SignatureObj {
            snapshot,
            signer,
            sig,
        };
        let arc = self.store_arc();
        let mut store = arc.lock().unwrap();
        let id = store.put(Object::Signature(sig_obj))?;
        append_index(self.layout(), &mut store, id)?;
        Ok(id)
    }

    /// Share a single index read across snapshot and transcript verification.
    /// Start a new query after signing or changing the index.
    pub fn signature_query(&self) -> SignatureQuery<'_> {
        SignatureQuery {
            repo: self,
            lookup: SignatureLookup::default(),
        }
    }

    /// All indexed signatures for `snapshot`, loaded from the CAS.
    pub fn signatures_for(&self, snapshot: &ObjectId) -> Result<Vec<SignatureObj>> {
        let store = self.store_arc();
        let mut store = store.lock().unwrap();
        let ids = read_index(self.layout())?
            .into_iter()
            .filter_map(|(target, id, _)| (target == *snapshot).then_some(id));
        load_signatures(&mut store, ids)
    }

    /// Verification status of `snapshot` against `trusted` (signer pubkey
    /// bytes -> display name). See [`SigStatus`] for the precedence rule.
    pub fn sig_status(
        &self,
        snapshot: &ObjectId,
        trusted: &std::collections::HashMap<[u8; 32], String>,
    ) -> Result<SigStatus> {
        let sigs = self.signatures_for(snapshot)?;
        Ok(status_from(
            &sigs,
            snapshot,
            trusted,
            scl_crypto::verify_snapshot_sig,
        ))
    }
}

/// A query reads the index on first use and loads only requested objects,
/// in caller order. Empty histories do no signature I/O.
pub struct SignatureQuery<'a> {
    repo: &'a Repo,
    lookup: SignatureLookup,
}

impl SignatureQuery<'_> {
    fn signatures(&mut self, id: &ObjectId) -> Result<Vec<SignatureObj>> {
        self.lookup.signatures_for(
            self.repo.layout(),
            &mut self.repo.store_arc().lock().unwrap(),
            id,
        )
    }

    /// Verify a snapshot using this query's index.
    pub fn snapshot(
        &mut self,
        id: &ObjectId,
        trust: &HashMap<[u8; 32], String>,
    ) -> Result<SigStatus> {
        Ok(status_from(
            &self.signatures(id)?,
            id,
            trust,
            scl_crypto::verify_snapshot_sig,
        ))
    }

    /// Verify a transcript using the same index and its own signature domain.
    pub fn transcript(
        &mut self,
        id: &ObjectId,
        trust: &HashMap<[u8; 32], String>,
    ) -> Result<SigStatus> {
        Ok(status_from(
            &self.signatures(id)?,
            id,
            trust,
            scl_crypto::verify_transcript_sig,
        ))
    }
}

#[derive(Default)]
pub(crate) struct SignatureLookup {
    by_target: Option<HashMap<ObjectId, Vec<ObjectId>>>,
}

impl SignatureLookup {
    pub(crate) fn signatures_for(
        &mut self,
        layout: &Layout,
        store: &mut scl_core::Store,
        target: &ObjectId,
    ) -> Result<Vec<SignatureObj>> {
        let index = match &self.by_target {
            Some(index) => index,
            None => {
                let mut index = HashMap::<_, Vec<_>>::new();
                // Preserve file order for first-signer precedence and CAS errors.
                for (target, sig, _) in read_index(layout)? {
                    index.entry(target).or_default().push(sig);
                }
                self.by_target.insert(index)
            }
        };
        load_signatures(store, index.get(target).into_iter().flatten().copied())
    }
}

fn load_signatures(
    store: &mut scl_core::Store,
    ids: impl Iterator<Item = ObjectId>,
) -> Result<Vec<SignatureObj>> {
    let mut out = Vec::new();
    for sig_id in ids {
        match store.get(&sig_id)? {
            Object::Signature(s) => out.push(s),
            _ => {
                return Err(Error::InvalidArgument(format!(
                    "signature index entry {sig_id} does not resolve to a signature object"
                )))
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::time::Duration;

    fn tmp_root(tag: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("scl-repo-sig-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn sign_is_idempotent_and_indexed() {
        let root = tmp_root("idem");
        let repo = Repo::init(&root).unwrap();
        std::fs::write(root.join("a.txt"), b"x").unwrap();
        let snap = repo.commit("t", "c1").unwrap();
        let (_s, identity) = scl_crypto::generate_identity_v2();

        let sig_id1 = repo.sign_snapshot(snap, &identity).unwrap();
        let sig_id2 = repo.sign_snapshot(snap, &identity).unwrap();
        assert_eq!(
            sig_id1, sig_id2,
            "same signer+snapshot must yield the same object id"
        );

        let sigs = repo.signatures_for(&snap).unwrap();
        assert_eq!(
            sigs.len(),
            1,
            "idempotent sign must leave a single index entry, not two"
        );
        assert_eq!(sigs[0].snapshot, snap);
        assert_eq!(
            sigs[0].signer,
            identity.signing.as_ref().unwrap().public().to_bytes()
        );

        // The index file itself has exactly one line for this snapshot.
        let raw = std::fs::read_to_string(repo.layout().signatures_path()).unwrap();
        assert_eq!(
            raw.lines().count(),
            1,
            "index must dedup the repeated sign, got: {raw:?}"
        );

        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn sign_errors_on_v1_identity() {
        let root = tmp_root("v1");
        let repo = Repo::init(&root).unwrap();
        std::fs::write(root.join("a.txt"), b"x").unwrap();
        let snap = repo.commit("t", "c1").unwrap();

        let (sk, _pk) = scl_crypto::generate_keypair();
        let identity = scl_crypto::Identity {
            enc: sk,
            signing: None,
        };
        let err = repo.sign_snapshot(snap, &identity).unwrap_err();
        assert!(matches!(err, Error::InvalidArgument(_)), "got {err:?}");

        assert!(repo.signatures_for(&snap).unwrap().is_empty());

        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn sig_status_four_states() {
        let root = tmp_root("four-states");
        let repo = Repo::init(&root).unwrap();
        std::fs::write(root.join("a.txt"), b"x").unwrap();
        let snap = repo.commit("t", "c1").unwrap();

        // Unsigned: no indexed signatures at all.
        assert_eq!(
            repo.sig_status(&snap, &HashMap::new()).unwrap(),
            SigStatus::Unsigned
        );

        // Untrusted: a valid signature from a signer not in the trust map.
        let (_s1, id1) = scl_crypto::generate_identity_v2();
        repo.sign_snapshot(snap, &id1).unwrap();
        let signer1 = id1.signing.as_ref().unwrap().public().to_bytes();
        assert_eq!(
            repo.sig_status(&snap, &HashMap::new()).unwrap(),
            SigStatus::Untrusted(signer1)
        );

        // Trusted: same signature, now the signer is in the trust map.
        let mut trust = HashMap::new();
        trust.insert(signer1, "alice".to_string());
        assert_eq!(
            repo.sig_status(&snap, &trust).unwrap(),
            SigStatus::Trusted("alice".to_string())
        );

        // Invalid: hand-construct a second, corrupted signature object and
        // index it directly (bypassing `sign_snapshot`, which can only ever
        // produce a valid signature) to prove precedence — Invalid must win
        // EVEN THOUGH the first (trusted, valid) signature is still indexed.
        let bad_sig_obj = scl_core::SignatureObj {
            snapshot: snap,
            signer: [7u8; 32], // not a valid Ed25519 point either, but that's fine: verify_snapshot_sig returns false, not a panic
            sig: [9u8; 64],
        };
        let bad_id = {
            let arc = repo.store();
            let i = arc
                .lock()
                .unwrap()
                .put(scl_core::Object::Signature(bad_sig_obj))
                .unwrap();
            i
        };
        // Append directly to the index (simulating a second signer / a
        // replicated signature) rather than going through `sign_snapshot`.
        {
            let raw = std::fs::read_to_string(repo.layout().signatures_path()).unwrap();
            let extra = format!(
                "{} {} {}\n",
                snap.to_hex(),
                bad_id.to_hex(),
                hex::encode([7u8; 32])
            );
            std::fs::write(repo.layout().signatures_path(), raw + &extra).unwrap();
        }
        assert_eq!(
            repo.sig_status(&snap, &trust).unwrap(),
            SigStatus::Invalid,
            "an invalid signature must win over an existing valid+trusted one"
        );

        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn gc_prunes_signatures_of_dead_snapshots_keeps_live() {
        let root = tmp_root("gc");
        let repo = Repo::init(&root).unwrap();
        std::fs::write(root.join("a.txt"), b"base").unwrap();
        let live = repo.commit("t", "c1").unwrap();

        // A second, orphaned snapshot: commit it, then rewind the branch tip
        // directly (bypassing undo/oplog, mirroring gc.rs's own
        // `gc_trims_old_oplog_records_and_releases_roots` idiom) so it is
        // reachable from no ref. `trim_older_than` always keeps the NEWEST
        // oplog record regardless of cutoff, so a third commit is needed to
        // push a newer record ahead of `dead`'s — otherwise `dead`'s own
        // commit record would be "the newest" and survive the trim below,
        // keeping `dead` alive as an oplog root and defeating the test.
        std::fs::write(root.join("a.txt"), b"dead").unwrap();
        let dead = repo.commit("t", "c2").unwrap();
        crate::refs::write_branch_tip(repo.layout(), "main", &live).unwrap();
        std::fs::write(root.join("a.txt"), b"fresh").unwrap();
        repo.commit("t", "c3").unwrap();
        crate::refs::write_branch_tip(repo.layout(), "main", &live).unwrap();

        let (_s, identity) = scl_crypto::generate_identity_v2();
        let live_sig_id = repo.sign_snapshot(live, &identity).unwrap();
        let dead_sig_id = repo.sign_snapshot(dead, &identity).unwrap();

        // Trim every record except the newest (c3's), releasing `dead` as an
        // oplog root — its signature's only remaining claim to life is the
        // (now stale) index entry, exactly what this test exercises.
        crate::oplog::trim_older_than(repo.layout(), i64::MAX).unwrap();

        repo.gc(Duration::from_secs(0)).unwrap();

        // Live snapshot's signature survives: index entry and CAS object.
        let live_sigs = repo.signatures_for(&live).unwrap();
        assert_eq!(live_sigs.len(), 1);
        assert!(repo.store().lock().unwrap().contains(&live_sig_id));

        // Dead snapshot's signature is gone: index entry dropped, CAS
        // object pruned.
        assert!(
            repo.signatures_for(&dead).unwrap().is_empty(),
            "dead entry must be dropped from the index"
        );
        assert!(
            !repo.store().lock().unwrap().contains(&dead_sig_id),
            "dead signature object must be pruned"
        );

        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn index_incoming_indexes_signatures_and_ignores_other_kinds() {
        let root = tmp_root("incoming-ok");
        let repo = Repo::init(&root).unwrap();
        std::fs::write(root.join("a.txt"), b"x").unwrap();
        let snap = repo.commit("t", "c1").unwrap();
        let (_s, identity) = scl_crypto::generate_identity_v2();

        // Build a signature object without going through `sign_snapshot` (so
        // it is NOT yet indexed), plus an ordinary blob id, and hand both to
        // `index_incoming` as "just written" — mirroring what a real
        // transfer seam passes (a mixed batch of every object kind).
        let signing = identity.signing.as_ref().unwrap();
        let sig = scl_crypto::sign_snapshot_id(signing, snap.as_bytes());
        let sig_obj = SignatureObj {
            snapshot: snap,
            signer: signing.public().to_bytes(),
            sig,
        };
        let (sig_id, blob_id) = {
            let arc = repo.store();
            let mut s = arc.lock().unwrap();
            let sig_id = s.put(Object::Signature(sig_obj)).unwrap();
            let blob_id = s.put(Object::blob(b"not a signature".to_vec())).unwrap();
            (sig_id, blob_id)
        };
        assert!(
            repo.signatures_for(&snap).unwrap().is_empty(),
            "not indexed yet"
        );

        let count = {
            let arc = repo.store();
            let mut s = arc.lock().unwrap();
            index_incoming(repo.layout(), &mut s, &[sig_id, blob_id]).unwrap()
        };
        assert_eq!(
            count, 1,
            "only the signature object counts, the blob is skipped silently"
        );
        assert_eq!(repo.signatures_for(&snap).unwrap().len(), 1);

        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn index_incoming_errors_on_notfound_id_rather_than_skipping() {
        // The seam's contract is "ids just written" — a NotFound id means the
        // caller broke that contract, which must surface as a hard error, not
        // be silently swallowed (see the doc comment on `index_incoming`).
        let root = tmp_root("incoming-notfound");
        let repo = Repo::init(&root).unwrap();
        std::fs::write(root.join("a.txt"), b"x").unwrap();
        repo.commit("t", "c1").unwrap();

        let phantom = ObjectId::of(b"never actually stored");
        let err = {
            let arc = repo.store();
            let mut s = arc.lock().unwrap();
            index_incoming(repo.layout(), &mut s, &[phantom]).unwrap_err()
        };
        assert!(
            matches!(err, Error::Core(scl_core::Error::NotFound(id)) if id == phantom),
            "got {err:?}"
        );

        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn reindex_rebuilds_from_a_full_store_scan() {
        let root = tmp_root("reindex");
        let repo = Repo::init(&root).unwrap();
        std::fs::write(root.join("a.txt"), b"x").unwrap();
        let snap = repo.commit("t", "c1").unwrap();
        let (_s, identity) = scl_crypto::generate_identity_v2();
        let sig_id = repo.sign_snapshot(snap, &identity).unwrap();

        // Simulate "clone landed the objects but the index file never made
        // the trip" (e.g. it lives outside the CAS on purpose): wipe the
        // index file, then reindex from the store contents alone.
        std::fs::remove_file(repo.layout().signatures_path()).unwrap();
        assert!(
            repo.signatures_for(&snap).unwrap().is_empty(),
            "index wiped"
        );

        let count = {
            let arc = repo.store();
            let mut s = arc.lock().unwrap();
            reindex(repo.layout(), &mut s).unwrap()
        };
        assert_eq!(count, 1);
        let sigs = repo.signatures_for(&snap).unwrap();
        assert_eq!(sigs.len(), 1);
        assert_eq!(sigs[0].snapshot, snap);
        assert!(repo.store().lock().unwrap().contains(&sig_id));

        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn reindex_drops_entries_whose_snapshot_is_gone() {
        // A signature object can outlive its snapshot in the store transiently
        // (e.g. mid-transfer); reindex must not manufacture an index entry for
        // a snapshot the local store cannot resolve.
        let root = tmp_root("reindex-orphan");
        let repo = Repo::init(&root).unwrap();
        std::fs::write(root.join("a.txt"), b"x").unwrap();
        let snap = repo.commit("t", "c1").unwrap();
        let (_s, identity) = scl_crypto::generate_identity_v2();
        repo.sign_snapshot(snap, &identity).unwrap();

        let phantom_snap = ObjectId::of(b"a snapshot id nobody stored");
        let signing = identity.signing.as_ref().unwrap();
        let orphan_sig = scl_crypto::sign_snapshot_id(signing, phantom_snap.as_bytes());
        let orphan_obj = SignatureObj {
            snapshot: phantom_snap,
            signer: signing.public().to_bytes(),
            sig: orphan_sig,
        };
        {
            let arc = repo.store();
            let mut s = arc.lock().unwrap();
            s.put(Object::Signature(orphan_obj)).unwrap();
        }

        let count = {
            let arc = repo.store();
            let mut s = arc.lock().unwrap();
            reindex(repo.layout(), &mut s).unwrap()
        };
        assert_eq!(count, 1, "only the real snapshot's signature is kept");
        assert!(repo.signatures_for(&snap).unwrap().len() == 1);

        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// Write `objs` as a pack under `repo` and ingest it like a transfer.
    fn ingest(repo: &Repo, objs: &[Object]) {
        let enc: Vec<(ObjectId, Vec<u8>)> = objs.iter().map(|o| (o.id(), o.encode())).collect();
        let (pack, _idx) = scl_core::pack::build_pack(&enc).unwrap();
        let path = repo.layout().dot_sc.join("incoming.pack");
        std::fs::write(&path, pack).unwrap();
        let arc = repo.store_arc();
        let mut store = arc.lock().unwrap();
        crate::transport::ingest_pack_file(repo.layout(), &mut store, &path).unwrap();
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn a_signature_sorting_below_its_snapshot_in_the_pack_is_still_indexed() {
        // The pack is ordered by id, so the signature can come first; every
        // object is written before indexing, so its target is held anyway.
        let a_root = tmp_root("order-a");
        let b_root = tmp_root("order-b");
        let a = Repo::init(&a_root).unwrap();
        let (_s, identity) = scl_crypto::generate_identity_v2();
        let key = identity.signing.as_ref().unwrap();
        let (snap, snap_obj, sig_obj) = loop {
            std::fs::write(a_root.join("f"), format!("{:?}", std::time::Instant::now())).unwrap();
            let snap = a.commit("t", "c").unwrap();
            let sig_obj = Object::Signature(SignatureObj {
                snapshot: snap,
                signer: key.public().to_bytes(),
                sig: scl_crypto::sign_snapshot_id(key, snap.as_bytes()),
            });
            if sig_obj.id() < snap {
                let snap_obj = a.store_arc().lock().unwrap().get(&snap).unwrap();
                break (snap, snap_obj, sig_obj);
            }
        };
        let b = Repo::init(&b_root).unwrap();
        let mut objs = [snap_obj, sig_obj.clone()];
        objs.sort_by_key(Object::id);
        assert_eq!(objs[0].id(), sig_obj.id(), "the signature leads the pack");
        ingest(&b, &objs);
        let mut trust = HashMap::new();
        trust.insert(key.public().to_bytes(), "alice".to_string());
        assert_eq!(
            b.sig_status(&snap, &trust).unwrap(),
            SigStatus::Trusted("alice".to_string())
        );
        drop((a, b));
        std::fs::remove_dir_all(&a_root).unwrap();
        std::fs::remove_dir_all(&b_root).unwrap();
        assert!(!a_root.exists() && !b_root.exists());
    }

    #[test]
    fn a_forged_snapshot_signature_over_the_wire_leaves_the_snapshot_unsigned() {
        // Pins the ingest filter: a received forgery is not indexed, so it
        // cannot turn a snapshot Invalid (ADR-0038, #230).
        let a_root = tmp_root("forge-a");
        let b_root = tmp_root("forge-b");
        let a = Repo::init(&a_root).unwrap();
        std::fs::write(a_root.join("f"), b"x").unwrap();
        let snap = a.commit("t", "c").unwrap();
        let snap_obj = a.store_arc().lock().unwrap().get(&snap).unwrap();
        let (_s, identity) = scl_crypto::generate_identity_v2();
        let signer = identity.signing.as_ref().unwrap().public().to_bytes();
        let forged = Object::Signature(SignatureObj {
            snapshot: snap,
            signer,
            sig: [9u8; 64],
        });
        let b = Repo::init(&b_root).unwrap();
        ingest(&b, &[snap_obj, forged.clone()]);
        let mut trust = HashMap::new();
        trust.insert(signer, "alice".to_string());
        assert_eq!(b.sig_status(&snap, &trust).unwrap(), SigStatus::Unsigned);
        assert!(b.signatures_for(&snap).unwrap().is_empty());
        assert!(
            b.store_arc().lock().unwrap().contains(&forged.id()),
            "the object is stored, only the index refuses it"
        );
        drop((a, b));
        std::fs::remove_dir_all(&a_root).unwrap();
        std::fs::remove_dir_all(&b_root).unwrap();
        assert!(!a_root.exists() && !b_root.exists());
    }

    /// A signature object by a fresh key over `target`, stored but not indexed.
    fn put_sig(repo: &Repo, target: ObjectId, forged: bool) -> (ObjectId, [u8; 32]) {
        let (_s, identity) = scl_crypto::generate_identity_v2();
        let key = identity.signing.as_ref().unwrap();
        let signer = key.public().to_bytes();
        let sig = if forged {
            [9u8; 64]
        } else {
            scl_crypto::sign_snapshot_id(key, target.as_bytes())
        };
        let id = repo
            .store_arc()
            .lock()
            .unwrap()
            .put(Object::Signature(SignatureObj {
                snapshot: target,
                signer,
                sig,
            }))
            .unwrap();
        (id, signer)
    }

    #[test]
    fn query_keeps_index_order_and_loads_only_requested_signatures() -> Result<()> {
        let root = tmp_root("query");
        let repo = Repo::init(&root)?;
        let good = ObjectId::of(b"good");
        let invalid = ObjectId::of(b"invalid");
        let broken = ObjectId::of(b"broken");
        let unsigned = ObjectId::of(b"unsigned");
        let (first, alice) = put_sig(&repo, good, false);
        let (second, bob) = put_sig(&repo, good, false);
        let (valid, signer) = put_sig(&repo, invalid, false);
        let (bad, other) = put_sig(&repo, invalid, true);
        write_index(
            repo.layout(),
            &[
                (broken, broken, alice), // Missing object must not fail unrelated lookups.
                (good, first, alice),
                (invalid, valid, signer),
                (good, second, bob),
                (invalid, bad, other),
            ],
        )?;
        let trust = HashMap::from([
            (alice, "alice".into()),
            (bob, "bob".into()),
            (signer, "trusted".into()),
        ]);
        let mut query = repo.signature_query();
        for id in [unsigned, good, invalid] {
            assert_eq!(query.snapshot(&id, &trust)?, repo.sig_status(&id, &trust)?);
        }
        assert_eq!(
            query.snapshot(&good, &trust)?,
            SigStatus::Trusted("alice".into())
        );
        assert_eq!(query.snapshot(&invalid, &trust)?, SigStatus::Invalid);
        // A second read would now see an empty index. Only a new query should.
        write_index(repo.layout(), &[])?;
        assert_eq!(
            query.snapshot(&good, &HashMap::new())?,
            SigStatus::Untrusted(alice)
        );
        assert!(
            matches!(query.snapshot(&broken, &trust), Err(Error::Core(scl_core::Error::NotFound(id))) if id == broken)
        );
        assert_eq!(
            repo.signature_query().snapshot(&good, &trust)?,
            SigStatus::Unsigned
        );
        drop(repo);
        std::fs::remove_dir_all(&root)?;
        assert!(!root.exists());
        Ok(())
    }

    #[test]
    fn a_signer_holds_one_slot_per_target() {
        let root = tmp_root("one-slot");
        let repo = Repo::init(&root).unwrap();
        std::fs::write(root.join("a.txt"), b"x").unwrap();
        let snap = repo.commit("t", "c1").unwrap();
        let (first, signer) = put_sig(&repo, snap, false);
        let second = ObjectId::of(b"another signature object by the same signer");
        let arc = repo.store_arc();
        let mut store = arc.lock().unwrap();
        append_entries(repo.layout(), &mut store, &[(snap, first, signer)]).unwrap();
        append_entries(repo.layout(), &mut store, &[(snap, second, signer)]).unwrap();
        append_entries(repo.layout(), &mut store, &[(snap, first, signer)]).unwrap();
        drop(store);
        assert_eq!(
            indexed_signature_ids_for(repo.layout(), &[snap]).unwrap(),
            vec![first],
            "the first entry keeps the slot"
        );
        // Another signer over the same target, and the same signer over another target.
        let (other, _) = put_sig(&repo, snap, false);
        let mut store = arc.lock().unwrap();
        append_index(repo.layout(), &mut store, other).unwrap();
        append_entries(repo.layout(), &mut store, &[(first, second, signer)]).unwrap();
        drop(store);
        assert_eq!(
            std::fs::read_to_string(repo.layout().signatures_path())
                .unwrap()
                .lines()
                .count(),
            3
        );
        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
        assert!(!root.exists());
    }

    #[test]
    fn a_legacy_index_is_imported_once_and_verified_on_open() {
        let root = tmp_root("legacy");
        let repo = Repo::init(&root).unwrap();
        std::fs::write(root.join("a.txt"), b"x").unwrap();
        let snap = repo.commit("t", "c1").unwrap();
        let (good, signer) = put_sig(&repo, snap, false);
        let (forged, _) = put_sig(&repo, snap, true);
        let missing = ObjectId::of(b"no such signature object");
        let layout = repo.layout().clone();
        drop(repo);
        // A pre-#257 index: no signer column, possibly with entries that
        // would not be indexed today.
        let legacy = format!(
            "{s} {g}\n{s} {f}\n{s} {m}\nnot a line\n",
            s = snap.to_hex(),
            g = good.to_hex(),
            f = forged.to_hex(),
            m = missing.to_hex()
        );
        std::fs::write(layout.signatures_legacy_path(), &legacy).unwrap();
        assert!(!layout.signatures_path().exists());

        let repo = Repo::open(&root).unwrap();
        let v2 = std::fs::read_to_string(layout.signatures_path()).unwrap();
        assert_eq!(
            v2,
            format!(
                "{} {} {}\n",
                snap.to_hex(),
                good.to_hex(),
                hex::encode(signer)
            ),
            "only the entry that verifies survives, with its signer"
        );
        assert_eq!(
            std::fs::read_to_string(layout.signatures_legacy_path()).unwrap(),
            legacy,
            "the old file is left for an older binary"
        );
        let mut trust = HashMap::new();
        trust.insert(signer, "alice".to_string());
        assert_eq!(
            repo.sig_status(&snap, &trust).unwrap(),
            SigStatus::Trusted("alice".to_string())
        );
        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
        assert!(!root.exists());
    }

    #[test]
    fn a_writer_imports_the_legacy_index_before_starting_the_new_one() {
        let root = tmp_root("legacy-writer");
        let repo = Repo::init(&root).unwrap();
        std::fs::write(root.join("a.txt"), b"x").unwrap();
        let snap = repo.commit("t", "c1").unwrap();
        let (old, _) = put_sig(&repo, snap, false);
        std::fs::write(
            repo.layout().signatures_legacy_path(),
            format!("{} {}\n", snap.to_hex(), old.to_hex()),
        )
        .unwrap();
        // Open already ran, so the v2 file does not exist yet: signing must
        // not start it without the legacy entry.
        let (_s, identity) = scl_crypto::generate_identity_v2();
        let new = repo.sign_snapshot(snap, &identity).unwrap();
        let mut ids = indexed_signature_ids_for(repo.layout(), &[snap]).unwrap();
        ids.sort();
        let mut want = vec![old, new];
        want.sort();
        assert_eq!(ids, want);
        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
        assert!(!root.exists());
    }

    #[test]
    fn open_imports_the_legacy_index_before_re_judging_pending_tombstones() {
        // The re-evaluation reads the signature index; run against an empty
        // not-yet-imported one it would record the trust as judged and the
        // drop would stay inert (the sender never re-sends a held tombstone).
        let root = tmp_root("legacy-pending");
        let repo = Repo::init(&root).unwrap();
        std::fs::write(root.join("f"), b"x").unwrap();
        let snap = repo.commit("t", "c1").unwrap();
        let (_s, owner) = scl_crypto::generate_identity_v2();
        let body = repo
            .attach_transcript(snap, "a", "s", b"body", &[owner.enc.public()])
            .unwrap();
        let arc = repo.store_arc();
        let tomb = arc
            .lock()
            .unwrap()
            .put(Object::Transcript(scl_core::Transcript::drop_tombstone(
                snap, &body,
            )))
            .unwrap();
        repo.sign_drop(tomb, owner.signing.as_ref().unwrap())
            .unwrap();
        let mut store = arc.lock().unwrap();
        crate::transcripts::index_incoming(repo.layout(), &mut store, &[tomb]).unwrap();
        drop(store);
        assert_eq!(crate::transcripts::tests::pending_count(&repo), 1);
        // Turn the v2 index back into a legacy one, then trust the signer.
        let layout = repo.layout().clone();
        let v2 = std::fs::read_to_string(layout.signatures_path()).unwrap();
        let legacy: String = v2
            .lines()
            .map(|l| l.split(' ').take(2).collect::<Vec<_>>().join(" ") + "\n")
            .collect();
        std::fs::remove_file(layout.signatures_path()).unwrap();
        std::fs::write(layout.signatures_legacy_path(), legacy).unwrap();
        crate::transcripts::tests::trust_signer(&repo, &owner);
        // While the import is pending (e.g. it failed), a trust pass must
        // neither honor nor record the trust as judged.
        {
            let arc = repo.store_arc();
            let mut store = arc.lock().unwrap();
            crate::transcripts::reevaluate_if_trust_changed(&layout, &mut store).unwrap();
        }
        assert!(crate::transcripts::trust_changed(&layout));
        drop(repo);

        let repo = Repo::open(&root).unwrap();
        assert!(
            repo.transcripts_for(&snap).unwrap().is_empty(),
            "the drop was honored on open"
        );
        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
        assert!(!root.exists());
    }

    /// A pack holding one verifying signature by a fresh key over `target`.
    fn sig_pack(target: ObjectId) -> (Vec<u8>, ObjectId, [u8; 32]) {
        let (_s, identity) = scl_crypto::generate_identity_v2();
        let key = identity.signing.as_ref().unwrap();
        let obj = Object::Signature(SignatureObj {
            snapshot: target,
            signer: key.public().to_bytes(),
            sig: scl_crypto::sign_snapshot_id(key, target.as_bytes()),
        });
        let (pack, _) = scl_core::pack::build_pack(&[(obj.id(), obj.encode())]).unwrap();
        (pack, obj.id(), key.public().to_bytes())
    }

    #[test]
    fn a_signature_free_ingest_retries_a_failed_legacy_import() {
        use crate::transport::{LocalTransport, Transport};
        let root = tmp_root("legacy-retry");
        let repo = Repo::init(&root).unwrap();
        std::fs::write(root.join("a.txt"), b"x").unwrap();
        let snap = repo.commit("t", "c1").unwrap();
        let (old, signer) = put_sig(&repo, snap, false);
        let layout = repo.layout().clone();
        drop(repo);

        // A legacy path that cannot be read (a directory) fails the import at
        // open, which ignores it.
        std::fs::create_dir(layout.signatures_legacy_path()).unwrap();
        let t = LocalTransport::open(&root).unwrap();
        assert!(!layout.signatures_path().exists());
        std::fs::remove_dir(layout.signatures_legacy_path()).unwrap();
        std::fs::write(
            layout.signatures_legacy_path(),
            format!("{} {}\n", snap.to_hex(), old.to_hex()),
        )
        .unwrap();

        // A pack with no signature in it still retries the import.
        let blob = Object::blob(b"no signature here".to_vec());
        let (pack, _) = scl_core::pack::build_pack(&[(blob.id(), blob.encode())]).unwrap();
        t.put_pack(&mut &pack[..]).unwrap();
        assert_eq!(
            std::fs::read_to_string(layout.signatures_path()).unwrap(),
            format!(
                "{} {} {}\n",
                snap.to_hex(),
                old.to_hex(),
                hex::encode(signer)
            )
        );
        drop(t);
        std::fs::remove_dir_all(&root).unwrap();
        assert!(!root.exists());
    }

    #[test]
    fn reindex_keeps_an_ingest_that_lands_during_its_scan() {
        use crate::transport::{LocalTransport, Transport};
        // The ingest lands after the first scan, or only after the unlocked
        // catch-up passes (so just the locked pass can absorb it).
        for just_before_lock in [false, true] {
            let root = tmp_root(&format!("reindex-race-{just_before_lock}"));
            let repo = Repo::init(&root).unwrap();
            std::fs::write(root.join("a.txt"), b"x").unwrap();
            let snap = repo.commit("t", "c1").unwrap();
            let (_s, identity) = scl_crypto::generate_identity_v2();
            repo.sign_snapshot(snap, &identity).unwrap();
            let (pack, late_sig, late_signer) = sig_pack(snap);

            // The ingest runs on its own thread and store handle, as a serve
            // connection would.
            let ingest_root = root.clone();
            let ingest = std::cell::RefCell::new(Some(move || {
                std::thread::spawn(move || {
                    let t = LocalTransport::open(&ingest_root).unwrap();
                    t.put_pack(&mut &pack[..]).unwrap();
                })
                .join()
                .unwrap();
            }));
            let count = {
                let arc = repo.store();
                let mut s = arc.lock().unwrap();
                reindex_with(
                    repo.layout(),
                    &mut s,
                    || {
                        if !just_before_lock {
                            (ingest.borrow_mut().take().unwrap())();
                        }
                    },
                    || {
                        if just_before_lock {
                            (ingest.borrow_mut().take().unwrap())();
                        }
                    },
                )
                .unwrap()
            };
            assert_eq!(count, 2, "the signature stored during the scan is indexed");
            let text = std::fs::read_to_string(repo.layout().signatures_path()).unwrap();
            assert!(text.contains(&format!(
                "{} {} {}",
                snap.to_hex(),
                late_sig.to_hex(),
                hex::encode(late_signer)
            )));
            assert_eq!(text.lines().count(), 2);
            drop(repo);
            std::fs::remove_dir_all(&root).unwrap();
            assert!(!root.exists());
        }
    }

    #[test]
    fn reindex_keeps_a_signature_whose_target_lands_after_the_scan() {
        use crate::transport::{LocalTransport, Transport};
        let root = tmp_root("reindex-late-target");
        let repo = Repo::init(&root).unwrap();
        std::fs::write(root.join("a.txt"), b"x").unwrap();
        let snap = repo.commit("t", "c1").unwrap();
        let (sig, signer) = put_sig(&repo, snap, false);
        // The destination holds the signature but not its target yet: an
        // ingest stores a pack's objects one by one.
        let snap_obj = repo.store().lock().unwrap().get(&snap).unwrap();
        let dest_root = tmp_root("reindex-late-target-dest");
        let dest = Repo::init(&dest_root).unwrap();
        {
            let sig_obj = repo.store().lock().unwrap().get(&sig).unwrap();
            dest.store().lock().unwrap().put(sig_obj).unwrap();
        }
        let count = {
            let arc = dest.store();
            let mut s = arc.lock().unwrap();
            reindex_with(
                dest.layout(),
                &mut s,
                || {
                    // The target lands, and the ingest indexes the signature.
                    let t = LocalTransport::open(&dest_root).unwrap();
                    let (pack, _) =
                        scl_core::pack::build_pack(&[(snap, snap_obj.encode())]).unwrap();
                    t.put_pack(&mut &pack[..]).unwrap();
                    let mut s2 = scl_core::Store::open_persistent(
                        dest.layout().objects_dir(),
                        crate::repo::default_budget(),
                    )
                    .unwrap();
                    append_entries(dest.layout(), &mut s2, &[(snap, sig, signer)]).unwrap();
                },
                || {},
            )
            .unwrap()
        };
        assert_eq!(
            count, 1,
            "the signature is judged again once its target is held"
        );
        drop((repo, dest));
        std::fs::remove_dir_all(&root).unwrap();
        std::fs::remove_dir_all(&dest_root).unwrap();
        assert!(!root.exists() && !dest_root.exists());
    }
}

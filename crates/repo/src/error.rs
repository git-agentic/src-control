//! Errors for the persistent repository layer.

use scl_core::ObjectId;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("not a src-control repo (no .sc directory at or above the working dir)")]
    NotARepo,
    #[error("a repo already exists at {0}")]
    RepoExists(String),
    #[error("repo is busy (check {0} for a stale writer or retry after inspection)")]
    Locked(String),
    #[error("repository inspection conflicts with a concurrent operation; retry")]
    InspectionBusy,
    #[error("signature migration or pending transcript decisions prevent accurate provenance")]
    UnsupportedProvenance,
    /// The short index-update lock (`.sc/index.lock`) stayed busy past its wait.
    /// Never remove that file: it is an OS lock on a file that stays in place.
    #[error("the index update lock {0} stayed busy; retry (do not remove the file)")]
    IndexBusy(String),
    #[error("object {0} is corrupt (failed hash verification on read)")]
    CorruptObject(ObjectId),
    #[error("malformed ref: {}", scl_core::sanitize_display_line(.0))]
    BadRef(String),
    #[error("bad config: {0}")]
    BadConfig(String),
    #[error("branch not found: {0}")]
    NoSuchBranch(String),
    #[error("secret not found: {0}")]
    NoSuchSecret(String),
    #[error("no protected prefix matches: {0}")]
    NotProtected(String),
    #[error("identity is not authorized for protected prefix: {0}")]
    NotAuthorized(String),
    #[error("invalid argument: {}", scl_core::sanitize_display_line(.0))]
    InvalidArgument(String),
    /// A private pull write may have landed, or a claimed check has no result.
    /// Never treat this as losing a race.
    #[error("{0}")]
    Unconfirmed(String),
    /// A seal would wrap a key to a recipient this clone never accepted for the
    /// scope (ADR-0059). Raised before any ref moves.
    #[error("{}", crate::accepted::describe(.pairs))]
    UnacceptedRecipients {
        pairs: Vec<crate::accepted::Unaccepted>,
    },
    #[error("operation requires at least one commit (branch is unborn)")]
    Unborn,
    #[error("a merge is already in progress (resolve and `sc commit`, or `sc merge --abort`)")]
    MergeInProgress,
    #[error("nothing to undo")]
    NothingToUndo,
    #[error("merge produced {0} conflict(s); resolve the marked files then `sc commit`")]
    MergeConflicts(usize),
    #[error("a cherry-pick is already in progress (resolve the marked files then `sc commit`)")]
    PickInProgress,
    #[error("a rebase is already in progress (resolve and `sc rebase --continue`, or `sc rebase --abort`)")]
    RebaseInProgress,
    #[error("cherry-pick produced {0} conflict(s); resolve the marked files then `sc commit`")]
    PickConflicts(usize),
    #[error("protected path {0} changed on both sides; re-run with --identity <key> to merge its content")]
    ProtectedMergeNeedsIdentity(String),
    #[error("{0} sits under a path this partial clone never fetched; cannot commit content there — run `sc backfill` to fetch that subtree first")]
    GappedPathContent(String),
    #[error("{0} lies outside this partial clone's fetch filter; run `sc backfill {0}` to fetch it first")]
    GapOutsideFilter(String),
    /// An object the checked-out view needs is absent from a partial clone's
    /// store even though the path is inside its fetch filter (ADR-0048): an
    /// ordinary `fetch` subtracts the closure of every have, so a new object
    /// equal to one reachable from a have at an out-of-filter path is left
    /// out of the reply. Raised before anything is written, so the working
    /// tree and refs are untouched. `prefix` is the filter prefix that
    /// `sc backfill` can act on.
    #[error("{path} is missing from this partial clone's local objects ({}); nothing was changed. Run {} to repair it", gap_cause(*.blob_limit), repair_command(.prefix))]
    GapInView {
        path: String,
        prefix: String,
        /// The clone's `blob:limit` (ADR-0055), when it has one: then `prefix`
        /// is the file's own path, and the message names the limit as a cause.
        blob_limit: Option<u64>,
    },
    /// A path inside a partial clone's scope is absent and the clone was made
    /// with a blob-size limit (ADR-0055): the blob is a large old version the
    /// clone left out, or a fetch brought a tip that points at one. `sc
    /// backfill <path>` fetches every version of that file.
    #[error("{path} was left out of this partial clone (blob:limit={limit}); run `sc backfill {path}` to fetch it first")]
    GapBySize { path: String, limit: u64 },
    /// A push found an object the local store lacks (referenced by `referrer`)
    /// that the destination does not hold either (ADR-0048). Pushing the new
    /// tip would leave the destination with a tree that names an object it
    /// cannot serve, so the push is refused before any byte is sent.
    #[error("refusing to push: object {id} (referenced by {referrer}) is missing locally and the remote does not have it; if it came from the origin run `sc backfill --all`, otherwise restore or recreate the content and commit again, then retry")]
    PushGap {
        id: scl_core::ObjectId,
        referrer: scl_core::ObjectId,
    },
    /// A dedicated, non-path-shaped refusal for an operation that isn't
    /// supported on a partial clone at all (merge, cherry-pick/rebase
    /// replay, `sc ws harvest`, `sc work`) — distinct from
    /// [`Error::GapOutsideFilter`], whose `{0}` is a real path fed into `sc
    /// backfill <path>`. Feeding these guards' free-text operation
    /// descriptions through `GapOutsideFilter` produced a garbled,
    /// non-actionable message (P27 Task 5 review); this variant's `{0}` is
    /// just the operation name and the message never implies a bare
    /// `sc backfill` with no prefix would fix it — these operations need a
    /// full clone (or a full backfill of every prefix), not one path.
    #[error("{0} is not supported on a partial clone; run `sc backfill --all` to convert to a full clone first")]
    PartialCloneUnsupported(String),
    /// A merge result would make `{0}` both a file and a directory (one side
    /// has a file where the other has a directory, or a file where the merged
    /// result needs a directory). Detected before any output is written
    /// (ADR-0049).
    #[error("merge would make {0} both a file and a directory; resolve the collision on one branch first")]
    PathCollision(String),
    #[error("already up to date")]
    UpToDate,
    /// The named branch is private and the caller either provided no identity
    /// or one that is not a recipient of the branch KEK (P34, ADR-0044).
    #[error("branch {0} is private; provide a recipient --identity to access it")]
    PrivateNoAccess(String),
    /// A private branch version this clone cannot tie to one it trusts (ADR-0079).
    #[error("private branch {branch} is not verified at {tip}: {reason}. Compare the full id with a member who uses it, then run `sc branch trust {branch} --tip <id>`")]
    PrivateUnverified {
        branch: String,
        tip: ObjectId,
        reason: &'static str,
    },
    /// An operation that is not supported on a private branch (P34). `{0}` is
    /// the operation name; the covering flows are `sc branch publish` (make
    /// it public) or performing the operation on a public branch.
    #[error("{0} is not supported on a private branch (publish it first: `sc branch publish`)")]
    PrivateUnsupported(String),
    /// Integrating FROM a private branch INTO a public one is always refused:
    /// decrypting sealed content into public objects is publishing, and the
    /// only sanctioned path to that is the one loudly-named command (P34).
    #[error("cannot integrate private branch {0} into a public branch; use `sc branch publish {0}` to make it public first")]
    PrivateIntegration(String),
    /// A `sc branch grant/revoke/publish` target that is not a private branch.
    #[error("branch {0} is not private")]
    NotPrivateBranch(String),
    #[error("{0}")]
    SecretDetected(crate::scanner::ScanReport),
    #[error("non-fast-forward: the remote has commits you don't have; fetch + merge first")]
    NonFastForward,
    #[error("no such remote: {0}")]
    NoSuchRemote(String),
    #[error("remote already exists: {0}")]
    RemoteExists(String),
    #[error("no common ancestor between the branches")]
    NoCommonAncestor,
    #[error("wire protocol error: {}", scl_core::sanitize_display_line(.0))]
    Protocol(String),
    #[error("connection to remote lost: {}", scl_core::sanitize_display_line(.0))]
    ConnectionLost(String),
    #[error("remote error: {}", scl_core::sanitize_display_line(.0))]
    Remote(String),
    #[error("TLS: {0}")]
    Tls(#[from] scl_tlsio::Error),
    #[error(
        "sc+https server key for {host} does not match the pinned fingerprint ({file})\n  \
         pinned: {pinned}\n  server: {seen}\n\
         If the server key legitimately changed, verify the new fingerprint with `sc serve \
         fingerprint` on the server, then run `sc tls pin {host} sha256:<hex>` (works under \
         SC_HTTPS_STRICT=1), or `sc tls forget {host}` and reconnect without SC_HTTPS_STRICT \
         so the next connect re-pins."
    )]
    TlsPinMismatch {
        host: String,
        file: String,
        pinned: String,
        seen: String,
    },
    #[error(
        "sc+https host {0} is not pinned and SC_HTTPS_STRICT=1 refuses unknown hosts; \
         pre-pin with `sc tls pin {0} sha256:<hex>` or SC_HTTPS_FINGERPRINT=sha256:<hex>, or \
         connect once without SC_HTTPS_STRICT"
    )]
    TlsStrictUnknownHost(String),
    #[error(
        "secret {0} changed differently on both branches; resolve with `sc secret` then retry"
    )]
    SecretMergeConflict(String),
    /// Refused to replay a merge commit. Field 1 is the full, call-site-
    /// contextualized message: `cherry_pick`'s `replay_commit` guard points
    /// at `--mainline <N>` (a real remedy there); rebase's merge-in-range
    /// pre-scan has no such flag (rebase replays a whole linear range, not
    /// one commit), so it names rebase and suggests linearizing/dropping the
    /// commit instead (P19 review fix — the two call sites share one
    /// variant, contextualized like `ProtectedMergeNeedsIdentity`/
    /// `NotAuthorized` are in `replay.rs`'s rebase fold).
    #[error("{1}")]
    CannotReplayMerge(ObjectId, String),
    #[error(transparent)]
    Core(#[from] scl_core::Error),
    #[error(transparent)]
    Vfs(#[from] scl_vfs::Error),
    #[error(transparent)]
    Crypto(#[from] scl_crypto::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// The server rejected a mutating verb because the connection is read-only
    /// (`--read-only` or an `ro`-scope token). P29.
    #[error("server is read-only")]
    ReadOnly,
    /// The server aborted an incoming pack mid-stream because it exceeded the
    /// operator's `--max-pack-size` cap (P31). Payload is the server's own
    /// human-readable limit text, carried verbatim across the wire.
    #[error("pack exceeds the server's --max-pack-size limit: {}", scl_core::sanitize_display_line(.0))]
    PackTooLarge(String),
    /// The server closed the connection because the bytes it wrote for this
    /// peer (`PutObject` + `PutPack`) exceeded the operator's
    /// `--max-conn-bytes` budget (#233). Payload is the server's own
    /// human-readable limit text, carried verbatim across the wire.
    #[error("connection write budget exceeded: {}", scl_core::sanitize_display_line(.0))]
    ConnectionBudgetExceeded(String),
    /// The server refused the connection at accept time because
    /// `--max-connections` was reached (P31). Retryable.
    #[error("server busy (connection limit reached); retry later")]
    ServerBusy,
    /// P36a: the bucket WAL is untrusted input; decode/consistency failures
    /// are their own variant so callers can distinguish "bucket corrupt or
    /// newer-format" from transport errors.
    #[error("bucket wal: {}", scl_core::sanitize_display_line(.0))]
    Wal(String),
    /// Bucket backend errors carry text from the store or the Git host (a
    /// `sc+git::` hook message, a server's reply), so the display is escaped
    /// and the inner error is deliberately not a `source`, which anyhow would
    /// print raw under "Caused by".
    #[error("bucket: {}", scl_core::sanitize_display_line(&.0.to_string()))]
    ObjIo(scl_objio::Error),
}

impl From<scl_objio::Error> for Error {
    fn from(e: scl_objio::Error) -> Self {
        Error::ObjIo(e)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// The cause clause of [`Error::GapInView`].
fn gap_cause(blob_limit: Option<u64>) -> String {
    match blob_limit {
        Some(limit) => format!(
            "blob:limit={limit} left this out of the clone, or an earlier fetch left a gap inside the checked-out view"
        ),
        None => "an earlier fetch left a gap inside the checked-out view".to_string(),
    }
}

/// The `sc backfill` command that repairs a gap: a prefix names a path; a gap
/// at the root tree has none, and only a full backfill covers it.
fn repair_command(prefix: &str) -> String {
    if prefix.is_empty() {
        "`sc backfill --all`".to_string()
    } else {
        format!("`sc backfill {prefix}`")
    }
}

#[cfg(test)]
mod tests {
    use super::Error;

    #[test]
    fn remote_text_is_escaped_when_displayed_but_kept_in_the_value() {
        let raw = "boom\x1b]0;pwn\x07\x1b[2J";
        for e in [
            Error::Remote(raw.into()),
            Error::Protocol(raw.into()),
            Error::ConnectionLost(raw.into()),
            Error::PackTooLarge(raw.into()),
            Error::ConnectionBudgetExceeded(raw.into()),
            Error::BadRef(raw.into()),
            Error::InvalidArgument(raw.into()),
        ] {
            let shown = e.to_string();
            assert!(
                !shown.contains('\x1b') && !shown.contains('\x07'),
                "{shown:?}"
            );
            assert!(shown.contains("boom\\x1b]0;pwn\\x07\\x1b[2J"), "{shown:?}");
        }
        assert!(matches!(Error::Remote(raw.into()), Error::Remote(m) if m == raw));
    }
}

#[cfg(test)]
mod bucket_error_display_tests {
    use super::*;

    /// Text a Git host or bucket controls (a hook message, an error body) must
    /// not reach the terminal with its escape bytes, in the message or in an
    /// anyhow "Caused by" chain (no `source`, so there is none).
    #[test]
    fn bucket_errors_escape_control_bytes_and_have_no_raw_source() {
        let evil = "\x1b[2J\x1b]0;pwned\x07remote: declined";
        for e in [
            Error::from(scl_objio::Error::Backend(evil.to_string())),
            Error::from(scl_objio::Error::BadKey(evil.to_string())),
            Error::Wal(evil.to_string()),
        ] {
            let shown = e.to_string();
            assert!(
                !shown.contains('\x1b') && !shown.contains('\x07'),
                "{shown:?}"
            );
            assert!(shown.contains("declined"));
            assert!(std::error::Error::source(&e).is_none());
        }
    }
}

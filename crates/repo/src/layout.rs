//! On-disk `.sc/` directory layout.

use std::path::{Path, PathBuf};

use crate::error::{Error, Result};

/// Resolved paths for a repo rooted at the directory containing `.sc/`.
#[derive(Clone, Debug)]
pub struct Layout {
    pub root: PathBuf,
    pub dot_sc: PathBuf,
}

impl Layout {
    /// The directory containing `.sc` for `root`.
    pub fn at(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        let dot_sc = root.join(".sc");
        Layout { root, dot_sc }
    }

    /// Search `start` and its ancestors for a `.sc/` directory.
    pub fn discover(start: impl AsRef<Path>) -> Result<Layout> {
        let mut cur = Some(start.as_ref().to_path_buf());
        while let Some(dir) = cur {
            if dir.join(".sc").is_dir() {
                return Ok(Layout::at(dir));
            }
            cur = dir.parent().map(|p| p.to_path_buf());
        }
        Err(Error::NotARepo)
    }

    /// `.sc/objects` — the loose content-addressed object store.
    pub fn objects_dir(&self) -> PathBuf {
        self.dot_sc.join("objects")
    }
    /// `.sc/refs/heads` — the directory holding one file per branch.
    pub fn refs_heads_dir(&self) -> PathBuf {
        self.dot_sc.join("refs").join("heads")
    }
    /// `.sc/HEAD` — the symbolic ref naming the current branch.
    pub fn head_path(&self) -> PathBuf {
        self.dot_sc.join("HEAD")
    }
    /// `.sc/lock` — the single-writer lock file.
    pub fn lock_path(&self) -> PathBuf {
        self.dot_sc.join("lock")
    }
    /// `.sc/refs/heads/<branch>` — the ref file for a named branch.
    pub fn ref_path(&self, branch: &str) -> PathBuf {
        self.refs_heads_dir().join(branch)
    }

    /// `.sc/refs/remotes` — remote-tracking refs, one dir per remote.
    pub fn refs_remotes_dir(&self) -> PathBuf {
        self.dot_sc.join("refs").join("remotes")
    }
    /// `.sc/refs/remotes/<remote>/<branch>` — a remote-tracking ref file.
    pub fn remote_ref_path(&self, remote: &str, branch: &str) -> PathBuf {
        self.refs_remotes_dir().join(remote).join(branch)
    }
    /// `.sc/config` — remotes and other repo config.
    pub fn config_path(&self) -> PathBuf {
        self.dot_sc.join("config")
    }
    /// `.sc/oplog` — the append-only operation log.
    pub fn oplog_path(&self) -> PathBuf {
        self.dot_sc.join("oplog")
    }
    /// `.sc/signatures.v2` — the signature index (P22, keyed per
    /// `(target, signer)` since #257): one `<target-hex> <sig-object-hex>
    /// <signer-hex>` line per indexed signature.
    pub fn signatures_path(&self) -> PathBuf {
        self.dot_sc.join("signatures.v2")
    }
    /// `.sc/signatures` — the pre-#257 index (`<target> <sig>` lines). Read
    /// once by the migration into [`Self::signatures_path`], then left alone
    /// so an older binary keeps a file it understands.
    pub fn signatures_legacy_path(&self) -> PathBuf {
        self.dot_sc.join("signatures")
    }
    /// `.sc/sparse` — the sparse-checkout prefix spec (P24): one prefix per
    /// line. Absent means full materialization (no sparseness).
    pub fn sparse_path(&self) -> PathBuf {
        self.dot_sc.join("sparse")
    }
    /// `.sc/transcripts` — the append-only snapshot->transcript index (P30):
    /// one `<snapshot-hex> <transcript-hex>` line per attachment
    /// (one-to-many — a snapshot can have multiple transcripts).
    pub fn transcripts_path(&self) -> PathBuf {
        self.dot_sc.join("transcripts")
    }
    /// `.sc/transcript-drops` — the transcript drop-tombstone index (ADR-0038
    /// addendum): one `<snapshot-hex> <tombstone-hex> <dropped-hex>` line per
    /// dropped transcript. Never pruned by gc.
    pub fn transcript_drops_path(&self) -> PathBuf {
        self.dot_sc.join("transcript-drops")
    }
    /// `.sc/transcript-pending` — tombstone object ids this repo holds, has a
    /// signature for, and has not honored yet (untrusted signer, or snapshot
    /// not held), one hex id per line, newest last, capped. Re-evaluated on
    /// every open and ingest; gc roots them (ADR-0038, #230).
    pub fn transcript_pending_path(&self) -> PathBuf {
        self.dot_sc.join("transcript-pending")
    }
    /// `.sc/transcript-pending-trust` — fingerprint of the trusted-signer set
    /// the pending tombstones were last judged under; a different set is the
    /// trigger to judge them again.
    pub fn transcript_pending_trust_path(&self) -> PathBuf {
        self.dot_sc.join("transcript-pending-trust")
    }
    /// `.sc/accepted-recipients` — the keys this clone accepted per scope
    /// (ADR-0059). Local state like `.sc/local-key`: never committed, packed,
    /// transferred or read by gc.
    pub fn accepted_recipients_path(&self) -> PathBuf {
        self.dot_sc.join("accepted-recipients")
    }
    /// `.sc/private-tips` — the last version of each private branch this clone
    /// verified (ADR-0079). Local state like `.sc/accepted-recipients`.
    pub fn private_tips_path(&self) -> PathBuf {
        self.dot_sc.join("private-tips")
    }
    /// `.sc/tmp` — scratch space for transient files (P25 streaming pack
    /// transfer: spilled sender/receiver pack bodies). Never durable state —
    /// safe to delete at any time; callers that write here are responsible
    /// for their own RAII cleanup (see `transport::TempPackGuard`).
    pub fn tmp_dir(&self) -> PathBuf {
        self.dot_sc.join("tmp")
    }
    /// `.sc/serve-tls/` — the server's TLS identity (`cert.pem` + `key.pem`),
    /// auto-minted on first `sc serve --http … --tls` (P32). The key IS the
    /// identity: it is regenerated only when missing.
    pub fn serve_tls_dir(&self) -> PathBuf {
        self.dot_sc.join("serve-tls")
    }
    /// `.sc/promisor` — the partial-clone marker (P27): line 1 `origin
    /// <url>`, then one fetch-filter prefix per line. Absent means a full
    /// clone (every object was fetched, nothing is a promised gap).
    pub fn promisor_path(&self) -> PathBuf {
        self.dot_sc.join("promisor")
    }
    /// `.sc/promisor-blob-limit` — the blob-size limit a partial clone was
    /// made with and whether its scope is every path (ADR-0055). A separate
    /// file for the same reason as `promisor-lazy`: a line in `.sc/promisor`
    /// is a path prefix, and any text is a legal path.
    pub fn promisor_blob_limit_path(&self) -> PathBuf {
        self.dot_sc.join("promisor-blob-limit")
    }
    /// `.sc/promisor-lazy` — empty marker (P37): this partial clone may fill
    /// gaps from its promisor remote by object id (ADR-0047). A separate file,
    /// not a field in `.sc/promisor`, because that file's lines after
    /// `origin` are free-form path prefixes.
    pub fn promisor_lazy_path(&self) -> PathBuf {
        self.dot_sc.join("promisor-lazy")
    }
    /// `.sc/sparse-prev` — the sparse spec in effect before an in-flight `sparse
    /// set` (ADR-0048). Written before the new spec is stored and removed once
    /// the tree is re-laid; while it exists, the removal walk is bounded by the
    /// union of both specs, so a crash in between cannot strand files that the
    /// new spec no longer names.
    pub fn sparse_prev_path(&self) -> PathBuf {
        self.dot_sc.join("sparse-prev")
    }
    /// `.sc/sparse-widen` — the paths a `sparse set` widen during a stopped
    /// merge, pick or rebase is writing, recorded before the writes. It is the
    /// evidence that a file found at one of them on a retry is the widen's own
    /// earlier write and not the user's; removed once the spec is stored.
    pub fn sparse_widen_path(&self) -> PathBuf {
        self.dot_sc.join("sparse-widen")
    }
    /// `.sc/serve-tokens.toml` — server access-control tokens (P29): each entry is
    /// `{label, hash = BLAKE3(raw token), scope}`. Presence of ≥1 entry turns on
    /// bearer auth for `sc serve --http`. Distinct from `recipients.toml`
    /// (encryption/signing trust); this is server access control.
    pub fn serve_tokens_path(&self) -> PathBuf {
        self.dot_sc.join("serve-tokens.toml")
    }

    /// `.sc/local-key` — per-repo random key for the P33 unchanged-detection
    /// cache's keyed hashes. Never committed, never transferred.
    pub fn local_key_path(&self) -> PathBuf {
        self.dot_sc.join("local-key")
    }

    /// `.sc/protected-cache` — the main working tree's P33 stat cache.
    pub fn protected_cache_path(&self) -> PathBuf {
        self.dot_sc.join("protected-cache")
    }

    /// A `sc ws` session's root: `.sc/ws` for the unnamed session (the
    /// original layout, unchanged) or `.sc/ws-<name>` for a named one (ADR-0056).
    /// A sibling, not a child, so tearing one session down never touches another.
    pub fn ws_root(&self, session: Option<&str>) -> PathBuf {
        match session {
            None => self.dot_sc.join("ws"),
            Some(name) => self.dot_sc.join(format!("ws-{name}")),
        }
    }

    /// `<session root>/cache-<i>` — workspace `i`'s P33 stat cache. Lives
    /// BESIDE the checkout dir (`<session root>/<i>/`), never inside it, so
    /// harvest's worktree read can't pick it up as an untracked file.
    pub fn ws_cache_path(&self, session: Option<&str>, i: usize) -> PathBuf {
        self.ws_root(session).join(format!("cache-{i}"))
    }
}

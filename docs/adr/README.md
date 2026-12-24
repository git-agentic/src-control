# Architecture Decision Records

This directory records the significant architectural decisions for src-control,
using a lightweight [Michael Nygard](https://cognitect.com/blog/2011/11/15/documenting-architecture-decisions)
format: **Context → Decision → Consequences → Alternatives considered**.

Each ADR is immutable once **Accepted**. To change a decision, add a new ADR that
supersedes the old one and update the **Status** line of the superseded record.

## Index

| ADR | Title | Status | Phase |
|-----|-------|--------|-------|
| [0001](0001-use-rust.md) | Implement in Rust | Accepted | foundation |
| [0002](0002-content-addressed-blake3.md) | Content-addressed objects keyed by BLAKE3 | Accepted | foundation |
| [0003](0003-snapshot-and-tag-model.md) | Snapshot-and-tag model over a Git-style staging model | Accepted | foundation |
| [0004](0004-crate-layout-and-dependency-rule.md) | Four-crate workspace with a strict dependency direction | Superseded by 0020 | foundation |
| [0005](0005-in-ram-vfs-over-fuse.md) | Pure in-RAM copy-on-write worktrees, not FUSE | Accepted | 1 |
| [0006](0006-memory-budget-and-eviction.md) | Bounded blob budget with LRU eviction and optional spill | Accepted | 1 |
| [0007](0007-git-interop-via-gix.md) | In-process Git interop via gix, quarantined in one crate | Accepted | 1 |
| [0008](0008-committed-secrets-envelope-encryption.md) | Native committed secrets via envelope encryption | Accepted | 2 |
| [0009](0009-key-management-and-authorization.md) | Recipient-based key management and authorization | Accepted | 2 |
| [0010](0010-secret-registry-and-opaque-wrapped-dek.md) | Secrets as a snapshot-side registry with an opaque wrapped DEK | Accepted | 2 |
| [0011](0011-persistent-store-and-working-tree.md) | Persistent loose-object store and git-like working tree | Accepted | 3 |
| [0012](0012-three-way-merge.md) | Three-way merge with a snapshot common ancestor | Accepted | 4 |
| [0017](0017-secret-scanner.md) | Accidental-plaintext secret scanner at commit time | Accepted | 5 |
| [0013](0013-remote-sync-model.md) | Remote sync via object + ref transfer over a pluggable transport | Accepted | 6 |
| [0014](0014-per-file-permissions-encrypted-paths.md) | Per-file permissions as encrypted paths (convergent encryption) | Accepted; new content superseded by 0043, rotation added by 0051 | 7 |
| [0015](0015-packfiles-and-gc.md) | Packfiles and reachability-based garbage collection | Accepted | 8 |
| [0016](0016-git-export.md) | Git export for round-trip interop | Accepted | 9 |
| [0018](0018-git-as-a-remote.md) | Git as a remote (bidirectional sync) | Accepted | 10 |
| [0019](0019-secret-lifecycle.md) | Secret/permission lifecycle (rotation + escrow) | Accepted; per-path rotation added by 0051 | 11 |
| [0020](0020-six-crate-workspace.md) | Six-crate workspace with a strict dependency direction | Accepted; crate set extended by 0042, 0045, 0046, 0058; `objio` spawns system `git` (0060) and `curl` (0068) | foundation |
| [0021](0021-durability-and-concurrency-hardening.md) | Durability and concurrency hardening for `.sc/` | Accepted | hardening |
| [0022](0022-ssh-native-transport.md) | sc-native network transport over SSH (trait-mirror wire protocol) | Accepted | 12 |
| [0023](0023-agent-workspaces.md) | Agent workspaces — vfs-backed sessions over the persistent store | Accepted | 13 |
| [0024](0024-history-editing.md) | History editing via replay + operation log | Accepted | 14 |
| [0025](0025-protected-merge-and-replay.md) | Protected merge & replay — perms-aware three-way with decrypt-on-demand | Accepted; reseal recipients gated by 0059 | 15 |
| [0026](0026-revocation-tombstones.md) | Revocation tombstones — durable prefix-rule revocation | Accepted | 16 |
| [0027](0027-bulk-rewrap-and-multi-escrow.md) | Bulk re-wrap and multiple escrow keys | Accepted; unaccepted targets skipped by 0059 | 17 |
| [0028](0028-network-git-remotes.md) | Network Git remotes (GitHub over https/ssh) | Accepted | 18 |
| [0029](0029-history-editing-polish.md) | History-editing polish — amend, resumable rebase, pick abort, merge replay | Accepted | 19 |
| [0030](0030-agent-sessions-and-automerge.md) | Agent sessions and auto-merge of clean results | Accepted; one-session rule superseded by 0056 | 20 |
| [0031](0031-hardening-consolidation.md) | Hardening & consolidation sweep — closing the P16–P20 review tail | Accepted | 21 |
| [0032](0032-signed-commits-provenance.md) | Signed commits & provenance | Accepted | 22 |
| [0033](0033-merge-ergonomics.md) | Merge ergonomics — conflict UX beyond markers | Accepted | 23 |
| [0034](0034-sparse-checkouts.md) | Sparse checkouts / sub-tree sharing | Accepted; private merge-in under sparse in 0044 | 24 |
| [0035](0035-streaming-transfer.md) | Streaming pack transfer (bounded-RAM, >4 GiB) | Accepted | 25 |
| [0036](0036-http-transport.md) | sc-native HTTP transport (`sc+http://`) | Accepted; gaps closed by 0040, 0041, 0042 | 26 |
| [0037](0037-partial-clone.md) | Partial clone (promisor store + prefix-scoped fetch) | Accepted; refusals lifted by 0048, 0049, 0050 | 27 |
| [0038](0038-agent-session-transcripts.md) | Agent session transcripts as CAS objects | Accepted | 30 |
| [0039](0039-security-hardening-sweep.md) | Security hardening sweep (audit fix-now items) | Accepted | 28 |
| [0040](0040-sc-http-access-control.md) | sc+http access control (read-only, fail-closed bind, bearer tokens) | Accepted; bind gate narrowed by 0042, token expiry and rotation in its addendum | 29 |
| [0041](0041-listener-resource-limits.md) | Listener resource limits (connection cap, session timeout, spool cap, accept backoff) | Accepted | 31 |
| [0042](0042-in-binary-tls-sc-https.md) | In-binary TLS — `sc+https://` via rustls | Accepted; CA validation 0054, pin management 0053 | 32 |
| [0043](0043-randomized-protected-encryption.md) | Randomized protected-path encryption (dual-read, randomized-write) | Accepted; rotate-for-paths built as 0051 | 33 |
| [0044](0044-per-branch-access-control.md) | Per-branch access control with opaque private branches | Accepted; sparse merge-in section (#240); private workspaces addendum (P41); reason 4 against opaque refs through Git reversed under an opt-in by 0060 and 0068 | 34 |
| [0045](0045-native-desktop-read-model.md) | Native desktop adapter and keyless read model | Accepted; piped incognito viewers added by 0065, 0066, 0076 | 35 |
| [0046](0046-wal-bucket-remotes.md) | Bucket remotes via an immutable-pack WAL + one CAS'd manifest | Accepted; compaction built as 0057; Git-carried store as 0060; native forge store as 0068; signed manifests as 0070 | 36 |
| [0047](0047-want-by-id-fetch-and-gap-fill.md) | Want-by-id fetch and explicit gap fill for partial clones | Accepted (built) | 37 |
| [0048](0048-presence-based-partial-clones.md) | Presence-based walks for partial clones | Accepted (built); 0055 adds a second kind of gap | 37b |
| [0049](0049-merge-on-partial-clones.md) | Merge on partial clones | Accepted (built) | 37c |
| [0050](0050-sessions-on-partial-clones.md) | Agent sessions on partial clones | Accepted (built) | 37d |
| [0051](0051-rotate-protected-paths.md) | Rotating protected paths (`sc rewrap --rotate`) | Accepted (built) | — |
| [0052](0052-secret-injection-by-fd.md) | Secret injection by file descriptor (`sc run --secrets-fd`) | Accepted (built); extended to `sc ws run` and `sc work` in P41 | — |
| [0053](0053-tls-pin-management.md) | TLS pin management (`sc tls`) | Accepted (built) | — |
| [0054](0054-tls-ca-validation.md) | CA-path validation for `sc+https://` | Accepted (built) | — |
| [0055](0055-blob-size-clone-filter.md) | Blob-size clone filter (`--filter blob:limit=<size>`) | Accepted (built) | 27 |
| [0056](0056-named-concurrent-ws-sessions.md) | Named and concurrent `sc ws` sessions and `sc ws refresh` | Accepted (built, including `sc ws refresh`) | 20 |
| [0057](0057-bucket-compaction.md) | Bucket remote compaction and gc (`sc remote compact`) | Accepted | 36 |
| [0058](0058-sc-forge-gitea-compatible-git-forge.md) | sc-forge: a Gitea-compatible Git forge (bare Git, recorded API subset) | Accepted; extended by 0060 (`refs/sc/*`), 0061, 0067, 0068 | 38 |
| [0059](0059-locally-accepted-recipients.md) | Locally accepted recipients: a seal wraps only to keys this clone accepted (`sc policy`) | Accepted | hardening |
| [0060](0060-git-carried-bucket-remotes.md) | Git-carried bucket remotes (`sc+git::<git-url>`): the bucket WAL stored as `refs/sc/*` in any Git repository | Accepted | 39 |
| [0061](0061-forge-agent-workflows.md) | Repository events, MCP, private verdicts and external checks | Accepted | Forge |
| [0062](0062-isolated-agent-execution.md) | Disposable Linux agent execution and signed receipts | Accepted | 42 |
| [0063](0063-agent-orchestration.md) | Review isolated proposals before harvesting | Accepted | 43 |
| [0064](0064-private-agent-proposals.md) | Review sealed agent proposals locally | Accepted | 44 |
| [0065](0065-agent-review-workflow.md) | Share a plan and review local comparisons | Accepted | 45 |
| [0066](0066-guided-agent-workflow.md) | Guide local agent work and retry one failed job | Accepted | 46 |
| [0067](0067-forge-browser.md) | Bundle a scoped browser dashboard with the forge | Accepted | 49 |
| [0068](0068-native-forge.md) | Native collaboration on sc-forge | Accepted; offline compaction added by 0069; signed history by 0070 | 50 |
| [0069](0069-native-storage.md) | Offline native forge maintenance | Accepted; preserves signed attestations per 0070 | 51 |
| [0070](0070-trusted-forge-history.md) | Client-pinned native forge history | Accepted; extended by 0071, 0072, 0073 | 52 |
| [0071](0071-publisher-rotation.md) | Native forge publisher rotation | Accepted; extended by 0072 | 53 |
| [0072](0072-trust-bundles.md) | Native trust bundles | Accepted | 54 |
| [0073](0073-private-pulls.md) | Native private pull requests | Accepted; extended by 0074, 0075, 0076, 0077 | 55 |
| [0074](0074-private-checks.md) | Encrypted checks for private pulls | Accepted; check workers added by 0077 | 56 |
| [0075](0075-review-thresholds.md) | Approval thresholds for private pulls | Accepted | 57 |
| [0076](0076-desktop-private-pulls.md) | Desktop view for private pulls | Accepted | 58 |
| [0077](0077-check-workers.md) | Trusted check workers | Accepted | 59 |
| [0078](0078-path-bound-files.md) | Bind protected files to their path | Accepted | — |
| [0079](0079-verified-private-branches.md) | Verify each private-branch version | Accepted | — |

See [`ROADMAP.md`](../../ROADMAP.md) for the phase sequence. ADR numbers are
assigned in creation order, so 0017 — the secret scanner — sequences as phase P5,
ahead of 0015–0016.

## Status legend

- **Proposed** — under discussion, not yet built.
- **Accepted** — decided and implemented. `Accepted (built)` is the same state
  stated explicitly: the ADR was written ahead of, or in steps with, its
  implementation (such as 37b-i and 37b-ii in ADR-0048, or ADR-0051 to 0054),
  and everything it decides has landed.
- **Accepted; … by ADR-NNNN** — still the record of its decision, but a later ADR
  changed a current fact (a refusal lifted, a deferred item built, a default
  narrowed). The body is left as written; read the pointer for today's behavior.
- **Superseded by ADR-NNNN** — replaced; kept for history.

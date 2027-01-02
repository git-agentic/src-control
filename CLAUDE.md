# CLAUDE.md — working guide for src-control

Read this before making changes. It captures what this project is, how it's
structured, and the conventions to keep it coherent over time.

## What this is

A next-gen version control system. Long-term thesis: a snapshot-and-tag model
(Jujutsu-inspired) with per-file permissions, native committed secrets, and
in-memory clones. We are **not** replacing Git wholesale — we build on / interop
with Git where it saves time.

MVP scope is two wedges:
- **Phase 1 (done):** in-memory virtual worktrees for parallel agents, with a
  bounded memory budget + eviction, leaving zero residual files on disk.
- **Phase 2 (built):** native committed secrets via envelope encryption,
  decrypted only in an authorized execution context.

Full design is in `ARCHITECTURE.md`; the rationale behind each major decision is
recorded as an ADR in `docs/adr/`. Keep them in sync when the design changes.

## Stack & tooling

- **Language:** Rust, toolchain pinned to 1.96.1 (`rust-toolchain.toml`, `rust-version`,
  and CI use the same tag; bump all three together). Rationale in ARCHITECTURE.md ("Why Rust").
- **Desktop:** Tauri v2 + React/TypeScript under `apps/desktop/`; frontend
  dependencies are bundled and remain presentation-only.
- **Edition:** 2021, inherited via `[workspace.package]`.
- **Key deps (pin latest stable; no LTS concept in Rust/crates):**
  `blake3`, `thiserror`, `hex`, `gix` (Git interop only), `clap`, `anyhow`.
  Phase 2 added RustCrypto AEAD (XChaCha20-Poly1305) + X25519 in `crates/crypto`
  (later extended with Ed25519 signing in P22, Argon2 password hashing for `sc-forge` in P38 and P-256
  verification for security keys, ADR-0081).
- Bump deps with `cargo add`/`cargo update`; do not hand-edit version pins to
  guesses. `gix` must keep its **default features** (it needs the `sha1`
  hashing feature — disabling defaults breaks `gix-hash`).

## Workspace layout & dependency rule

Crate roles are what `ls crates/` + each `Cargo.toml` say; the rules are what
matters. Strict dependency direction: top-level adapters `{cli, desktop} → repo →
{vfs, crypto} → core` (`gitio → core` is linked by `cli`, never by `repo`), with the separate leaf edges `repo → tlsio`
**and `repo → objio`** (`tlsio` and `objio` are leaves — each depends on no
other workspace crate, not even `core`). **`core` must never depend on Git,
worktrees, or crypto.** **`gix` must stay quarantined in `gitio`** — if you
find yourself reaching for `gix` elsewhere, add a function to `gitio`
instead. **RustCrypto must stay quarantined in `crypto`** — if you find
yourself reaching for it elsewhere, add a function to `crypto` instead.
**rustls/rcgen must stay quarantined in `tlsio`** — if you find yourself
reaching for TLS elsewhere, add a function to `tlsio` instead. **Object-store
SDKs must stay quarantined in `objio`** — if you find yourself reaching for
S3 elsewhere, add a function to `objio` instead. **`objio` also holds the `sc+git::` backend (P39), which spawns the system `git`
binary (never `gix`), and the `sc+forge::` backend (P50), which spawns `curl`
(≥8.3); the system `git` binary is spawned only by `gitio::bridge`, `objio`'s
git backend, and `forge`** (`repo` must not depend on `gitio`, and `repo` picks
the bucket backend). **`repo` must not depend on
`gitio`** — `cli` links both and passes imported snapshots down; `repo` stays
Git-agnostic. **`forge` (the `sc-forge` Git forge, P38, unix-only) is a third top-level adapter
and may link only `{crypto, core}`** — never `repo`, `vfs` or `gitio` (hosted
repositories keep Git and opaque native WAL data separate). Forge HTTP, SQLite and process supervision stay confined
to it, and password hashing and token generation live in `crypto`.
`crates/cli/tests/architecture.rs` enforces these edges and owners. Change it only
together with this section.

## Core invariants (do not break)

- **Content addressing:** every object's id is `BLAKE3(canonical_encoding)`.
  Encoding is length-prefixed and tree entries are sorted, so the same content
  hashes identically on any machine. If you change the encoding, you change all
  ids — treat it as a format break and update tests.
- **Blobs are `Arc<[u8]>`-shared.** Forking a worktree must not copy file
  content. Don't introduce a code path that deep-copies blob bytes per worktree.
- **Disk invariant is mode-scoped.**
  - *Ephemeral mode* (agents, `sc demo`, `sc secret-demo`): disk is touched only
    by `Worktree::checkout` and the optional spill backend, both removed on
    session teardown. Zero residual files after the session ends — this is the
    whole Phase 1 pitch. Guard it. Verified by `sc demo` and `demo/run_demo.sh`.
  - *Persistent mode* (`sc init` repos): disk writes to `.sc/` by design.
    `.sc/` is user-owned durable state (like `.git/`). Every `Store::put` in
    persistent mode writes to `.sc/objects/`; `switch` materializes the working
    tree; `commit` snapshots it. This is correct and expected behavior.
  The two modes compose in bounded ways: a `sc work` session (P13) is a
  bounded session *hosted by* a persistent repo. Public agents use a
  named recovery session under `.sc/` until harvest succeeds (P40). Sessions
  with injected secrets or an identity and protected prefixes stay ephemeral.
  Disposable Linux sandboxes (`sc ws sandbox` / `sc agent`, P42–P46) stream a
  snapshot archive into memory-backed container storage and write only local
  receipts/markers under `.sc/agent-<batch>/`. Otherwise a session is either
  ephemeral or persistent, never a mix.
- **Memory budget bounds resident blob bytes.** Trees/snapshots/secrets stay
  resident (small) and are not evicted. Only reconstructible blobs are evictable.
  Dirty overlay writes are pinned in the worktree and never spilled.
- **Without spill, over-budget inserts fail loudly** (`Error::BudgetExceeded`).
  Never silently drop data to stay under budget.

## Conventions

- Every public type/fn gets a doc comment explaining intent, not mechanics.
- Errors: per-crate `thiserror` enums; the CLI uses `anyhow`. Convert with `?`
  (a bare `return some_vfs_result;` won't coerce into `anyhow::Error`).
- Tests live in `#[cfg(test)] mod tests` next to the code. Every new behavior
  ships with a test. Tests that materialize to disk must clean up after
  themselves and assert the path is gone.
- Keep the CLI demo (`sc demo`) honest: it must end by proving zero residue, and
  `demo/run_demo.sh` provides an independent before/after filesystem diff.

## Commands

The full annotated command + demo reference (every `sc` subcommand, flag
semantics, and `demo/*.sh` proof script) lives in the **`sc-cli-reference`
skill** (`.claude/skills/sc-cli-reference/SKILL.md`) — load it before running
or scripting `sc`. The disk-invariant proofs to keep honest:

```sh
cargo run --bin sc -- demo --agents 4        # parallel-agent demo (must prove zero residue)
bash demo/run_demo.sh                        # independent zero-residue before/after diff
```

Set `CARGO_TARGET_DIR` to a path outside this folder to keep `target/` out of
the project tree if desired.

## Capability map (what's built, by phase)

All phases through **P59** (`v0.14.0`, including P37a–P37d, forge agent workflows `#440`, and ADR-0001 through ADR-0077) are built and tested. One line of current fact per phase; the
authoritative rationale and full semantics live in the linked ADR, the design
in `ARCHITECTURE.md`. The old per-phase narrative log this table replaced is
archived verbatim at `docs/archive/claude-md-phase-log-2026-07.md` — do not
treat the archive as current; where it disagrees with this file, the ADRs, or
the code, those win.

| Phase | Current state | ADR |
|---|---|---|
| P1 | In-RAM copy-on-write virtual worktrees; bounded blob budget + LRU eviction, optional spill; zero disk residue | [0005](docs/adr/0005-in-ram-vfs-over-fuse.md), [0006](docs/adr/0006-memory-budget-and-eviction.md) |
| P2 | Committed secrets: per-secret DEK (XChaCha20-Poly1305) wrapped per X25519 recipient; secrets are env vars, never files — `checkout` never materializes them; names are `[A-Za-z_][A-Za-z0-9_]*` minus loader/PATH/`SC_`/proxy-style variables (case-insensitive), enforced at add and again at injection (a bad name is skipped with a warning; a registry key must equal the sealed name); `sc run` injects into a child env, or onto a descriptor with `--secrets-fd N` (unix) | [0008](docs/adr/0008-committed-secrets-envelope-encryption.md), [0009](docs/adr/0009-key-management-and-authorization.md), [0010](docs/adr/0010-secret-registry-and-opaque-wrapped-dek.md), [0052](docs/adr/0052-secret-injection-by-fd.md) |
| P3 | Persistent `.sc/` repo: loose objects, branches, symbolic HEAD, single-writer lock, working tree; write-out paths restore the recorded executable bit (unix; #242; special bits are always cleared, `sc resolve` restores the chosen side's mode, and a swallowed chmod warns once; #243) | [0011](docs/adr/0011-persistent-store-and-working-tree.md) |
| P4 | Snapshot-DAG three-way merge; ff when possible; conflict markers + `.theirs` sidecars | [0012](docs/adr/0012-three-way-merge.md) |
| P5 | Commit-time secret scanner (pattern + entropy) hard-rejects plaintext secrets; `sc scan` preview; hash-scoped allowlist | [0017](docs/adr/0017-secret-scanner.md) |
| P6 | Local-path remotes: `clone`/`fetch`/`push`, remote-tracking refs, `Transport` trait | [0013](docs/adr/0013-remote-sync-model.md) |
| P7 | Protected paths: per-file encryption to a recipient set; unauthorized clones get ciphertext (sealing is randomized since P33) | [0014](docs/adr/0014-per-file-permissions-encrypted-paths.md) |
| P8 | Packfiles + sharded/zstd loose objects; `sc gc` reachability repack + grace-window prune; bulk-pack transfer | [0015](docs/adr/0015-packfiles-and-gc.md) |
| P9 | `sc export --to <git-repo>`: full branch history to Git objects; fails closed on encrypted content unless `--include-encrypted` | [0016](docs/adr/0016-git-export.md) |
| P10 | Local Git repo as a first-class remote via a persisted `git_oid ↔ sc_id` marks map | [0018](docs/adr/0018-git-as-a-remote.md) |
| P11 | `sc secret rotate` (fresh DEK) + escrow keys; rotation ≠ erasure (old ciphertext stays in history) | [0019](docs/adr/0019-secret-lifecycle.md) |
| P12 | ssh:// transport: framed stdio wire protocol, `sc serve --stdio`, client spawns `ssh` (`SC_SSH` overrides) | [0022](docs/adr/0022-ssh-native-transport.md) |
| P13 | `sc work --agents N [--name <base>]`: one-shot in-RAM agent workspaces, harvested to flat `<base>-<i>` branches (default `work`) | [0023](docs/adr/0023-agent-workspaces.md) |
| P14 | History editing: `cherry-pick`/`rebase` as replay; append-only `.sc/oplog`; `sc undo` (twice = redo) | [0024](docs/adr/0024-history-editing.md) |
| P15 | Protected merge/replay: ciphertext-id fast paths; `--identity` only for content-divergent protected paths; rules merge by union; secret registry replays | [0025](docs/adr/0025-protected-merge-and-replay.md) |
| P16 | Durable revocation: per-recipient epoch LWW tombstones; epoch tie resolves Revoked (fail-closed); snapshot tag 4 | [0026](docs/adr/0026-revocation-tombstones.md) |
| P17 | `sc rewrap`: one-commit bulk cutover of secrets + protected wrap lists to current recipients/escrow; escrow is a managed list; `--rotate` also re-seals every protected blob under a fresh key | [0027](docs/adr/0027-bulk-rewrap-and-multi-escrow.md), [0051](docs/adr/0051-rotate-protected-paths.md) |
| P18 | Hosted Git (GitHub https/ssh) via system-git mirror bridge (`SC_GIT` overrides); auth delegated to git | [0028](docs/adr/0028-network-git-remotes.md) |
| P19 | Resumable rebase (stop → resolve → `--continue`; one oplog record total), `cherry-pick --abort`/`--mainline <N>`, `sc amend` | [0029](docs/adr/0029-history-editing-polish.md) |
| P20 | Durable multi-invocation agent sessions: `sc ws fork/list/run/harvest/abandon` under `.sc/ws/`; harvest auto-merges, conflicts fall back to `work-<i>`. `fork --name <n>` opens a further named session in `.sc/ws-<n>/` (`--session <n>` on the other verbs; fallback branches and `SC_WORKSPACE` are `<n>-<i>`); sessions are harvested independently, first harvest wins; `ws run` releases the repo lock while the command runs; `sc ws open <name> [--setup <cmd>]` finds or forks a one-workspace session and prints only its path (setup runs until it has succeeded once, and only ever comes from the command line); `sc ws shell` prints the `scgo <name>` function for bash and zsh; `sc ws refresh [--session <n>] [--onto <branch>] [--identity <key>]` replays every live workspace's state (committed to a throwaway candidate, dirty files included) onto the new tip with the ADR-0049 engine, refusing the whole refresh before any write on a conflict, a running command, a scanner hit, a view gap or a user file in the way, then re-lays only the differing files in place (each re-checked against what was read just before it is touched) and moves the base last; an interrupted refresh leaves a `pending_refresh` marker, harvest refuses until `sc ws refresh` finishes it (#215) | [0030](docs/adr/0030-agent-sessions-and-automerge.md), [0056](docs/adr/0056-named-concurrent-ws-sessions.md) |
| P21 | Hardening sweep: in-progress guards on all policy ops, git-marks self-heal, abort protected-skip parity, ws `"landed"` status | [0031](docs/adr/0031-hardening-consolidation.md) |
| P22 | Signed commits: v2 identities (one seed → X25519 + Ed25519), signatures as CAS objects, `sc sign`/`sc verify [--require]` | [0032](docs/adr/0032-signed-commits-provenance.md) |
| P23 | `sc conflicts`/`sc resolve --ours\|--theirs`: whole-file conflict resolution without hand-edited markers | [0033](docs/adr/0033-merge-ergonomics.md) |
| P24 | Sparse checkouts: `.sc/sparse` local prefix spec; checkout-only (CAS keeps everything) | [0034](docs/adr/0034-sparse-checkouts.md) |
| P25 | Streaming pack transfer: bounded RAM on both sides, `ST_PACK_CHUNK` frames (`SC_PACK_CHUNK` tunes), two-pass atomic-after-verify ingest | [0035](docs/adr/0035-streaming-transfer.md) |
| P26 | `sc+http://` transport: `sc serve --http`, thread-per-connection, status-line-before-handshake opening | [0036](docs/adr/0036-http-transport.md) |
| P27 | Partial clone: `sc clone --filter <prefix…>`, `.sc/promisor`, `sc backfill [--all]`; wire `PROTOCOL_VERSION` 3 when added (6 now). Blob-size filter (#217): `--filter blob:limit=<size>` (combinable with prefixes; `blob:` is reserved) leaves out blobs of at least that size unless a ref tip reaches them, evaluated by the server (`GetPack.blob_limit`, wire v6); the gap is absence as in ADR-0048, `sc backfill <path>` or a lazy fill repairs it, `.sc/promisor-blob-limit` records limit and scope; `sc fetch` from the promisor origin sends the recorded limit again (`--no-blob-limit` opts out for one fetch); no object-count limit (rejected) | [0037](docs/adr/0037-partial-clone.md), [0055](docs/adr/0055-blob-size-clone-filter.md) |
| P28 | Security hardening: a max object size (default 256 MiB; `--max-object-size` / `SC_MAX_OBJECT_SIZE`, 2 MiB to 1 GiB) caps every untrusted transfer length; strict ref-name validation | [0039](docs/adr/0039-security-hardening-sweep.md) |
| P29 | `sc serve --http` access control: bearer tokens (`sc serve token add [--expires]`/`rotate`/`remove`/`list`; an expired token gets the same 401 as an unknown one), `--read-only`, fail-closed non-loopback bind gate | [0040](docs/adr/0040-sc-http-access-control.md) |
| P30 | Sealed agent-session transcripts: `sc transcript attach/show/list/sign/drop`, always-encrypted body, gc-coupled index; `--no-transcripts` on fetch/clone/push (client-side, per command); drop = grow-only tombstone (a bare `Transcript` object, no wire change), kept by gc, hides the body from fetch/reindex; retained signed tombstones ride a transfer when their snapshot is in it or was collected by the sender, only verifying signatures are indexed, and held-but-untrusted tombstones are re-judged from `.sc/transcript-pending` when the trusted-signer set changes (#230); the signature index (`.sc/signatures.v2`) holds one slot per (target, signer) so attacker-made keys cannot crowd out a drop (#257), and serve-path index updates take a short `.sc/index.lock` distinct from the repo lock (#260) | [0038](docs/adr/0038-agent-session-transcripts.md) |
| P31 | Listener resource limits: `--max-connections`, `--timeout`, `--max-pack-size` (both transports), capped read-only drain, accept backoff; later `--max-conn-bytes` per-connection write budget (#233) | [0041](docs/adr/0041-listener-resource-limits.md) |
| P32 | In-binary TLS: `sc+https://` via leaf crate `tlsio`; accept-new TOFU pinning (`sc tls list/forget/pin/path` manages the pin file); `SC_HTTPS_CA_FILE`/`SC_HTTPS_CA=system` validate against a CA instead; client connect/handshake bounded; public plaintext bind no longer justified by tokens alone | [0042](docs/adr/0042-in-binary-tls-sc-https.md), [0053](docs/adr/0053-tls-pin-management.md), [0054](docs/adr/0054-tls-ca-validation.md) |
| P33 | Randomized protected sealing (fresh DEK + nonce; `RANDOMIZED` perms bit); dual-read of pre-P33 convergent ciphertext; per-checkout keyed stat cache; `sc rewrap` upgrades convergent blobs at the tip | [0043](docs/adr/0043-randomized-protected-encryption.md) |
| P34 | Private branches: ref points at a sealed-branch manifest; every commit/tree/blob individually sealed (copy-on-write) under a per-branch KEK wrapped per recipient + escrow; `sc branch --private/grant/revoke/publish`; opaque to non-recipients (content, paths, messages); grant O(1), revoke rotates the KEK; publish replays to public with a scanner gate; git bridge + private→public integration refused; `PROTOCOL_VERSION` 4 when added | [0044](docs/adr/0044-per-branch-access-control.md) |
| P35 | Native Tauri desktop browser: opens `.sc` repositories through `scl-repo`, shows local/remote refs, all-parent snapshot DAG + provenance, public trees and first-parent diffs; protected content is locked and private branches remain opaque; no mutation or identity surface | [0045](docs/adr/0045-native-desktop-read-model.md) |
| P36 | Bucket WAL remotes (sc+wal://, sc+s3://): immutable packs + CAS'd manifest, checkpoints + log-tail cold start, bucket-backed `sc serve --store` with disposable instances; `get_pack` serves signatures, transcripts and signed drop tombstones by decoding the on-chain packs (#229, no format change); `sc remote compact <name> [--dry-run] [--prune-expire 24h]` (#216) merges small packs behind one manifest CAS, then deletes log entries, checkpoints and unreferenced packs behind an aged-checkpoint cutoff, readers restart on a moved manifest, no format or wire change | [0046](docs/adr/0046-wal-bucket-remotes.md), [0057](docs/adr/0057-bucket-compaction.md) |
| P37a | Want-by-id fetch: batched `GetObjects` verb (added in wire v5), opt-in `.sc/promisor-lazy`, `sc cat <ref>:<path>` fills only the absent trees and blob on its path; `Store::get` stays network-free; sealed objects refused by kind; sparse widen and the lifted P27 refusals are P37b | [0047](docs/adr/0047-want-by-id-fetch-and-gap-fill.md) |
| P37b-i | Presence-based partial clones: push, verify and gc walk what the store holds (`reachable_objects_partial`), not the fetch filter; push checks every gap id against the destination before sending; a view gap fails with `GapInView` before any write (preflight at the top of `materialize`, plus `undo` and `sparse set`); a partial clone fetches from its origin only. 37b-ii: on a lazy, online clone `ensure_view` fills the view closure by id before switch, fast-forward, undo and `sparse set`, `sparse set` may widen past the filter, a by-id reply is capped at `min(--max-pack-size, 2 GiB)` (a constant since #213, independent of the object cap) and a refused batch is split. | [0048](docs/adr/0048-presence-based-partial-clones.md) |
| P37c | Merge, cherry-pick and rebase on a partial clone: a tree-recursive engine (`merge_trees`) carries a subtree by id when the sides agree and no protection rule applies, reads only where they differ or a rule intersects, and on a lazy, online clone fills what it asks for by id outside the store lock (a non-lazy clone gets the gap error with `sc backfill <path>`); a carried protected subtree keeps the complete input wrap union; a conflict inside the view is marked and resolved like on a full clone (`sc conflicts`/`sc resolve`/`merge --abort`/`sc commit`; the out-of-view part is grafted from the decided root), while a conflict outside the view, or a result that must be sealed outside it, is refused before any ref, merge-state or working-tree change (fetched objects stay). A subtree identical on all three sides is carried even under a protection rule. Cherry-pick and rebase use the same engine (`replay_commit`): the fold's accumulator may hold absent subtrees, the view is filled before the final write, and a stopped pick or rebase keeps its carried subtrees in the decided root. Mode-only edits now merge and a file/directory collision fails before any write, on full clones too. | [0049](docs/adr/0049-merge-on-partial-clones.md) |
| P37d | Agent sessions on a partial clone: `sc ws fork`/`run`/`harvest`/`abandon` and `sc work` work; a workspace or agent sees the host's sparse view only (`sc work` no longer gets a complete tree there), the view closure is filled (lazy, online) or refused with the gap error before anything is written, a workspace commit grafts the out-of-view subtrees from the base without reading them, and harvest lands through the ADR-0049 merge (any conflict falls back to a `work-<i>` branch as on a full clone) | [0050](docs/adr/0050-sessions-on-partial-clones.md) |
| P38 | Gitea-compatible forge over bare Git and smart HTTP: recorded API subset, scoped auth, protected merges, maintenance and container operations; 24 recorded scenarios and six first-consumer acceptance scenarios pass. Ordinary Git branches have no native `.sc/` features. See P39 for the carrier and [0061](docs/adr/0061-forge-agent-workflows.md) for events, MCP, private reviews and external checks. | [0058](docs/adr/0058-sc-forge-gitea-compatible-git-forge.md) |
| P39 | `sc+git::<git-url>` remotes: the bucket WAL stored as one parentless commit per key at `refs/sc/<key>` in any Git repository (system `git` via `objio::GitBucket`, lease CAS, no `+` refspec), so private branches, protected paths and secrets travel through a Git host (local bare repo, sc-forge, and a private GitHub repository; GitHub round trips make it slow: ~1 min for a first small push); private-branch push needs per-remote `--allow-private-branches`; `remote compact` works on it (first-sighting age record, leased deletes; ADR-0057 addendum); `sc serve --store sc+git::` serves it and refuses private-branch objects unless the operator passes `--allow-private-branches`, and every fetch runs under a download watchdog; sc-forge accepts `refs/sc/` | [0060](docs/adr/0060-git-carried-bucket-remotes.md) |
| Forge (#440) | Forge agent workflows: resumable repository event feed (`GET /sc/events`, schema 7), private manifest verdicts (`POST /sc/reviews`), shared `sc forge` / `sc mcp` tools, `sc watch` event stream, and external Docker CI check (`crates/forge/ci/check.sh`, 1 MiB output cap + bounded cleanup in #500) | [0061](docs/adr/0061-forge-agent-workflows.md) |
| P40 | Recovery and release readiness: `sc ws relocate`, `sc doctor`, failed public harvest recovery sessions, recipient preflight, backup/restore rehearsal, and verified Linux amd64 candidate qualification | [UPGRADES](docs/UPGRADES.md) |
| P41 | Private agent workspaces: `sc ws fork` / `sc work --private-recipient <id>` (one per agent matching active identity), Unix `--secrets-fd` + `--secret` explicit grants, optional signed sealed transcripts, harvest to separate recipient-only private branches | [0044](docs/adr/0044-per-branch-access-control.md), [0052](docs/adr/0052-secret-injection-by-fd.md) |
| P42 | Isolated agent execution: `sc ws sandbox` runs checks/proposals in disposable Linux Docker containers (`--network=none`, read-only root, tmpfs `/work`, 64 MiB USTAR archive, fd 3 `--secret` grants) and emits signed JSON receipts verified by `sc verify-execution` (4 MiB / field-bounded parser in #502) | [0062](docs/adr/0062-isolated-agent-execution.md) |
| P43 | Public agent orchestration: `sc agent --plan <plan.json>` (`run`/`status`/`review`/`accept`/`mcp`) runs 1–8 parallel isolated jobs on a pinned public snapshot from a plan outside the repo, writes receipts under `.sc/agent-<batch>/`, and harvests one reviewed receipt by full digest to `agent-<digest>` | [0063](docs/adr/0063-agent-orchestration.md) |
| P44 | Private agent proposals: `sc agent` on a pinned private manifest with per-job `private_recipient` grants, sealing receipts to runner + reviewer, `sc agent push` to opted-in `sc+git::`/`sc+forge::` origin (`mcp --allow-push`), and `accept` creating a reviewer-only `<proposal>-<slot>` branch | [0064](docs/adr/0064-private-agent-proposals.md) |
| P45 | Agent review workflow & plan sharing: `sc agent setup`/`share`/`receive <proposal> --digest <batch>`, `run --approve-plan <batch>`, `sc watch --plan` + MCP progress notifications, `review --interactive` and `review --compare \| scl-desktop --agent-review` | [0065](docs/adr/0065-agent-review-workflow.md) |
| P46 | Guided agent workflow: interactive `sc agent start`, plan discovery `sc agent status [--dir]`, `sc watch --plan \| scl-desktop --agent-watch`, single-failure `sc agent --plan <p> retry <agent> --out <file>`, and `demo/run_agent_demo.sh` | [0066](docs/adr/0066-guided-agent-workflow.md) |
| P47 | Forge resource limits: preserves live password-failure counters at capacity in `sc-forge` and adds opt-in `--max-transports-per-user` and `--owner-storage-bytes` admission limits | [FORGE-OPERATIONS](docs/FORGE-OPERATIONS.md#sharing-the-forge) |
| P48 | Self-hosted forge distribution: Linux amd64 `sc-forge` Docker archive + runtime inventory in the signed candidate (`release/README.md`), loopback-bound Compose quickstart, upgrade/restore rehearsal | [FORGE-OPERATIONS](docs/FORGE-OPERATIONS.md#local-compose-quickstart) |
| P49 | Forge browser: embedded HTML/CSS/JS dashboard in `sc-forge` (3 static assets) for browsing ordinary Git repos/PRs/checks and reviewing/merging via authenticated API routes (`X-SC-Actions`, `X-SC-Head`, `X-SC-Base`, live `/sc/events`) | [0067](docs/adr/0067-forge-browser.md) |
| P50 | Native forge: direct WAL bucket storage on `sc-forge` via `sc+forge::https://host/owner/repo` (`objio::ForgeBucket` via `curl >=8.3`, `/sc/native/{hex-key}`, 64 MiB ceiling with pack splitting on 413, stored in `repos/<id>.git/.sc-native/` separate from Git) | [0068](docs/adr/0068-native-forge.md) |
| P51 | Offline native forge maintenance: `sc forge-storage --data-dir <dir> --repo-id <id> [--apply]` inspects, verifies, compacts, and sweeps aged debris in a stopped forge's native store under its exclusive data lock (dry by default) | [0069](docs/adr/0069-native-storage.md) |
| P52 | Client-pinned native forge history: signed `SCWT` v1 manifests + 160-byte `attest/<id>` chain (`sc-forge-refs-v1`) enrolled per URL via `sc forge-trust` (`SC_FORGE_SIGNING_IDENTITY` signs pushes), detecting rollback/replay and preserved through compaction | [0070](docs/adr/0070-trusted-forge-history.md) |
| P53 | Native forge publisher rotation: `sc forge-trust --rotate-from <pin> --signer <keys>... [--pin <new>]` replaces the full publisher set without moving branch tips, using 192-byte policy-bound attestations (`sc-forge-refs-v2`, `v2 ` pin marker) | [0071](docs/adr/0071-publisher-rotation.md) |
| P54 | Native trust bundles: `sc forge-trust --export`/`--compare`/`--import --confirm` exchange independently authenticated JSON checkpoints across clients (including missed rotations), plus `--status --json` and read-only `trust_status` tool | [0072](docs/adr/0072-trust-bundles.md) |
| P55 | Native private pull requests: encrypted signed review journals on `sc-pr-<32-hex>` branches (`sc-private-pull-v1`, max 256 events, client-side target-relative diff/squash, atomic manifest+target publication) via `sc forge` / `sc mcp --private-pulls` (`SC_FORGE_REVIEW`) | [0073](docs/adr/0073-private-pulls.md) |
| P56 | Encrypted checks for private pulls: pinned Docker check (`image`/`command`/`seconds`) signed into the opening event, executed locally via `sc forge private_check` / `sc mcp --allow-write --private-pulls --allow-checks` on the proposed squash, binding signed start + result to the checked root before merge | [0074](docs/adr/0074-private-checks.md) |
| P57 | Approval thresholds for private pulls: multi-reviewer policies (`reviewers` up to 16 + `approvals` threshold; absent fields omitted for single-reviewer compatibility); latest verdict per reviewer, any open objection blocks merge | [0075](docs/adr/0075-review-thresholds.md) |
| P58 | Desktop private pulls: `sc forge private_report \| scl-desktop --private-pulls` renders verified open pulls, events, check logs, and diffs in keyless incognito desktop mode (16 MiB report cap, 5,000 diff lines/file cap, control/bidi escaping) | [0076](docs/adr/0076-desktop-private-pulls.md) |
| P59 | Trusted check workers: optional `workers` role in private pull policies (runs checks only, cannot approve/merge; excludes reviewer execution when set) + `sc forge-worker` contention-safe loop with local claim-takeover timer and max 10 starts per reviewed pair | [0077](docs/adr/0077-check-workers.md) |

## Standing boundaries & gotchas

Cross-cutting current facts that bite. Security boundaries are consolidated in
`docs/THREAT-MODEL.md` — read it before touching anything crypto- or
transport-adjacent. The rest, imperatively:

- **Wire protocol is version 6** (bumped from 5 in #217 for `GetPack.blob_limit`,
  ADR-0055; 4 to 5 in P37 for the additive `GetObjects` verb; 3 to 4 in P34 for
  the sealed-branch object kinds). Servers and clients upgrade together: every
  mixed pair fails closed at the handshake, ssh remotes included (they run the
  remote host's own `sc` binary). The max object size (`scl_core::max_object_size()`, default 256 MiB;
  `sc serve --max-object-size` and `SC_MAX_OBJECT_SIZE` set it, range 2 MiB to
  1 GiB, out of range aborts startup, ADR-0039 addendum) guards the
  transfer path only — a larger blob commits locally but fails every
  subsequent push/fetch/clone at the receiver. There is no negotiation: each
  receiver applies its own cap, so it must admit the objects it receives. Never inline a size in a new length guard; read the accessor.
- **Writes are budgeted per connection (#233).** `sc serve --max-conn-bytes`
  (default `--max-pack-size` plus the max object size; must be > 0 and at least
  both) counts `PutObject` bytes (structural objects included, `blob_size` 0 or
  not) and, per `PutPack`, the larger of its spool bytes and the decoded bytes
  held (structural records; every record on a `--store` bucket); the default
  (~16.25 GiB) does not bound RAM, lower it with `--max-pack-size`; exceeding it replies `ConnectionBudgetExceeded` (`EC_BUDGET`, no
  version bump) and closes the connection. Reads are not budgeted. A new
  object-write verb must charge `ConnBudget` in `serve_session`.
- **The P35 desktop app is a keyless, read-only top-level adapter.** In browser
  mode its renderer has five typed repository commands plus `agent_input` mode
  dispatch, no general filesystem/shell capability, and no DTO field capable of
  carrying protected ciphertext or identity material. Use `Inspection::query`
  for every read (#400, ADR-0045). Its three stdin-piped viewer modes
  (`--agent-review` P45, `--agent-watch` P46, `--private-pulls` P58) launch an
  incognito WebView with `agent_input` only (no repo or dialog commands), refuse
  dev mode and TTY stdin, and cap stdin at 16 MiB (10 × 512 B lines for watch).
  Writers own signature migration and pending transcript decisions. Upgrade
  concurrent writers together and never unlink `.sc/inspection.lock` or
  `.sc/index.lock`.
- **Partial clones refuse `sc export`, `sparse disable` and an empty `sparse set` (both are allowed on a size-only `AllPaths` clone, ADR-0055), on a non-lazy clone a `sparse set` outside the filter, `sc rewrap`,
  `sc grant`/`revoke`, creating, switching to or leaving a private branch, a merge, cherry-pick or rebase whose conflict lies outside the view (a `.theirs` sidecar sits beside its conflicted path, so it is in view whenever that path is; ADR-0049) (no ref, state or working-tree change; on every clone, a conflict stop that needs sealing outside the view is refused the same way), `sc push` to a git remote, and
  `sc fetch` from any native remote but the promisor origin.** `sc merge`, `sc cherry-pick` and `sc rebase` work, including conflicts inside the view (P37c). `sc ws` and `sc work` work too (ADR-0050): workspaces and agents see the clone's view only, and harvest lands through the same merge. `sc backfill --all`
  converts to a genuine full clone and re-enables them. The filter records what
  a clone *asked for*, not what is present: after a fetch an in-filter object
  can be absent. On a lazy, online clone a switch, fast-forward, rebase, undo
  or `sparse set` fetches what its view needs by id first; on a non-lazy or
  offline clone it fails with `GapInView` (nothing changed) and names the
  `sc backfill <prefix>` that repairs it.
  A `--filter blob:limit=<size>` clone (ADR-0055) is partial too: a blob of at
  least that size is left out unless a ref tip reaches it, tips are complete at
  clone time only, a later fetch can bring one that points at a gapped blob, and
  with a limit the gap errors name the file's own path (`GapBySize`, or
  `GapInView` with the limit as a cause). A size-only clone has an `AllPaths`
  scope and a full sparse view, and a lazy one still fills on switch, undo, merge
  and replay. `sc fetch` from the promisor origin sends the recorded limit (only
  the limit, never the prefixes), so later growth stays bounded and every fetched
  tip stays complete (except a blob the clone already gapped, which a reverting
  tip names without it: `GapInView`); `sc fetch --no-blob-limit` sends none for that command. A
  limited fetch records no remote-tracking ref for a private branch, as clone
  does; `--no-blob-limit` receives them. There is no
  object-count limit (ADR-0055 decision 10).
- **Bucket remotes hold public content plaintext at rest** — bucket ACL is
  the perimeter (sealed content stays ciphertext, unchanged); partial-clone
  `filter` against bucket remotes is refused.
- **`sc+git::<git-url>` (P39, ADR-0060) stores the bucket WAL as `refs/sc/*` in a
  Git repository.** The prefix `sc+git:` is reserved: only `sc+git::<inner>`
  parses (inner: `https://`, `http://`, `ssh://`, `file:///abs`, scp-form or an
  absolute path; no password in the URL, no `git://`, no `::`), `--git` is an
  error on it and it never reaches the P18 bridge. Pushing a private branch needs
  the per-remote opt-in `--allow-private-branches` (`remote add`/`clone`;
  enforced in `repo`, refuses before any upload); protected paths and secrets
  need none. `sc serve --store` serves it behind a server-side gate (next bullet).
  `sc remote compact` works on it with its own age source (a Git host has no
  trustworthy object age): a first-sighting record at
  `refs/sc/compact/sightings` (`<secs> <oid> <key>`, generation-aware, strict
  decode: a bad record blocks the run, a time over five minutes ahead of the
  compactor's clock is refused), leased deletes (`Bucket::delete_leased`), and
  an uncached manifest read before every delete call. The first run
  deletes nothing it did not already see (zero grace: a first sighting is
  immediately old); run it from one host (clocks). Every git call goes through
  `objio::GitBucket` with a scrubbed environment; CAS is `--force-with-lease`,
  never a `+` refspec, and a rejected push is classified by re-reading the ref.
  **Everyone with push to the Git repository holds bucket put and delete** (no
  versioning; wider than S3), branch protection does not cover `refs/sc/*`, and
  rewind stays the tracked follow-on. **Deleting a ref is not erasure** (hosts
  and forks may keep objects by id). Public content is plaintext, and private
  branch names, recipient ids and sizes are readable by every reader of the
  repository. A killed process can leave `sc-git-bucket-<pid>-<random>` in the
  temp dir (`sc serve` keeps it under the serve home's `.sc/tmp/`, locks
  `<cache>/.owner.lock` for the bucket's life, and reaps at startup the caches
  whose lock is free, unix). Validated on a private GitHub repository (2026-11-21, ADR-0060): custom refs, lease CAS, filtered fetch and compaction behave as on sc-forge; GitHub size limits and rulesets were not exercised.
- **`sc serve --store sc+git::<url>` (ADR-0060) refuses private-branch objects
  unless the operator passes `--allow-private-branches`** (refused on any other
  store). The gate is `BucketTransport.refuse_sealed`, set by `open_for_serve`:
  `put_pack` stops at the first object of a sealed-branch kind (`Sealed`,
  `Manifest`, `transport::is_sealed_branch_object`) before `upload_pack`,
  `put_object` refuses before staging, and `update_ref` refuses a manifest tip
  even when it already sits on the chain; the error is `InvalidArgument`
  (`EC_OTHER`, no wire change) and a client cannot lift it. The daemon needs
  non-interactive git auth. A mutable-key read is one `git fetch` of exactly
  `refs/sc/<key>` under protocol v2 (the host filters the advertisement; negative
  refspecs stop git's abbreviation rules from letting a branch or tag stand in
  for the key). Every fetch runs under a watchdog (`fetch.unpackLimit=1`, the
  growth of `objects/pack` polled from 2 ms backing off to 50 ms): killed over the
  budget (the key's value cap plus 0.1% and 1 MiB, 2 GiB for a family; a family
  over its budget is discarded and read one fetch per key, remembered per
  instance, so a big store can still compact) or after 120 s with no progress,
  what it added removed. The bound is disk per fetch, not
  RAM inside `index-pack`, not the total cache, and not the refs a family fetch
  writes. Only serve mode on unix bounds disk against a hostile HTTP host: git
  runs under a `/bin/sh` group leader that holds a stdin pipe only sc has and
  writes git's exit code to `<cache>/.fetch-status-<n>`; when the fetch ends (a
  normal exit or any breach) sc closes the pipe and the leader kills the whole
  group with its builtin `kill`, so every helper that stays in git's process
  group, including one that outlives git, dies (the group also ends when `sc serve`
  exits, since the leader's stdin closes). That builtin is the only group kill: sc
  runs no external `kill` and signals no group id. The leader must be seen running
  when its stdin closes and to end by SIGKILL (its own group kill); otherwise
  (killed from outside first, another exit, or still there after 5 s) the fetch is
  an error even if git succeeded, and its helpers may survive. 126 or 127 from `/bin/sh` is the "cannot run
  git" error. A helper that leaves the group (`setsid`: an ssh `ControlPersist`
  master, a credential-cache daemon) escapes; the status file trusts local
  executables; `SC_GIT` is resolved by `/bin/sh` through `command --`, with
  `SHELLOPTS`, `BASHOPTS`, `BASH_ENV`, `ENV` and `BASH_FUNC_*` removed from its
  environment (so no shell functions). The CLI and Windows spawn git directly and kill git alone, and the
  helpers that write the pack may keep writing; so may any helper that outlives
  git's exit there. Only fetches are watched; `ls-remote` and push are not.
- **`DirBucket` (`sc+wal://<dir>`) is a single-host, single-owner backend (#264).**
  Its CAS takes an OS advisory file lock (`File::lock`: `flock` on unix,
  `LockFileEx` on Windows) on `<root>/.cas-lock`, a file that is never removed and
  is opened for writing. `lock()` waits without a timeout, so a holder that
  stalls (a suspended process, a hung filesystem) blocks every writer of that
  directory until it lets go; the OS drops the lock if the holder dies. Do not
  run binaries from before and after #264 against one directory at once: the old
  create-exclusive lock and the new lock do not exclude each other (an update can
  be lost, and an old binary can fail with "cas lock stuck"). `flock` on NFS and
  similar is unreliable, so keep it on a local filesystem; use `sc+s3://` when
  several machines write (ADR-0046, THREAT-MODEL).
- **`sc remote compact` deletes bucket objects** (ADR-0057): it needs bucket
  list and delete rights, which pushers and `sc serve --store` instances should
  not hold. It advances the manifest only through the normal CAS (one no-op
  entry plus a checkpoint) and never deletes what the current chain names. Keep `--prune-expire` well above any push's duration (default
  24h): a writer stalled longer than that between uploading a pack and its
  commit can still lose the pack (the leases follow-on closes it). On every
  backend the manifest is read uncached before every delete call (a busy remote
  can defer cleanup to a rerun); on an `sc+git::` remote every pusher also holds
  delete.
  `--dry-run` writes and deletes nothing but still downloads and decodes every
  candidate pack, so on S3 its download egress and read requests match a real run (the uploads,
  CAS and deletes it skips are the rest).
- **`sc serve --store` still requires a local serve home with `.sc/`** —
  tokens, TLS identity, and pack spills live there; the bucket holds all
  served content.
- **Protected sealing is randomized since P33.** Pre-P33 convergent ciphertext
  dual-reads forever and stays equality-confirmable forever (rotation ≠
  erasure). Identical independent edits on two branches now genuinely
  conflict; identical plaintext at two paths no longer dedups.
- **`sc protect <existing-prefix> --to <new>` does NOT grant the new recipient
  access to already-committed unchanged content** — unchanged files carry
  their prior wrap list. Use `sc grant` (or `sc rewrap`) to add a recipient to
  existing content. Fails safe: under-grants, never over-grants.
- **`sc rewrap` is content-changing when it upgrades** still-convergent blobs
  to randomized, or with `--rotate`; only a plain rewrap over an all-randomized
  tip is policy-only.
- **`.sc/local-key` and the per-checkout protected caches
  (`.sc/protected-cache`, `<ws session root>/cache-<i>`) are never committed and never
  transferred.** Cache saves are best-effort and ordered after ref moves; a
  cache failure may cause a spurious re-seal but never wrong content. A lost
  record also removes the check on where a checked-out file came from (ADR-0078). The key
  is owner-only on unix (`0600`) and Windows (single-ACE protected DACL, from the first byte;
  `crates/core/src/winacl.rs` behind `scl_core::owner_only`, the one creation primitive); other
  targets, or a failed Windows ACL call, keep default permissions and warn once (#214). The
  `sc keygen` identity and the TLS serve key use the same primitive (#281); `tlsio` is a leaf, so
  `load_or_mint` takes the creator from `repo` (`load_or_mint_serve_identity`) and never calls
  core. `windows-sys` and the sole Windows `unsafe` live in `scl-core` only.
- **A seal wraps only to recipients this clone accepted (ADR-0059).** Rules,
  secret wrap labels and private-branch KEK labels are repository data, so
  `.sc/accepted-recipients` (local like `.sc/local-key`: atomic write under the
  repo lock, never committed, packed or transferred, ignored by gc; ws/work use
  the host's) lists the keys accepted per scope (full key for `path:<prefix>`,
  id for `secret:<NAME>` and `branch:<name>`; local `[escrow]` counts everywhere).
  `protect::encrypt_protected` (commit, merge, replay, publish), `sc protect`
  (before either of its ref moves), `secret_rotate`, `rewrap` (skip, non-zero exit)
  and `branch_revoke` refuse before writing when a key is not accepted; a carry
  that copies existing wraps is not a seal. Only keys named on the command line
  auto-accept (`protect --to`, `grant`, `secret add|grant|rotate`, `branch
  --private --to|grant`); the record starts empty per clone; `sc policy
  accept|forget` work while a merge/pick/rebase is stopped. A new seal site must
  go through the gate. A test or demo that seals in a clone to a key it did not
  name accepts it first.
- **Revoke is standing-only.** A revoked recipient keeps decrypting ciphertext
  sealed before the revoke (they hold the old wraps); cryptographic cutover is
  `sc rewrap --rotate` at the tip (fresh key per protected blob; a plain
  `sc rewrap` only replaces wrap lists) plus rotating the underlying credential.
  History keeps the old ciphertext (rotation is not erasure).
- **The signature index is `.sc/signatures.v2` (#257).** `.sc/signatures` is the
  pre-#257 file, kept only for the one-time import (an import that failed is retried on later
  ingests). Do not run an older binary's
  `sc gc` on a repo this build has signed in or ingested into: it roots only the
  legacy file and sweeps the signatures v2 lists (ADR-0038).
- **The oplog is local-only** (like a reflog) — it never travels over
  fetch/push/clone. `sc undo` twice = redo (with a private branch checked out it needs `--identity`); undoing the initial commit is
  refused.
- **Local branch names are flat** — the ref grammar reserves `name/branch` for
  remote-tracking refs. (Private branches obey the same grammar — the demo
  uses `hotfix-CVE-1234`, not `hotfix/CVE-1234`.)
- **Private branches (P34) are the one branch kind whose ref points at a
  manifest, not a snapshot.** They are opaque to non-recipients (content,
  paths, messages, DAG shape); only the branch name, sealed-object count/
  sizes, recipient ids, and public fork point leak. `commit`/`status`/`diff`/
  `log`/`switch` need `--identity`; every snapshot-assuming op (`amend`,
  `protect`, `secret *`, `rewrap`, `sparse *`, public `ws`/`work`, `transcript
  attach`, `sign`, creating a child branch) refuses on a private branch; and
  integrating a private branch INTO a public one (merge/cherry-pick/rebase
  from it, or git export/push) is refused everywhere except `sc branch
  publish`. Merging a public branch IN is allowed (keeps an embargo current);
  its completion re-derives the merge outcome for paths it cannot read from
  disk (out of view, or protected and skipped) instead of carrying the prior
  tip, and under a sparse spec set on the public branch its conflict stop lays
  out in-view files only and refuses an out-of-view conflict before any write (#240; no decided root, it would be unsealed).
  A stopped private merge records `.sc/CONFLICT_PLAINTEXT` and
  `.sc/CONFLICT_SIDECARS` like the public stop (completion leaves sidecars out of
  the sealed tree and removes them), and `merge --abort` needs `--identity` (a
  keyless or non-recipient abort refuses, leaving the stop intact) and restores
  the private tip's checkout (#246). Abort replays the merge in memory to
  check ownership (#398). Move edited tracked files, recreated files and
  changed sidecars aside before retrying. Edited additions stay on disk and
  are reported. Use an identity that can read the stop's protected content.
  `sc branch revoke` rotates the KEK but a recipient who already fetched keeps
  the old manifest (rotation ≠ erasure). **Keep identity files outside the
  working tree** — a key committed under a private branch is sealed in and
  vanishes on the next switch.
- **A signature binds identity to a snapshot id, not a branch position.**
  `amend`/`rebase`/`merge` results start unsigned by design — re-sign after
  (`sc sign <ref>`).
- **Secret injection is an authorized local process context, NOT isolation:**
  same-user processes, crash dumps, and shell wrappers can observe the child
  env. The parent's buffer is zeroized; the child's copy cannot be.
  `sc run --secrets-fd N` (ADR-0052, unix) keeps the secrets out of the
  environment (they arrive on fd N as NUL-terminated `NAME=VALUE` records,
  `SC_SECRETS_FD` names it): hygiene against env dumps and inheritance, still
  not isolation. With `--with-secrets`, `sc ws run` and `sc work` default to
  the environment on public branches. Private sessions require descriptor
  mode. Descriptor mode requires explicit grants via `--secret NAME`
  and `--secret INDEX:NAME` respectively.
- **Sparse is checkout-only** (a spec set on a public branch still applies on a
  private one, where `sparse set` is refused), and a stopped merge/pick/rebase writes no
  conflict marker or sealing-input plaintext outside the view: an out-of-sparse
  conflicted path or sealing input refuses with a `sc sparse set` hint before
  any write (ADR-0034, #210). While a merge/pick/rebase is stopped, `sparse
  set` accepts only a strict widen (new spec covers the old; narrowing,
  sideways and `disable` still refuse): it lays out just the newly in-view
  files from the stop's decided root and leaves protected ones absent, so a
  `rebase --continue` refusal is fixed by widening and rerunning it (#224). A
  binary conflict's `<path>.theirs` sidecar sits beside its in-view file and
  may not match a file-exact spec (partial clones check it by its base path);
  completion and abort remove it. With a decided root recorded (public branches),
  completion carries out-of-view and still-protected paths from it alone, never
  from a parent, so a path the other side deleted cleanly stays deleted (#238,
  #239). A spec change never counts a case alias of a laid-out path as tracked
  (#241): on a case-insensitive filesystem the newly visible alias would be the
  laid-out file and writing it would replace that file's bytes.
- **`.sc/git-remotes/<name>/marks` carries `git_oid ↔ sc_id` identity —
  deleting it is destructive.** Deleting the sibling `mirror.git` is always
  safe (reconstructed on next use). Stale marks self-heal on push/export.
- **`sc ws harvest` lands on the currently-checked-out branch** (default the
  session's base; `--into` must also be checked out) — it refuses with a
  `sc switch` hint otherwise. Several `sc ws` sessions may be open (the unnamed
  one in `.sc/ws/`, named ones in `.sc/ws-<name>/`); `list`/`run`/`harvest`/
  `abandon` take `--session <name>` and never guess a named session when none
  is given. Harvests of different sessions run one at a time (repo lock), in
  invocation order: the first lands, a later conflicting one falls back to
  `<name>-<i>`. Do not run a pre-ADR-0056 `sc` against a repo with named
  sessions open (its gc would not root their bases).
- **A stopped merge/pick/rebase lists the paths it wrote as plaintext in
  `.sc/CONFLICT_PLAINTEXT`.** Protected conflict text never enters the CAS, so no
  tree records it; completion treats a listed path absent from disk as deleted,
  and abort removes listed paths the restored tree does not track as plain files. The `<path>.theirs`
  sidecars it wrote are listed apart in `.sc/CONFLICT_SIDECARS`; abort, `rebase
  --continue` and `sc resolve` remove only those, never a `.theirs` file the stop
  did not write; the completing commit leaves them out of the tree and removes them.
  Cleanup records pending removals before unlinking (#399). After an interruption,
  retry the same command. If it reports an ambiguous sidecar, move the named file
  outside the checkout and retry, repeating for any others. Keep the saved files
  until you have checked which are yours. Use this version throughout recovery,
  since older versions can delete replacements. Leave the record intact.
  A stopped-op `sparse set` widen records the files it is writing in
  `.sc/sparse-widen` (local-only like the rest, removed with the spec write or
  the op); abort and completion delete what an interrupted widen laid outside
  the view.
- **`materialize` deletes or overwrites a path only if it is the stop's own
  file (ADR-0034 refinement 8, #255, #256).** A file the replaced tree tracks goes
  only when the disk copy is a regular file with exactly the tracked bytes (an
  edit, a replacement or a symlink survives); a path outside the sparse view is
  never reported, since nothing is laid there and a copy is the user's. An
  abort (`merge_abort`, `cherry_pick_abort`, `rebase_abort`; they return an
  `AbortReport`) finishes anyway: it removes what the stop laid, leaves the
  rest and lists it in `kept` (`sc` prints `left in place (changed since the
  stop)`), and overwrites a file only if it is still the stopped tree's bytes or
  the stop owns it (recorded plaintext, a conflicted path). Recorded plaintext (`CONFLICT_PLAINTEXT`, which now includes the
  carried protected files a stop decrypted) and sidecars are removed whatever
  their bytes, since an edit of them is the discarded resolution. Merge abort
  compares against the decided root, not theirs' tree.
- **A merge, switch, cherry-pick, rebase, undo or sparse-spec change refuses, before any write, to lay a file or
  directory onto an untracked or ignored one** (`refuse_untracked_overwrite`); move it
  away and retry. A directory holding only tracked files is not such a case: a file/directory change at one path crosses switch, undo, abort and `--continue`, and the emptied directories are cleared (#247). `materialize` checks every such directory before its first removal, so a refusal changes nothing and an abort stays retryable; a forward op also refuses a user's empty directory there (it cannot tell it from a husk), while `materialize` itself prunes empty ones. (On a case-insensitive checkout, replacing `foo/a` with a file `Foo` is refused: the check does not follow the case alias. Fail-closed.) On a sparse checkout the same holds for a path the result adds
  outside the view (a later commit would take the user's file instead, #248); there any directory at the path refuses, tracked contents or not.
  A private conflict stop checks additions without allowing case aliases and
  refuses occupied sidecar paths. Private abort checks even conflict files
  and sidecars before writing (#398). Unborn merges still lack the addition
  check. Every `materialize` refuses symlinks in parent directories.
- **A snapshot never holds a path as both a file and a directory (#278).** The
  tree builders (`scl_vfs::Repo::build_root`, and `private::build_tree_objects` for private branches) refuse it with
  `FileDirCollision { file, child }` before writing any tree. It matters because
  an absent protected or out-of-view file is carried back verbatim: creating a
  directory of that name in a checkout without the key (or outside the view)
  makes the commit, merge completion, `sc ws harvest` or `sc ws refresh` fail
  until the directory is removed (ADR-0034 refinement 9). Across commits a path
  may still change kind (#247).
- **Tree paths go through `scl_core::check_tree_path` before any write.** Tree
  decode accepts any entry name, so the flatteners in `worktree.rs`, `safe_join`
  and `Worktree::checkout` refuse `.sc` (any depth, any alias), traversal, NUL
  and, on Windows, `\` and `:`; both tree builders refuse to commit them. A new
  write-out path must flatten through those walkers or call it itself.
- **Every ref-moving or commit-creating op (including all secret/protect
  policy ops) is guarded against an in-progress merge/pick/rebase** — finish
  or abort the in-progress op first. A push into a repo with a stopped op is
  refused for that repo's checked-out branch (other branches still accept it).
- **Native forge (P50)** uses `sc+forge::`, scoped REST and the existing WAL. Keep all decryption and recipient decisions on clients. See [ADR-0068](docs/adr/0068-native-forge.md).
- **Private-branch versions are verified (ADR-0079).** Build every manifest with `private_trust::seal_manifest`, move a private ref with `write_private_tip`, and open one with `open_private`. Use `open_vouched` only when a signature or local record covers the version.
- **`SC_HTTP_TOKEN` goes only to the server in `SC_HTTP_REMOTE` (ADR-0040).** Never let repository configuration choose a token's destination.
- **Protected files are bound to their path (ADR-0078).** Pass the real repository path to every seal and open. Call `protect::require_bound` before sealing again what came from a sealed file. A dropped rule still redirects new files.
- **Review teams (P57, P59)** extend the signed policy. Omit absent fields and members so single reviewer journals keep their encoding. Workers only run checks. See [ADR-0075](docs/adr/0075-review-thresholds.md) and [ADR-0077](docs/adr/0077-check-workers.md).
- **Desktop pulls (P58)** render a report piped from the CLI. Keep the renderer keyless and without write commands. See [ADR-0076](docs/adr/0076-desktop-private-pulls.md).
- **Private checks (P56)** bind reviewer execution to the exact squash. Publish pending before running and verify the checked root before merge. See [ADR-0074](docs/adr/0074-private-checks.md).
- **Private pulls (P55)** keep signed discussion inside sealed journals. Recheck both reviewed tips and publish target and journal together. See [ADR-0073](docs/adr/0073-private-pulls.md).
- **Trust bundles (P54)** require independently confirmed fingerprints and one atomic policy update after verifying all supplied checkpoints. Keep MCP status read-only. See [ADR-0072](docs/adr/0072-trust-bundles.md).
- **Publisher rotation (P53)** changes the complete native publisher set at a verified pin. Keep branch tips unchanged and require independent peer confirmation. See [ADR-0071](docs/adr/0071-publisher-rotation.md).
- **Trusted history (P52)** binds native refs to local publisher keys and an independently supplied pin. Preserve attestations through compaction. See [ADR-0070](docs/adr/0070-trusted-forge-history.md).
- **Native storage (P51)** runs `sc forge-storage` against a stopped forge under its data lock. Keep cleanup offline and dry by default. See [ADR-0069](docs/adr/0069-native-storage.md).
- **Forge browser (P49)** embeds three static assets in the binary. Repository data and writes use authenticated API routes. See [ADR-0067](docs/adr/0067-forge-browser.md).
- **Forge distribution (P48)** adds a Linux amd64 Docker archive and runtime inventory to the [signed candidate](release/README.md). [Compose](docs/FORGE-OPERATIONS.md#local-compose-quickstart) binds to loopback. Keep the image tag in sync with the workspace version.
- **Exact-tree merges** need `block_on_outdated_branch` on the forge's branch rule (off by default). Without it a merge can land a tree no check saw. See [ADR-0058](docs/adr/0058-sc-forge-gitea-compatible-git-forge.md).
- **Signed forge checks (ADR-0080, prototype)** gate merges on a pinned key's signature over the landed tree. Never count a commit status for them, and raise the signature domain if the signed fields change. `sc forge-signer` runs and signs one: take its check, tree and state from nothing in the pull request, and sign nothing when unsure.
- **Signed approvals (ADR-0081, prototype)** need a listed security key over the exact merge and decision. Every path that puts a commit on a branch must call `pushed::record` before the branch moves. Never count a review or a token, and keep `software-approver` out of shipped code.
- **Forge limits (P47)** preserve live password counters at capacity. Per-user transport and owner storage admission limits are opt-in. See [operations](docs/FORGE-OPERATIONS.md#sharing-the-forge).
- **Guided jobs (P46, ADR-0066)** keep plans outside the checkout. Retry
  prepares one authenticated failure under a new digest for approval.
  Desktop progress consumes local markers only, never verified outcomes.
- **Plan sharing (P45, ADR-0065)** seals plans separately from receipts.
  Pin the batch digest for execution and the receipt digest for acceptance.
  Desktop comparison consumes a sensitive report on stdin in read-only mode.
- **Private proposals (P44, ADR-0064)** pin a source manifest, grant each
  job explicitly and seal receipts to the runner and reviewer. Push the
  bundle without checkout. Acceptance creates a reviewer-only private branch.
- **Public agent orchestration (P43, ADR-0063)** uses a trusted operator plan and
  an isolated public snapshot. Review output as sensitive data. Acceptance
  creates a separate public branch by verified receipt digest.
- **Disposable Linux jobs (P42, ADR-0062)** use `sc ws sandbox` on a copy
  of a workspace. Signed output can contain private data. No edits return
  automatically. The image and Docker daemon must be trusted. Sizes are the
  fixed `--profile standard|large`. Keep the standard receipt encoding unchanged.
  Raise `SANDBOX_REVISION` when the container flags, scripts or limits change, or
  `--proofs` reuses results from the earlier sandbox.
- **Private workspaces (P41, ADR-0044 addendum)** require one explicit
  `--private-recipient <id>` per agent matching the active branch identity.
  Use trusted commands only. Harvest creates separate recipient-only private
  branches. Refresh requires clean checkouts and stays on the source branch.
- **`sc ws run` releases the repo lock while the agent command runs
  (ADR-0056).** It resolves the workspace and secret environment under the lock,
  then spawns the command without it, so other sessions and `sc` commands stay
  usable; an `sc` command run from inside the workspace finds the host repo
  and can change it. `sc work` keeps the lock for its whole session.
- **Three-way line merge bounds LCS allocation (#501).** `diff3::merge_lines`
  checks `LCS_CELL_BUDGET` (4,000,000 `u32` cells) before allocating line
  vectors or DP tables (after trivial equality fast-paths); divergent inputs
  above budget degrade to a whole-file conflict across normal merge/replay and
  private-pull diff/merge.
- **External CI output and sandbox receipts are strictly bounded (#500, #502).**
  `crates/forge/ci/check.sh` caps combined container output at 1 MiB (killing
  overflowing containers and posting `error`), disables the Docker log driver,
  and bounds forwarding (610 s) and container removal (5 s + 2 s grace).
  `crates/cli/src/sandbox.rs` and `agent.rs` enforce `MAX_RECEIPT_BYTES` (4 MiB)
  before JSON deserialization and before signing, plus 1 MiB raw output (2 MiB
  hex), 4,096 max items in `command`/`grants`, 128 KiB per item, and exact
  digest/signature lengths.
- **Downgrade hazards (an older binary on a repo or peer this build has
  touched):** (1) a binary from before ADR-0056 does not root a named session's
  base (`.sc/ws-<n>`) in `sc gc`; (2) while a `sc ws refresh` is unfinished the
  manifest's `base_snapshot` holds the placeholder `refresh-unfinished`, so an
  older binary fails to parse the manifest (and its gc fails) instead of
  harvesting a half-refreshed checkout; finish the refresh with this build; (3)
  private `sc ws` sessions (P41) use a `private-` base prefix that older binaries
  cannot open; (4) an older `sc gc` roots only the legacy `.sc/signatures` and
  sweeps what `.sc/signatures.v2` alone lists; (5) wire v6 is matched exactly, so
  every mixed client/server pair, ssh remotes included, fails at the handshake;
  (6) `DirBucket` binaries from before and after #264 do not exclude each other
  (see above); (7) signed native forge manifests (`SCWT`, P52), rotated `v2 `
  publisher pins (P53, v0.10.0+), trust bundles (P54, v0.11.0+), private pulls
  (P55, v0.12.0+), encrypted checks (P56, v0.13.0+), and multi-reviewer/worker
  policies (P57/P59, v0.14.0+) fail closed on older clients; (8) files
  and private-branch versions sealed since v0.15 do not open in older clients, and a
  private-branch commit from v0.14 or older carries no version proof, so upgraded
  clones refuse the branch until `sc branch trust` (ADR-0078, ADR-0079) — upgrade
  every user of a repo, serve home, forge, or bucket directory together; (9) a
  `--profile large` or `--proofs` execution receipt does not parse in older clients (ADR-0062).
- **A `sc work`/`ws` session is the only sanctioned ephemeral+persistent mix:**
  failed public harvests keep their checkouts for retry through the normal
  scanner and commit path. See [workspace recovery](docs/UPGRADES.md#recovery).

## Follow-ons

Deferred work is tracked in **`ROADMAP.md` → Deferred** (single source of
truth — do not re-list items here); entries that name an issue mirror the open
GitHub issues. Standing entry: the open
user-file safety limits of the sparse guard (ADR-0034 refinement 8).

## Agent skills

Per-repo configuration for the engineering skills (triage, to-tickets,
to-spec, qa, diagnosing-bugs, improve-codebase-architecture, tdd, …).

### Issue tracker

Issues are tracked as **GitHub Issues** on `git-agentic/src-control` via the
`gh` CLI; external PRs are NOT a triage surface. See
`docs/agents/issue-tracker.md`.

### Triage labels

Default vocabulary — `needs-triage`, `needs-info`, `ready-for-agent`,
`ready-for-human`, `wontfix` (each role's label string equals its name). See
`docs/agents/triage-labels.md`.

### Domain docs

**Single-context.** No `CONTEXT.md` yet — domain language lives in
`CLAUDE.md`/`ARCHITECTURE.md`, decisions in the one root `docs/adr/`. See
`docs/agents/domain.md`.

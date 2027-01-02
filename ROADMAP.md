# src-control — Roadmap

This roadmap records the vertical-slice phases that built src-control from its
two founding wedges (in-RAM virtual worktrees and native committed secrets) into
a collaborative snapshot-and-tag VCS with **per-file and per-branch permissions**,
**native committed secrets**, **in-memory and isolated agent execution**, a
keyless desktop app, and the self-hosted **`sc-forge`** Git and native-WAL
server — currently implemented through **Phase 59 (`v0.14.0`, ADR-0077)** —
interoperating with Git rather than replacing it wholesale.

Each phase is a vertical slice that ends in something demoable to a real user.
Phases are built **one at a time, systematically**: each gets its own focused
brainstorm → spec (`docs/superpowers/specs/`) → plan (`docs/superpowers/plans/`)
→ implementation, and its roadmap ADR is firmed from **Proposed** to **Accepted**
(with refinements) at that point. The architecture invariants in `CLAUDE.md` hold
across every phase.

## Done

- **Phase 1 — In-RAM virtual worktrees.** Fork N copy-on-write worktrees of a
  repo entirely in RAM with a bounded memory budget + eviction and optional
  spill, leaving zero residual files on disk. (ADR-0005, 0006, 0007.)
- **Phase 2 — Native committed secrets.** Env vars/keys committed into repo state
  as envelope-encrypted objects (per-secret DEK under XChaCha20-Poly1305, DEK
  wrapped per X25519 recipient), decrypted only in an authorized execution
  context and injected into a child process environment. (ADR-0008, 0009, 0010.)
- **Phase 3 — Persistent repo + branches.** A durable `.sc/` repository (loose
  content-addressed objects, named branches, symbolic HEAD, single-writer lock)
  with a git-like working tree and `init`/`commit`/`status`/`log`/`branch`/
  `switch`/`secret`/`run`. Commits and secrets survive across `sc` invocations.
  (ADR-0011.)
- **Phase 4 — Merge & conflict resolution.** `sc merge <branch>` performs
  snapshot-DAG three-way merge, fast-forwards when possible, writes conflict
  markers/sidecars when needed, and records two-parent merge snapshots after
  resolution. (ADR-0012.)
- **Phase 5 — Secret scanner.** Commit-time pattern + entropy scanning
  hard-rejects accidental plaintext secrets, with `sc scan` preview and a
  hash-scoped allowlist. (ADR-0017.)
- **Phase 6 — Remotes.** Local-path `clone`/`fetch`/`push` transfer objects and
  refs, maintain remote-tracking refs, and integrate fetched work through merge.
  (ADR-0013.)
- **Phase 7 — Per-file permissions.** Protected path prefixes encrypt matching
  file content for recipients; unauthorized clones receive ciphertext but skip
  plaintext checkout, while authorized checkout decrypts. (ADR-0014.)
- **Phase 8 — Packfiles + GC.** Sharded/zstd loose objects, pack-aware reads,
  reachability repack/prune, and bulk-pack remote transfer are implemented.
  (ADR-0015.)
- **Phase 9 — Git export / interop.** `sc export --to <git-repo>` writes the
  current branch's full history as Git commits, keeps `gix` quarantined in
  `gitio`, and fails closed on encrypted content unless `--include-encrypted` is
  explicit. (ADR-0016.)
- **Phase 10 — Git as a remote (bidirectional sync).** A local Git repo becomes
  a first-class remote: `sc remote add <name> <git-path> --git`,
  `sc fetch <git-remote>`, and `sc push <git-remote> [--include-encrypted]`
  close the `fetch` → `merge` → `push` loop against Git, via a persisted
  git-oid ↔ sc-id marks map rather than a fatter object model, reusing P9's
  confidentiality gate and P6's fast-forward-only push semantics. Scoped to
  local Git repos on disk; network Git is a later transport swap. (ADR-0018.)
- **Phase 11 — Secret/permission lifecycle (rotation + escrow).** `sc secret
  rotate <name> [--value <new>] [--to <names>] [--identity <key>]` re-seals a
  secret's value under a fresh DEK, composed entirely from existing
  `seal`/`open` primitives (no crypto changes) — closing the true-revocation
  gap ADR-0008/0009 deferred. `sc escrow set/show` configures a single
  break-glass recipient key in `.sc/recipients.toml [escrow]`, auto-appended
  (deduped, forward-only) whenever a secret is sealed or a path is protected.
  `revoke` stays metadata-only, now with a hint pointing at `rotate`. Rotation
  is secrets-only — convergent encryption makes protected-path DEK rotation
  security-meaningless (ADR-0014; → this objection dissolves for randomized
  content in P33/ADR-0043, unlocking rotate-for-paths as a follow-on) — and
  rotation is a future-reads cutover, not erasure: old ciphertext remains
  reachable from history. (ADR-0019.)
- **Phase 12 — Network transport over SSH.** A framed stdio wire protocol
  mirrors the 8 `Transport` verbs; `sc serve --stdio` dispatches onto the
  existing `LocalTransport` (CAS, pack verification reused verbatim); the
  client spawns the user's `ssh` for `ssh://` remotes, overridable via
  `SC_SSH` (GIT_SSH pattern) so tests and `demo/run_ssh_remote_demo.sh`
  drive the full ssh:// code path with no sshd. Zero new dependencies.
  Accepted limitations: 4 GiB frame cap (since replaced by the configurable
  object cap, P28 and #213), no repo paths with spaces over real ssh, `sc` must
  be on the server's PATH. (ADR-0022.)
- **Phase 13 — Agent workspaces (`sc work`).** Fused the two halves of the
  project: fork N in-RAM copy-on-write workspaces from a persistent repo's
  HEAD (the repo's budget-bounded store is the backing tier — eviction is
  safe, no spill backend), materialize each to an ephemeral temp checkout,
  run real agent processes concurrently, and harvest changed workspaces to
  `work-<i>` branches through the commit path (so `.scignore` and the P5
  scanner gate apply). `--with-secrets` injects decrypted secrets into each
  agent's environment via the `sc run` path — one command exercising all
  three thesis pillars. Zero residue outside `.sc/`. (ADR-0023.)
- **Phase 14 — History editing (`sc cherry-pick` / `sc rebase` / `sc undo`).**
  Integrated the agent branches P13 mints: `sc cherry-pick` replays one
  commit onto the current branch (P4-style conflict resolution completed by
  the next commit), `sc rebase` replays a whole branch onto a new base
  (atomic: any conflict aborts with refs untouched — stop-and-continue default
  since P19 (ADR-0029)), and a repo-wide
  operation log made every ref-moving operation undoable (`sc undo`; run
  twice = redo). Replay is P4's three-way merge with base = the picked
  commit's parent — no second merge implementation, no object mutation,
  undo is just moving refs back. Protected content fails closed (lifted in
  P15, ADR-0025), inherited from P4's merge guard. `demo/run_history_demo.sh`
  proves cherry-pick provenance, atomic rebase, and an undo/redo round-trip
  byte-identical at the refs level. (ADR-0024.)
- **Phase 15 — Protected merge & replay.** Lifted the fail-closed guards:
  `sc merge`/`sc rebase`/`sc cherry-pick` work on protected content.
  Id-level cases (unchanged / one side changed / clean deletes) resolve on
  ciphertext ids — sound under convergent encryption — carrying unioned
  wrapped DEKs, with no identity required; only a content-divergent
  protected path needs `--identity` (`ProtectedMergeNeedsIdentity`/
  `NotAuthorized` otherwise). Protection rules merge by union (nothing
  silently unprotects, including re-encrypting a carried PLAIN file that
  matches a landing rule); merged plaintext re-encrypts through the same
  wrap-reuse helper `commit` uses; the secret registry replays through
  rebase/cherry-pick (closing P14's warning — a rules-only or secrets-only
  commit now replays instead of being skipped). Plaintext never enters the
  CAS; conflicted merges/picks persist a decided tree
  (`MERGE_DECIDED_ROOT`/`PICK_DECIDED_ROOT`, HEAD-gated) so completion can
  union rules and carry forward absent protected files without reverting a
  concurrent update. Proven by `demo/run_protected_merge_demo.sh`. (ADR-0025.)
- **Phase 16 — Revocation tombstones.** `(prefix, recipient)` becomes a
  last-writer-wins register (`{key, epoch, state: Granted | Revoked}`);
  merge keeps the higher-epoch entry and resolves epoch ties Revoked
  (fail-closed). The effective recipient set for sealing is Granted entries
  only, closing the ADR-0025 boundary: branch → revoke → merge pre-revoke
  branch now leaves the recipient revoked. Proven by
  `demo/run_revoke_demo.sh`. (ADR-0026.)
- **Phase 17 — Bulk re-wrap + multiple escrow keys.** `sc rewrap
  [--identity <key>] [--dry-run]` re-seals every secret and every protected
  blob's wrap list at the tip to the current recipient/escrow sets, in one
  commit and one oplog record. Secrets are recovered and re-sealed under a
  fresh DEK (P11 rotate machinery); protected blobs get their wrap list
  replaced with exactly `granted_keys() + escrow`, stripping any
  tombstoned recipient's wraps re-attached by a pre-revoke merge (closing
  the ADR-0026 R1 corollary). Skip-and-report: entries the identity can't
  open are skipped and named, the command commits what succeeded, and
  exits non-zero when incomplete. Escrow became a managed list
  (`sc escrow add/remove/show`, `set` kept as replace-with-one sugar);
  `.sc/recipients.toml [escrow]` reads both the old `key` and new `keys`
  form and writes only `keys`. Proven by `demo/run_rewrap_demo.sh`.
  (ADR-0027.)
- **Phase 18 — Network Git remotes.** `sc clone <git-url> <dst>` and
  `sc remote add <name> <url> --git` now reach hosted Git (https/ssh) via
  a lazily-created bare mirror at `.sc/git-remotes/<name>/mirror.git`: the
  spawned system `git` binary is transport-only, and P10's in-process
  `gix` translation, marks map, and confidentiality gate run unchanged
  against the mirror. Auth is fully delegated to `git` (ssh-agent,
  credential helpers, tokens); `sc` has no credential surface. Clone
  routing auto-detects unambiguous git URL forms (https/http, scp-style,
  file://); bare `ssh://` stays sc-native (P12) unless `--git` forces the
  mirror path; `remote add` keeps `--git` required in every case. Proven
  hermetically over `file://` by `demo/run_network_git_demo.sh` (real git
  transport/pack code, no network, no auth); the demo prints the
  real-GitHub recipe (`sc clone git@github.com:… --git` / push visible on
  github.com). (ADR-0028.)
- **Phase 19 — History-editing polish.** `sc amend [-m <msg>]` rebuilds the
  tip commit from the working tree with the tip's own parents kept.
  Stop-and-continue rebase is now the default: a conflict stops with P4
  markers and persisted state rather than aborting the whole rebase;
  `sc rebase --continue [--identity]` completes the conflicted commit and
  resumes the fold (as many stops as needed, still ONE oplog record and
  ONE `sc undo` for the whole operation); `sc rebase --abort` restores the
  pre-rebase tree. `sc cherry-pick --abort` clears pick state and restores
  the untouched tip (no oplog record — no ref ever moved). `sc cherry-pick
  <ref> --mainline <N>` replays a merge commit relative to its Nth parent;
  rebase over a merge-containing range stays refused, now with a hint to
  linearize or drop it. Proven by the extended
  `demo/run_history_demo.sh` (stop/resolve/`--continue`/undo, an aborted
  pick verified byte-identical by checksum, and an `sc amend` message fix
  with history length unchanged). (ADR-0029.)
- **Phase 20 — Agent sessions + auto-merge.** `sc ws fork --agents N
  [--identity <key>]` materializes N durable checkouts under
  `.sc/ws/<i>/` and persists a manifest, surviving across any number of
  `sc` invocations (unlike P13's one-shot `sc work`); `sc ws list`/`run`
  mirror P13's env + secret-injection surface; `sc ws abandon [<i>]`
  drops one or all workspaces with no oplog record. `sc ws harvest
  [--into <branch>] [--identity <key>]` runs each live workspace through
  P13's `harvest_workspace` pipeline, then auto-merges each candidate
  onto the landing branch (default the session's base branch — must be
  the currently-checked-out branch, since the reused merge machinery is
  head-centric) via a read-only conflict probe (`would_merge_cleanly`,
  composing `three_way` + `merge_secrets`) that guarantees no conflict
  markers land unattended: clean merges (including ff) land immediately
  and cumulatively, one oplog record per landing; anything
  conflicted — including protected divergences lacking `--identity` —
  falls back to a collision-suffixed `work-<i>` branch, landing branch
  untouched. A scanner-rejected workspace stays live so the offending
  file can be fixed in place and re-harvested, rather than being
  terminal as in P13. Harvest is a ref-mover guarded by the P19
  merge/pick/rebase-in-progress family; a dirty-tree preflight runs
  before any candidate branch is minted, since there is no CLI command
  to delete a stray one. The session ends (`.sc/ws/` removed, zero
  residue) once no live workspace remains; a crash mid-session leaves
  dirs + manifest intact for the next invocation to resume, and gc roots
  the session's base snapshot gated on manifest presence. Proven by
  `demo/run_ws_demo.sh` (fork/edit/harvest across separate invocations:
  two cumulative clean auto-merges, one conflict fallback, an `sc undo`
  of a landing, zero residue at session end). (ADR-0030.) Follow-on (#215,
  ADR-0056): `sc ws fork --name <n>` opens further named sessions beside the
  unnamed one, each in `.sc/ws-<n>/` with its own manifest and caches
  (`--session <n>` on `list`/`run`/`harvest`/`abandon`; fallback branches and
  `SC_WORKSPACE` are `<n>-<i>`); the unnamed layout is unchanged, no migration.
  Harvests of different sessions are serialized by the repo lock and land in
  invocation order (first wins, a later conflict falls back); `sc ws run`
  releases the repo lock while its command runs, so other sessions stay usable.
  `sc ws open <name> [--setup <command>]` finds or creates a one-workspace
  session and prints only its path. `sc ws shell` prints a function for bash and
  zsh, `scgo <name>`, that goes there.
  `sc ws refresh` (#215, ADR-0056) moves a live session onto a newer tip: each
  workspace's state (dirty files included) is committed to a throwaway candidate
  and replayed with the ADR-0049 engine; any conflict, running command, scanner
  hit, view gap or user file in the way refuses the whole refresh before a
  write; only the differing files are re-laid in place (each re-checked against
  what was read, right before it is touched) and the manifest base moves last.
  It also refuses a tip that drops the protection of a path the workspace holds
  as plaintext, and an `.scignore` change that would hide an added file or expose
  an untracked one. A crash mid-refresh leaves a `pending_refresh` marker
  (target and per-workspace candidate and result snapshots, all gc roots):
  `harvest` and `ws run` refuse until `sc ws refresh` is run again and finishes
  it from the recorded pair. While the marker is set the manifest's
  `base_snapshot` reads `refresh-unfinished`, so an older binary fails to parse
  the manifest (and its gc fails) instead of harvesting a half-refreshed
  checkout. A binary from before ADR-0056 also does not root a named session's
  base in `sc gc`; do not run one against a repo with named sessions open.
  Session-wide only; per-index refresh and `harvest --all` are not built.
- **Phase 21 — Hardening & consolidation.** Closes the P16–P20 review
  tail with no new capability axis. Every commit-creating policy op
  (`protect`/`grant`/`revoke`/`secret add`/`secret rotate`/`secret
  grant`/`secret revoke`) now refuses up front during an in-progress
  merge/pick/rebase, closing the P19-I1 hazard (a review-caught Critical
  found `secret_grant` also needed the guard, alongside `secret_revoke`).
  Marks staleness self-heals at export/push: a mark whose git commit was
  pruned (`git gc` on the target) is re-verified via `GitTarget::
  has_object` and re-synthesized instead of producing a broken parent
  chain, with heal convergence proven to a stable fixed point (a third
  export reports zero stale and zero new marks). `sc rebase --abort`/`sc
  cherry-pick --abort` return and print the protected-skip list
  (`merge_abort` parity); `sc status` distinguishes the resolved-
  awaiting-`--continue` window; multi-stop rebase oplog descriptions
  report cumulative replayed/skipped counts. The three verbatim
  conflict-materialization copies (merge/pick/rebase-fold) collapse into
  one `Repo` helper with zero test edits. `sc ws list` names a landed-
  then-undone workspace truthfully (`"landed (undone by sc undo)"`)
  instead of the misleading generic `"abandoned"`, and no longer
  re-parses the session manifest once per listed workspace. Proven by
  every existing demo staying green plus the pinned regression test for
  each closed finding — a pure-hardening phase ships no new demo script.
  (ADR-0031.)
- **Phase 22 — Signed commits & provenance.** Optional Ed25519 commit
  signatures as content-addressed objects (`TAG_SIGNATURE = 5`, bytes-only
  in `core`), signing the domain-separated snapshot id
  (`"sc-snapshot-sig-v1" || id`) so snapshot ids are untouched and
  retroactive signing is natural. A unified identity v2 (`scl-id-…`) seeds
  both the X25519 encryption key and the Ed25519 signing key via HKDF with
  distinct info strings; v1 `scl-sk-` files keep encrypting but cannot
  sign. Signatures ride existing packs with ZERO wire-protocol changes
  (senders include indexed signatures for the transfer set; receivers
  index `TAG_SIGNATURE` arrivals and dedup idempotently — a review-caught
  Critical fixed retroactive signatures failing to propagate on refetch),
  a gc-rooted `.sc/signatures` index prunes signatures of dead snapshots,
  and git export drops them with a count. `sc verify [--require]` walks
  all parents reporting four distinct states (trusted ✓ / untrusted ? /
  INVALID ✗ / unsigned), `sc log` renders them, and trust policy rides
  `recipients.toml [signing]`/`[signers]`. Signatures defend against
  history rewriting, not trusted-signer misuse or code quality. Proven by
  `demo/run_provenance_demo.sh` (a clone-rewrite attack `sc verify`
  catches while the original stays clean). (ADR-0032.)
- **Phase 23 — Merge ergonomics.** One `conflict_versions(path) -> {base,
  ours, theirs}` re-derives the three versions straight from the DAG for
  whichever op is active (merge/pick/rebase-stop) rather than requiring a
  caller to hand-parse marker text; each side decrypts against its own
  snapshot's protection registry, and the conflict kind (text/binary/
  protected) is classified from tree-entry perms with no decryption
  needed. `sc conflicts [<path>] [--identity]` lists conflicted paths with
  their kind, or shows one path's base/ours/theirs (plaintext for
  protected paths under `--identity`); `sc resolve --ours|--theirs
  <path…> [--identity]` writes the chosen side to the working file, drops
  the `.theirs` sidecar this system may have written (only when it's not
  itself a tracked file — the earlier three-name blind-unlink was a
  reviewer-caught data-loss risk), and clears the path from the active
  conflict record; resolution only decrypts, never re-encrypts, so
  plaintext still never enters the CAS until the unchanged `sc commit`/
  `sc rebase --continue` completion re-encrypts through the same helpers
  `commit` always used. `sc status` gains the same per-path detail under
  every in-progress banner (merge, pick, stopped rebase), and `sc status
  --json`'s `"conflicts"` field is now `[{path, kind}]` instead of a bare
  path list — a strict superset, no existing consumer broke. Proven by
  `demo/run_merge_ergonomics_demo.sh` (a text conflict resolved end-to-end
  with no hand-edited markers, then a protected variant where both the
  base/ours/theirs view and the resolution decrypt under `--identity`).
  (ADR-0033.)
- **Phase 24 — Sparse checkouts / sub-tree sharing.** `.sc/sparse` is a
  local, uncommitted prefix spec (`sc sparse set <prefix…>`/`sc sparse
  show`/`sc sparse disable`); an empty spec is full materialization. The
  whole feature is one generalized predicate: `commit`'s existing
  absent-path carry (the ADR-0025 P15 discipline) widens from "absent AND
  still-protected-and-not-a-recipient" to "absent AND (that OR outside the
  sparse set)," so an out-of-sparse subtree is carried forward
  byte-identical while an in-sparse absence is a genuine deletion;
  `materialize` filters both its write and old-root-removal loops the same
  way, so `sc sparse set`/`disable` re-lay the working tree by narrowing or
  widening on top of the same mechanism. A clean merge/pick/rebase change
  to an out-of-sparse path lands in the CAS without materializing; a
  CONFLICT there refuses with a widen hint instead of auto-materializing.
  `sc ws` workspaces inherit the host's sparse view. Proven by
  `demo/run_sparse_demo.sh` (three subtrees, one narrowed in, edited and
  committed under sparse, then both `sc sparse disable` and an independent
  full clone restore the other two byte-identical). (ADR-0034.)
- **Phase 25 — Streaming pack transfer (bounded-RAM, >4 GiB).** An
  incremental `PackWriter` (`crates/core/src/pack.rs`) appends objects one
  at a time to any `Write`, accumulating only the (small) index in RAM, and
  is byte-identical to `build_pack` for the same object sequence
  (`pack_writer_matches_build_pack_byte_for_byte`); a streaming
  `parse_pack_reader` verifies each record's BLAKE3 hash off a `Read`
  without holding the whole pack body, terminating cleanly at a
  record-boundary EOF since the pack format carries no object count. The
  wire (`crates/repo/src/wire.rs`) frames a pack as `ST_PACK_CHUNK`/
  `ST_PACK_END` opcodes under the unchanged `u32` frame header
  (`write_pack_stream`/`read_pack_stream`, `CHUNK_SIZE` = 1 MiB, overridable
  via `SC_PACK_CHUNK` for tuning/testing); `PROTOCOL_VERSION` bumped `1 → 2`
  with v1 dropped outright (one pack encoding, no legacy fallback — a
  version mismatch is rejected cleanly at the handshake). The sender
  (`LocalTransport::build_pack_tempfile`) streams objects one at a time into
  a temp pack file instead of collecting a `Vec<(ObjectId, Vec<u8>)>`; the
  receiver (`ingest_pack_file`) does a two-pass atomic-after-verify ingest —
  pass 1 verifies every record's hash writing nothing, pass 2 writes each
  verified object — so a corrupt or truncated pack never partially lands; a
  `TempPackGuard` RAII type removes the temp file on success or any error.
  No new user command — streaming is transparent to every existing
  `push`/`fetch`/`clone` invocation. Proven by `demo/run_streaming_demo.sh`
  (a ~1 MiB signed blob crosses an ssh:// clone with `SC_PACK_CHUNK=4096`
  forcing 250+ chunk frames; object set, working tree, and `sc log` are
  byte-for-byte identical to the origin, and `sc verify --require` is clean
  in the clone, proving the signature rode the chunked stream — run twice
  into fresh destinations, zero `.sc/tmp` residue on either end both
  times). **The client is bounded too (closed in the P25 final-review
  fix):** `crates/repo/src/sync.rs::transfer_objects` (the fetch/clone
  ingestion path) now spills `get_pack`'s output into a guarded temp file
  and ingests it via the same `ingest_pack_file` two-pass bounded machinery
  the server and wire use, peak RAM one object; `Repo::push` now collects
  only ids, then streams the outgoing pack to a guarded temp file one
  object at a time via a shared `write_ids_to_temp_pack` helper (also used
  by `LocalTransport::build_pack_tempfile`) before handing an opened `File`
  to `transport.put_pack`. Both temp files are removed on success and every
  error (`TempPackGuard`), pinned by
  `fetch_client_ingests_via_tempfile_zero_residue` and
  `push_client_builds_via_tempfile_zero_residue`. (ADR-0035.)
- **Phase 26 — sc-native HTTP transport.** A second network transport on
  the same seam P12 opened for SSH: `sc+http://host[:port]/repo` (port
  default 8730, `ScHttpUrl::parse`), a minimal hand-rolled HTTP/1.1
  opening (`write_client_opening`/`read_client_opening`/`write_status`/
  `read_status`, all bounded by `MAX_OPENING_BYTES` = 8 KiB against an
  unterminated/hostile opening), and `sc serve --http <addr> <path>` — a
  `TcpListener`, thread-per-connection, each connection handled end to end
  by `handle_http_connection` and isolated from the accept loop. The
  client (`HttpTransport::connect`) reads and maps the status line — `200`
  proceeds, `404` → `Error::NotARepo`, anything else → a clear protocol
  error — *before* the `WireClient` handshake, reusing the same
  `BufReader` for both so no over-read byte is lost; after the opening,
  the P25 chunk stream and P22 signatures ride the raw `TcpStream` with no
  HTTP framing on top. Zero new dependencies (`std::net` only — confirmed
  by an empty `git diff main -- '*Cargo.toml'`). Proven by
  `demo/run_http_remote_demo.sh`: a real loopback `sc serve --http`
  process (no shim, unlike ssh:// — this is genuine TCP), a ~1 MiB signed
  blob crosses `sc+http://` clone with `SC_PACK_CHUNK=4096` forcing many
  chunk frames, object set/working tree/`sc log` byte-for-byte identical
  to the origin, `sc verify --require` clean in the clone, a push from a
  second clone lands and a third clone's fetch sees it, and zero
  `.sc/tmp` residue on either end — run twice. Same standing boundaries as
  the ssh transport plus one new one: **plaintext only, no TLS**
  (`sc+https://` deferred), **no authentication** (front with a reverse
  proxy for production), and **not HTTP-proxy/CDN safe** (a strict proxy
  won't tunnel the post-opening raw protocol). (ADR-0036.)
- **Phase 27 — Partial clone.** The P25–P27 scale-&-reach horizon's
  capstone: `sc clone --filter <prefix…> <src> <dst>` fetches ONLY
  objects reachable under the given prefixes — `.sc/promisor`
  (`crates/repo/src/promisor.rs`) records the fetch-filter + promisor
  origin, and `Promisor::should_descend` is the ancestor-aware predicate a
  path-aware filtered reachability walk
  (`reachable_objects_filtered` → `Reachable { included, gaps }`,
  `crates/repo/src/reachable.rs`) needs to descend through an out-of-filter
  ancestor directory to reach deeper in-filter content, while pruning
  everything genuinely out of filter (recorded in `gaps` by id, never
  fetched — the reason a partial-clone source missing an out-of-filter
  object never errors). One walk serves both `get_pack`'s want-side filter
  (`PROTOCOL_VERSION` 2→3) and the client's own gap-tolerant `gc`/`sc
  verify` (`partial: N object(s) outside filter`, exit 0). Building a new
  commit on a partial clone needed real new machinery, not free
  composition: `worktree::graft_out_of_sparse` splices the tip's
  out-of-filter subtrees back into a freshly built root by id (never
  reading their content), closing two review-caught Criticals along the
  way — protected-blob wraps carried forward so decryption access isn't
  silently lost, and content under a never-fetched path refused outright
  (`Error::GappedPathContent`) rather than silently dropped. `sc backfill
  <prefix…>` widens the filter from the promisor origin on demand, offline
  everywhere else (explicit backfill, not transparent lazy-fetch — a
  deliberate MVP choice to keep network I/O out of every read path).
  **Coarse but honest limitation at the time:** merge, cherry-pick/rebase
  replay, `sc ws harvest`, and `sc work` were refused entirely on a partial
  clone (`Error::PartialCloneUnsupported`) — backfill to a full clone first,
  not a per-case gap-tolerant reimplementation (P37c and P37d lifted the merge,
  replay and session refusals). `sc export` still refuses (Git needs full
  trees). Proven by `demo/run_partial_clone_demo.sh`: a
  `--filter src/` clone holds fewer objects than a full clone (both by
  object-store count and `sc verify`'s gap report), docs/lib/ are never
  fetched or materialized, a src/ edit committed and pushed from the
  partial clone lands cleanly (an independent full re-clone sees the edit
  AND byte-identical docs/lib), `sc backfill docs/` shrinks the gap count
  and makes docs/ genuinely readable, and `sc gc` on the partial clone
  succeeds and preserves everything — run twice, zero residue. (ADR-0037.)

- **Phase 28 — Security hardening sweep.** The P25–P27 scale-&-reach
  horizon surfaced a wire attack surface (a hostile `UpdateRef` over
  ssh/http) that never got a dedicated closing pass; a 2026-07-09 security
  audit's four fix-now findings close it, security-only, no new feature
  axis. Ref-name validation: `refs::write_branch_tip`/`read_branch_tip`
  now call the existing strict `validate_branch_name` — the one choke
  point every local-branch write reaches (CLI, the wire `UpdateRef` arm,
  undo, ws) — and `is_unsafe_ref_component` (the distinct, `/`-permitting
  remote-tracking validator) is upgraded to also reject whitespace/control,
  closing an oplog-corruption gap via a hostile git remote's branch name.
  DoS caps: a single max object size (256 MiB by default; configurable from 2 MiB
  to 1 GiB since #213) in `crates/core` bounds
  the wire frame length, the pack-record compressed length, AND the zstd
  decompressed output via a decode-WITH-LIMIT reader (never decode-then-
  check, so a decompression bomb never fully materializes); four
  object-decode count sites switch from a raw length read to the existing
  `Reader::count()` guard. `sc protect` equality nudge: a filename-only
  `looks_like_low_entropy_secret` heuristic (deliberately distinct from
  the P5 content scanner) prints one stderr warning steering low-entropy
  secret basenames (`.env`/`*.key`/`*credentials*`…) toward `sc secret`,
  citing ADR-0014 — warning-only, convergent encryption's
  equality-confirmability stayed accepted by design (→ closed for new
  content in P33/ADR-0043; the nudge itself stays right). Secret env-var
  boundary: the threat model is tightened to "authorized local process
  context, NOT strong isolation," and a compile-time pin locks in that
  `scl_crypto::open`'s `Zeroizing<Vec<u8>>` plaintext rides unchanged to
  the unavoidable `OsString` child-env hand-off — the parent's buffer
  zeroizes on drop, the child-env copy is fundamental and un-zeroizable.
  Every prior demo stays green plus new pinned regression tests; no new
  dependency. (ADR-0039.)

- **Phase 29 — sc+http access control.** The second, larger half of the
  security horizon: P26 shipped `sc serve --http` unauthenticated and
  unrestricted, the audit's remaining High. P29 closes it with three
  composed gates, dep-free throughout. A fail-closed non-loopback bind:
  refused unless justified by `--read-only`, `--allow-public`, or ≥1
  configured serve token; loopback always binds. Bearer-token auth at the
  HTTP opening: once `.sc/serve-tokens.toml` holds ≥1 token, a valid
  `Authorization: Bearer` is required on every connection, loopback
  included — `read_client_opening` returns the presented token,
  `handle_http_connection` constant-time-compares `BLAKE3(presented)`
  against stored hashes and writes `401` before the `200`/wire handoff on a
  miss; `sc serve token add/remove/list` mint/drop/list `sct-<hex>`
  (256-bit) tokens as `{label, hash, scope}`, the raw value printed once and
  never persisted, presented by the client via `SC_HTTP_TOKEN`. Per-connection
  read-only enforcement: `--read-only` (a floor an `rw` token cannot
  elevate) or a matched `ro`-scope token routes the connection into
  `wire::serve_with_policy`, which rejects `PutObject`/`PutPack`/`UpdateRef`
  before any store write via a new `EC_READONLY` wire error. A review fix
  closed a fail-open: a non-loopback bind justified only by tokens now fails
  closed (`401`, not an open server) if its last token is removed while
  running. The wire format is unchanged but for the new error code, so the
  ssh path stays untouched; `PROTOCOL_VERSION` stays 3; no new dependency,
  no TLS. Proven by `demo/run_http_auth_demo.sh`: a no-token clone is
  rejected with an authentication error, an ro-token clone reads but its
  push is rejected read-only, an rw-token push lands and a later ro-token
  clone sees it, an unjustified `0.0.0.0` bind is refused while
  `--allow-public` opens it deliberately, and zero `.sc/tmp` residue is left
  anywhere — the P26/ssh/streaming demos stay green unchanged. Closes the
  security horizon (P28 + P29). (ADR-0040.)

- **Phase 30 — agent session transcripts.** The opening move of the
  agent/workspace-depth horizon: a `Transcript { snapshot, agent, session,
  nonce, ciphertext, wrapped_keys }` CAS object (`TAG_TRANSCRIPT`,
  bytes-only in `crates/core` — the crypto quarantine holds) lets `sc
  transcript attach <ref> <file> [--agent <name>] [--sign] [--identity
  <key>]` seal an agent-session body to a commit's tip snapshot, reusing
  `scl_crypto::seal`/`open` verbatim (a fresh per-attach DEK wrapped per
  recipient, `TAG_SECRET` shape) so plaintext never enters the CAS — a
  keyless clone gets ciphertext only. A one-to-many `.sc/transcripts`
  index (snapshot → transcript ids) means `amend`/`rebase`/`merge` start a
  new snapshot with none attached — no silent carry-forward of stale
  provenance. Signing is opt-in (`sc transcript sign`/`--sign` at attach)
  under a `"sc-transcript-sig-v1"` domain, sharing P22's `SignatureObj` and
  `.sc/signatures` index verbatim — no second index, no format change —
  with the same four-state trust precedence. Transfer needed zero wire
  changes: the sender over-sends indexed transcript ids into the want-set
  (has-gated) and the receiver reindexes idempotently, adopting the P22
  refetch-fix discipline; a final-review Critical caught that the SAME
  discipline had a gap of its own — a transcript's own signature is keyed
  by the transcript's id, not its snapshot's, so the original over-send
  (queried over snapshot ids alone) silently dropped a signed transcript's
  signature on clone/fetch/push, landing it `Unsigned` on the far side.
  Fixed by folding transcript ids into the signature query at both sender
  seams (`get_pack`, `push`), pinned by a new regression test. `sc gc`
  roots live transcript ids BEFORE `signatures::gc_prune` runs (the same
  ordering discipline P22's signature index needed), so a signed
  transcript's signature survives exactly when the transcript itself does;
  a transcript whose only snapshot goes unreachable is pruned with it. `sc
  export --to <git-repo>` drops transcripts (no Git-native form) and
  reports a `transcripts_dropped` count. `sc ws harvest --transcript <path>
  [--sign]` attaches one transcript per landed workspace. `sc log` renders
  an index-only presence marker (`transcript: N` / `transcript: N ✓`) that
  never decrypts. Accepted boundaries: the body is opaque (no schema,
  agent-agnostic); sealed-by-default (no plaintext-transcript escape
  hatch); no access-lifecycle (rewrap/grant/revoke) and no deletion in the
  MVP. Proven by `demo/run_transcript_demo.sh`: attach + sign, a plain `sc
  clone` carrying the transcript, a wrong-identity `sc transcript show`
  failing closed on ciphertext while the right identity decrypts the exact
  body bytes, the `sc log` marker, and `sc gc` pruning a deleted branch's
  transcript while the still-reachable one survives — run twice, zero
  residue. No new dependency. Issue #212 added `sc transcript drop <id>`: a
  grow-only drop tombstone (a bare `Transcript` object, so no wire change)
  hides the body from `list`/`show`, travels with fetch/clone, blocks
  resurrection in either arrival order, and is kept by gc while the dropped
  body is swept at gc (after the grace window if loose). (ADR-0038 addendum.)
  Issue #230 closed the delivery gaps: a retained signed tombstone rides
  a transfer when its snapshot is in it or was collected by the sender's gc (so
  a stale peer is told), only verifying signatures enter the signature index,
  and a remote that held a tombstone before trusting the signer re-judges it
  from a capped `.sc/transcript-pending` index when the trusted-signer set
  changes. Valid signatures from attacker keys cannot crowd out a drop (#257: the
  signature index holds one slot per (target, signer), now in
  `.sc/signatures.v2`; the old `.sc/signatures` is imported once, re-verified),
  and serve-path index updates take a short `.sc/index.lock`, waited for at most
  30 s (#260). Only signatures that verify for a held target are indexed, so a
  forged one reads as `Unsigned`, never `Invalid`; an older binary's `sc gc`
  sweeps signatures only the v2 file lists, so do not run one on such a repo
  (#265). The migration retries on every ingest (#270, #273), and both
  `signatures::reindex` and `transcripts::reindex` scan outside the index lock
  and merge late arrivals under it (#273, #277).

- **Phase 31 — Listener resource limits.** Bounds `sc serve --http` and `--stdio`
  against hostile or overloaded peers with `--max-connections` (default 32,
  busy-shed at capacity), `--timeout` (default 300 s session idle/progress
  timeout), `--max-pack-size` (default 16 GiB incoming-pack cap across both
  transports), capped read-only drain, and exponential accept backoff; later
  extended with `--max-conn-bytes` per-connection write budget (#233). Proven by
  `demo/run_limits_demo.sh`. (ADR-0041.)

- **Phase 32 — In-binary TLS (`sc+https://`).** Closes the audit's High #1
  (plaintext bearer tokens/traffic on `sc+http://`) and ADR-0036's "no TLS"
  boundary. A new leaf crate, `crates/tlsio` (`scl-tlsio`), is the only crate
  linking rustls (0.23, ring provider, `default-features = false` —
  ~14 new crates, C compiler only, no cmake) and rcgen; `repo` is its sole
  consumer, adding the leaf edge `repo → tlsio` alongside
  `cli → repo → {vfs, crypto} → core` (`tlsio` has no workspace deps, and
  `gitio → core` stays linked only by `cli`). Two seam functions grow
  a TLS wrap and nothing else changes — the opening codec, `wire.rs`, and
  `serve_tokens.rs` are byte-for-byte unchanged, `PROTOCOL_VERSION` stays 3.
  Trust is accept-new TOFU (the SSH `known_hosts` shape): the client pins
  `SHA-256(SPKI)` into `~/.config/sc/known_hosts` on first connect
  (`SC_HTTPS_KNOWN_HOSTS` override, `SC_HTTPS_FINGERPRINT` pre-pin,
  `SC_HTTPS_STRICT=1` to refuse unknown hosts); pinning is pin-only in v1
  (names/validity ignored) but the handshake signature is still verified, and
  a pin mismatch always hard-fails. `sc serve --http <addr> <path> --tls
  [--tls-cert <pem> --tls-key <pem>]` auto-mints a self-signed identity into
  `.sc/serve-tls/` (key `0600`, key-is-identity) unless PEM is supplied;
  `sc serve fingerprint [<path>]` mints-if-missing and prints the SPKI
  fingerprint for out-of-band distribution. **Gate change (breaking):** a
  non-loopback bind now needs `--read-only`, `--allow-public`, or (`--tls`
  AND ≥1 token) — P29's "tokens alone justify a public bind" is narrowed,
  since a token protecting only a plaintext channel was never the guarantee
  its wording implied. **Deliberate spec deviation:** under TLS, the
  `--max-connections` busy-shed at the connection cap closes the socket
  silently instead of writing a readable `503`, because a readable status
  would require a TLS handshake on the accept thread, violating ADR-0041's
  accepts-never-block property; plaintext connections keep the readable
  `503` unchanged. Proven by `demo/run_tls_demo.sh`: a TLS round trip
  carrying a signed chunked blob byte-for-byte, the TOFU
  pin/mismatch/strict/pre-pin lifecycle, and the tightened plaintext gate —
  run twice, zero residue. (ADR-0042.)
- **Phase 33 — Randomized protected-path encryption.** Closes ADR-0014's
  convergent equality-confirmation oracle (the audit's remaining protected-path
  High, ticket #40) for all **new** content: every new protected seal uses a
  **fresh random DEK + random nonce** (`encrypt_path_randomized`,
  `crates/crypto`), so two seals of the same plaintext yield different
  ciphertext ids. The store is **dual-read, randomized-write**: a `RANDOMIZED`
  perms-byte flag (alongside `PROTECTED`) tags new entries, the blob layout and
  `decrypt_path` are unchanged, and there is **no snapshot-tag bump and no
  `PROTOCOL_VERSION` change** — a pre-P33 store reads byte-for-byte identically.
  Commit's per-path rule is **format-dispatched** (convergent → carry-if-
  unchanged, stays convergent; randomized → keyed-PRF stat cache; new → seal
  randomized), so no forced mass-migration. Unchanged detection is a
  per-checkout cache (`.sc/protected-cache`, ws `.sc/ws/cache-<i>`, `sc work`
  in-memory) keyed by a never-committed `.sc/local-key`; the keyed BLAKE3 tag is
  authoritative in every lookup (stat is advisory — closes the git racy-stat
  class), and the cache leaks nothing (PRF under a local-only key). `sc rewrap`
  eagerly re-seals still-convergent blobs randomized (so an upgrading rewrap is
  no longer tree-identical). Accepted costs: identical independent edits now
  conflict (4a), rewrap is content-changing when it upgrades (4b), identical
  plaintext at two paths no longer dedups (4c). Zero new dependencies. Proven by
  `demo/run_randomized_demo.sh` (oracle closed, quiet history, cost-4a conflict,
  rewrap policy-only on an all-randomized tip — run twice); dual-read of pre-P33
  convergent stores and the convergent→randomized rewrap upgrade are unit-pinned
  (the current binary can no longer write a convergent blob). (ADR-0043.)
- **Phase 34 — Private branches.** A private ref points to a public structural
  manifest while snapshots, trees, paths, messages, and blobs introduced on the
  branch remain individually sealed under a branch KEK. Grant is O(1), revoke
  rotates the KEK, and publish atomically replays scanner-gated public history.
  A conflicted merge of a public branch into a private one under a sparse spec honors the view and decides
  out-of-view paths by the merge, not the prior tip (#240). A stopped merge into
  a private branch aborts with `--identity` and records its `.theirs` sidecars
  and plaintext like the public stop (#246). (ADR-0044.)
- **Phase 35 — Native desktop browser.** A bundled Tauri v2 application opens
  `.sc` repositories through the Rust crates and renders local/remote refs, the
  all-parent snapshot DAG, provenance, public files, and first-parent diffs.
  Protected files are explicit lock states and unauthorized private branches
  remain opaque. The frontend uses stable `@pierre/trees` (currently 1.4.0) and
  exposes no editing or decryption commands; later phases added three incognito
  stdin-piped viewer modes (`--agent-review`, `--agent-watch`,
  `--private-pulls`). (ADR-0045, ADR-0065, ADR-0066, ADR-0076.)
- **Phase 36 — Bucket WAL remotes (`sc+wal://`, `sc+s3://`).** A remote that
  is only a bucket: immutable packs, a log of versioned entries and one
  compare-and-swap manifest, so no long-lived server is needed to push or
  fetch. P36a added the `objio` leaf crate (`Bucket` trait, directory and S3
  backends, the S3 SDK quarantined there) and `BucketTransport`; P36b added
  checkpoints so a cold start reads the tail of the log, not all of it; P36c
  added `sc serve --store <url>`, a bucket-backed serve whose instances are
  disposable (tokens, TLS identity and scratch stay in a local serve home).
  Public content is plaintext at rest (the bucket ACL is the perimeter);
  `clone --filter` is refused. `get_pack` serves signatures, transcripts and
  signed drop tombstones by decoding the on-chain packs (#229, no format
  change). `sc remote compact` (#216) merges small packs and deletes the log
  entries, checkpoints and unreferenced packs behind an aged cutoff; readers
  restart on a moved manifest; no format change; `--dry-run` writes nothing but
  downloads and decodes the same candidate packs as a real run. A lost manifest
  CAS is attempted up to 16 times with jittered backoff (#272). The `DirBucket`
  CAS lock is an OS advisory file lock on `<root>/.cas-lock` (#264): it queues
  waiters and is dropped when its holder dies, but `lock()` waits without a
  timeout, the file is never removed, binaries from before and after #264 do not
  exclude each other on one directory (an old binary can also fail with "cas lock
  stuck"), and `flock` on NFS is unreliable, so a directory bucket is a
  single-host backend; use S3 when several machines write. (ADR-0046,
  ADR-0057.)
- **Phase 37a — Want-by-id fetch.** A batched `GetObjects` verb (wire v5), an
  opt-in `.sc/promisor-lazy` marker, and `sc cat <ref>:<path>`, which fills only
  the absent trees and the blob on its path. `Store::get` stays network-free.
  Proven by `demo/run_lazy_fetch_demo.sh`. (ADR-0047.)
- **Phase 37b — Presence-based partial clones.** 37b-i: push, verify and gc walk
  what the store holds, not the fetch filter; a view gap fails with `GapInView`
  before any write. 37b-ii: on a lazy, online clone the view closure is filled
  by id before switch, fast-forward, undo and `sparse set`, and `sparse set` may
  widen past the filter. (ADR-0048.)
- **Phase 37c — Merge, cherry-pick and rebase on a partial clone.** A
  tree-recursive three-way engine carries a subtree by id where the sides agree
  and no protection rule applies (a subtree identical on all three sides is
  carried even under a rule); conflicts inside the view are marked and
  resolved as on a full clone, conflicts outside it are refused before any
  write. (ADR-0049.)
- **Phase 27 follow-on — Blob-size clone filter (#217).** `sc clone --filter
  blob:limit=<size>` (combinable with prefix filters; `blob:` is reserved) leaves
  out blobs of at least that size that no ref tip's root tree reaches, so old
  revisions of large files stay on the server while every tip and the checkout
  are complete. The server evaluates it (`GetPack.blob_limit`, `PROTOCOL_VERSION`
  6; client and server upgrade together). The gap is absence (ADR-0048), recorded
  by `.sc/promisor-blob-limit` with an explicit `AllPaths`/`Prefixes` scope; a lazy
  clone fills by id (a full view included), and otherwise the gap error names the
  file and `sc backfill <path>` repairs it. `sc fetch` from the promisor origin
  sends the recorded limit again (`--no-blob-limit` opts out for one fetch), so
  later growth is bounded too; every fetched tip stays complete (bar a blob the
  clone already gapped). The object-count
  limit is rejected, not deferred (ADR-0055 decision 10). Proven by
  `demo/run_blob_limit_demo.sh`. (ADR-0055.)
- **Phase 37d — Agent sessions on a partial clone.** `sc ws` and `sc work` work
  on a partial clone: a workspace sees the host's sparse view, and harvest lands
  through the ADR-0049 merge. (ADR-0050.)
- **Post-P37 additions (phase-less).**
  - Locally accepted recipients (`sc policy status|accept|forget`,
    `.sc/accepted-recipients`): every seal site refuses to wrap to a key this
    clone has not explicitly accepted for that scope (ADR-0059).
  - `sc rewrap --rotate` re-seals every protected blob at the tip under a fresh
    DEK (ADR-0051).
  - `sc run --secrets-fd N` hands secrets to the command on a descriptor instead
    of its environment (ADR-0052).
  - `sc tls list/forget/pin/path` manages the `sc+https://` pin file (ADR-0053);
    `SC_HTTPS_CA_FILE` / `SC_HTTPS_CA=system` validate against a CA instead of
    pinning (ADR-0054).
  - `sc serve token add --expires` and `token rotate` (#209, ADR-0040).
  - The four P32 TLS follow-ons: no minting outside a repo, a warning for
    `SC_HTTPS_*` on a plaintext URL, bounded client connect/handshake, and
    `remote add` validation of `sc+http(s)://` URLs (#208).
  - `--max-object-size` / `SC_MAX_OBJECT_SIZE` (#213) and the per-connection
    write budget `sc serve --max-conn-bytes` (#233); ADR-0039 addenda.
  - `--no-transcripts` on clone, fetch and push (#211) and
    `sc transcript drop` with signed tombstones (#212); ADR-0038 addendum.
  - Sparse follow-ups: a partial clone checks a `.theirs` sidecar by its base
    path, and `sc sparse set` may widen while a merge, pick or rebase is stopped
    (#224, #236); a stopped completion no longer resurrects out-of-view
    deletions (#239).
  - Checkout restores the executable bit on the write-out paths (#242, #243,
    #253); `sc resolve` after a deleted conflicted file restores it too.
  - Working-tree safety (ADR-0034 refinement 8): a stop's `materialize` and every
    abort delete or overwrite only what is provably the stop's own (a regular
    file with exactly the tracked bytes, or a path the stop recorded); an abort
    finishes and reports what it kept through `AbortReport` (#255, #256, #259).
    A file/directory change at one path now crosses switch, undo, abort and
    `--continue`, clearing emptied directories (#247, #250); an untracked file at
    an out-of-view path that a result adds is refused (#248, #251); a stopped
    merge into a private branch aborts and completes with `--identity` (#246,
    #252); a sparse view change never counts a case alias of a laid-out path as
    tracked (#241, #264).
  - A snapshot that would hold a path as both a file and a directory (a
    directory made where an absent protected or out-of-view file is carried back)
    is refused by both tree builders before any tree is written (#278, #280;
    ADR-0034 refinement 9, ADR-0025 refinement 8).
  - A warning when the protected-cache key cannot be permission-restricted on a
    non-unix target (#225), and an owner-only Windows ACL on `.sc/local-key`,
    verified by the advisory `windows` CI job (#214). Windows keys created
    before that keep their inherited DACL and no longer warn; delete
    `.sc/local-key` to recreate it owner-only. `sc keygen` now refuses to
    overwrite an existing identity on Windows too. The `sc keygen` identity
    file and the auto-minted TLS serve key get the same owner-only DACL through
    one shared primitive, `scl_core::owner_only` (#281).

- **Phase 38 — sc-forge (ADR-0058).** Local conformance covers the recorded
  Gitea API subset and Git smart HTTP (#297). Follow-ups covered the default
  branch deletion race (#331), transfer cancellation and shutdown (#332),
  Linux Git memory limits (#333) and mid-push disconnect detection (#334).
  The local recovery rehearsal restored the database and repositories to a
  fresh volume (#408). Scenario Y recorded Gitea’s repository scope requirements
  for `/user/repos` (#426). Hosted recovery and consumer deployment acceptance
  (F6) still require separate evidence.
- **Phase 39 — Git-carried bucket remotes (`sc+git::<git-url>`).** The bucket WAL
  stored as one parentless commit per key at `refs/sc/<key>` in any Git
  repository, through the system `git` binary (`objio::GitBucket`, lease CAS with
  no `+` refspec, rejections classified by re-reading the ref, 2 s freshness
  window, create-only caching and family-batched fetches). Private branches,
  protected paths and secrets travel through a Git host (a local bare repo and
  sc-forge and a private GitHub repository verified); a plain `git clone` never fetches
  `refs/sc/*`, and the same repository can also mirror public branches through a
  `--git` remote. A private-branch push needs the per-remote opt-in
  `--allow-private-branches`; `sc remote compact` works on `sc+git::` (a
  first-sighting age record, leased deletes; ADR-0057 addendum); `sc serve --store
  sc+git::` serves it behind a server-side private-branch gate (the operator's
  `--allow-private-branches`) and every fetch runs under a download watchdog;
  sc-forge accepts the `refs/sc/` prefix. No format, wire or crypto change. Proven
  by `demo/run_git_carrier_demo.sh`. (ADR-0060.)

- **Forge agent workflows ([#440](https://github.com/git-agentic/src-control/issues/440)).**
  Resumable PR, review and status events, a shared CLI and MCP tool set,
  client-side private reviews and an external Docker check. [ADR-0061](docs/adr/0061-forge-agent-workflows.md).
- **Phases 40–46 — Agent recovery, private workspaces, isolated sandboxes &
  encrypted proposals.** Failed public harvest recovery and `sc ws relocate`/
  `sc doctor` plus Linux candidate qualification (P40); private-branch `sc ws`/
  `sc work` with explicit recipient and Unix fd secret grants (P41, ADR-0044/0052
  addenda); disposable Linux Docker execution with signed receipts via
  `sc ws sandbox` and `sc verify-execution` (P42, ADR-0062); parallel operator-
  planned public batches (`sc agent`, P43, ADR-0063); sealed private proposals
  pushed via `sc+git::`/`sc+forge::` (P44, ADR-0064); encrypted plan sharing,
  `sc watch`, and terminal/desktop `--agent-review` comparison (P45, ADR-0065);
  and interactive `sc agent start`, plan discovery, single-failure retry,
  desktop `--agent-watch`, and `demo/run_agent_demo.sh` (P46, ADR-0066).
- **Phases 47–51 — Self-hosted forge limits, packaging, browser, native WAL &
  offline maintenance.** Live password-budget preservation plus opt-in
  per-account transport and per-owner storage admission limits (P47); Linux
  amd64 Docker archive, Compose quickstart, and upgrade/restore rehearsal (P48);
  embedded three-asset browser dashboard over authenticated API routes (P49,
  ADR-0067); direct native WAL storage on `sc-forge` via `sc+forge::` (P50,
  ADR-0068); and offline native WAL inspection/compaction via `sc forge-storage`
  (P51, ADR-0069).
- **Phases 52–54 — Trusted native forge history.** Signed `SCWT` manifests and
  client-pinned `sc forge-trust` rollback detection (P52, ADR-0070); policy-bound
  publisher rotation (`sc-forge-refs-v2`) without rewriting branch history (P53,
  ADR-0071); and authenticated JSON trust bundles (`--export`/`--compare`/
  `--import`) plus JSON/MCP trust inspection (P54, ADR-0072).
- **Phases 55–59 — Native private pull requests, checks, thresholds & workers.**
  Encrypted signed review journals on `sc-pr-*` branches with client-side
  target-relative diff/squash and atomic merge (P55, ADR-0073); pinned local
  Docker checks binding signed start/result to the exact checked root (P56,
  ADR-0074); multi-reviewer approval thresholds with objection blocking (P57,
  ADR-0075); keyless incognito desktop view via `sc forge private_report |
  scl-desktop --private-pulls` (P58, ADR-0076); and dedicated `sc forge-worker`
  check workers with lockless signed claims and abandonment takeover (P59,
  ADR-0077).
- **Post-v0.14.0 security hardening (#500, #501, #502).** External CI container
  output cap (1 MiB), disabled Docker log driver, and bounded container removal
  (#500); bounded three-way line merge LCS allocation (`LCS_CELL_BUDGET =
  4_000_000`, degrading cleanly to whole-file conflict, #501); and 4 MiB /
  field-bounded receipt parsing across `sc verify-execution` and `sc agent`
  (#502).
- **Local project checks (ADR-0062 addenda).** `sc ws sandbox --profile large`
  builds and tests a real project offline (#521), and `--proofs` reuses a signed
  pass for exactly the same job (#522). Unverified receipts and the crate
  dependency rules are now enforced in code (#523).

## Completed phases (chronological summary)

| Phase | Goal | Demoable outcome | ADR |
|-------|------|------------------|-----|
| **P1 — In-RAM virtual worktrees** | Parallel copy-on-write agent checkouts with zero disk residue | `sc demo --agents 4` / `demo/run_demo.sh` fork N in-RAM worktrees with bounded blob budget, LRU eviction, optional spill, and verified zero residue | [0005](docs/adr/0005-in-ram-vfs-over-fuse.md), [0006](docs/adr/0006-memory-budget-and-eviction.md), [0007](docs/adr/0007-git-interop-via-gix.md) |
| **P2 — Native committed secrets** | Commit secrets encrypted at rest and in transit | `sc secret-demo` / `sc secret add` + `sc run` unwrap DEKs only for authorized recipients and inject into child env (or `--secrets-fd`, ADR-0052) | [0008](docs/adr/0008-committed-secrets-envelope-encryption.md), [0009](docs/adr/0009-key-management-and-authorization.md), [0010](docs/adr/0010-secret-registry-and-opaque-wrapped-dek.md) |
| **P3 — Persistent repo + branches** | Durable `.sc/` repository and Git-like working tree | `sc init`/`commit`/`status`/`diff`/`log`/`branch`/`switch` survive across invocations with crash-durable atomic writes and PID-checked lock | [0011](docs/adr/0011-persistent-store-and-working-tree.md), [0021](docs/adr/0021-durability-and-concurrency-hardening.md) |
| **P4 — Merge & conflict resolution** | Combine work from two branches | `sc merge <branch>` creates a merge snapshot; clean merges auto-resolve, conflicts are detected and reported | [0012](docs/adr/0012-three-way-merge.md) |
| **P5 — Secret scanner (accidental-plaintext guard)** | Stop plaintext secrets being committed | pattern + entropy scan hard-rejects plaintext secrets, with `sc scan` and a hash-scoped allowlist | [0017](docs/adr/0017-secret-scanner.md) |
| **P6 — Remotes: clone / push / fetch** | Sync a repo between locations | `sc clone <src> <dst>`, `sc push`, `sc fetch` transfer objects + refs; `fetch` then `merge` integrates remote work | [0013](docs/adr/0013-remote-sync-model.md) |
| **P7 — Per-file permissions (encrypted paths)** | Read-confidentiality for designated paths | `sc protect <path> --to …`; an unauthorized clone receives ciphertext it cannot decrypt; authorized checkout decrypts transparently | [0014](docs/adr/0014-per-file-permissions-encrypted-paths.md) |
| **P8 — Packfiles + GC** | Scale storage; reclaim space | `sc gc` packs reachable objects and prunes unreachable loose objects; clone/fetch/push use bulk-pack transfer | [0015](docs/adr/0015-packfiles-and-gc.md) |
| **P9 — Git export / interop** | Round-trip with Git | `sc export --to <git-repo>` writes current-branch history as Git commits; `git log` reads it back | [0016](docs/adr/0016-git-export.md) |
| **P10 — Git as a remote** | Bidirectional sync with Git | `sc remote add <name> <git-path> --git`; `sc push hub` writes commits `git log` can read; a second sc repo `sc fetch hub` + `sc merge hub/main` gets the content back | [0018](docs/adr/0018-git-as-a-remote.md) |
| **P11 — Secret/permission lifecycle** | Cryptographic cutover + break-glass recovery for secrets | `sc secret rotate <name> --value <new>` re-seals under a fresh DEK; `sc escrow set <key>` auto-includes a recovery recipient at `secret add`/`rotate`/`protect` | [0019](docs/adr/0019-secret-lifecycle.md) |
| **P12 — SSH-native network transport** | Sync between machines | `sc clone ssh://host/path`, `sc fetch`/`push` over the wire via `sc serve --stdio`; `demo/run_ssh_remote_demo.sh` proves the round trip with no sshd | [0022](docs/adr/0022-ssh-native-transport.md) |
| **P13 — Agent workspaces** | Parallel agents on a real repo | `sc work --agents 3 -- <cmd>` forks 3 in-RAM workspaces, runs the command in each, harvests to `work-1..3` branches; `sc merge` integrates; zero residue outside `.sc/` | [0023](docs/adr/0023-agent-workspaces.md) |
| **P14 — History editing** | Integrate agent branches; undo anything | `sc cherry-pick work-2`, `sc rebase main`, `sc undo`/redo round-trip proven by `demo/run_history_demo.sh` | [0024](docs/adr/0024-history-editing.md) |
| **P15 — Protected merge & replay** | Confidentiality composes with collaboration | keyless merge of disjoint protected edits; `sc merge --identity` content-merges colliding ones; registry replays through rebase; proven by `demo/run_protected_merge_demo.sh` | [0025](docs/adr/0025-protected-merge-and-replay.md) |
| **P16 — Revocation tombstones** | `sc revoke` durable across merges | branch → revoke → merge pre-revoke branch: recipient stays revoked; proven by `demo/run_revoke_demo.sh` | [0026](docs/adr/0026-revocation-tombstones.md) |
| **P17 — Bulk re-wrap + multiple escrow keys** | org-scale recipient/escrow cutover | change escrow, one `sc rewrap`, every entry re-sealed; R1 wraps stripped; proven by `demo/run_rewrap_demo.sh` | [0027](docs/adr/0027-bulk-rewrap-and-multi-escrow.md) |
| **P18 — Network Git remotes** | fetch/push against hosted Git | `sc clone git@github.com:…` / push visible on github.com; proven hermetically by `demo/run_network_git_demo.sh` | [0028](docs/adr/0028-network-git-remotes.md) |
| **P19 — History-editing polish** | `sc amend`, resumable rebase, pick abort, mainline picks | `sc rebase main` stops on conflict (not aborts), `sc rebase --continue` resumes and lands in ONE oplog record; `sc cherry-pick --abort` restores byte-identical; `sc amend -m` fixes the tip message; proven by the extended `demo/run_history_demo.sh` | [0029](docs/adr/0029-history-editing-polish.md) |
| **P20 — Agent sessions + auto-merge** | Multi-invocation agent sessions with hands-off integration | `sc ws fork --agents N`, edit across separate invocations, `sc ws harvest` auto-merges clean results cumulatively and falls back to `work-<i>` on conflict; proven by `demo/run_ws_demo.sh` | [0030](docs/adr/0030-agent-sessions-and-automerge.md), [0056](docs/adr/0056-named-concurrent-ws-sessions.md) |
| **P21 — Hardening & consolidation** | Close the P16–P20 review tail before new capability work | policy ops refuse during in-progress merge/pick/rebase; a pruned git commit behind a stale mark self-heals on push; rebase/pick aborts report the protected-skip list; `sc ws list` names an undone landing truthfully; every existing demo stays green plus new pinned regression tests | [0031](docs/adr/0031-hardening-consolidation.md) |
| **P22 — Signed commits & provenance** | Detect history rewriting; attribute commits to an identity | `sc keygen` v2 identities (X25519 + Ed25519 from one seed), `sc commit --sign`/`sc sign <ref>`, `sc log` four-state markers, `sc verify --require`; signatures ride existing packs with zero wire changes; proven by `demo/run_provenance_demo.sh` (rewrite attack caught in a clone while the original stays clean) | [0032](docs/adr/0032-signed-commits-provenance.md) |
| **P23 — Merge ergonomics** | Resolve conflicts without hand-editing markers | `sc conflicts [<path>]` lists/shows base-ours-theirs (decrypted under `--identity` for protected paths); `sc resolve --ours\|--theirs <path>` writes clean content; proven by `demo/run_merge_ergonomics_demo.sh` (text + protected conflicts resolved end-to-end) | [0033](docs/adr/0033-merge-ergonomics.md) |
| **P24 — Sparse checkouts / sub-tree sharing** | Materialize one subtree of a large repo, leave the rest on the CAS | `sc sparse set <prefix…>`/`show`/`disable`; `commit`'s absent-path carry widens to out-of-sparse paths (byte-identical carried subtrees); `materialize` filters both its write and removal loops; proven by `demo/run_sparse_demo.sh` (narrow, edit, commit, then disable/clone restore byte-identical) | [0034](docs/adr/0034-sparse-checkouts.md) |
| **P25 — Streaming pack transfer (bounded-RAM, >4 GiB)** | `push`/`fetch`/`clone` over ssh:// don't hold a whole pack in RAM anywhere — server, wire, or client | `PackWriter`/`parse_pack_reader` (bounded-RAM pack build/parse); `ST_PACK_CHUNK`/`ST_PACK_END` chunk framing (`SC_PACK_CHUNK`-tunable); `PROTOCOL_VERSION` 2, v1 dropped; two-pass atomic-after-verify ingest + `TempPackGuard`; the ssh client's own `sync.rs` fetch/push call sites route through the same `ingest_pack_file`/`write_ids_to_temp_pack` machinery (final-review fix); proven by `demo/run_streaming_demo.sh` (forced 4 KiB chunks, byte-for-byte clone, signature rides the stream, zero temp residue) | [0035](docs/adr/0035-streaming-transfer.md) |
| **P26 — sc-native HTTP transport** | Reach a repo over plain TCP with no ssh account | `sc serve --http <addr> <path>`; `sc clone sc+http://host[:port]/repo`; thread-per-connection server, opening-status mapped before the wire handshake, P25 chunk stream + P22 signatures ride the raw socket with no HTTP framing; proven by `demo/run_http_remote_demo.sh` (real loopback TCP, no shim; clone/push/fetch byte-for-byte, signed commit verifies clean, zero `.sc/tmp` residue) | [0036](docs/adr/0036-http-transport.md) |
| **P27 — Partial clone** | Bound network transfer to a subset of paths, not the whole repo | `sc clone --filter <prefix…> <src> <dst>` fetches only in-filter objects (`.sc/promisor` + filtered reachability walk); `sc backfill <prefix…>` widens on demand; `sc gc`/`sc verify` are gap-tolerant; merge/rebase/`ws harvest`/`sc work`/`sc export` refused on a partial clone at the time (P37c and P37d later lifted the merge, replay and session refusals; `sc export` still refuses); proven by `demo/run_partial_clone_demo.sh` (fewer objects fetched, push composes after a partial-clone commit, backfill shrinks the gap count, gc preserves everything, run twice) | [0037](docs/adr/0037-partial-clone.md), [0055](docs/adr/0055-blob-size-clone-filter.md) |
| **P28 — Security hardening sweep** | Close the audit's concrete-bug Highs + surface the accepted Mediums | strict ref-name validation at the write/read boundary (hostile wire `UpdateRef` + git-remote branch names rejected); `MAX_OBJECT_SIZE` caps every untrusted frame/pack-record/zstd-output length; `sc protect` nudges low-entropy secret filenames toward `sc secret`; secret env-var boundary documented as authorized-local-process-context + plaintext stays `Zeroizing`; every prior demo green + new pinned regression tests, no new dependency | [0039](docs/adr/0039-security-hardening-sweep.md) |
| **P29 — sc+http access control** | Close the audit's remaining unauthenticated-server High | fail-closed non-loopback bind; `sc serve token add/remove/list` + `SC_HTTP_TOKEN` bearer auth at the HTTP opening (constant-time `BLAKE3` compare, `401` before the wire handoff); `--read-only`/`ro`-scope tokens reject mutating verbs before any store write via `EC_READONLY`; proven by `demo/run_http_auth_demo.sh` | [0040](docs/adr/0040-sc-http-access-control.md) |
| **P30 — Agent session transcripts** | Attach a sealed, provenance-checked agent-session record to a commit | `sc transcript attach <ref> <file> --agent claude --sign`; a keyless clone gets ciphertext only, the recipient's identity decrypts byte-exact; `sc log` shows a non-decrypting presence marker; `sc gc` prunes a transcript once its only snapshot is unreachable; proven by `demo/run_transcript_demo.sh` | [0038](docs/adr/0038-agent-session-transcripts.md) |
| **P31 — Listener resource limits** | Bound `sc serve --http`/`--stdio` against a hostile or overloaded peer | `--max-connections`/`--timeout`/`--max-pack-size` close ADR-0036's three named-but-open accepted consequences plus an aggregate-pack-spool gap this phase's own research pass found; busy-status-and-close at the connection cap, connection-fatal session timeout, `EC_TOO_LARGE` mid-stream abort on both transports, capped read-only pre-drain, Go-shaped exponential accept backoff; proven by `demo/run_limits_demo.sh` plus unit-test-proven timeout/backoff | [0041](docs/adr/0041-listener-resource-limits.md) |
| **P32 — In-binary TLS (`sc+https://`)** | Confidential `sc+http` transport without a reverse proxy | `sc serve --http <addr> <path> --tls` auto-mints (or loads PEM) a serve identity; `sc clone sc+https://host/repo` with accept-new TOFU pinning into `~/.config/sc/known_hosts`; gate tightened so a plaintext public bind can no longer be justified by tokens alone (`--tls` + ≥1 token now required); proven by `demo/run_tls_demo.sh` (signed chunked blob over TLS, pin/mismatch/strict/pre-pin, tightened plaintext gate) | [0042](docs/adr/0042-in-binary-tls-sc-https.md), [0053](docs/adr/0053-tls-pin-management.md), [0054](docs/adr/0054-tls-ca-validation.md) |
| **P33 — Randomized protected encryption** | Close equality confirmation for new protected content | fresh DEK + nonce per seal, dual-read/randomized-write, keyed local stat cache, rewrap upgrade (`--rotate` in ADR-0051) | [0043](docs/adr/0043-randomized-protected-encryption.md), [0051](docs/adr/0051-rotate-protected-paths.md) |
| **P34 — Private branches** | Keep an entire branch opaque before publication | sealed object closure behind a manifest; O(1) grant, KEK-rotating revoke, scanner-gated publish | [0044](docs/adr/0044-per-branch-access-control.md) |
| **P35 — Native desktop browser** | Prove native `.sc` objects can power a polished visual tool | Tauri app opens a repository and browses refs, snapshot DAG/provenance, public trees, and first-parent diffs while locked/private states remain safe | [0045](docs/adr/0045-native-desktop-read-model.md) |
| **P36 — Bucket WAL remotes** | Sync through an object store with no long-lived server | `sc remote add <name> sc+wal://<dir>` or `sc+s3://<bucket>/<prefix>`; immutable packs plus one CAS'd manifest, checkpoints for cold start (P36b), `sc serve --store <url>` for a disposable bucket-backed server (P36c); signatures, transcripts and drop tombstones travel (#229); `sc remote compact` prunes and merges (#216); covered by unit and integration tests, no demo script | [0046](docs/adr/0046-wal-bucket-remotes.md), [0057](docs/adr/0057-bucket-compaction.md) |
| **P37a — Want-by-id fetch (`sc cat`)** | Read outside a partial clone's filter without backfilling everything | `sc clone --filter src/ --lazy`; `sc cat main:docs/api/guide.bin` fetches exactly the absent trees and the blob by object id (`GetObjects`, wire v5), sibling untouched; `SC_OFFLINE=1` and non-lazy clones keep the gap error; proven by `demo/run_lazy_fetch_demo.sh` | [0047](docs/adr/0047-want-by-id-fetch-and-gap-fill.md) |
| **P37b — Presence-based partial clones** | Make push, verify, gc and the view agree on what a partial clone holds | `reachable_objects_partial` walks the store, not the filter; `GapInView` before any write; on a lazy, online clone the view closure is filled by id before switch, fast-forward, undo and `sparse set` (which may widen past the filter) | [0048](docs/adr/0048-presence-based-partial-clones.md) |
| **P37c — Merge on partial clones** | `sc merge`, `sc cherry-pick` and `sc rebase` without a full clone | tree-recursive engine carries subtrees by id; conflicts in the view are marked and resolved with `sc conflicts`/`sc resolve`; conflicts outside the view are refused before any write | [0049](docs/adr/0049-merge-on-partial-clones.md) |
| **P27 follow-on — Blob-size clone filter (#217)** | Clone a repo with large binary history without fetching old revisions | `sc clone --filter blob:limit=1MiB <src> <dst>` (with or without prefixes) leaves out old large blobs, the tip checkout is whole; verify/gc/push work; `--lazy` fills by id, `sc backfill <path>` repairs; `sc fetch` keeps the limit (`--no-blob-limit` opts out); wire v6; proven by `demo/run_blob_limit_demo.sh` | [0055](docs/adr/0055-blob-size-clone-filter.md) |
| **P37d — Sessions on partial clones** | Agent workspaces on a partial clone | `sc ws fork/run/harvest/abandon` and `sc work` see the clone's sparse view; harvest lands through the ADR-0049 merge, conflicts fall back to `work-<i>` | [0050](docs/adr/0050-sessions-on-partial-clones.md) |
| **Hardening — Locally accepted recipients** | Prevent unaccepted repository keys from receiving new seals | `.sc/accepted-recipients` + `sc policy status\|accept\|forget` gate every seal site per scope | [0059](docs/adr/0059-locally-accepted-recipients.md) |
| **P38 — sc-forge** | Configurable project Git host | Bare Git over smart HTTP, recorded Gitea API subset, protected merges and operations tooling; all 24 recorded scenarios and all six first-consumer acceptance scenarios pass. Local acceptance only; production migration is separate. | [0058](docs/adr/0058-sc-forge-gitea-compatible-git-forge.md) |
| **Forge workflows (#440)** | Event-driven agent collaboration on `sc-forge` | Resumable `/sc/events` feed, `/sc/reviews` private verdicts, shared `sc forge` / `sc mcp` / `sc watch` tools, and external Docker CI check (`crates/forge/ci/check.sh`) | [0061](docs/adr/0061-forge-agent-workflows.md) |
| **P39 — Git-carried bucket remotes** | Carry private branches, protected paths and secrets through a Git host | `sc remote add origin sc+git::<git-url>` (or `sc clone sc+git::<git-url> <dst>`): the bucket WAL as `refs/sc/*` in any Git repository; a private-branch push needs `--allow-private-branches`; a plain `git clone` of the same repo sees none of it; sc-forge accepts `refs/sc/`; proven by `demo/run_git_carrier_demo.sh` | [0060](docs/adr/0060-git-carried-bucket-remotes.md) |
| **P40 — Recovery and release readiness** | Recover agent edits and verify Linux candidates | Workspace relocation, rejected harvest recovery, recipient preflight and schema 7 restore rehearsal. The [Linux candidate at 17d3a9b](https://github.com/git-agentic/src-control/actions/runs/50503406256) passed independent manifest signature verification and installed CLI and desktop checks on a fresh Ubuntu 24.04 amd64 VM. Publication remains separate. | [Qualification record](https://github.com/git-agentic/src-control/issues/442) |
| **P41 — Private agent workspaces** | Keep agent results on private branches | Trusted agents use explicit recipient grants, selected Unix descriptor delivery and optional signed, sealed local transcripts. Harvest creates separate recipient-only branches. | [0044](docs/adr/0044-per-branch-access-control.md), [0052](docs/adr/0052-secret-injection-by-fd.md) |
| **P42 — Isolated agent execution** | Run checks without host writes | `sc ws sandbox` runs in disposable Linux Docker storage with bounded resources, selected secrets and signed output. Verify with `sc verify-execution`. | [0062](docs/adr/0062-isolated-agent-execution.md) |
| **P43 — Agent orchestration** | Compare isolated proposals and accept one by digest | `sc agent` runs a pinned public snapshot in parallel and harvests reviewed replacements to a new branch. CLI and plan-scoped MCP. | [0063](docs/adr/0063-agent-orchestration.md) |
| **P44 — Private agent proposals** | Share signed results without exposing edits to the forge | Run on a private manifest, push sealed receipts and accept a reviewed digest on a private branch through CLI or MCP. | [0064](docs/adr/0064-private-agent-proposals.md) |
| **P45 — Agent collaboration** | Prepare and review private work locally | Share sealed plans, approve execution by digest, watch local and MCP progress, and compare proposals in the terminal or desktop. | [0065](docs/adr/0065-agent-review-workflow.md) |
| **P46 — Guided agent workflow** | Try and manage local jobs | Prepare plans interactively, discover approvals and results, watch progress on desktop and retry one signed failure. | [0066](docs/adr/0066-guided-agent-workflow.md) |
| **P47 — Forge resource limits** | Share a forge across accounts | Preserve password budgets under load and optionally bound account transports and owner storage at admission (#316). | [Operations](docs/FORGE-OPERATIONS.md#sharing-the-forge) |
| **P48 — Self-hosted forge** | Install and recover a local forge | Verify a versioned Docker archive, bootstrap with Compose, rehearse upgrade and restore, and test encrypted collaboration and admission limits on the image. | [Operations](docs/FORGE-OPERATIONS.md#local-compose-quickstart) |
| **P49 — Forge browser** | Review code on a self-hosted forge | Browse branches and history, inspect PRs, follow checks, comment, review and merge from the packaged image. | [0067](docs/adr/0067-forge-browser.md) |
| **P50 — Native forge** | Share encrypted sc history directly on a private forge | Push, clone and fetch via `sc+forge::` with local decryption, scoped repository tokens and a separate Git history. | [0068](docs/adr/0068-native-forge.md) |
| **P51 — Native storage** | Maintain a stopped forge | Inspect bytes and live packs, verify the WAL, merge small packs and reclaim aged orphans with `sc forge-storage`. | [0069](docs/adr/0069-native-storage.md) |
| **P52 — Trusted native history** | Detect replay of previously seen forge history | Enroll publishers, verify signed branch updates and explicitly recover a restored pin with `sc forge-trust`. | [0070](docs/adr/0070-trusted-forge-history.md) |
| **P53 — Publisher rotation** | Replace trusted publishers without rewriting branch history | Verify local and remote pins, rotate the signer set and confirm it independently on peers. | [0071](docs/adr/0071-publisher-rotation.md) |
| **P54 — Multi-client trust** | Coordinate checkpoints across clients | Export, compare and import verified pins, including missed publisher rotations. Inspect trust through JSON and MCP. | [0072](docs/adr/0072-trust-bundles.md) |
| **P55 — Private pull requests** | Review encrypted changes locally | Discuss and sign exact revisions via CLI or MCP, then squash approved changes atomically on a native forge. | [0073](docs/adr/0073-private-pulls.md) |
| **P56 — Encrypted checks** | Test a private squash locally | Require a signed reviewer check and current approval, with encrypted logs and explicit MCP execution permission. | [0074](docs/adr/0074-private-checks.md) |
| **P57 — Approval thresholds** | Require several reviewers | Pin reviewers and a threshold in every signature. One open objection blocks the merge. | [0075](docs/adr/0075-review-thresholds.md) |
| **P58 — Desktop private pulls** | Read encrypted review visually | Pipe a verified report into the keyless desktop to see approvals, checks, logs, discussion and diffs. | [0076](docs/adr/0076-desktop-private-pulls.md) |
| **P59 — Check workers** | Run private checks away from reviewers | Several `sc forge-worker` hosts share a signed queue, take over abandoned runs and cannot approve. | [0077](docs/adr/0077-check-workers.md) |

> **Prior art.** Phases P5–P9 adapt decisions from the sibling project
> [git.agentic](https://github.com/git-agentic/git.agentic) (same BLAKE3
> content-addressed substrate): the secret scanner (its ADR-0013), the pluggable
> ObjectStore backend trait (its ADR-0006/0011), object sharding + zstd
> compression, and the destructive-operation approval gate (its ADR-0014). See the
> Cross-cutting principles section.

## Why this order (foundational P4–P13 sequencing)

Usability-first: make src-control a genuinely usable VCS before layering the
remaining differentiators. (Later phases P14–P59 built sequentially atop this
foundation: history/lifecycle/network hardening in P14–P34, desktop/buckets/
partial-clone completion in P35–P37d, `sc-forge` and carriers in P38–P39,
isolated/private agent workflows in P40–P46, and self-hosted native forge,
trusted history, and encrypted private pulls in P47–P59.)

- **P4 before P6** so that, once remotes land, `fetch` has a `merge` to feed into
  — the natural collaborative loop (fetch remote work, merge it) works end to end.
- **P5 (secret scanner) early** because it is independent of every other phase,
  cheap, and hardens an already-shipped pillar (Phase 2): it stops *accidental*
  plaintext-secret commits, the natural counterpart to Phase 2's *deliberate*
  encrypted secrets. It blocks nothing and could move earlier or later, but a
  quick safety win slots well right after merge.
- **P6 before P7** so the headline confidentiality demo — *an unauthorized clone
  gets the protected files as ciphertext it cannot decrypt* — is demonstrable the
  moment encrypted paths ship, using the clone built in P6.
- **P7** completes the third thesis pillar (per-file permissions), reusing the
  Phase 2 `scl-crypto` envelope and recipient identities.
- **P8 (GC/packfiles)** is a scaling/operability phase; it also speeds P6's
  transfer, but no earlier phase depends on it, so it slots after the
  feature-bearing phases.
- **P9 (Git export)** is independent interop; it lands last because it serves
  migration/coexistence rather than core capability.
- **P10 (Git as a remote)** follows P9 directly: it reuses P9's deterministic
  export path (now marks-aware) and P9's confidentiality gate, and closes the
  interop loop P9 left one-way. It also reuses P6's remote/fetch/merge/push
  machinery, so it could not land before either P6 or P9.
- **P11 (Secret/permission lifecycle)** follows Phase 2/P7 directly: rotation
  and escrow are pure compositions of the existing `scl-crypto` primitives and
  the Phase 3 commit/registry machinery, with no dependency on P4–P10. It
  slots last chronologically because it hardens already-shipped pillars
  (Phase 2 secrets, P7 paths) rather than adding a new capability axis.
- **P12 (SSH transport)** turns src-control from local-only into a real DVCS;
  it slots after P10 because it generalizes the same Transport seam.
- **P13 (agent workspaces)** closes the original thesis loop: the Phase 1
  in-memory-clone engine finally serves the persistent repos every phase
  since Phase 3 built. It needs nothing beyond Phase 1 + Phase 3 machinery,
  but lands after the transports so harvested branches can travel.

## Dependencies

```
Phase 3 (persistence) ─┬─> P4 Merge
                       ├─> P5 Secret scanner  (independent; hardens Phase 2)
                       ├─> P6 Remotes ──> (fetch feeds P4 merge)
                       ├─> P7 Encrypted paths ── needs P6 clone for the headline demo
                       ├─> P8 Packfiles + GC ── benefits P6 transfer
                       └─> P9 Git export ──> P10 Git as a remote (needs P6 remotes + P9 export)
Phase 6 transport trait ──> P12 SSH-native transport (ADR-0022)
Phase 1 vfs + Phase 3 store ──> P13 Agent workspaces (integrates via P4 merge;
                                composes with P5 scanner, P7 paths, Phase 2 secrets)
scl-crypto (Phase 2) ──> P5 Secret scanner, P7 Encrypted paths
```

All completed phases build on the Phase 3 persistent store. P5 and P7
additionally build on the Phase 2 cryptography. P12 builds on P6's Transport
trait. P13 builds on Phase 1 vfs and Phase 3 store, with composition into P4
merge and optional P5/P7 gates. Otherwise the phases are loosely coupled; the
order above records the path taken to get to the current milestone.

## Cross-cutting principles (adapted from git.agentic)

These apply across phases rather than to one:

- **Pluggable storage/transport seam.** P6 (remotes) and P8 (GC) are designed
  around a single backend trait — `put`/`get`/`has` plus `delete`/`list_prefix`
  and an async variant — with the local filesystem as the default impl and remote
  backends (and managed-Git adapters) behind the same trait. Storage-layer
  concepts never leak into the CLI/API surface. (git.agentic ADR-0006/0011.)
- **Destructive-operation approval gate.** Any operation that can discard work —
  `merge --abort`, `switch` over a dirty tree, future `rollback`/`gc --prune` —
  must either refuse on uncommitted state (today's guards) or require explicit
  confirmation before proceeding. No silent destruction. (git.agentic ADR-0014.)
- **Secret hygiene is layered.** Deliberate secrets are encrypted (Phase 2 / P7);
  accidental plaintext secrets are rejected at `put` time (P5). The two are
  complementary, not alternatives.

## Deferred

Tracked but out of scope for this roadmap horizon. Entries that name an issue
(`#NNN`) mirror the open GitHub issues; the rest have no issue yet. Shipped
items were removed from this list: the larger ones are under Done above, the
smaller ones (protected-cache hygiene, theirs-side resolve carry, sparse and
P28 review follow-ons, the port de-flake, the clippy allow-list) are recorded in
`CLAUDE.md`, `ARCHITECTURE.md` and the ADRs.

- **Remaining history-editing depth:** operation objects in the CAS
  (Jujutsu-deep upgrade to the file oplog), oplog entries for
  remote-tracking refs.
- **User-file safety limits (ADR-0034 refinement 8, ADR-0044).** A file whose
  bytes equal the tracked or laid ones cannot be told from the stop's own
  write, so it is removed. Private abort replays the merge in memory (#398)
  and can refuse if the identity cannot read the protected inputs. An abort with
  no decided root (residue) removes nothing and does not say so. Private forward operations (switch, fast-forward, clean merge)
  remove in-view paths on the dirty check alone, without a byte comparison.
- **Network-Git same-remote edge cases** (ADR-0018's re-synthesis
  limitation across different Git repos).
- **Richer signer trust models** beyond trusted-key lists (delegation, expiry)
  — P22 ships the key-list model. (Unrelated to serve-token expiry, which
  shipped.)
- **Transparent lazy-fetch in read paths (P27, narrowed by P37).** `Store::get`
  stays network-free by design (ADR-0037, ADR-0047). What shipped is opt-in: a
  lazy, online clone's `sc cat`, view-filling operations (switch, fast-forward,
  undo, `sparse set`) and merge, cherry-pick and rebase fetch by id, and
  everything else reports a gap with the `sc backfill` repair. Dialing the promisor origin
  from any read path is still deferred (offline breakage, surprise latency,
  fetch-during-gc).
- **`sc rewrap` on partial clones — refused (P37).** `Repo::rewrap` calls
  `refuse_on_partial`; a paths-only/streaming rebuild that would lift the
  refusal remains a possible follow-on.
- **Secret injection on stdin (ADR-0052 follow-on).** Descriptor delivery
  covers `sc run`, `sc ws run` and `sc work`. A stdin variant remains deferred.
- **TLS session-resumption knobs (ADR-0042 follow-on).** Not evaluated; a later
  throughput pass if repeated short-lived connections to one host show
  handshake cost.
- **Further serve budgets (ADR-0039 second addendum follow-on).** `--max-conn-bytes`
  shipped (#233). Not built: a request-count or CPU budget, and a per-peer
  (cross-connection) budget.
- **Per-path/per-ref ACLs (P29).** `sc serve --http` access control is
  all-or-nothing per connection (`ro`/`rw`); scoping a token to specific
  path prefixes or refs is beyond the MVP. Deferred.
- **Coordinated RustCrypto-stack major-version migration (post-launch).** The
  remaining tightly version-coupled crypto/RNG crates (`chacha20poly1305`,
  `sha2`, `hkdf`, `rand_core`/`rand_chacha`, while `x25519-dalek` and
  `ed25519-dalek` are already on `3.0.0` and `toml` is already on `1.1.x`) are
  configured in Dependabot to skip semver-major bumps (minor/patch security
  updates still flow). Migrating the remaining coupled stack to newer majors is
  a deliberate, tested pass, not an automated bump; likewise any pinned-toolchain
  bump.
- **`--transcript auto` probing (P30).** `sc ws harvest --transcript
  <path>` requires an explicit path today; auto-discovering a
  conventional transcript location (e.g. an agent-runner-written temp
  file) per workspace is deferred.
- **Transcript access lifecycle (P30).** Transcripts have no
  rewrap/grant/revoke surface — sealed once, to the recipient set at
  attach time, permanently. Extending P17's rewrap and P16's
  grant/revoke machinery to transcripts is deferred.
- **Bucket leaf sidecar (#229 follow-on, no issue).** Bucket `get_pack` finds signatures,
  transcripts and tombstones by decoding every on-chain pack (cached per pack
  hash within one transport). A per-pack sidecar object listing those leaves,
  written at push time and ignored by older readers, would remove the decode;
  deferred until fetch egress or CPU on a real bucket shows the scan (up to a
  second download of each pack per fetch) is too costly.
- **Sender-side `--no-transcripts` for fetch/clone (#211 follow-on, P30).** The
  shipped opt-out is client-side: `fetch`/`clone` still receive transcripts and
  discard them, so only `push` saves bandwidth. Having the server skip them
  needs a `GetPack` request field and a `PROTOCOL_VERSION` bump.
- **`sc export --transcripts=entire` (P30).** Git export unconditionally
  drops transcripts (reported via `transcripts_dropped`); an opt-in mode
  that carries them as detached Git notes or a sidecar format is
  deferred.
- **Per-turn live checkpointing (P30).** `sc transcript attach` is a
  whole-session, after-the-fact seal; incremental per-turn attachment
  during a live agent session (rather than one file at the end) is
  deferred.
- **P30 review follow-ons.** The final-review pass that caught the
  transcript-signature transfer Critical (see the Phase 30 entry above)
  also named four small non-blocking items, deferred rather than
  silently dropped: threading `--transcript`/`--sign` through
  `Repo::ws_harvest` itself instead of the current CLI-side post-harvest
  seam in `main.rs`; `sc transcript list` with no `<ref>` walking the
  full DAG (every parent) rather than only the first-parent mainline
  `sc log` follows, so a transcript attached on a merged-in side branch
  can go unlisted; a `transcripts_ride_ssh_transport` wire-harness test
  twin of the local-transport transfer tests, since the ssh:// path is
  exercised only by the local `Repo::clone_to`/`fetch`/`push` tests
  today; and a one-line fix to `SignatureObj.snapshot`'s now-stale doc
  comment, which still describes the field as always a snapshot id even
  though signing a transcript stores a transcript id there instead.
- **P34 follow-ons (private branches, ADR-0044).** Deferred rather than
  built: (1) `sc branch publish --squash` — collapse the sealed history into
  one public commit at release, hiding intermediate (embargoed) commit
  messages that publish otherwise makes public; (2) `--no-escrow` at
  private-branch creation, for an operator who deliberately wants no
  break-glass reader of an embargo; (3) sealing the manifest's currently-
  plaintext metadata (recipient ids and the public fork point) — needs an
  anonymous-recipient KEK-wrap scheme, a real design effort; (4) manifest
  scalability past hotfix-scale closures (the flat closure list is rewritten
  per commit — fine for a short embargo branch, not for a long-lived one);
  (5) slash-names for local branches so `hotfix/CVE-1234` parses (an
  independent ref-grammar change, unrelated to access control); (6) a
  fetch-time freshness / rollback attestation across non-forge transports
  (`sc+git::`, `sc+s3://`, `sc+wal://`, `ssh://`, `sc+http(s)://`) and global
  freshness against a withholding server (client-pinned rollback detection for
  `sc+forge::` shipped in P52–P54, ADR-0070–0072;
  clones that confirmed a private branch detect rollback of it, ADR-0079); and (7) a
  way to confirm a private branch once per person instead of once per clone.
- **Accepted-recipient follow-ons (ADR-0059).** Deferred rather than built:
  (1) and (2) are done in ADR-0078 and ADR-0079; (1b) a record in each clone of the protection
  rules it has seen, so a dropped rule cannot widen who reads a new file
  (ADR-0078); (3)
  authenticating the secret registry, since a writer can replace a value under
  an allowed name (`sc verify --require` before `sc run` is the mitigation);
  (4) `sc policy accept --all` (status and the public `sc work` path preflight
  are implemented); (5) recording the grant epoch with each `path:` pair, so a
  revoke made in another clone, followed by a re-grant at a higher epoch, is not
  sealed to on the strength of an old acceptance.
- **Leases (P36a follow-on).** The only cross-writer coordination today is
  the manifest's compare-and-swap; there is no lease/TTL primitive for
  operations that need to hold exclusive intent across more than one bucket
  round-trip (e.g. a long-running compaction). Deferred. It would also close
  the one residual hazard ADR-0057 documents: a writer stalled longer than
  `sc remote compact --prune-expire` between uploading a pack and committing it.
- **Derived-data layer (Scion-inspired, after P37).** Blame, path history,
  commit-graph skip lists and copy-detection computed by one generic
  recursive mechanism over snapshots, stored outside the CAS and rebuildable
  (so no id/format change). Would speed merge-base/ancestry queries and feed
  the desktop app. Needs its own ADR; see `docs/research/scion-evaluation.md`.
- **Server-side history ops + ref-CAS commits (Scion-inspired, after P37).**
  Server RPCs for log/diff/blame/merge so agents and CI need no local repo,
  and a commit-by-ref-CAS path that skips push. Builds on P29 auth, P31
  limits, and ADR-0047's by-id reads; a further wire bump.
- **Partial clone from bucket remotes (P36a follow-on).** `sc clone
  --filter` against `sc+wal://`, `sc+s3://`, `sc+git::`, and `sc+forge::` is
  refused outright (`BucketTransport` has no per-prefix negotiation); teaching
  the WAL format to support filtered reads is deferred.
- **Static-bundle clone offload (P36a follow-on).** walgit's bundle-uri
  design (`docs/research/walgit-evaluation.md`) offloads full-repo clone
  traffic to a CDN-servable static bundle instead of the WAL log/pack path;
  an analogous static-bundle clone fast path for bucket remotes is deferred.
- **Native GCS backend (P36a follow-on).** `objio` ships `DirBucket`,
  `S3Bucket` (S3-compatible), `GitBucket`, and `ForgeBucket`; a native Google
  Cloud Storage backend behind the same `Bucket` trait is deferred until a
  concrete need surfaces.
- **`S3Bucket` streaming (P36a follow-on).** `S3Bucket`'s bodies are
  currently buffered fully in RAM — each object is `MAX_OBJECT_SIZE`-bounded
  individually, but a transfer moves a whole pack at a time, so memory use
  is pack-sized, not object-sized. Streaming the S3 request/response bodies
  instead of buffering them whole is deferred.
- **Incremental `refresh()` for bucket remotes (P36a follow-on, narrowed by
  P36b).** `BucketTransport::refresh` short-circuits on an unchanged
  manifest tag, but whenever the manifest *has* changed it re-walks the log
  chain from `head_seq` back to the manifest's checkpoint (P36b bounds this
  to the tail instead of the full chain to `0`) and still re-fetches every
  `idx_key` in the cumulative pack list from scratch each time — expensive
  under fleet-frequency pushes even with the checkpoint bound. An
  incremental refresh that picks up from the last-seen manifest/seq instead
  of rebuilding the whole index every time is deferred.
- **`sc+git::` remaining follow-ons (P39, ADR-0060).** Compaction, batched
  pushes/deletes, `serve --store` with download watchdog and Unix process-group
  supervision, and private-GitHub validation (2026-11-21) all shipped (see P39
  above and ADR-0060). Still open or explicitly declined:
  - Between compactions, `ls-remote` and push download the full ref
    advertisement, and `ref_guard::check_ref_move` downloads the old tip's pack
    to compare kinds on pushes after the first.
  - Unexercised on GitHub: per-push/per-blob size limits, custom-ref rulesets,
    and CAS across replicas beyond a single race.
  - Rollback/rewind of `refs/sc/manifest` on `sc+git::` remains tracked under
    P34 follow-on (6) (solved for `sc+forge::` in P52–P54).
  - Explicitly declined: SHA-256 Git repositories, batched `has_objects` (2 s
    freshness window suffices), and decoy-branch DWIM avoidance (`refs/heads/
    refs/sc/K`).
- **Serve-side persistent pack cache (P36c follow-on).** A bucket-backed
  serve instance re-downloads packs per connection; a content-addressed
  on-disk cache in the serve home would make warm instances cheap without
  affecting correctness.
- **Post-P40 agent & native-forge follow-ons (ADR-0062–0077).**
  - Non-Linux isolated sandbox backends beyond Linux Docker + cgroup v2
    (ADR-0062).
  - Project checks as a service: a separate runner that holds the signing key,
    a scheduler, dependent tasks, output artifacts, and `--profile`/`--proofs`
    for `sc agent` and private-pull checks. Today one command runs one check.
  - Merge evidence for ordinary forge pulls (#544). The signed checks that branch
    rules can require and `sc forge-signer`, which runs and signs them, are
    prototypes (ADR-0080), and so is the gate for approvals signed by a person over
    the merge and the reviewed decision (ADR-0081). Left, in order: a forge and a
    signer machine that authors and agents cannot reach, the page on which a person
    registers a security key and signs, then artifact and deployment evidence. Also short failure cards, and batching if re-checks
    prove costly (`docs/research/git-mq-evaluation.md`). `block_on_outdated_branch`
    is built (ADR-0058 addendum).
  - Online/server-side compaction for `sc+forge::` native storage (P51 ships
    offline `sc forge-storage`, ADR-0068/0069).
  - Multi-worker check quorum / agreement beyond a single trusted worker passing
    result (ADR-0077).
  - `sc-forge`: a repository delete answered "busy" finishes at the next restart if the database also refused to undo it.
  - Hosted `sc-forge` deployment / production migration acceptance (F6) and
    reproducible release builds / public package publication (T-22…T-24).

## How a phase gets built

1. Focused brainstorm for the phase → phase spec.
2. `writing-plans` → a task-by-task implementation plan.
3. Subagent-driven (or inline) execution with spec + code-quality review per task.
4. Firm the phase's ADR from **Proposed** to **Accepted**, recording any
   refinements discovered during the build.

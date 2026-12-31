# src-control

A next-generation version control system built around a snapshot-and-tag model
(Jujutsu-inspired), with per-file permissions, native committed secrets, and
in-memory clones. The workspace implements the following capabilities.

1. **In-memory virtual worktrees** (the agent wedge) — fork N parallel worktrees
   of a repo entirely in RAM, run and check out against each, and tear them down
   leaving zero residual files on disk. **Implemented (Phase 1).**
2. **Native committed secrets** — env vars / keys committed into repo state,
   encrypted at rest and in transit, decrypted only in an authorized execution
   context. **Implemented (Phase 2).**
3. **Per-file and per-branch permissions** — individual paths encrypted to a
   chosen set of recipients (randomized sealing since Phase 33, with dual-read
   of older convergent ciphertext), merged/replayed/revoked/rewrapped without
   ever writing plaintext to the object store; and whole **private branches**
   (Phase 34) whose commits, trees, file paths, and messages are all sealed —
   opaque to non-recipients until an atomic `sc branch publish`. **Implemented
   (Phase 7, hardened through Phases 15-17 and 33; per-branch in Phase 34.)**
4. **A full persistent collaborative VCS** on top of those three pillars:
   durable `.sc/` repos, branches, three-way merge, history editing
   (cherry-pick/rebase/amend/undo), durable multi-invocation agent sessions,
   signed commits with session-transcript provenance, sparse and partial
   checkouts (including merge and agent sessions on a partial clone), local/
   ssh/HTTP+TLS/bucket/Git network transports, and a [native desktop
   browser](apps/desktop/README.md). **Implemented (Phases 3–37d).**
5. **Git hosting and storage** — `sc-forge` hosts bare Git repositories over
   smart HTTP (Phase 38). The [Compose quickstart](docs/FORGE-OPERATIONS.md#local-compose-quickstart)
   runs the verified Linux image on loopback and includes a backup and restore rehearsal.
   The [browser dashboard](docs/FORGE-OPERATIONS.md#browser-dashboard) shows branches,
   files, pull requests and live checks. Review and merge with a scoped token.
   [Native collaboration](docs/FORGE-OPERATIONS.md#native-collaboration)
   uses `sc+forge::` for private branches, protected files and secrets
   with client-side decryption. [Pin signed history](docs/FORGE-OPERATIONS.md#trusted-native-history)
   to detect rollbacks on enrolled clients and [rotate publishers](docs/FORGE-OPERATIONS.md#rotate-native-publishers)
   without rewriting history. [Exchange checkpoints](docs/FORGE-OPERATIONS.md#exchange-trust-bundles)
   to enroll another machine or catch up after rotations.
   Operators can [inspect and compact native storage](docs/FORGE-OPERATIONS.md#offline-native-storage)
   during a maintenance window. Separately, `sc+git::` stores a native bucket remote
   in a Git repository (Phase 39). [Agent workflows](docs/FORGE-OPERATIONS.md#agent-workflows)
   add resumable events, MCP tools, sealed-tip reviews and an external CI check.
   [Private pulls](docs/FORGE-OPERATIONS.md#private-pull-requests) keep discussion
   encrypted and let two people review, sign and merge locally, with an optional
   read-only [desktop view](docs/FORGE-OPERATIONS.md#desktop-view). Optional
   [encrypted checks](docs/FORGE-OPERATIONS.md#encrypted-checks) run the proposed
   squash on the reviewer's machine and seal the result for both participants.
   Teams can require [several approvals](docs/FORGE-OPERATIONS.md#approval-thresholds)
   and hand checks to [separate workers](docs/FORGE-OPERATIONS.md#check-workers).
6. **[Disposable agent checks](docs/adr/0062-isolated-agent-execution.md)** run
   on a Linux Docker copy of a workspace with no external network, explicit
   secret grants and a signed receipt. Changes stay inside the container.
   With `--profile large` a check can build and test a real project, and with
   `--proofs <dir>` an unchanged check returns its earlier signed pass instead
   of running again. See [Check a project locally](#check-a-project-locally).
7. **[Private agent proposals](docs/adr/0064-private-agent-proposals.md)**
   let a collaborator review parallel jobs locally and accept one result
   on a private branch. The forge stores encrypted receipts. You can
   [set up and share an encrypted plan](docs/adr/0065-agent-review-workflow.md),
   follow progress and compare proposed edits in the terminal or desktop.
   Try the [disposable demo](docs/adr/0066-guided-agent-workflow.md) with
   `bash demo/run_agent_demo.sh`, or use `sc agent start` for guided setup.

The system builds on / interoperates with Git rather than replacing it: it
imports an existing Git repo's `HEAD` in-process (via `gix`), exports history
back to Git commits, and reaches hosted Git (e.g. GitHub) through a spawned
system-git mirror bridge.

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full design,
[docs/adr/](docs/adr/) for the architecture decision records behind
every phase, and [CLAUDE.md](CLAUDE.md) for project conventions and the
per-phase capability map. [CONTRIBUTING.md](CONTRIBUTING.md) covers the
development workflow. Before changing binaries, check the
[tested upgrade paths and backup recovery procedure](docs/UPGRADES.md).

> ⚠️ **Pre-1.0, not independently audited — don't trust production secrets to it
> yet.** src-control implements real cryptography (committed-secret envelope
> encryption, encrypted protected paths, Ed25519 signed provenance, in-binary
> TLS), but these are MVP implementations that have **not had an independent
> security audit**. There are deliberate boundaries you should understand first —
> e.g. pre-Phase-33 convergent ciphertext in history stays equality-confirmable
> forever, `sc+https://` trust defaults to TOFU pinning (the first connection to
> a host is unverified unless you pre-pin it or opt into CA validation), and
> rotation cuts off future reads but cannot erase ciphertext already in
> history. They are consolidated in
> [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md). Report vulnerabilities privately
> per [SECURITY.md](SECURITY.md).

## Workspace layout

```
crates/
  core/   content-addressed object store (blob/tree/snapshot/secret/signature/
          transcript), memory budget + eviction
  vfs/    in-memory virtual worktree engine (fork / edit / checkout / commit / teardown)
  gitio/  Git interop boundary — import/export Git history and the network-git
          mirror bridge, via gix (the ONLY crate that links gix)
  crypto/ envelope encryption for committed secrets and protected paths, plus
          Ed25519 signing (the ONLY crate that links RustCrypto)
  tlsio/  TLS for the sc+https:// transport (the ONLY crate that links
          rustls/rcgen; a leaf — no workspace deps)
  objio/  buckets for sc+wal://, sc+s3://, sc+forge:: and sc+git:: remotes (the
          ONLY crate that links the S3 SDK; its Git backend spawns the system
          `git` and its forge backend spawns `curl`; a leaf — no workspace deps)
  repo/   durable .sc repo — refs, branches, working tree, merge, history
          editing, remotes, protection, GC, sparse/partial clone, transcripts,
          transport (ssh, sc+http(s), bucket WAL)
  cli/    `sc` binary
  forge/  `sc-forge` binary (Unix only), with a subset of the Gitea API
apps/
  desktop/ Tauri v2 + React/TypeScript repository browser (see
          apps/desktop/README.md); calls `repo` directly, never the `sc` binary
demo/
  End-to-end proof scripts, including:
  run_agent_demo.sh        disposable Linux sandbox + private agent proposal proof
  run_git_carrier_demo.sh  Git-carried bucket remote
  run_demo.sh              independent before/after filesystem diff, zero residue
  run_repo_demo.sh         persistent repo end-to-end demo
  run_ssh_remote_demo.sh   ssh-native transport round trip
  run_provenance_demo.sh   signed history + rewrite-attack proof
  run_transcript_demo.sh   sealed agent-session transcript proof
```

Dependency direction is strict: the adapters `cli` and `desktop` sit on top of
`repo`; `repo → {vfs, crypto} → core`, plus the leaf edges `repo → tlsio` and
`repo → objio` (`tlsio` and `objio` depend on no other workspace crate). `gitio`
depends only on `core`, and `repo` never links it: `cli` links both and passes
imported snapshots down. The separate `forge` adapter uses `crypto`, `core` (on Unix) and the system Git
executable without linking `repo`, `vfs` or `gitio`. Only `gitio` links
`gix`, only `crypto` links RustCrypto, only `tlsio` links rustls, and only
`objio` links the S3 SDK,
keeping the rest of the system Git-, crypto-, TLS- and object-store-agnostic.

## Quick start

```sh
# Build and test the whole workspace (on Linux the desktop crate needs the Tauri
# system packages; see CONTRIBUTING.md)
cargo test --workspace

# Run the parallel-agent demo (4 agents, default 8 MiB blob budget)
cargo run --bin sc -- demo --agents 4

# Exercise the bounded budget: 6 agents under a 4 MiB budget with spill enabled,
# which forces LRU eviction and rehydration from the (auto-cleaned) spill dir
cargo run --bin sc -- demo --agents 6 --budget-mb 4 --spill

# Import a real Git repo's HEAD and list its files
cargo run --bin sc -- import --repo /path/to/some/git/repo

# Initialize a persistent repo and commit the working tree
cargo run --bin sc -- init
cargo run --bin sc -- commit -m "initial import"

# Sign a commit and verify the resulting history
cargo run --bin sc -- commit -m "signed change" --sign
cargo run --bin sc -- verify --require

# Serve a repo over the sc-native HTTP transport and clone it elsewhere
cargo run --bin sc -- serve --http 127.0.0.1:8730 .
cargo run --bin sc -- clone sc+http://127.0.0.1:8730/repo /path/to/dst

# Export the current branch history to Git
cargo run --bin sc -- export --to /path/to/git/repo

# Independent zero-residue proof (snapshots the filesystem before/after)
bash demo/run_demo.sh
```

Run `sc --help` (and `sc <command> --help`) for the full command surface:
merge, history editing, secrets lifecycle, sparse/partial clone, ssh/HTTP(S)/
bucket remotes, session transcripts, and more. The annotated reference lives in
the `sc-cli-reference` skill (`.claude/skills/sc-cli-reference/SKILL.md`).
Bucket remotes take `sc remote add <name> sc+wal://<dir>` or
`sc+s3://<bucket>/<prefix>` (ADR-0046); `sc remote compact <name>` prunes them
(ADR-0057), and `sc serve --http 127.0.0.1:8730 --store <url> <serve-home>`
serves a bucket from a disposable instance (`--stdio` also works;
`sc serve --help`).
`sc remote add <name> sc+git::<git-url>` (or `sc clone sc+git::<git-url> <dst>`)
stores the same bucket inside any (SHA-1) Git repository as `refs/sc/*`, so private
branches, protected paths and secrets travel through a Git host that a plain
`git clone` never sees into (ADR-0060). Pushing a private branch there needs
`--allow-private-branches` (its name and recipient ids become readable by
everyone who can read the repository). `sc remote compact` works on it (run it
from one host; the first run only records when it first saw each object).
`sc serve --store sc+git::<git-url>` serves it and refuses private branches
unless the operator passes `--allow-private-branches`. Proven by
`demo/run_git_carrier_demo.sh`, and checked by hand against a private GitHub
repository (slow there: a first small push took about a minute).

## How Phase 1 works

A worktree is a copy-on-write overlay over an immutable base snapshot. Forking
allocates only a small overlay — base blob bytes are shared through the store
behind `Arc` and never copied — so forking N agents off one snapshot is O(N) in
overlay size, not repo size. Reads fall through the overlay to the base tree;
writes land in the overlay. Content lives only in RAM and touches disk **only**
on an explicit `checkout` to a caller-chosen directory. There is no FUSE mount
and no kernel extension, which is what makes "zero residual artifacts" provable
rather than aspirational.

The store enforces a bounded blob-byte budget with LRU eviction. Without spill,
an over-budget insert fails loudly (`BudgetExceeded`). With spill, the coldest
reconstructible blobs are written to a content-addressed temp directory and
rehydrated on demand; that directory is removed when the store is dropped, so
the zero-residue guarantee holds even with spill enabled.

## Work on several things at once

`sc ws open` gives each task its own checkout beside the main one, creates it the first time and finds it
again later. It prints only the path, so a shell can go there directly.

```bash
cd "$(sc ws open login-fix --setup "npm ci")"   # setup runs until it has succeeded once
sc ws list                                      # what is open, and what changed
```

With `eval "$(sc ws shell)"` in `~/.bashrc` or `~/.zshrc`, `scgo login-fix` does the same and completes the
names of open workspaces with Tab. In zsh, put it after `compinit`, which completion needs.

Back in the main checkout, on the branch you started from, `sc ws harvest --session login-fix` merges the result.
List generated folders such as `node_modules` in `.scignore`, because harvest commits everything else.

## Check a project locally

Run a project's own checks in isolation, get a signed result, and reuse it
while nothing changed. This needs Linux, Docker with cgroup v2, at least four
CPUs, a v2 identity (`sc keygen`) and an image that already holds the project's
dependencies, because the job has no network.

```bash
sc ws fork --agents 1
sc ws sandbox 1 --image "$image" --profile large --seconds 600 \
  --proofs ~/.local/state/sc-proofs -- ./run-checks.sh > receipt.json
sc verify-execution receipt.json --signer "$trusted_signing_key"
```

A pass is reused only when the same identity signed it and the source, image,
command, time limit, size and sandbox version are all the same. Failures always
run again. A receipt proves which key reported the result, so keep that key
away from whoever writes the code. [ADR-0062](docs/adr/0062-isolated-agent-execution.md)
covers limits, image requirements and what a receipt does not prove.

This repository's own Linux tests, without the desktop crate, run this way in
about five minutes, and an unchanged run returns in under a second. There is no scheduler yet, and macOS
and Windows checks need their own machines.

## Status

The workspace implements in-RAM virtual
worktrees (Phase 1), native committed secrets (Phase 2), and per-file
permissions via encrypted paths (Phase 7, randomized sealing since Phase 33)
alongside a persistent, branchable, content-addressed VCS —
merge and history editing, durable multi-invocation agent sessions with
auto-merge (including private-branch sessions and failed-harvest recovery),
disposable Linux sandbox execution with reusable signed results, encrypted
agent proposals/plan sharing,
a commit-time secret scanner, secret/permission lifecycle
(rotation, escrow, revocation tombstones, locally accepted recipients, bulk
rewrap, `sc rewrap --rotate` for protected paths), signed commits with sealed
session-transcript provenance (droppable through signed tombstones), sparse and
partial checkouts (lazy want-by-id fetch, blob-size filters, merge,
cherry-pick, rebase and agent sessions on a partial clone), and local,
ssh-native, sc-native HTTP/TLS (bearer tokens with expiry and rotation,
listener resource limits, TOFU pinning managed by `sc tls`, or CA validation
via `SC_HTTPS_CA_FILE`/`SC_HTTPS_CA=system`), bucket (`sc+wal://`, `sc+s3://`,
`sc+git::` inside a Git repository, and `sc+forge::` on `sc-forge`), and Git
(including hosted GitHub) network transports, plus private branches
sealed to a recipient set until publish, a keyless Tauri desktop app (repository
browser plus incognito `--agent-watch`, `--agent-review` and `--private-pulls`
viewers), and `sc-forge` — a Gitea-compatible Git and native-WAL forge with an
embedded browser dashboard, client-pinned signed history, publisher rotation,
trust bundles, offline native storage compaction, and encrypted private pull
requests with checks, approval thresholds and dedicated check workers.

The [roadmap](ROADMAP.md) tracks implementation through Phase 59 (`v0.14.0`,
ADR-0077), including the Linux developer preview series (`v0.1.0`–`v0.15.0`).
Track CLI artifacts, packaged desktop builds and hosted recovery independently
in the [release audit](https://github.com/git-agentic/src-control/issues/417).

# Contributing to src-control

Thanks for your interest. src-control is a pre-1.0 research/MVP codebase built one
vertical-slice "phase" at a time; contributions are welcome, and this guide covers
what you need to get a change merged cleanly.

## Before you start

- Read [`CLAUDE.md`](CLAUDE.md) — it is the working guide: what the project is, the
  crate layout, and the **core invariants that must not break**. (`AGENTS.md` is a
  pointer to it, for tooling that looks for that filename.)
- Read [`ARCHITECTURE.md`](ARCHITECTURE.md) for the design, and skim
  [`docs/adr/`](docs/adr/) for the decision records behind each subsystem.
- For anything security-relevant, read [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md)
  first — several "limitations" are deliberate, documented boundaries, not bugs.

## Development setup

The toolchain is pinned in [`rust-toolchain.toml`](rust-toolchain.toml); `rustup`
will install it automatically. From a clone:

```sh
cargo test --workspace          # the whole suite
cargo fmt --all                 # format (CI enforces --check)
cargo clippy --workspace --all-targets -- -D warnings   # lint (CI enforces this)
```

The workspace includes the Tauri desktop crate (`apps/desktop/src-tauri`), so on
Linux `cargo test --workspace` needs the Tauri v2 system packages (WebKitGTK
and friends; the exact list is in the `Install Tauri Linux prerequisites` step
of [`.github/workflows/ci.yml`](.github/workflows/ci.yml)). If you touch the
desktop frontend, also run `npm ci`, `npm run typecheck` and `npm test` in
`apps/desktop` (see [`apps/desktop/README.md`](apps/desktop/README.md)).

The demos under `demo/` are independent end-to-end proofs and double as
integration tests — if you touch a subsystem, run the relevant `demo/run_*.sh`.

## The bar for a change

CI (`ci.yml`) checks Rust on Linux in three jobs that run side by side:

- `lint and docs`: `fmt --check`, `clippy -D warnings` and
  `cargo doc --workspace --no-deps`. It usually answers first.
- `tests`: every test of `cargo test --workspace --all-targets`, run by
  [cargo-nextest](https://nexte.st) with the settings in
  [`.config/nextest.toml`](.config/nextest.toml). Each test gets its own process, and
  tests of different crates run at the same time, so a test must not share a port, a
  file or a directory with another one.
- `agent workflows`: the Docker agent and forge tests
  `crates/forge/tests/agent_workflows.py` and `crates/cli/tests/sandbox.py`.

The required check `cargo test (ubuntu-latest)` passes only if all three did, or if the
PR changes nothing that Rust checks cover and all three were skipped. CI also runs
`forge-conformance`
(`crates/forge/conformance/forge-check.sh`), and a `desktop` job (`npm ci`,
`npm audit --audit-level=high`, typecheck, test, build, `release/frontend.py`,
and `release` unit tests).
On PRs limited to `src/` and `tests/` under `crates/cli`, `crates/forge` or
`crates/gitio`, Ubuntu skips Tauri setup and excludes `scl-desktop` from Clippy,
tests and docs.

The full workspace also runs on macOS, but only after a merge to `main` and not
as a required check, because GitHub often has no macOS runner for hours. If that
run fails, a macOS-only bug landed: fix or revert it. If it was cancelled, no
runner was available: rerun it. Test on a Mac first when you touch file
permissions, processes, symlinks or case handling.

Advisory jobs — `forge-image` (builds `crates/forge/Dockerfile` and runs
`smoke.sh` + `quickstart.sh rehearse`) and `windows` (`cargo check` and
`clippy` for the workspace, plus the `owner_only`, `cache::`, serve-key,
`tlsio` identity and keygen tests, which verify the owner-only ACL on
`.sc/local-key`, the `sc keygen` identity and the TLS serve key) — are not
required checks; keep them green when you touch forge or Windows-specific code.
Your PR must be green on all required jobs. Changes to `Cargo.toml` or
`Cargo.lock` also run the RustSec `audit` workflow (it runs daily as well).
CodeQL, Scorecard, SBOM generation, Linux candidate staging (`candidate.yml`,
manual dispatch), and a nightly 6-target fuzz matrix (`wire_decode`,
`pack_decode`, `pack_stream`, `walfmt_decode`, `http_opening`, `text_files`;
also on PRs that touch `fuzz/`) live in their own workflows. The fuzz workflow also
runs new sequences of merge events against `sc-forge`; if one fails, add the
sequence it prints to `COUNTEREXAMPLES` in
`crates/forge/tests/common/merge_sequences.rs` together with the fix. The CodeQL Rust scan
adds `fuzz/` to the main workspace on the runner only, and fails when CodeQL could
not read the code properly. In addition:

1. **Every new behavior ships with a test.** Tests live in `#[cfg(test)] mod
   tests` next to the code. A test that materializes to disk must clean up after
   itself and assert the path is gone.
2. **Respect the dependency rule and quarantines** (checked by
   `crates/cli/tests/architecture.rs`): the adapters `cli` and `desktop` sit on top of `repo`, and
   `repo → {vfs, crypto} → core` plus the leaf edges `repo → tlsio` and
   `repo → objio` (`tlsio` and `objio` have no workspace deps). `gitio` depends
   only on `core`; `repo` never links it (`cli` links both and passes imported
   snapshots down). `forge` (`crates/forge`, Unix-only) is a third top-level
   adapter and links only `{crypto, core}` — never `repo`, `vfs`, or `gitio`.
   `core` never depends on Git, worktrees, or crypto. **`gix` stays in `gitio`
   only**; **RustCrypto stays in `crypto` only**; **rustls/rcgen stay in
   `tlsio` only**; **the S3 SDK stays in `objio` only**; the system `git` binary
   is spawned only by `gitio::bridge`, `objio`'s `sc+git::` backend, and `forge`
   (and `objio`'s `sc+forge::` backend spawns `curl`).
   If you find yourself reaching for `gix`, a RustCrypto type, TLS, or an
   object-store SDK elsewhere, add a function to `gitio`/`crypto`/`tlsio`/`objio`
   instead.
3. **Do not break the [core invariants in `CLAUDE.md`](CLAUDE.md#core-invariants-do-not-break)** —
   content addressing (`BLAKE3(canonical_encoding)`), `Arc<[u8]>`-shared blobs, the
   mode-scoped disk invariant (ephemeral = zero residue), and "never silently drop
   data."
4. **Public types/fns get a doc comment explaining intent, not mechanics.**
5. **Keep the demos honest.** `sc demo` must still end by proving zero residue, and
   any new capability that warrants it gets a `demo/run_*.sh` proof.

## Forge database

`sc-forge` keeps its metadata in SQLite (`crates/forge/src/db.rs`). These rules come from
reviewing it against the SQLite part of
[Database Deslop](https://github.com/reylosql/database-deslop) (#546). The tests named
here check them.

- **Migrations only get appended.** One that shipped never changes. Add its digest to
  `shipped_migrations_never_change` and a row for each new table to `ROWS`, so that the
  upgrade tests cover it. Say in the PR that older binaries will refuse the directory.
- **An upgrade happens completely or not at all**, in one transaction. Do not rebuild a
  table that others reference: foreign keys stay on, so dropping it deletes their rows.
- **A transaction that reads before it writes starts with `TransactionBehavior::Immediate`.**
  A deferred one fails at once, without waiting, if someone else wrote in between. What
  decides the write is read inside the transaction.
- **No Git command, network call or password hash runs inside a transaction.** Git and
  SQLite cannot commit together: write down the intent, move the ref, then finish the
  rows, and make finishing safe to repeat (`merges.rs`).
- **A failed read is not an empty answer.** Code that protects something returns the error.
- **Tests decide the order themselves**, with a trigger, a busy handler or a held lock,
  never with a sleep. `crates/forge/tests/e2e_db.rs` has examples.

## Security-review triggers

Some changes get a security pass before merge as standing policy, not ad-hoc
judgment. If your PR does any of the following, say so in the PR description
and walk the checklist:

- **Touches `crates/crypto`, `crates/tlsio`, `crates/objio`, or any transport/wire code** →
  re-read the relevant [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) section;
  state in the PR whether any documented boundary moves. If one does, the PR
  must also update `THREAT-MODEL.md` (and add an ADR if the decision changes).
- **Adds or swaps a dependency (cargo or npm)** → the daily/PR advisory scans
  must be green against it; add it to
  [`docs/security/third-party-inventory.md`](docs/security/third-party-inventory.md)
  in the same PR; vendored or patched copies additionally need a
  `PROVENANCE.md` and an inventory annotation.
- **Adds a CI workflow, action, permission, or secret** → SHA-pin the action,
  keep write permissions job-scoped, and update
  [`docs/agents/ACCESS.md`](docs/agents/ACCESS.md)
  (see [`docs/security/opsec-baseline.md`](docs/security/opsec-baseline.md)).
- **Is a security fix** → follow
  [`docs/security/vulnerability-response.md`](docs/security/vulnerability-response.md):
  tracked in a draft advisory, human review distinct from the author, no
  public vulnerability detail before disclosure.
- **Release / publish channel changes** → `candidate.yml` stages signed Linux
  candidates with GitHub build attestations (`actions/attest`) and CycloneDX
  SBOMs (see [`release/README.md`](release/README.md)); reproducibility and
  broader publication remain tracked under T-22…T-24 in
  `docs/audit/ostif-best-practices-audit.md` §5.

## Larger design changes

The project records significant decisions as ADRs (`docs/adr/`, Nygard format:
Context → Decision → Consequences → Alternatives). An **Accepted** ADR is
immutable — to change a decision, add a new ADR that supersedes it. If your change
alters the architecture, open an issue to discuss the design before a large PR, and
expect to add or amend an ADR alongside the code.

## Reporting bugs and requesting features

- **Bugs / features:** open a [GitHub issue](https://github.com/git-agentic/src-control/issues).
- **Security vulnerabilities:** do **not** open a public issue — follow
  [`SECURITY.md`](SECURITY.md) (private email or GitHub private reporting).

## Licensing of contributions

By submitting a contribution you agree it is licensed under the project's
[Apache License 2.0](LICENSE), consistent with Section 5 of that license.

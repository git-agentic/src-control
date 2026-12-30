# git-mq evaluation: what should src-control take from a local merge queue?

Research date: 2026-12-30

## Recommendation (summary)

[git-mq](https://github.com/stefanpenner/git-mq) is an MIT-licensed Rust merge queue for coding agents: v0.1.0, one
author, created 2026-12-08, read here at `f0096a68a2bc5f470a73af02ed179961ff7fcf5b`.

- **As a dependency or a second merge authority: no.** It is three weeks old, its default setup passes with no checks,
  and one place should decide what lands.
- **As a design source: yes.** Reimplement the ideas below. Do not import code.
- **First step, taken:** `block_on_outdated_branch` in `sc-forge`
  ([ADR-0058 addendum](../adr/0058-sc-forge-gitea-compatible-git-forge.md)). It gives the property the rest builds on:
  the tree that lands is the pull request head's tree, which is the one its required statuses are about.

Its own test suite passed for us in an offline container on Linux (167 tests, `--no-default-features`). We did not run
its Lean or TLA+ models. Its published benchmark uses synthetic gates and says nothing about our workloads.

## Compared with src-control

| Idea in git-mq | In src-control today | Verdict |
|---|---|---|
| A plan bound to base, candidate and policy digest, tested again when the base moves (`src/core/impact.rs`) | Private checks bind the exact squash (ADR-0074). `sc-forge` did not bind ordinary merges | **Done** for the tree with `block_on_outdated_branch`. The policy digest is next |
| Policy read from the target branch, never from the candidate | Forge rules live in the server database, but the check command is chosen by whoever posts the status | **Adopt** with a check runner |
| An empty affected set means run everything (`NonEmptyTargets`) | No affected-test selection | **Adopt** if selection is ever added |
| Batches, bisection that lands the passing half first, an age limit so big changes are not starved (`src/core/scheduler.rs`) | None. Each overtaken pull request is checked again | **Adopt later**, once re-check cost is measured |
| Failure cards of at most 2 KB with an owner and expiry (`src/core/failure.rs`) | Full signed receipts and check logs, nothing short for an agent | **Adopt**: small, and useful without a queue |
| Checks ordered by dependency | One command per check | Roadmap: project checks as a service |
| Worktree leases, `--after` and `--replaces` | `sc ws` sessions, recovery and refresh (ADR-0030, ADR-0056). No dependencies between proposals | Later |

## Do not copy

- **No configuration means pass.** With no gates, `run_gates` returns `Passed` (`src/engine/runner.rs`), and a target
  without `.mq.toml` gets the default of no gates. A rule here that requires checks but names none refuses every merge.
- **Attestations the executor did not make.** When an external executor returns none, git-mq fills one in from the
  request (`src/engine/executor.rs`). A receipt here is evidence only after its signature verifies.
- **A 64-bit FNV-1a policy fingerprint** (`src/engine/config.rs`). Anything that gates a merge needs BLAKE3.
- **A bypass identity that pushes to a protected GitHub branch** (`examples/github-bridge`). That makes the bridge a
  second merge authority.

## Suggested order

1. Turn on `block_on_outdated_branch` where `sc-forge` gates merges, and count re-checks for overtaken pull requests.
2. Signed check results: the forge accepts a required check only from a named key, bound to head, base and policy
   digest. Prototyped in [ADR-0080](../adr/0080-signed-forge-checks.md). It still needs a runner whose key the
   agents cannot reach.
3. Short failure cards that name the candidate, check and log digest. A failure of a combination must not blame one
   pull request, and an infrastructure failure must not count as a test failure.
4. Batching with bisection, only if step 1 shows the re-checks cost more than the queue would.

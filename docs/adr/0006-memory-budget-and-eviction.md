# ADR-0006: Bounded blob budget with LRU eviction and optional spill

- **Status:** Accepted
- **Date:** 2026-06-24
- **Phase:** 1

## Context

Keeping worktrees in RAM (ADR-0005) means a large repo, or many agents, could
exhaust the heap. We need a predictable bound on memory and a defined behaviour
when that bound is reached — without silently losing data.

## Decision

The store enforces a **configurable byte budget over resident blob content**.
Trees, snapshots, and secrets are small and always kept resident (not counted
against the blob budget, not evictable). Only blobs — which are reconstructible
— are evictable, using an **LRU policy**.

Behaviour at the budget:

- **Without spill (default):** an insert that cannot fit, and cannot be made to
  fit by evicting colder blobs, fails loudly with `Error::BudgetExceeded`. The
  store never silently drops data to stay under budget.
- **With spill enabled:** the coldest evictable blobs are written to a
  **content-addressed** spill directory (filename = `ObjectId`, so writes are
  idempotent and verifiable on read-back) and dropped from RAM. A read miss
  rehydrates from spill, which may itself evict other blobs. The spill directory
  lives under a session temp root and is **removed when the `Store` is dropped**.

**Dirty overlay writes are pinned in the worktree and never spilled**, because
they are not yet reconstructible from the store.

## Consequences

- Resident memory is bounded and predictable; the demo runs many agents under a
  4 MiB budget and reports evictions/rehydrations.
- The zero-residue guarantee (ADR-0005) survives spill: even with spill enabled,
  the temp directory is gone after teardown.
- Eviction scans once for the coldest blob. If it frees too little, a second
  pass gathers the remaining candidates and sorts them by last use.
  No-spill rejection reads the resident byte counter directly.
- `BudgetExceeded` carries `needed`, `available`, and `budget` so callers and
  operators can act on it.

## Alternatives considered

- **Unbounded RAM.** Simplest, but forfeits the core Phase 1 promise on large
  repos.
- **Silent eviction without spill (drop and re-fetch from Git later).** Couples
  the store to Git and risks correctness; rejected in favour of failing loudly or
  spilling deterministically.
- **mmap-backed store.** Pushes memory management to the OS page cache but
  reintroduces disk files and weakens the zero-residue story; not for the MVP.

## Eviction measurements (#414)

Each pair shows baseline `5ed0abe12e0788f7ff29c68a33f680d4630c2a7c` →
revised store on Linux agent-runner with Rust 1.96.1. Times and process
peak RSS are medians of five fresh processes per case.

| Timed workload | Evictions | Full map scans | Wall ms | Peak RSS KiB |
|---|---:|---:|---:|---:|
| 2,048 small puts, spill | 2,048 | 2,048 → 2,048 | 202.10 → 141.58 | 16,772 → 16,580 |
| One 4 MiB put, spill | 4,096 | 4,096 → 2 | 324.56 → 135.21 | 24,384 → 24,344 |
| 2,048 small puts, spill disallowed | 0 | 4,096 → 0 | 136.37 → 3.16 | 16,812 → 16,560 |

To reproduce, build a temporary unit test in `store.rs` with
`cargo test --locked --release -p scl-core --lib --no-run`. Run the test
binary with only that test selected. Count one relaxed atomic increment per
resident iterator opened in `ensure_capacity` and the old `evictable_bytes`.
Use an 8 MiB ephemeral store with a fresh spill directory on disk or
`Disallow`. Fill it with `Object::blob(i.to_le_bytes().repeat(128))` for
`i` in `0u64..8192`. Time just the next puts with `Instant`, including
construction and spill writes. Use the same generator for `8192u64..10240`
or a single `Object::blob(vec![42; 4194304])`. Read `VmHWM` from
`/proc/self/status` before dropping the store. Every run ended at 8 MiB of
resident payload. Each rejection reported 1,024 bytes needed and 8 MiB available.

Spill timings include filesystem noise. Single-victim puts still scan once
each. A permanent LRU index would add memory and update work on hits even
when eviction is rare. The second pass instead costs O(n log n) time and
O(n) temporary space, which can cost more for just two victims. The large
case holds 8,191 timestamp/id pairs (about 320 KiB before spare capacity).
Process peaks include setup and input buffers, so the small RSS differences
do not establish memory savings.

# ADR-0069 — Offline native forge maintenance

Accepted, P51. Extends [0068](0068-native-forge.md).

An upload spans several HTTP requests. Holding a repository lock for one
request cannot protect an unfinished upload across requests. Keep listing
and deletion out of the token API. The operator runs the packaged `sc`
against a stopped data directory under the same exclusive lock as the
service and stopped backup. Admin writers must stay stopped too.

The CLI adapts the flat files to the [existing WAL compactor](0057-bucket-compaction.md).
It shares key validation with the service and checks the live chain, each
pack digest, canonical records, index offsets and reachable IDs before
writing. Sealed content remains opaque. A missing manifest is ambiguous
after a failed first push or storage loss, so maintenance refuses to sweep it.

Use the existing durable owner-only write path. Require byte equality
before reusing an existing pack or index. Publish the new checkpoint with
one manifest replacement before reclaiming anything. An interruption may
leave extra immutable files. A later run can reuse them or skip occupied
sequence numbers. Above the starting checkpoint, the verified parent chain
distinguishes committed logs from abandoned claims. Advance the manifest
even without a merge before removing aged off-chain records, so a paused
writer cannot publish a deleted slot with the previous manifest tag.
Only the checkpoint named by the starting manifest can set the sweep
cutoff after 24 hours. An older file may be an abandoned checkpoint
that no manifest ever published. Retained WAL references protect packs. The service and wire format stay unchanged.

This trades downtime and temporary disk usage for a single writer and a
small recovery procedure. See [operations](../FORGE-OPERATIONS.md#offline-native-storage).

# ADR-0073 — Native private pull requests

Accepted for [P55](https://github.com/git-agentic/src-control/issues/489).
Extends [signed native history](0070-trusted-forge-history.md).

A private pull lives on a randomly named `sc-pr-<32 hex digits>` branch.
Each manifest links to its predecessor and contains a fresh sealed bundle.
The only file holds a signed event. The encryption keys come from a
separately authenticated pair of public identities. No new server API,
database, signing service or plaintext Git export is required.

Sign the BLAKE3 digest of the compact JSON tuple (policy, journal name,
previous manifest hex or null, event) with Ed25519 in domain
`sc-private-pull-v1`. The typed fields in the review module fix serialization
order. Each event includes role, both reviewed manifest IDs and action.
Replay the entire chain from its author-signed opening. Reject any broken
link, invalid signature, role violation or event after close or merge.
Limit each journal to 256 events, reserving the last slot for termination.
The latest reviewer verdict wins. Only an author update can change the
reviewed pair and doing so clears approval. The CLI suppresses stale
verdicts in summaries while retaining their historical events.

Review computes the target-relative change locally by merging the source
and target against a shared public base. After a squash, walk the target
history to the latest signed merge whose recorded parent matches and whose
source is still an ancestor of the proposed tip. Pin that integrated source
as the new merge base. Recheck it for inspection, verdict and merge. Keep
the signed journals available for follow-up pulls under the same policy.
Only publication runs the local secret scanner. Both branches must name exactly
the pinned recipients. Refuse conflicts, partial clones, protected files,
secret changes and empty results. A squash keeps target history and seals
the result for the pinned pair. Publish both manifest moves in one signed
WAL entry. Compare the observed manifest tag even on retries, so a competing
source push, target push or review invalidates the entire operation. As with
ordinary pushes, a failed publication can leave unreachable encrypted packs.

This is client-side policy. A trusted publisher can still push directly.
Branch names, sizes, recipient IDs and update timing remain visible. A
recipient can retain or disclose earlier plaintext. Review policy changes
require a new pull. Keep old policies to inspect old journals. See the
[operator guide](../FORGE-OPERATIONS.md#private-pull-requests).

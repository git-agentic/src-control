# ADR-0075 — Approval thresholds for private pulls

Accepted for [P57](https://github.com/git-agentic/src-control/issues/495).
Extends [private pulls](0073-private-pulls.md).

A policy names either one `reviewer` or a list of `reviewers` with a number
of required `approvals`. The event digest already covers the policy, so
members, their order and the threshold are fixed for the life of a journal.
Fields absent from a policy are omitted from the digest. That preserves the
encoding of single reviewer journals, which older clients can still verify.

An event from a list carries the signer's position. Verification looks up
exactly that role and position, so one key cannot act for another. Require
distinct encryption and signing keys across all members, up to 16.

Keep the latest verdict per reviewer. Merge needs the threshold and no
current change request. An objection therefore outweighs any number of
approvals until its reviewer changes it. A change to either tip clears all
verdicts. The author never counts toward the threshold.

This remains client-side policy. A publisher can still push directly, and
members see each other's verdicts and comments. Removing a member needs a
new policy, new branches sealed without them and a publisher rotation.
See the [operator guide](../FORGE-OPERATIONS.md#approval-thresholds).

## Addendum: removed events

A signature binds an event to the ones before it, not to those after. A publisher
could therefore put a journal back to a point before an objection. Each clone now
keeps the last verified head of every pull in `.sc/private-tips` and refuses all
pull commands when a journal no longer contains it, or a known pull is gone. A
clone that never saw the objection cannot notice, so ask the other members before
merging from a new clone. After a confirmed reset, delete the pull's line from
`.sc/private-tips`.

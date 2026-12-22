# ADR-0077 — Trusted check workers

Accepted for [P59](https://github.com/git-agentic/src-control/issues/497).
Extends [encrypted checks](0074-private-checks.md).

A policy can name `workers`. They are recipients and enrolled publishers with
one power inside a journal: start the pinned check and record its result.
With workers configured, reviewers cannot run it. Approval and execution then
come from different keys.

Workers need no scheduler. The signed start is the claim, and the forge
accepts one successor per revision. A losing worker sees a changed revision
and moves on. Each worker measures how long it has seen an unchanged claim
and takes over after a local delay, so no clock is shared or trusted. A
result names the exact start it answers. Late results after a takeover are
refused, even from another process using the same key. Allow ten starts per
reviewed pair to bound retries. Discussion neither renews a claim nor takes
the journal slot its result needs.

Review can continue during a run. With workers, comments and verdicts may sit
between a start and its result. The worker reloads and verifies the journal
before recording, and gives up if either tip or the claim changed. Pushes to
other branches no longer discard a finished run. Single reviewer journals
keep the adjacent order that older clients enforce.

A worker's signature is its own assertion. A compromised worker can read the
pull, report a false result and, as a publisher, push directly. It cannot
approve or merge through a verified journal. One worker's result is enough.
Requiring agreement between workers is left for later.
See the [operator guide](../FORGE-OPERATIONS.md#check-workers).

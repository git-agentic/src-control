# ADR-0072 — Native trust bundles

Accepted for [P54](https://github.com/git-agentic/src-control/issues/486).
Extends [ADR-0071](0071-publisher-rotation.md).

Exchanging a pin and several keys by hand makes it easy to omit a publisher.
Exchange one JSON file with exactly `repository`, `pin` and `publishers`.
The operator authenticates its BLAKE3 fingerprint separately. Keep the
existing signed records, local policy format and repository URL binding.

A fresh profile relies on the first confirmed checkpoint. An enrolled
profile starts at its saved pin. For each unchanged policy, follow signed
parents from the supplied checkpoint to that anchor. For a changed policy,
verify the transition's parent and all preceding updates under the previous
policy. Require identical branch state at the transition. Verify the
transition under its replacement policy as the anchor of the next segment.
The last segment starts at the observed manifest and must match its refs.
Hold the profile lock throughout and save the last supplied pin once.
Only explicit backup recovery can move a client backwards.

Comparison checks both pins against a single remote view under the same
publisher set. This catches incompatible views when peers exchange current
checkpoints. A withholding server can still hide later changes. No global
freshness, automatic key discovery or unattended trust changes follow.
See the [operator procedure](../FORGE-OPERATIONS.md#exchange-trust-bundles).

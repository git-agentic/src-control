# ADR-0074 — Encrypted checks for private pulls

Accepted for [P56](https://github.com/git-agentic/src-control/issues/492).
Extends [private pulls](0073-private-pulls.md) and reuses the
[disposable runner](0062-isolated-agent-execution.md).

The author signs the optional image digest, command vector and timeout in
the opening event. Omit the field for unconfigured pulls to preserve the
v1 signature encoding. Both clients require an exact local policy match
for writes except close. Reading history does not authorize execution.
Upgrade both clients before enabling checks. Start a new pull when changing
policy. Existing ungated pulls remain ungated.

The reviewer signs and publishes a start before executing. Each start
supersedes any earlier pass. Materialize the proposed three-way squash
in private tmpfs and run it without grants. Bind the signed result to
the immediately preceding start, both tips, integrated source, tree ID,
archive digest, exit code and up to 8192 bytes of combined output. Seal
both events for the same pair as the review. A competing publication
invalidates the result through the manifest tag comparison. Interruption
leaves the check pending. A new attempt consumes two more journal slots.

Updating the reviewed pair clears approval and check state. Require the
latest verdict to approve and the latest completed attempt to pass with
no newer start. Compare the actual squash root to the checked root before
publishing the merge. The reviewer vouches for the result. The forge
cannot attest to execution or enforce the gate against direct pushes.
See the [operator guide](../FORGE-OPERATIONS.md#encrypted-checks).

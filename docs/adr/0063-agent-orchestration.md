# ADR-0063 — Review isolated proposals before harvesting

Accepted, P43

Agents can compare alternatives without receiving the authority to change
a checkout or pick their own grants. The operator supplies a trusted local
plan outside the repository. Never run a plan supplied by a contributor.
Use the full current snapshot ID from `sc log --json`, your independently
known v2 signing public key and a trusted, locally loaded Linux image.

```json
{
  "run": "counter-trial-1",
  "base": "<full snapshot id>",
  "signer": "<scl-sig public key>",
  "image": "<repository>@sha256:<digest>",
  "agents": [
    {"seconds": 30, "write": ["counter"], "command": ["echo", "{\"counter\":\"1\\n\"}"]},
    {"seconds": 60, "write": ["counter"], "command": ["echo", "{\"counter\":\"2\\n\"}"]}
  ]
}
```

```sh
sc agent --plan "$PLAN" run
sc agent --plan "$PLAN" status
sc agent --plan "$PLAN" review
sc agent --plan "$PLAN" accept "$REVIEWED_DIGEST"
```

Run takes one committed public snapshot from a full clone without protected
paths. It ignores local edits and includes the full tree even on a sparse
checkout. Each of 1–8 concurrent jobs sees the same archive with the limits
in [ADR-0062](0062-isolated-agent-execution.md), a 1–600 second deadline
and optional `"secrets":["NAME"]` grants on fd 3. Jobs can read the entire
archive. The write list limits export only. Direct guest edits are discarded.

Exit zero and emit one JSON object mapping allowed existing paths to replacement
UTF-8 strings on combined stdout/stderr. Use `{}` for a check. Run reports
per-agent outcomes, so inspect each row even when the batch command succeeds.
Status can run in another terminal. Missing results after interruption remain
incomplete. Change the run identifier to retry. Local owner-only receipts in
`.sc/agent-<plan hash>/<index>` bind the exact plan bytes and one-based slot
in the signed execution. An empty file marks a setup failure without a receipt.

Review shows verified replacements and flags differing proposals for the same
path. Check all content before approving the full receipt digest. Output may
disclose grants, and the secret scanner cannot detect every value. Acceptance
verifies again and requires the current tip and archive to match. Archive
modes preserve executability across different umasks. After the repository
scanner checks the replacements, only their blob IDs change in the pinned
tree. Symlinks cannot be export targets. A changed, accepted proposal creates
a new public `agent-<digest>` branch. Merge separately or use `sc undo` to
reverse branch creation while it is the latest operation.

`sc agent --plan "$PLAN" mcp` serves only this plan over stdio. Its
`agent_status` and `agent_review` tools expose results to the client, so
use a trusted client. Add `--allow-run` for `agent_run` or
`--approve "$REVIEWED_DIGEST"` for `agent_accept`. Tools take no arguments.
The existing forge MCP endpoint has no local execution authority.

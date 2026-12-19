# ADR-0064 — Review sealed agent proposals locally

Accepted for [P44](https://github.com/git-agentic/src-control/issues/452).

## Run and share

Use the [Linux sandbox prerequisites](0062-isolated-agent-execution.md)
and a full clone with a private branch checked out. Sparse and protected
inputs are refused. Configure an [opted-in Git carrier](0060-git-carried-bucket-remotes.md)
named `origin` on sc-forge. Grant the reviewer access to the source branch
first, push it with `sc push origin`, then get its full manifest ID with
`sc forge private_tip`. A grant or rewrap changes this ID.

Keep the [operator plan](0063-agent-orchestration.md) outside the repository.
Set `base` to that manifest and `signer` to the independently verified runner
signing key. Add the following top-level field with a fresh random 32-digit
hex branch name (for example from `openssl rand -hex 16`) and the intended
reviewer's verified encryption key.

```json
"private": {"proposal": "e3db9a51259c467db4c847b428ddc510", "reviewer": "<scl-pk-key>"}
```

In **each** job add `"private_recipient": "<runner recipient ID>"` to authorize
the runner to copy the source. Keep secrets out of commands. Each job can
return the entire source and any explicitly granted secret to the reviewer.
Treat the reviewer as authorized for all such inputs.

```sh
sc agent --plan "$PLAN" run
sc agent --plan "$PLAN" review
sc agent --plan "$PLAN" push
```

The parallel jobs share one immutable input archive. After all finish, the
runner seals their signed receipts together under a fresh branch key for the
runner and reviewer. Both identities count toward configured escrow coverage.
The branch starts at the public base with its own index.
No private source history is copied into the bundle. The local batch directory
contains only the resulting manifest ID. An interrupted batch can remain
incomplete. Retry with a new run ID and proposal name. Push checks that exact
local manifest and uses the existing private-branch transport gate.

## Review and accept

Share the exact plan bytes through a trusted channel. On the reviewer's
machine check out the same private source tip. In an existing clone,
`sc fetch` updates tracking refs. It does not advance the local source.

```sh
sc fetch origin
sc agent --plan "$PLAN" status
sc agent --plan "$PLAN" review
sc agent --plan "$PLAN" accept "$REVIEWED_DIGEST"
```

Review opens the local proposal ref or its fetched origin ref in memory.
Leave the receipt branch unselected. Switching to it explicitly materializes
the receipts as files. The client verifies the signature, exact plan hash and
slot. Acceptance checks the full digest, current local source manifest,
archive and scanner before creating a private `<proposal>-<slot>` branch
for the accepting identity alone. The source and working files stay unchanged.
The client refuses a fetched origin tip ahead of or divergent from the
pinned source. Fetch before accepting. A client cannot detect remote changes
it has yet to fetch.

The [plan-scoped MCP server](0063-agent-orchestration.md) uses the same
operations. Only `--allow-push` enables `agent_push` for a private plan.
Run, push and digest approval are separate permissions. Fetch remains an
operator action. Trust the MCP client with plaintext review results.

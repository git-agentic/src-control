# ADR-0065 — Share a plan and review local comparisons

Accepted for [P45](https://github.com/git-agentic/src-control/issues/456).

## Runner

Start from the [P44 private source and opted-in origin](0064-private-agent-proposals.md).
Use a full clone with the private source checked out, a v2 identity, and
the [pinned sandbox image](0062-isolated-agent-execution.md). Verify the
reviewer's encryption key independently. The reviewer must already have
a grant on the source. Keep the plan in an existing private directory
outside any repository.

```bash
PLAN="$HOME/private/trial.json"
sc agent --plan "$PLAN" setup --reviewer "$REVIEWER" --image "$IMAGE" \
  --write counter --job 'echo "{\"counter\":\"1\"}"' --job 'echo "{\"counter\":\"2\"}"'
sc agent --plan "$PLAN" share
```

Setup records the current manifest, runner signing key, per-job grants and
a random proposal name. One to eight shell scripts run via `/bin/sh -ec`.
Each gets the same export list and a 60-second default deadline. No secret
grants are added. Arguments may appear in process listings and shell history.
Use the full JSON format for different grants or commands.

Share seals the plan on a separate `plan-<proposal>` private branch with
the same recipient and escrow policy as the results. It pushes that branch
to origin. Keep it unselected, since switching to it writes the plan into
the worktree. Give the reviewer the proposal name and full batch digest
through an authenticated channel. The digest covers the exact plan bytes.
A digest supplied by the forge alone cannot establish trust.

Retry a failed push with `share`. If an interruption left a local plan
branch without its manifest pin, run setup with a fresh destination and
share the new plan. The CLI will not adopt an unpinned branch for upload.

Inspect the commands, image, source, recipients, writes and secret grants
locally before approving. To follow the run from another terminal, start
`sc watch --plan "$PLAN"` on the runner. Use `--once` for one sample.

```bash
sc agent --plan "$PLAN" run --approve-plan "$BATCH"
sc agent --plan "$PLAN" review --interactive
sc agent --plan "$PLAN" push
```

The local watch prints changed JSON snapshots with the finished slot
numbers. Empty markers in the private batch directory expose completion
timing to local observers. Completion includes failures and precedes
sealing. Check `status` for verified results. Stop an interrupted watch
with Ctrl-C. The forge event feed is unchanged.

With `mcp --allow-run --approve-plan "$BATCH"`, an `agent_run` request with
`params._meta.progressToken` receives MCP progress notifications as jobs
finish. Tool arguments cannot grant execution. Setup and receive never
execute a job. New shared plans require `private.require_approval: true`.
Legacy local plans retain their trusted-operator behavior.

## Reviewer

Check out the matching private source. Use a fresh destination outside
the repository and the independently confirmed proposal name and digest.

```bash
sc fetch origin
sc agent --plan "$PLAN" receive "$PROPOSAL" --digest "$BATCH"
sc agent --plan "$PLAN" review --interactive
sc agent --plan "$PLAN" review --compare | scl-desktop --agent-review
sc agent --plan "$PLAN" accept "$RECEIPT_DIGEST"
```

Receive checks the digest and source before creating an owner-only file.
Protect that plaintext plan. If results arrive later, fetch again. For a
terminal comparison choose an agent number, then `q` to leave. Changed
lines have a star. Large unmatched regions fall back to a labeled positional
comparison. Escapes make control characters and line endings visible.
The comparison uses committed UTF-8 originals and checks the signed input
archive. Reports allow 4,096 paths and 16 MiB including the final newline.

Pipe directly to a trusted installed desktop. The report can contain source,
grants and proposed edits. Desktop review has no signing, repository or
acceptance authority. Anyone can construct a report, so verify the digest
with the CLI before accepting. Only the full reviewed receipt digest
authorizes a new private branch. Plan approval cannot substitute for it.

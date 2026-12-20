# ADR-0066 — Guide local agent work and retry one failed job

Accepted for [P46](https://github.com/git-agentic/src-control/issues/461).

## Try it

On Linux with [the pinned BusyBox image and Docker prerequisites](0062-isolated-agent-execution.md),
GNU tar, jq and the current `sc` on PATH, run this from the source checkout.

```bash
bash demo/run_agent_demo.sh
```

The script creates disposable keys and a private counter, approves two fixed
jobs, compares the results and accepts one as the reviewer. The draft stays
at 0. Only the reviewer can open the new branch showing 1. The script removes
the fixture on exit. Never automate approval of commands supplied by others.

## Prepare and inspect

Use the [private runner prerequisites](0065-agent-review-workflow.md).
With the private source checked out, run `sc agent start`. Enter the verified
reviewer public key, local image pinned by digest, existing export paths and
one shell command per job. A blank line ends each list. For a counter file,
one example job is `echo '{"counter":"1"}'`. Each job sees the full snapshot,
gets 60 seconds and receives no secrets. Start saves a plan without running it.

`sc agent status` lists guided plans by checkout path under
`~/.local/state/src-control/plans/<path-hash>/`. The plan files contain
plaintext commands and grants. Keep the directory private and outside
repositories. To choose another location, use `sc agent --plan "$PLAN" start`
and `sc agent status --dir "$DIR"` for its directory of JSON plans.
Discovery reads regular files up to 16 MiB regardless of suffix. Use
`sc agent --plan "$PLAN" status` directly for larger plans.
After moving a checkout use the old directory explicitly.

Read the plan and independently check the source, grants, image, jobs and
batch digest before execution. Use the full path and digest for that plan.

```bash
sc agent --plan "$PLAN" run --approve-plan "$BATCH"
```

From another terminal in the same checkout, follow completion markers.

```bash
sc watch --plan "$PLAN" | scl-desktop --agent-watch
```

A marker records completion even on failure. An interrupted worker can
remain pending. Wait for the runner to exit and use `sc agent --plan "$PLAN" status`
to check verified outcomes. For signed proposals use the
[comparison and acceptance workflow](0065-agent-review-workflow.md#reviewer).
The desktop consumes a dedicated local input stream and cannot approve work.

## Retry

```bash
sc agent --plan "$PLAN" retry 2 --out "$DIR/retry.json"
```

Only a signed failure bound to this batch and slot qualifies, including
nonzero exit, invalid output or undeclared exports. A missing or unsigned
receipt requires investigation. Retry preserves the source, image, signer
and selected job with its exact grants. It writes a new one-job plan with a
fresh run ID and, for private work, a fresh proposal. Review it, then use
the new plan path and new digest to run it. The job is now slot 1. To
collaborate, share the new plan separately. The original receipts remain
available. Accepting any result still requires its reviewed receipt digest.

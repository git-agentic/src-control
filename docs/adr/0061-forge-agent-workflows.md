# ADR-0061 — Agent workflows on sc-forge

Accepted for the implementation of [#440](https://github.com/git-agentic/src-control/issues/440).

## Decision

Keep the Git carrier and the Gitea API. Add two repository routes under
`/api/v1/repos/{owner}/{repo}/sc`. These extensions have their own tests
outside the recorded Gitea fixtures.

- `GET /events?after=0&wait=1` requires repository read scope and access.
  Read up to 100 rows in ascending order. Zero starts at the oldest retained
  row. A nonzero cursor before the retained window returns 410. Reconcile
  current state before starting over. Persist the last processed ID per
  repository and reset it on replacement or restore.
- `POST /reviews` requires repository write scope and access. Send a sealed
  branch manifest ID as `tip` and either `approve` or `request_changes` as
  `state`. The server records the authenticated account ID. The client
  checks the local private branch and identity before posting.

SQLite schema 7 retains the latest 4096 events per repository. Migration
starts an empty journal. Triggers record PR creation and changes to head,
base SHA or state, published reviews and commit statuses in the transaction
that changed the data. A private verdict is itself a journal entry. PR
events carry the head SHA. Raw Git pushes without a corresponding PR
change, comments and draft reviews are outside this feed.

An empty page with `wait=1` waits up to 20 seconds without holding a database
connection or blocking worker. In-process notifications wake readers to
repeat authorization and query the journal. A missed notification costs
one wait interval. The cursor survives a server restart. This keeps the
existing JSON response and proxy model and costs one connection per waiter.

## Client and trust boundaries

The CLI and MCP stdio adapter use the same seven tools. The operator fixes
the repository and credentials outside the tool arguments. Private history
stays with the local client. The forge can correlate verdicts on a manifest
and cannot verify that the reviewer decrypted it. Treat verdicts as advisory
and compare IDs again at integration time. Existing Git merge gates are
unchanged. A new manifest, including a rewrap, needs a fresh verdict.

A separate trusted worker chooses the Git SHA, command and container image.
It reports through the existing status API. No job runs inside sc-forge.
See [operations](../FORGE-OPERATIONS.md#agent-workflows) for commands and
[the threat model](../THREAT-MODEL.md#forge-agent-workflows) for limitations.

# ADR-0068 — Native collaboration on sc-forge

Accepted for [P50](https://github.com/git-agentic/src-control/issues/473).

Use the [bucket WAL](0046-wal-bucket-remotes.md) directly on a private
forge repository. `sc+forge::https://host/owner/repo` selects its native
store. Git branches and the optional `sc+git::` carrier remain independent.
Existing repositories start with an empty native store. There is no
implicit conversion or synchronization between histories.

## Wire contract

Clients use `/api/v1/repos/{owner}/{repo}/sc/native/{key}`. The key is
lowercase hex of the ASCII WAL name. Accept only `manifest`, `log/<seq>`,
`checkpoints/<seq>`, `packs/<hash>.pack` or `.idx`, and the
[`attest/<hash>` extension](0070-trusted-forge-history.md). A sequence is a
zero-padded 20-digit u64 and a hash is 64 lowercase hex characters.

* GET requires repository read access and scope. It returns 200 with
  raw bytes or 204 for a missing object in a visible repository. A 404
  must never initialize an empty store.
* PUT requires repository write access and scope. It creates a nonempty
  object once. Only the manifest accepts `?expected=<hash>`, the BLAKE3
  digest of the bytes the writer read. The repository write gate covers
  the comparison and durable replacement. Success returns 201. A 412
  means another writer claimed the key or changed the manifest.
* On HTTP 413 or the 64 MiB client ceiling, split a pack at object
  boundaries and retry each half. A single oversized record fails
  the push. All resulting packs publish in one WAL entry.
* The manifest is the publication point. A failed push can leave
  unreferenced objects. No delete, listing, compaction or proxying
  through `sc serve --store` in this preview.

A client connection keeps the packs, indexes and signed updates it has
downloaded in memory, up to 64 MiB together and 4 MiB each, and within those
limits does not fetch them again to read them. The copy sits below decoding
and verification, so those run on every use. Packs and signed updates are
kept only when their content matches their name. An index is named by its
pack, so it is kept as received. A kept file that the forge later deletes is
still used until the connection ends. That is safe because every decision
starts from the manifest.

The manifest, log entries, checkpoints and missing objects are always asked
for: a restored forge can reuse a log number. So is the check for uploaded
packs right before a push commits. A write drops the kept copy first.
Nothing outlives the connection.

Before it reads log entries, indexes or small packs, a client asks for up to
64 files in one `curl` process, which reuses its connection when it can. This
is only a guess at what comes next: the log walk still follows the parent
links. A file that was missing, too large to keep, or part of a failed batch
is asked for by itself. A log entry fetched this way is used once, and never
after the manifest was read or written again. Nothing else changes about what
is kept.

The forge keeps the encoded files under `repos/<id>.git/.sc-native/`,
outside the Git ref namespace. They follow repository deletion, storage
accounting and stopped volume backups. Restores check file digests.
Git mirrors and Git-only backups omit them.

## Trust boundary

The client owns encryption and recipient checks. Repository readers
can inspect public content and metadata. Repository writers can replace
the manifest with arbitrary bytes, including an older version. CAS resolves
races between cooperating writers. It cannot authenticate history or
enforce Git branch protection. Restrict write grants accordingly.
Private review remains local and binds a verdict to a sealed tip. The
dashboard and Git checks continue to operate on Git commits.

See [operations](../FORGE-OPERATIONS.md#native-collaboration) for setup
and limits. The binary and image variants of `agent_workflows.py` exercise
recipient access, an excluded identity, raw storage and Git coexistence.

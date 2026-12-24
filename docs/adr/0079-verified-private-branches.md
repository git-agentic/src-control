# ADR-0079 — Verify each private-branch version

Accepted. Extends [private branches](0044-per-branch-access-control.md) and
closes the second follow-on of [ADR-0059](0059-locally-accepted-recipients.md).

A manifest's encrypted index is now authenticated together with every other field
of that manifest, including its predecessor. It also contains a keyed hash made
with the previous version's branch key over this manifest and its own key. Only
someone who could open the previous version can produce it.

Before using a private branch, a client walks back from its tip and checks each
step. The walk ends at the version this clone verified last, kept in
`.sc/private-tips`, which never leaves the clone. The manifest format is
unchanged, so servers need no upgrade. Every reader does.

Some cases need a person. A clone that has not used the branch has nothing to
compare with, and anyone can make a branch that is consistent in itself. A reader
added after a key change cannot open the versions before it. A branch written by
an older release has no proof. All stop with an explanation. Compare the full version id with a member over another
channel, then run `sc branch trust <name> --tip <id>`. `sc branch trust <name>`
prints the ids. Later versions verify from there.

`sc branch update <name>` moves an existing clone to the version `sc fetch` last
brought in, after the same check, so nobody compares ids again. It refuses a
version that does not continue the local one, uncommitted changes, and a branch
with commits on both sides. A clone keeps its confirmed version across updates.

A clone that cannot check the steps in between confirms the fetched version
instead. That happens when its owner got access after cloning, or when the clone
is behind at the upgrade. `sc branch trust <name> --tip <id>` then moves it there,
if that version continues the local one and the branch is not checked out.

An update proves only that the new version was made with the key of the version
this clone had. Someone revoked since then held that key. If they can still push,
a clone that has not taken the revoke yet accepts a version of theirs. After a
revoke, remove their push access, and give every member the new id to compare with
`sc branch trust <name>`.

`sc undo` refuses to go back across a key change. To undo a change to
the private branch that is checked out, or a switch onto or off a private branch,
it needs a reader's key (`--identity`), because it has to take the files back as
well. It used to move only the refs. Files of the undone switch, merge or commit
then stayed on disk, and the next commit took them for new ones. On a public branch
that published them. Granting access now encrypts
the index again under the same key. Private pull journals and agent proposals
keep relying on the signatures inside them.

The check is only as good as the comparison. An id read from the repository or
its host proves nothing.

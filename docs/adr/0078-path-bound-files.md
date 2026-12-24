# ADR-0078 — Bind protected files to their path

Accepted. Extends [randomized sealing](0043-randomized-protected-encryption.md)
and closes the first follow-on of [ADR-0059](0059-locally-accepted-recipients.md).

A sealed file now starts with a public header: `scl-path-v2`, a zero byte, and the
length and text of the protection rule it was sealed under. The header and the
file's repository path are its authenticated data. It opens at no other path, and
nobody can change the header. Every commit, merge, publish and rotation seals
this way.

Two things a writer without keys can do would otherwise widen who can read an
existing file. They can plant a file from an older release, which opens anywhere.
They can drop a narrower rule, so that a file falls under a wider one. So a
commit, a content merge and `sc grant` refuse to seal content again if the file it
came from was sealed by an older release, or under a narrower rule than the one it
has now. `sc rewrap` skips such a file. The owner has three ways on:

- restore the rule with `sc protect`
- accept the readers of the current rule with `sc rewrap --allow-unbound <path>`
- remove the file with `sc rewrap --drop-unbound <path>`

A checkout that ignores letter case or Unicode form can keep two tracked names in
one file, or a new file under a rule's directory by another spelling. A commit
refuses both.

## What this does not cover

Protection rules are repository data. Someone who can push can remove one, and a
new or renamed file is then sealed for whatever rule remains, or committed in
plaintext if none does. Nothing about a new file shows which rule it was meant
for. Before adding files under a protected path, check that the tip is signed by
someone you trust (`sc verify --require`) and that the rule is there
(`sc protect --list`). Keeping a record of rules in each clone would close this
and is on the roadmap.

The check on a commit also depends on what this checkout recorded when it wrote
the file. If that record is lost and a push has replaced the tip of the
checked-out branch in the meantime, only the new tip is checked. The content can
then be sealed for other readers or committed in plaintext. Do not push into a
repository that someone works in.

Do this once after upgrading. Do not make it a habit. History keeps the old
ciphertext, so a writer can plant an old file again at any time, and a file that
shows up later as unbound is a warning. Only changing the underlying secret
retires old ciphertext.

Older clients cannot open newly sealed files. Upgrade every reader first.

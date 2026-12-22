# ADR-0076 — Desktop view for private pulls

Accepted for [P58](https://github.com/git-agentic/src-control/issues/496).
Follows the piped report in [ADR-0065](0065-agent-review-workflow.md).

The CLI decrypts, verifies signatures and renders diffs. The desktop reads
one JSON report from stdin with `--private-pulls` and never loads a key. It
reuses the existing 16 MiB limit, private browsing mode and single startup
command. The renderer has no repository, dialog or write command in this mode.

`private_report` returns every open pull with its events and local diff. A
pull that no longer merges carries its error instead of a diff, so it cannot
hide the others. The renderer rejects malformed input, including diff content
outside a named file. It treats titles, comments, paths, diffs and logs as
text and spells out control, invisible and direction characters as `⟨U+…⟩`.
A file over 5000 diff lines says how much is missing.

A diff header must not be forgeable by a file name. The CLI escapes control
characters and backslashes in the names it prints there.

The view is a snapshot. Signing stays in the CLI, where the reviewed
revision is an explicit argument. Anyone able to run the desktop can feed it
an invented report, so confirm the revision with the CLI before approving.
See the [operator guide](../FORGE-OPERATIONS.md#desktop-view).

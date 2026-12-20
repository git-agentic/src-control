# ADR-0067 — Browser access to sc-forge

Accepted for [P49](https://github.com/git-agentic/src-control/issues/470).

[ADR-0058](0058-sc-forge-gitea-compatible-git-forge.md) scoped the first
forge to programs. Operators can now launch a packaged forge and review
ordinary Git changes without installing another client. Embed the HTML,
CSS and JavaScript in the binary. Only the three fixed asset paths are
public additions. Keep the existing API as the authority for every action.

The PR response header `X-SC-Actions` hints which controls to show from
token scope, authorship and repository access. A browser supplies the
displayed SHA in `X-SC-Head` and the percent-encoded target branch in
`X-SC-Base` for diffs, reviews and merges. A mismatch returns
409. Reviews record the checked SHA even if a push immediately follows.
Merges use the existing `head_commit_id` precondition and server checks.
Other clients can omit these headers. A clean diff alone cannot establish
merge permission.

Use a dedicated trusted origin. The page renders repository values as
text, refuses framing, and sends the in-memory token only in same-origin
API headers with redirects disabled. A compromised server or browser
can still read the token. Do not enter decryption keys. The UI follows
[repository events](0061-forge-agent-workflows.md) while a repository
is open. Private branches, agent plans and local progress stay with the
native client. No hosted job runner or Gitea web route compatibility is implied.

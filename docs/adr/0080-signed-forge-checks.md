# ADR-0080 — Signed checks for ordinary forge pull requests

Proposed. The merge gate and a signer command exist as prototypes; no independent
host runs the signer yet. Extends
[ADR-0058](0058-sc-forge-gitea-compatible-git-forge.md).

## Problem

`sc-forge` can require commit statuses, but any repository writer can post any
status. `block_on_outdated_branch` proves which tree was checked. Nothing proves
who checked it, or under which policy.

## What could be reused

| Existing part | Reused? |
|---|---|
| Ed25519 identities, `scl-sig-` keys, one signature domain per purpose (`crypto`) | Yes, with a new domain `sc-forge-check-v1` |
| Private pulls: policy pinned outside the candidate, result bound to the tree that lands (P55–P59) | The rules, not the code. Journals are encrypted so the forge cannot read them, use native tree ids, and live in `repo`, which `forge` may not link |
| Sandbox receipts (P42) | Not by the forge. A receipt names an archive digest, not a Git commit, base or tree. A signer can use the sandbox to run the check and then sign the statement below |
| Commit statuses | No. They stay as they are, for display and for Gitea clients |

## Decision

A repository administrator can add `sc_signed_checks` to a branch rule, through
the existing branch protection API:

```json
{"sc_signed_checks": [{"context": "ci", "signer": "scl-sig-…", "policy": "<64 hex digits>"}]}
```

`policy` is a digest the administrator chooses for the image, command and limits.
The forge only compares it. A signer posts its result to
`POST /api/v1/repos/{owner}/{repo}/sc/checks`:

```json
{"head": "…", "base": "…", "tree": "…", "context": "ci", "policy": "…",
 "state": "success", "issued": 1798672970, "signer": "scl-sig-…", "signature": "<128 hex digits>"}
```

The signature covers the BLAKE3 digest of the compact JSON array
`[repo, head, base, tree, context, policy, state, issued]`, where `repo` is
`owner/name` as the forge spells it. The JSON has no spaces, plain UTF-8 and
`issued` as a number. The Ed25519 message is the text `sc-forge-check-v1`
followed by the 32 digest bytes. Test vector: for `team/app`, 40 times `a`, `b`
and `c`, `ci`, 64 times `d`, `success` and 1798672970 the digest is
`8b9eb3fa10b67837367e192017f83c5fc27089082ff4e939d172011a41cca1ff`.

`tree` is what `git merge-tree --write-tree
base head` gives, so a signer tests the merge, not the head alone.

`GET /api/v1/repos/{owner}/{repo}/sc/checks?head=…&base=…` returns the recorded results for that
merge, each exactly as it was posted. A signer reads the stored `issued` there, and
anyone who can read the repository can check the signatures for themselves.

The merge computes its tree, then requires for every listed check a `success`
from that signer for this head and base, with the same tree and policy. It
checks the signature again under the key the rule names at that moment. The
existing ref transaction then publishes only from those two tips.

- **Off by default.** Without the setting every answer and merge is as before.
- **Plain statuses never count** for a signed check, and `skipped` does not exist.
- **The caller has no authority.** Delivering needs write access. The key decides.
- **Only pinned keys can store results**, so a writer cannot fill the table or
  push a real result out of it.
- **Later results win.** `issued` must grow for the same head, base, check,
  signer and policy. An old pass cannot return after a failure the forge received. A signer
  must deliver its own results, or whoever relays them could hold a failure back. A signer that reruns within
  one second must use the next number. More than five minutes ahead is refused.
- **Direct pushes must be off** on the same rule, because a push skips the merge.
- **Errors refuse.** An unreadable setting stops the merge.
- **A result counts from the next gate.** A failure that arrives after a merge has
  passed the gate does not stop that merge, as if it had arrived just after it.
- **Use one key per forge.** The signature names the repository, not the forge, so
  a repository of the same name elsewhere that pins the same key accepts the result.
  So does one deleted and created again under the same name. Change the key then.
- **Use one host per key.** Two hosts with different clocks can replace each other's newer failure.

It does not need `block_on_outdated_branch`: a base that moves makes the result
stale, and the new result covers the new merge.

## What it does not prove

- The key proves which key signed. It says something about the check only if the
  people and agents who write the code cannot use that key. A key on the machine
  where the agents run adds nothing.
- A signer that signs what another machine reports vouches for the delivery, not
  for the test. It has to run the check itself.
- The check sees the raw files. `.gitattributes` (`eol`, `ident`, `working-tree-encoding`) can make
  a normal checkout of the same tree differ.
- Repository administrators can change the rule, and the forge operator can change
  the database or the binary.

## The signer command

`sc forge-signer --policy FILE NUMBER` (Linux, in `cli`) handles one pull request and exits. It

1. reads the check from its own file: context, image, command, seconds and sandbox size,
2. fetches both branches into a new repository and computes the merge itself, with none of
   the user's Git configuration,
3. writes the raw files of that tree, applying no attributes, filters or line endings,
4. runs the command in the [sandbox](0062-isolated-agent-execution.md), which gets those files
   and nothing else (the image's own `tar` unpacks them, so it is part of the policy),
5. signs `success` for exit status 0 and `failure` for any other confirmed status, and
   delivers the result.

It prints the signed result and the sandbox receipt as one JSON line. Without a number it
prints the entry to put in `sc_signed_checks`. The policy digest is the BLAKE3 digest of the
compact JSON array `["sc-forge-policy-v1", image, command, seconds, profile, revision]`, where
`revision` is the sandbox revision of ADR-0062. An upgrade that raises it needs a new entry.

- **No result when unclear.** A conflict, a timeout, too much output, a launch error, a
  submodule, or a name the sandbox would leave out or could not hold (`.git`, `.sc`, not
  UTF-8) ends with an error and no signature.
- **A failure is dated after the newest recorded result** and sent up to three times. If
  the forge never takes it, the command says that an earlier pass may still count.
- **A pass is dated from before the run, never ahead of the signer's clock,** and sent once. A
  failure that the same host signs during the run or later therefore outlives it, also when
  someone holds the pass back and delivers it afterwards. This needs a clock that is not set back.
- **The forge's answer is checked.** Only results signed by the signer's own key set a time. One
  in its name that it did not sign ends the run without a signature.

The statement does not name the receipt. The receipt carries its own signature by the same
key in another domain, for people who want to read the output.

## What a signer host must guarantee

These are the conditions for calling a signed result independent of the people and agents
who write the code. The command covers rows 1 to 5 and the last two. The sixth is only partly
covered: Git and `tar` are not given the key, and only the fetch is given the token, but they run
as the same user, who can read both. The rest are properties of a machine, and no such
machine exists. Until one does, the command shows that the gate works and proves nothing
about independence. That includes running it under the account the agents use.

| Condition | Meaning | Test before use |
|---|---|---|
| It observes the check itself | The signer reads both tips from the forge, builds the merge tree, runs the check and signs the exit status it saw | A trigger that carries a state, tree, command or image is refused |
| What ran is what it signs | The files the check saw are exactly the signed tree. `sc` sandbox archives leave out `.sc` and `.git` and normalize modes, so the signer must compare | A tree that the copy changes gets no pass |
| The policy is its own | Image, command and limits come from the host's configuration and hash to `policy`. Nothing is read from the candidate | A candidate that edits its check script or workflow changes nothing about what runs |
| It signs nothing on request | No interface takes a digest or a result. A trigger names at most a pull request in a configured repository | There is no such call, and an unknown repository is refused |
| The candidate cannot reach the key | Candidate code runs only in the sandbox: no network (so no cloud metadata service), no mount, no Docker socket, another user | A candidate that looks for the key, the forge token and the metadata address finds none |
| Handling the candidate is kept from the key | Fetching, merging and unpacking happen outside the sandbox, so they run without the key and token in reach. No filters, submodules, LFS or secret grants. Output is never read as a result | A candidate with hostile attributes, submodules and output changes neither what runs nor what is signed |
| Authors cannot reach the host | No account that writes code or runs agents may log in, change its metadata or startup script, read its serial console, copy or attach its disk, act as its service account, or change those permissions | Each is tried with the agents' accounts and denied |
| Authors cannot reach what makes the host | The same holds for where the key is stored between runs, the signer's program, configuration and image, the pipeline that builds them, project-wide settings and SSH keys, and inherited roles | As above, for each |
| Starting it grants nothing else | Whoever starts the machine can only start it | The same account cannot edit or read the machine |
| Runs leave nothing behind | A fresh disk from a pinned image for every run | A file left by one run is absent in the next |
| Unclear means no pass | A timeout, crash or lost connection signs no success | Killing it at each step of a first run leaves the merge refused |
| A failure must arrive | An earlier pass for the same merge stands until the forge takes a later failure. A 409 or a lost connection for a failure is an alarm: sign it again with a higher `issued` | Pass, then fail with a slower clock: the merge ends up refused |

Limits that remain when all of these hold:

- **One host means one kernel.** A candidate that escapes the container reaches the
  key. Keeping the key in a key service stops it from being copied, not from being
  used during the escape. Separating them takes a second machine that the signer
  starts for each run.
- **The candidate supplies the tests.** Its build scripts and tests run as the same
  user as the check, so a hostile author can make their own check exit 0. A pass
  means the policy's command exited 0 on this tree. That is why review by a person
  is a separate gate.
- **The delivery token can write.** Posting a result needs write access, so the
  signer's token can also push to unprotected branches and merge pull requests that
  meet their rules. Keep it out of the sandbox.
- **The forge and its administrators come first.** Whoever can edit the forge's
  files, replace its binary or use an administrator token can drop the rule. A
  separate signer adds nothing while agents can do that.

## Next: bind the reviewed decision

Issue #544 also asks for the decision and acceptance criteria a person reviewed to be bound to
the tree. A signed check does not do that, and the signer must not claim it: a program can
prove which text it was given, not that anyone agreed to it. The proposal is to add the
digest of the decision record as one more signed field of the approval below. That
would settle the order: where approval keys live, then the approval gate with that field, then the
steps after the merge (artifact and deployment).

## Next gate: approval by a named person

This is separate, and a signed check never replaces it. Today `sc-forge` refuses
`required_approvals`. Reviews store the reviewed commit and refuse approval of
your own pull request, but a merge ignores them.

An account is not enough evidence of a person: whoever holds its token can
approve, agents included. The proposal therefore pins people by key as well:

- Rule setting `sc_approvals`: `{"required": N, "approvers": [{"login", "key"}]}`.
  A key may not appear both here and in `sc_signed_checks`.
- `POST /sc/approvals` with a signature in its own domain, `sc-forge-approval-v1`,
  over repo, pull request number, head, base, tree, verdict and `issued`.
- The key must be out of reach of agents, for example one that needs a touch for
  each signature. `sc` identities are plain files, so this needs a decision about
  where the key lives before any code.
- The forge must record who pushed each head. It does not today, so a person could
  add a commit to a colleague's pull request and then approve it.

Acceptance tests, each differing from a passing case in one thing:

1. No approval, or an ordinary `APPROVED` review only: refused.
2. Approved by the author of the pull request: refused.
3. Approved by someone who pushed any commit of the head: refused.
4. An unlisted key, or a listed key under another login: refused.
5. A check signer's signature sent as an approval, and the reverse: refused.
6. Head, base or tree changed after the approval: refused until approved again.
7. One approver twice when two are required: refused.
8. Approved, then the same person requests changes: refused, and the old approval
   cannot be replayed.
9. Approvals complete but the signed check missing or failed, and the reverse: refused.
10. The approver is removed from the rule before the merge: refused.
11. All present: the approved tree lands.

## Verification

- `crates/forge/tests/e2e_merge.rs`:
  `only_the_pinned_signer_can_vouch_for_a_merge`,
  `a_signed_result_lands_only_its_own_tree_policy_and_base` and
  `a_base_that_moves_during_a_signed_merge_cannot_land_an_unsigned_tree`. The last
  one moves the base after the gate has passed and before the ref transaction, with
  and without `block_on_outdated_branch`.
- A model of one merge request in `crates/forge/tests/common/merge_model.rs`. It tries every
  order of base and head moves, signed results, replays and a crash within small limits.
  `the_model_notices_every_broken_rule` breaks its rules one at a time, and
  `real_forge_agrees` compares 22 schedules with the server. It leaves out Git errors and
  timeouts, a Git process that still holds the base when recovery looks, rule changes during a
  merge and competing pull requests. Change the model together with `merges.rs`.
- Generated sequences in `crates/forge/tests/common/merge_sequences.rs`, run against the server:
  two pull requests that compete for one base, statuses, signed results and replays, rules that
  change between requests, head and base moves between and during merges, and Git that stops
  answering before the base moves, right after it or after the marker. After every event the
  branches, pull requests, journal and markers must be what a small account of the events says. A
  failing sequence is shrunk and then added to `COUNTEREXAMPLES`, which every test run replays.
  Pull requests run a fixed seed; the nightly `fuzz` workflow runs a new one. Left out: rule changes
  during a merge, merge conflicts, and a Git process that still holds the base.
- `a_failure_that_arrives_after_the_gate_does_not_stop_that_merge`.
- The unit tests in `signed_checks.rs` and `protection.rs`.
- The signer: `check_signer` in `crates/forge/tests/agent_workflows.py` runs the real command, sandbox
  and server. It compares every file the check saw with the signed tree, and covers a moved base, a wrong
  policy or key, unclear runs, lost deliveries, a clock that runs ahead, a result the key did not sign and a
  failure recorded during a run. In `gitio`, `a_written_tree_is_exact_or_refused` covers the files and
  `a_candidate_fetch_ignores_the_user_and_follows_nothing` the fetch.

Schema 9 adds one column and one table; older binaries refuse the upgraded
directory. A directory made by an early build of this prototype has another key on
that table and must be created again. See [operations](../FORGE-OPERATIONS.md#require-a-signed-check).

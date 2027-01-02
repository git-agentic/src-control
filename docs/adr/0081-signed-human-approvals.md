# ADR-0081 — Approval by a named person

Proposed. The forge's side exists as a prototype. The page on which a person signs does not, so no real
approval can be given yet. Builds on [ADR-0080](0080-signed-forge-checks.md), whose design for approvals it changes
where the hardware requires it. Part of [#544](https://github.com/git-agentic/src-control/issues/544).

## Problem

A signed check says that a program passed. It does not say that a person agreed to the change, or to what the change
was meant to do. An `APPROVED` review says only that someone had a token for an account. Agents have tokens.

## What a security key can sign

ADR-0080 proposed an Ed25519 signature over a digest of our choice. A security key cannot make one in a browser.

| Fact | Source | What follows |
|---|---|---|
| The key signs `authenticatorData` followed by the SHA-256 of `clientDataJSON`. The site chooses only the `challenge` inside it | [WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/), 7.2 | Everything an approval covers goes into the challenge |
| Every YubiKey 5 firmware has P-256 credentials. Ed25519 came later | [YubiKey technical manual](https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-apps-fido.html) | P-256 with SHA-256 (ES256) only |
| Safari leaves `crossOrigin` out when it is false | WebKit, `buildClientDataJson` | The forge parses the JSON. The specification's shortcut of comparing the first bytes would refuse every approval from an iPhone |
| Signatures come as DER, and S may be high | WebAuthn, section 16 | Both are accepted |
| A signature counter grows with every signature | [Yubico's guide](https://developers.yubico.com/WebAuthn/WebAuthn_Developer_Guide/WebAuthn_Client_Authentication.html) | It orders verdicts where clocks cannot |
| A credential belongs to one host name, over https | WebAuthn, 5.1.3 | The forge needs a DNS name. Keys must be registered again if it changes |

## Decision

### The rule

A repository administrator adds `sc_approvals` to a branch rule that already has `sc_signed_checks`:

```json
{"sc_approvals": {"required": 1, "approvers": [
  {"login": "ada", "key": "scl-webauthn-<130 hex digits>", "credential": "<credential id in hex>"}]}}
```

- **The key** is the uncompressed P-256 point: the last 65 bytes of what a browser's `getPublicKey()` returns.
- **The credential id** is what the page passes to the key so that it finds the credential. The forge does not check it.
- **One person can have several keys**, such as a spare. They still count as one person.
- **The machine's check stays mandatory.** The setting is refused without one, and the check cannot be removed while it is on.
- **Only administrators can list, replace or remove a key.** A token that can write cannot. A removed key stops counting at once.
- **Off by default.** Without the setting every answer and merge is as before. `{}` turns it off.

### The decision

`PUT /api/v1/repos/{owner}/{repo}/pulls/{number}/sc/decision` records what the pull request is meant to do:

```json
{"decision": "Reports use the office's time zone", "criteria": ["A report made at 23:30 has the right date"]}
```

It is a record of its own, apart from the pull request's description, which describes the implementation and which bots
edit. Anyone who can write can record it, because it counts for nothing until a person signs it. Text with
control or invisible characters is refused, since a person has to read it on a small screen. Its
digest is the SHA-256 of the compact JSON array `["sc-forge-decision-v1", decision, [criteria…]]`.

### The approval

The challenge is the SHA-256 of the compact JSON array

```text
["sc-forge-approval-v1", repo_id, repo, pull, target, login, head, base, tree, decision, verdict, issued]
```

`repo_id` is the repository's number, which a repository created again under the same name does not share.
`target` is the branch it lands on, because two branches can have the same tip. `decision` is the digest above.
`verdict` is `approve` or `reject`, and `issued` is Unix seconds. The bytes are what `JSON.stringify` gives
in a browser, which can also compute the SHA-256. Test vectors:

- The decision `Use "Zürich" time⏎for reports🕒` (⏎ is a line feed) with the criteria `a < b` and `tab⇥here` (⇥ is a tab):
  `e3fe757867029ce29d03f70d0d50cc803215b6dc35c0a9de1f1ac3f9c45b3b80`
- Repository 3, `team/app`, pull request 7 into `main`, login `ada`, 40 times `a`, `b` and `c` for head, base and tree, 64 times
  `d` for the decision, `approve`, 1798672970: `df18916cd3d1cd0797b8e113b40057d5e0347611e21a6ecea82a7219243b20cb`

`GET /api/v1/repos/{owner}/{repo}/sc/approvals?pull=N` returns what there is to sign now, the verdicts so far and what is still
missing. `POST …/sc/approvals` delivers a verdict with `authenticator_data`, `client_data` and `signature` in hex.
The account that delivers it has no say, so read access to the repository is enough.

A verdict counts only if all of this holds, and the merge checks it again:

- The client data is a `webauthn.get` for exactly this challenge, from the forge's own origin, not from a frame.
- The authenticator data is for the forge's host name, and the key reports a touch and a PIN.
- The key says that its credential cannot be copied. A passkey that syncs between devices is refused.
- The signature is valid under a key that the rule lists for that login now.

### Who cannot approve

The account that opened the pull request, and everyone who pushed any commit that the merge would bring. Git's author
field is free text, so the forge now records who pushes: in the `pre-receive` hook, the contents API and the
merge button, always before the branch moves. If it cannot record, the branch does not move. There is no other way to put a commit on a
branch. The first commit of a repository that the forge creates has no pusher, and every branch made from it already contains it.

The forge records the commits that are
new to the repository, under any name a push may write. It also records who moves a branch to an old commit, because moving a branch
back is a choice too. That does not say where the commit is from, so it never makes a commit of unknown origin known.
Creating another branch at a commit counts as moving, so an approver should not do that with a commit they still have to approve.

A commit that nobody is recorded to have brought stops approval. That is the case for commits pushed before the upgrade to schema 10. Rebasing gives them
new ids and a pusher. So does deleting every branch that holds them and pushing them again, and then the forge only knows the second pusher.

Every commit of a push is recorded, also of a large import. A push of more than 1,000,000 new commits is refused and has to go in steps. A
pull request with more than 10,000 commits cannot be approved.

### Order, withdrawal and change

- **A person's newest verdict counts.** `reject` withdraws an approval, and while it is about the current merge it stops it, whoever else approved.
- **An old verdict cannot return.** Between two verdicts of one key, the key's own counter decides, so a wrong clock or an
  approval that someone held back changes nothing. Between two keys of one person, or for a key without a counter, `issued` decides.
  A page that signs must therefore date a verdict after the newest recorded one. If a rejection is
  answered with 409, an approval still stands: sign it again.
- **Removing a key does not bring back an older verdict** of the same person. They approve again with a listed key.
- **Any change needs a new approval:** head, base, tree, target branch or decision. So does every merge that moves the base.
- **A verdict counts from the next gate**, as for signed checks.

## What an approval proves, and what not

It proves that someone with a listed key, and its PIN, signed for this merge and this decision on the forge's page. It does not prove:

- **That the key is hardware.** Software can sign the same way and claim a touch. The administrator who lists a key vouches for it.
  Asking the key for a manufacturer's certificate when it is registered would change that (open).
- **That the person read anything.** They see what the forge's page shows. Whoever controls the forge controls that page, its
  database and its rules. An approval adds nothing while agents can administer the forge.
- **That the approver had no part in the work.** The forge knows accounts, not people. An agent needs an account of its own.
  If it pushes with the approver's account, that person can no longer approve. If it pushes what the approver wrote with its own, nobody can tell.
- **That the test results were reviewed.** The approval does not name the check's result. Both must cover the same head, base and tree.

## Acceptance tests

The design in ADR-0080 came with eleven tests, which this table replaces. All are in `crates/forge/tests/e2e_approvals.rs`, with real pushes over HTTP.

| # | Case | Test |
|---|---|---|
| 1 | No approval, or an ordinary review | `a_merge_needs_the_signed_approval_of_someone_else` |
| 2 | Approved by the author | the same |
| 3 | Approved by someone who pushed a commit | `nobody_approves_what_they_pushed`, `a_commit_of_unknown_origin_cannot_be_approved` |
| 4 | An unlisted key, or a key under another login | `only_listed_keys_count_and_only_administrators_list_them` |
| 5 | A check's signature as an approval, and the reverse | `a_merge_needs_the_signed_approval_of_someone_else` |
| 6 | Head, base or tree changed, also target and decision | `an_approval_covers_one_exact_merge_and_decision` |
| 7 | One approver twice, also with a spare key | `two_approvals_take_two_people` |
| 8 | Approved, then rejected, then replayed | `a_rejection_stands_until_the_same_person_approves_again` |
| 9 | Approved without a passing check, and the reverse | `a_merge_needs_the_signed_approval_of_someone_else` |
| 10 | The approver is removed from the rule | the same |
| 11 | Everything is there | the same |

Also: `an_approval_is_a_touch_with_a_pin_on_this_forges_page`, `a_push_that_cannot_be_recorded_is_refused` and the
unit tests in `approvals.rs`. The signatures in `crates/crypto/src/webauthn.rs` are checked against the vectors the WebAuthn
specification publishes, which nothing here produced. No signature from a real YubiKey has been tested. The merge model and the generated sequences of ADR-0080
include approvals. In the sequences commits do not go through the hook, so they write its record themselves.

## Left for later

1. **The page for the phone**, served by the forge: registering a key and signing. It needs a forge with a DNS name and https.
2. **Proof at registration that a key is hardware**, if wanted.
3. Evidence after the merge, as in ADR-0080.

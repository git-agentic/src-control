# Running sc-forge

`sc-forge` is the Git forge of P38 (a Gitea-compatible replacement for Codento Engine). This guide is for whoever runs it. Design
is in `docs/superpowers/specs/2026-10-22-p38-forge-design.md`, the security boundaries in `docs/THREAT-MODEL.md` (the `sc-forge`
sections). Numbers marked *estimate* were derived from the code, not measured under load.

## Local Compose quickstart

Use the Linux amd64 preview on a trusted host with Docker Engine 28 or later,
Compose v2 or newer, Bash, curl 7.71+, diff, cmp, GNU tar and GNU coreutils. Verify the [signed release
inventory](../release/README.md) before loading the archive. From the matching
source checkout, with `DIR` set to the verified download directory, run

```bash
docker load -i "$DIR/sc-forge-0.15.0-linux-amd64.tar.gz"
export SC_FORGE_IMAGE=sc-forge:0.15.0
forge="$PWD/crates/forge/docker/quickstart.sh"
bash "$forge" bootstrap
curl -fsS http://127.0.0.1:3000/api/healthz
```

Bootstrap prompts for a new `siteadmin` password or reads one line from
standard input, then starts the server. Use `bash "$forge" up` for later
starts and `bash "$forge" stop` to drain it. To mint an all-scope admin token,
capture the one-time output of `bash "$forge" token NAME` in a secret manager.
Give agents separate scoped credentials. Use only disposable data in the preview.

The Compose service uses a local image without pulling and publishes HTTP
only on host loopback. Processes on the host and containers sharing its
network can reach it. Keep the network private. For remote use, follow
[Serving](#serving) instead. Set `SC_FORGE_PORT` before bootstrap to change
the port and keep the same setting across commands. `SC_FORGE_PROJECT`
defaults to `sc-forge` and determines the named data volume. A different
project selects a different generation.

### Browser dashboard

Open [the local forge](http://127.0.0.1:3000/) in a trusted browser after
bootstrap. Use a dedicated origin and HTTPS for remote access. The browser
needs a scoped access token. For the disposable Compose account, capture
the output of one of these commands privately.

```bash
bash "$forge" token browser-read read:repository,read:issue
bash "$forge" token browser-write write:repository,write:issue
```

Paste the token into **Access token** and sign in. Reloading or signing out
clears the tab's token. It remains valid on the server until revoked.
Search for a repository, select a branch or commit to browse files, or open a
pull request. The activity panel replays the ten most recent events and follows
new ones. Checks on the open pull update live. Refresh for new comments,
reviews or commits. A changed head requires a fresh review of the diff.
Merge creates a merge commit and the server applies branch protection.
The UI shows up to 50 entries per review, comment or check section.
Use the local client for private history and sealed proposals.

To exercise the UI against a disposable server, put the matching `sc-forge`
on PATH and install Python Playwright and its Chromium browser in a test
environment. Run `python3 crates/forge/ui/smoke.py /tmp/forge-shots` from
the matching checkout.

### Compose backup and upgrade

Block traffic, restarts and all admin writes. Use the verified new image for backup
and restore helpers, even when upgrading from a previous release. Record the
old image ID separately. Choose a new backup path outside the checkout and
run these commands with the same `forge` script.

```bash
backup="$HOME/sc-forge-before-upgrade"
bash "$forge" backup "$backup"
bash "$forge" up
```

Backup stops the service, checks for a clean exit and saves the entire volume,
schema version, Git refs and checksums. Protect this directory like the live
volume. Checksums only detect accidental changes. Never restore an untrusted
archive. To roll back, keep the upgraded volume intact and use a **new**
project and the exact former image.

```bash
bash "$forge" stop
export SC_FORGE_PROJECT=sc-forge-rollback
bash "$forge" restore "$backup"
export SC_FORGE_IMAGE=your-verified-previous-image
bash "$forge" up
```

Restore refuses nonempty volumes. It checks SQLite integrity, foreign keys,
Git objects, schema and refs before you start the service. On failure keep the
target stopped and retry in a fresh project. Follow [backup and restore](#backup-and-restore)
before reopening traffic. Rollback excludes writes made after the backup.

For a disposable rehearsal, install Python 3, OpenSSL and Git on the host,
load the previous verified v0.14.0 image too and run
`bash "$forge" rehearse sc-forge:0.15.0 sc-forge:0.14.0`. Omit the previous
tag for a same-image round trip. The rehearsal checks authenticated clone,
push and restart, refusal to overwrite a volume, and rollback from the stopped
backup on a separate volume. It removes its temporary projects and data.

## Image

```sh
docker build -f crates/forge/Dockerfile -t sc-forge .       # from the repository root
bash crates/forge/docker/smoke.sh sc-forge                   # boot, healthz, create, clone, docker stop -> exit 0
```

Debian trixie with git 2.47 or newer (the server needs 2.40: `merge-tree --write-tree`, and it refuses to start on older git), no
sshd, `tini` as PID 1 (without an init process, git children that outlive a killed transport stay zombies and use up `pids.max`; outside this image use `docker run --init` or your orchestrator's equivalent), runs as uid 10001 with `/data` as the only writable volume. Base images are pinned by digest in the Dockerfile. The default command only
prints help: pass `serve ...` (below). A Debian security update of git reaches you by rebuilding without the layer cache: `docker build --pull --no-cache ...`.

Bootstrap, as Engine does it:

```sh
sc-forge admin user create --data-dir /data --username <admin> --password <pw> --email <mail> --admin --must-change-password=false
sc-forge admin user generate-access-token --data-dir /data --username <admin> --token-name bootstrap --scopes all --raw
sc-forge admin org create --data-dir /data --name <org> --owner <admin> --visibility private
```

Run the first command on an empty directory alone. A second one that starts at the same moment can fail with
`database is locked`; nothing is lost, run it again.

`--password <pw>` puts the password on the command line, where the process list and shell history show it. `admin user create` and
`admin user change-password` also take `--password-stdin` (one line on standard input, the trailing newline stripped, an empty line
refused; under `docker run` add `-i`), which cannot be combined with `--password`:

```sh
printf '%s\n' "$ADMIN_PASSWORD" | sc-forge admin user create --data-dir /data --username <admin> --password-stdin --email <mail> --admin --must-change-password=false
```

Migrating a repository from another forge: after pushing its branches and tags, retire its old pull request numbers so
references to them answer 404 instead of naming a new pull request (works while the server runs):

```sh
sc-forge admin repo set-pull-floor --data-dir /data --owner <org> --name <repo> --floor <highest old number>
```

Schema 6 added `pull_floor` and schema 7 added repository events. Schema 8 added
`block_on_outdated_branch` and schema 9 added signed checks. This build upgrades to schema 10 for approvals.
Take a stopped backup before upgrading. An older binary refuses the upgraded directory.

### Land only what was checked

Status checks run on a pull request's head commit. By default, as in Gitea, a merge combines that head with
whatever the base branch holds by then, so two pull requests that each pass can land a combination no check
ever saw. To refuse that, PATCH the branch's rule
(`/api/v1/repos/<org>/<name>/branch_protections/<branch>`) with `{"block_on_outdated_branch": true}`, next to
the required checks.

A pull request whose head does not contain the current base then answers 405, "The head branch is behind the
base branch". Merge the base into the head, push, let the checks pass on the new commit and merge again. The
landed tree is then the head's tree. The cost is one more check run for every pull request that another merge
overtakes. The setting is off unless you turn it on, and administrators are not exempt.

### Require a signed check

A status can be posted by anyone who can write to the repository. To accept a check only from one key, a
repository administrator adds it to the branch's rule, which must have direct pushes off:

```json
{"sc_signed_checks": [{"context": "ci", "signer": "scl-sig-<public key>", "policy": "<64 hex digits>"}]}
```

A merge then needs a result signed by that key for the current head and base, the tree the merge would create and
that policy digest. Otherwise it answers 405 and names the check and the reason. Send `[]` to turn it off.
[ADR-0080](adr/0080-signed-forge-checks.md) describes the signed statement and what it does not prove.

This is a prototype. Turning it on blocks every merge until something signs results.

#### Sign results

`sc forge-signer` runs the check and signs what it saw. It needs Linux, the
[sandbox requirements](adr/0062-isolated-agent-execution.md), curl and the Git version the forge runs. Another
version can build another tree, which the forge then refuses. A forge on Git 2.43, 2.44 or 2.45.0 to 2.45.2 does so for
paths with merge attributes even when the versions match. Describe the check in a file that is not in the repository:

```json
{"context": "ci", "image": "example/ci@sha256:<digest>", "command": ["sh", "-ec", "make test"], "seconds": 300, "profile": "standard"}
```

```sh
sc keygen --out /etc/sc-signer/identity
export SC_IDENTITY=/etc/sc-signer/identity
export SC_FORGE_REPO=https://git.example.com/team/project SC_FORGE_TOKEN=…   # write:repository
sc forge-signer --policy /etc/sc-signer/ci.json       # print the entry for sc_signed_checks
sc forge-signer --policy /etc/sc-signer/ci.json 42    # check pull request 42 as it would merge now
```

Exit status 0 means the forge recorded a result; read `check.state` for which one. Any other status means the command
could not confirm one. Treat "the check FAILED but the forge did not confirm it" as an alarm, because an earlier pass for
the same merge may still count. Run it again when a branch moves, and under a time limit, since only the check itself
has one. A killed run can leave `sc-signer-*` in the temporary directory. After an `sc` upgrade that raises the sandbox
revision, print the entry again and update the rule.

The printed receipt holds the check's output, which can contain repository content. Keep it as private as the repository.
The fetch has no size or total time limit, so give the temporary directory a quota. `/tmp` is often in memory, where a
huge fetch uses up RAM. A run that a time limit kills prints no alarm, and an earlier pass keeps counting.

**Where it runs decides what it proves.** The command builds the merge, runs the check and signs the outcome without
taking any of them from the pull request. That is independent evidence only on a machine that the people and agents
who write the code cannot log in to, change or read, with a forge they do not administer. Under their own account they can
sign anything with the same key. ADR-0080 lists the conditions. The command does not meet them by itself, and it does
not show that a person approved the change.

### Require a person's approval

This is a prototype, and **no real approval can be given yet**: the page on which a person signs with a security key does not
exist. Turning the setting on blocks every merge into the branch. Use it only to rehearse.

The rule needs a [signed check](#require-a-signed-check) first. An administrator then lists people with their keys:

```json
{"sc_approvals": {"required": 1, "approvers": [{"login": "ada", "key": "scl-webauthn-…", "credential": "…"}]}}
```

A merge then also needs a recorded decision and that many approvals of the exact merge and decision. Nobody can approve a pull
request they opened or pushed to. Send `{}` to turn it off. [ADR-0081](adr/0081-signed-human-approvals.md) has the details.

- **Give agents their own accounts.** Whoever shares an account with an agent cannot approve what the agent pushed.
- **Fix the host name first.** Keys belong to the host name in `--public-url`, which has to be a DNS name with https. An IP address does not work.
- **List a spare key.** It counts as the same person. Without it, a lost key leaves that person unable to approve.
- **Pull requests from before schema 10** cannot be approved, because nobody recorded who pushed them. Rebase them and push again.
- **The record of pushes grows** with one short row per commit, for as long as the repository exists. This also applies without the setting.
- **Import very large repositories in steps.** A push of more than 1,000,000 new commits is refused.

To rehearse on a disposable forge, use a key in software. It proves nothing about a person, so never list one on a rule
that matters. The program is an example in the source tree and not part of a release:

```sh
api="$SC_FORGE_URL/api/v1/repos/team/project"
auth="Authorization: token $SC_FORGE_TOKEN"
run() { cargo run -q -p scl-forge --example rehearse_approval -- "$@"; }
run new-key /tmp/ada.key ada          # prints the entry for "approvers"
curl -fsS -H "$auth" -X PUT "$api/pulls/42/sc/decision" -d '{"decision": "…", "criteria": ["…"]}'
curl -fsS -H "$auth" "$api/sc/approvals?pull=42" | run sign /tmp/ada.key ada approve "$SC_FORGE_URL" |
  curl -fsS -H "$auth" "$api/sc/approvals" -d @-
curl -fsS -H "$auth" "$api/sc/approvals?pull=42"    # "missing" is null when a merge would be allowed
```

## Native collaboration

Create a private forge repository first. Install curl 8.3 or newer on the
client. Supply `SC_FORGE_TOKEN` through the environment with
`write:repository` for push or `read:repository` for clone and fetch.
Set the exact repository URL independently of the checkout. Use HTTPS
except for a local `http://127.0.0.1:PORT` instance. For signed updates,
[enroll before the first push](#trusted-native-history).

```sh
export SC_FORGE_REPO=https://git.example.com/team/project
# In an existing sc repository with a committed main branch
sc remote add hosted "sc+forge::$SC_FORGE_REPO"
sc push hosted
# Only if all readers may see branch names, recipient IDs and sizes
sc remote set hosted --allow-private-branches
# Push again after switching to the private branch

# On another client with its own token and identity
sc clone "sc+forge::$SC_FORGE_REPO" project
cd project
sc fetch origin
```

Public content remains visible to all readers. Only recipients can
decrypt sealed data. Keep identities on clients. Grant write access
only to trusted publishers. Git policy and the browser apply to the
separate Git history. Use the same native URL on every client.

The REST body limit defaults to 1 MiB **per WAL object, including a
whole pack**. The client splits an oversized pack automatically. If a
single packed object exceeds the limit, size the proxy and `--max-body-bytes`
together, up to 64 MiB per native object. Raising the REST limit also
increases memory exposure on other routes. A 413 means the upload is
too large. Retry a 503 after other requests finish. Monitor owner quota
and disk space. Interrupted uploads can leave orphans. See
[ADR-0068](adr/0068-native-forge.md) and the maintenance procedure below.

### Trusted native history

Pause all publishers before enrolling a new empty native store. Configure the exact `SC_FORGE_REPO` and
token as above. Exchange public signing keys from `sc keygen` through an
independent authenticated channel. Repeat `--signer` for every authorized
publisher on every client. Each can sign all branch tips.

```sh
# First publisher, before the first push
sc forge-trust --pin empty --signer "$PUBLISHER_PUBLIC_KEY"
SC_FORGE_SIGNING_IDENTITY="$HOME/.config/sc/identity" sc push hosted
sc forge-trust
```

Share the printed full pin with readers independently. Pause pushes during
enrollment. Every publisher supplies an absolute v2 identity path on pushes.

```sh
# Each additional client, before clone
sc forge-trust --pin "$VERIFIED_PIN" --signer "$PUBLISHER_PUBLIC_KEY"
sc clone "sc+forge::$SC_FORGE_REPO" project
```

Keep the same trusted, writable `$XDG_CONFIG_HOME/sc/forge-trust` (default
`$HOME/.config/sc/forge-trust`) outside checkouts. Back it up independently.
The local pin advances on verified reads and acknowledged pushes. Missing
updates, divergent histories and unsigned replacements stop synchronization.
Compare full pins with publishers if this happens. A fresh profile cannot
detect an unsigned substitute before enrollment. An old unsigned store
continues to work. To migrate, verify tips independently and republish to a
new empty repository. Older clients cannot read signed stores. Retain the
pre-upgrade backup for software rollback.

Record the pin with every stopped backup. To accept an intentional restore,
freeze writes, confirm the restored generation independently and inspect
lost work and recipient changes. On each enrolled client run

```sh
sc forge-trust --recover-from "$CURRENT_LOCAL_PIN" --pin "$VERIFIED_BACKUP_PIN"
```

The current pin must match local state and the target must match the
signed remote. This explicitly permits going backwards. Reapply revocations
and rotate affected secrets before allowing further work. Never reset a pin
merely because a fetch failed. Compare pins regularly to detect split views.
See [ADR-0070](adr/0070-trusted-forge-history.md) for the 4096-record limit
and trust assumptions.

### Exchange trust bundles

Use v0.11.0 or newer. Set the exact same `SC_FORGE_REPO` on both clients
and give each its own token with repository read access. On an enrolled
client, pause writers and fetch. Export requires a verified, nonempty
remote head equal to the local pin. Choose a new file each time.

```sh
sc forge-trust --status --json
sc forge-trust --export team.json
```

Send the file privately to the new client. It contains the repository URL,
pin and complete public publisher list. Confirm the printed BLAKE3 fingerprint
of the exact bytes with the operator over a **separate authenticated channel**.
Confirm the checkpoint is current. Never take both from a forge download.
On the new client, set `FINGERPRINT` to that independently confirmed value.

```sh
sc forge-trust --import team.json --confirm "$FINGERPRINT"
sc forge-trust --status
```

Import saves the last supplied checkpoint. Fetch to advance to any later
verified head. On an enrolled client with the same publishers, run
`sc forge-trust --compare team.json` and check its fingerprint independently.
Success means both pins lie on the history leading to the same observed
head. They can differ. On failure stop and compare with the other client
before accepting more work. Neither comparison nor status advances trust.
The read-only MCP tool `trust_status` and `sc forge trust_status` return
the same JSON as `--status --json`. Verification errors fail the command.

**Keep a bundle immediately after each rotation**, before any further push.
If a client missed two rotations, supply both transition files oldest first
with their independently confirmed fingerprints. Ordinary pushes between
rotations need no extra file.

```sh
sc forge-trust --import added.json --confirm "$ADDED" \
  --import retired.json --confirm "$RETIRED"
```

Up to 32 files of 64 KiB each are accepted per import. Each history segment
must fit the 4,096-record verification limit. Missing or conflicting steps
leave the existing policy intact. Obtain missing checkpoints from a trusted
operator. Never delete local trust to silence a mismatch. See
[ADR-0072](adr/0072-trust-bundles.md).

### Rotate native publishers

Upgrade every client to v0.10.0 or newer. Pause writers and fetch on each
client. Compare the output of `sc forge-trust --status` independently.
It lists local publisher keys and verifies the remote without advancing the
pin. Stop if the local and verified remote pins differ. Save the old pin,
client policies and a stopped backup before proceeding.

Use the same exact `SC_FORGE_REPO` everywhere. Set `OLD` to the confirmed
nonempty pin. Supply the **complete replacement list** by repeating
`--signer` for every key to keep or add. Omitted publishers lose authority
on clients that adopt the change. To replace the only key, a writer with
a forge write token and the new identity runs

```sh
SC_FORGE_SIGNING_IDENTITY="$NEW_IDENTITY" sc forge-trust \
  --rotate-from "$OLD" --signer "$NEW_PUBLIC_KEY"
```

Share the printed pin as `NEW`, the previous pin and all public keys over
an independent authenticated channel. Never copy a private identity to
peers. Each other client can confirm with a read token.

```sh
sc forge-trust --rotate-from "$OLD" --pin "$NEW" --signer "$NEW_PUBLIC_KEY"
sc forge-trust --status
```

If the outcome is unknown, keep the candidate pin printed by the writer.
Compare it independently with the remote pin using `sc forge-trust --status`.
If the rotation landed, use the peer command on the writer too. A reported
unverified remote ID alone is insufficient.
Export a [transition bundle](#exchange-trust-bundles) before resuming pushes.
Confirm every active client and retain the bundle for offline clients. Update
signing identity paths and revoke old forge access separately. A publisher
change does not revoke decryption rights.

Take a new stopped backup and record the pin. Recovery across different
publisher policies is refused. Inspect older backups in an isolated profile
with their original policy and writes disabled. For details see
[ADR-0071](adr/0071-publisher-rotation.md).

### Offline native storage

Record the numeric repository `id` from the repository API and compare
the expected tips with a trusted clone. Block traffic, automatic restarts
and admin writes. Take a [stopped backup](#backup-and-restore) and keep it
outside the data volume. Reserve space for both generations of packs.
The offline command bypasses HTTP admission and owner quota checks.

Run the matching verified CLI as the service user on a trusted local
filesystem. Supply the forge data root and the recorded ID. No token or
client identity is needed. The first command verifies the live history
and reports native file bytes, live packs and proposed cleanup.

```bash
sc forge-storage --data-dir /data --repo-id "$id"
sc forge-storage --data-dir /data --repo-id "$id" --apply
sc forge-storage --data-dir /data --repo-id "$id"
```

For Compose, after the [stopped backup](#compose-backup-and-upgrade),
use the same project and image as the quickstart. Mount the verified
Linux CLI executable read-only. Repeat with `--apply` after reviewing
the plan, then repeat without it to verify.

```bash
docker compose --env-file /dev/null -f crates/forge/docker/compose.yaml \
  -p "${SC_FORGE_PROJECT:-sc-forge}" run --rm -T --no-deps \
  -v "$(command -v sc):/usr/local/bin/sc:ro" --entrypoint /usr/local/bin/sc forge \
  forge-storage --data-dir /data --repo-id "$id"
```

The lock excludes a running server. Never remove it. Counts cover WAL
files and exclude temporary files, Git and SQLite. A merge can temporarily
increase usage. Cleanup can also publish a checkpoint without merging
to retire abandoned log or checkpoint uploads at least 24 hours old.
Return after 24 hours to reclaim old packs once their
replacement checkpoint has aged and no retained log or checkpoint names
them. Keep the clock accurate. The dry run estimates deletions against
the current generation.

After an interruption, inspect disk space and rerun the dry run while
stopped. On missing or damaged history, preserve the directory and
restore the trusted backup into a fresh volume. Never delete individual
WAL files to repair it. Restart with traffic restricted, check health and
verify a fresh clone including a private branch from a recipient client
before reopening access. See [ADR-0069](adr/0069-native-storage.md).

## Agent workflows

Install `sc` and curl on the client. Set `SC_FORGE_REPO=https://git.example.com/team/project`
and supply `SC_FORGE_TOKEN` through the process environment. Use a scoped
repository token. Only `http://127.0.0.1:PORT` permits plaintext. Allow
more than 20 seconds for proxy response timeouts.

```sh
sc watch --once                  # one page of JSON lines
sc watch --after 42              # continue after the last processed event
sc forge list                    # tool names and argument schemas
sc forge pull '{"number":17}'
sc forge events '{"after":42,"wait":true}'
sc mcp                           # MCP stdio, protocol 2025-06-18
```

The MCP client launches `sc mcp` with that environment (each JSON-RPC request
line is capped at 64 KiB). It can read events, pulls, a single pull, combined
status, trust status (`trust_status`) and the local private tip. Use
`sc mcp --allow-write` only for agents trusted to post both statuses and
private verdicts. For retention, replay and HTTP routes see
[ADR-0061](adr/0061-forge-agent-workflows.md).

For private review, clone via the publisher's transport, either `sc+forge::`
or `sc+git::` with separate Git credentials. Switch to the private branch with the reviewer's identity
(`SC_IDENTITY`). Record the ID from `sc forge private_tip` before reviewing
the local files and history. Submit that saved ID with
`sc forge private_review '{"tip":"<64 hex digits>","state":"approve"}'`.
Use `request_changes` to object. Consumers match `private_review` events to
the current sealed tip. Verdicts expire with the event history.

For CI, run [check.sh](../crates/forge/ci/check.sh) from a trusted local Git
mirror containing the requested commit. The controller supplies a full Git
SHA from the PR, a locally available image pinned by digest and the command.
The worker needs Bash, GNU timeout, a head command with byte-exact pipe reads,
Docker and the client tools. GNU coreutils provides both commands. On macOS,
install GNU coreutils; the script selects `ghead` and `gtimeout`.
The image needs /bin/sh and tar. Example for a project with an executable
check script:

```sh
/path/to/crates/forge/ci/check.sh "$HEAD_SHA" "$IMAGE" ./ci/check
```

The job reads a Git archive in a temporary filesystem with no network or
host mounts. It gets one CPU, 1 GiB memory, 128 processes and ten minutes.
Combined standard output and error are limited to 1 MiB; crossing the limit
terminates the container and leaves an error status. Collect the capped stdout
stream for job diagnostics; worker policy errors remain on stderr.
The Docker logging driver
is disabled, so the daemon does not retain a second copy of job output.
Output forwarding has a 610-second deadline, including blocked output consumers.
Each container removal is limited to five seconds plus a two-second kill grace.
Failed removal logs the container ID on stderr for operator reconciliation.
Serialize controller attempts for the same commit and reconcile pending statuses
before retrying, so an older attempt cannot overwrite the retry’s result.
The controller posts pending and a final `sc/isolated` status. Reconcile
pending statuses after worker loss. Run the disposable integration test
with both binaries on PATH and the BusyBox digest pinned in the Linux CI job using
`python3 -B crates/forge/tests/agent_workflows.py`.

## Private pull requests

Use two full clones of the same [signed native repository](#trusted-native-history).
Enroll both people as publishers. Use `origin` for the native URL and run
`sc remote set origin --allow-private-branches` on both clients. Push two
private branches from the same public base with exactly these two recipients.
Use ordinary files without protected paths or changes to committed secrets.

Exchange both public keys per person independently. On both clients save
the same policy outside the checkout in an operator-controlled file.

```json
{
  "repository": "https://git.example.com/team/project",
  "author": {"encryption": "scl-pk-…", "signing": "scl-sig-…"},
  "reviewer": {"encryption": "scl-pk-…", "signing": "scl-sig-…"}
}
```

Set `SC_FORGE_REPO` to that exact URL and provide `SC_FORGE_TOKEN` as
above. Set `SC_FORGE_REVIEW` to the **absolute path** of the review policy file
(relative paths are refused). Each person uses their own v2 identity. Pass
private text via stdin from a trusted source to keep it out of process
arguments.

```sh
export SC_FORGE_REVIEW="$HOME/.config/sc/review.json"
export SC_IDENTITY="$HOME/.config/sc/identity"
export SC_FORGE_SIGNING_IDENTITY="$SC_IDENTITY"

# Author supplies {"source":"topic","target":"release","title":"…"}
sc forge private_open -
# Reviewer reads the signed history and local diff (or full open-pull report)
sc forge private_pulls
sc forge private_pull '{"id":"<journal>"}'
sc forge private_report
# Either person supplies {"id":"…","revision":"…","text":"…"}
sc forge private_comment -
# Reviewer inspects again and uses the exact revision just reviewed
sc forge private_verdict '{"id":"<journal>","revision":"<reviewed>","verdict":"approve"}'
# Author uses the new revision containing approval
sc forge private_merge '{"id":"<journal>","revision":"<approved>"}'
```

Every write returns the next revision. Use `request_changes` to object.
If either branch advances, the author runs `private_update` with the journal
ID and revision to refresh both tips and clear approval. Use `private_close`
with the same arguments to abandon a pull. Merge publishes a clean squash
and the final signed event together. Local branches and working files stay
unchanged. Fetch and fast-forward the target before continuing there.
Keep merged journals available. A follow-up pull uses the last integrated
source as its base when both histories still match. The author’s scanner
checks the squash before publication.

Listing shows only journals verified under the configured policy. Inspect
a specific ID to diagnose an unreadable journal. Keep the `sc-pr-` prefix
free. The forge sees metadata and any enrolled publisher can push directly.
For agents, `sc mcp --private-pulls` allows plaintext reads (`private_pulls`,
`private_report`, `private_pull`). Adding `--allow-write` also grants the
identity's signing and publishing powers. See
[ADR-0073](adr/0073-private-pulls.md) for limits.

### Approval thresholds

For a team, replace `reviewer` with a list and the number of approvals to
require. Use the same file, in the same order, on every client.

```json
{
  "reviewers": [
    {"encryption": "scl-pk-…", "signing": "scl-sig-…"},
    {"encryption": "scl-pk-…", "signing": "scl-sig-…"},
    {"encryption": "scl-pk-…", "signing": "scl-sig-…"}
  ],
  "approvals": 2
}
```

Enroll every member as a publisher and seal both branches to exactly the
members. The limit is 16 people and workers together. Each reviewer's latest
verdict counts once. One current `request_changes` blocks the merge until
that reviewer approves or the author updates the tips. `verdicts` lists
reviewers in policy order and `verdict` shows the combined result.

Every signature covers the whole policy. Changing a member, their order or
the threshold hides earlier journals until the old file is restored. Close
open pulls first. Existing single `reviewer` files and journals keep working
with older clients. Upgrade every client before using a list.
See [ADR-0075](adr/0075-review-thresholds.md).

### Encrypted checks

Upgrade both clients before opening a gated pull. Add the same top-level
`check` field to both review policies. For example, with a reviewed
`ci/check` shell script in the proposed tree, use this field alongside
`repository`, `author` and `reviewer`.

```json
{
  "check": {
    "image": "busybox@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4",
    "command": ["sh", "ci/check"],
    "seconds": 30
  }
}
```

On the reviewer's trusted Linux host, pre-pull the pinned image and
provide Docker, GNU tar and tmpfs at `/dev/shm`. Use a timeout of 1–600
seconds. The runner receives the proposed squash including target-only
files, without host mounts, external networking or secret grants.
Use ordinary files and executables. The archive limit is 64 MiB. As with other
[isolated runs](adr/0062-isolated-agent-execution.md#evidence), output
over 1 MiB aborts execution without a result and leaves the check pending.
Use a quiet test command and reserve output for diagnostics.

After inspecting the diff, the reviewer runs the check and reads the
updated journal before signing the verdict.

```sh
sc forge private_check '{"id":"<journal>","revision":"<reviewed>"}'
sc forge private_pull '{"id":"<journal>"}'
```

Use the returned revision for each next write. The author needs both
`check: passed` and approval to merge. A new run replaces any prior pass
with `pending` before execution. If interrupted, inspect again and retry
with the latest revision. Each completed run uses two of 256 journal
events. After either tip changes, update the pull, check and approve
again. A different or missing policy requires closing and reopening.
An ungated pull shows a null check.

Read the signed events for the exit code and first 8192 bytes of combined
output as `output_hex` with a `truncated` flag. Keep this output private
and treat it as untrusted. MCP execution requires
`sc mcp --private-pulls --allow-write --allow-checks`. The caller supplies
only the ID and revision. See [ADR-0074](adr/0074-private-checks.md).

### Check workers

Name separate identities under `workers` to take execution off reviewers'
machines. Workers then run every check and reviewers cannot. A worker can
decrypt the pull and sign check results. Clients reject its verdicts,
comments and merges.

```json
{
  "workers": [
    {"encryption": "scl-pk-…", "signing": "scl-sig-…"}
  ]
}
```

Give each worker its own identity, forge token and full clone on a host that
meets the check requirements above. Enroll it as a publisher and seal both
branches to it. Set the same environment as a reviewer and run

```sh
sc forge-worker [--interval 15] [--takeover-after 900]   # keep checking open pulls
sc forge-worker --once                                   # one pass, for a scheduler (never takes over abandoned claims)
```

A signed start claims the run, so several workers can watch one repository
(polling every `--interval` seconds, default 15, range `1..=3600`).
Approval and comments can continue during a run. If a worker stops midway,
another long-running worker takes over once the claim is unchanged for
`--takeover-after` seconds (900 by default, range `1..=86400`; abandonment
tracking is in-memory per process, so `--once` never takes over a claim). Keep
that well above the check timeout. Each reviewed pair allows ten starts. A
failed check is not retried. Ask a worker to run `sc forge private_check` again
or push a fix and update the pull.

A killed worker can leave the decrypted tree in `/dev/shm/sc-agent-*`. Stop
all `sc` processes on that host, then remove those directories.
See [ADR-0077](adr/0077-check-workers.md).

### Desktop view

Install the desktop package on a machine with a member's clone and identity.

```sh
sc forge private_report | scl-desktop --private-pulls
```

The report covers every open pull. Pipe `sc forge private_pull '{"id":"…"}'`
to inspect one, including a closed or merged pull. The viewer reads one UTF-8
JSON report up to 16 MiB from stdin (refusing a TTY or dev-server mode), runs
in an incognito WebView with no repository or write commands, escapes control
and bidirectional characters, and caps rendered diffs at 5,000 lines per file.
The window shows the state at the time of the command. Sign verdicts and merge
with the CLI.
See [ADR-0076](adr/0076-desktop-private-pulls.md).

## Serving
```sh
sc-forge serve --data-dir /data --listen 0.0.0.0:3000 --behind-proxy \
  --public-url https://git.example.com \
  --trusted-proxy-header X-Forwarded-For --trusted-proxies 10.0.0.0/8
```

- **TLS is not in the binary.** A non-loopback `--listen` is refused unless you pass `--behind-proxy` (a TLS-terminating proxy
  fronts it) or `--allow-plaintext`. Behind a proxy also pass `--trusted-proxy-header` and `--trusted-proxies`, otherwise every client
  shares the proxy's address and the per-source password-failure budget (30 per minute) applies to all of them together.
- **One server per data directory** (a lock file); a second one exits at once.
- **Probes.** `GET /api/healthz` (also `/healthz`) is 200 when the database and every table answer, 503 otherwise. Use it for
  liveness and readiness.
- **Environment.** Set `SC_FORGE_GIT` to override the `git` executable path
  used by `sc-forge` (defaults to `git` on `PATH`, requiring Git 2.40+).
- **Flags** (defaults in `sc-forge serve --help`): connection and body limits (`--max-connections`, `--max-body-bytes`), git
  concurrency (`--git-concurrency`, `--max-transports`, `--max-transports-per-repo`, `--admission-wait`, plus opt-in
  `--max-transports-per-user` and `--owner-storage-bytes` below), transfer bounds
  (`--git-timeout`, `--git-idle-timeout`, which also ends any response a client stops reading,
  `--max-pack-size`, `--max-request-bytes`, `--git-memory-limit`), disk (`--min-free-bytes`,
  `--push-reserve`), password hashing (`--argon2-concurrency`), maintenance (below) and `--shutdown-timeout`. Duration flags take
  seconds, 0 is refused where it would mean "no limit", and maintenance durations are capped at ten years.

### Sharing the forge

Both limits default to zero (disabled). Size them from observed peak usage.

- `--max-transports-per-user` counts simultaneous Git requests across all tokens and repositories
  of one account. Allow for a shared CI account's parallel clones. A limit below `--max-transports`
  leaves slots for other users. A request still waiting after `--admission-wait` gets 503 and `Retry-After: 5`.
- `--owner-storage-bytes` charges a repository's owner (including organizations), even for a
  collaborator's write. Each admission scans all live bare repositories of that owner (including
  `.sc-native/` WAL directories), counting logical file sizes plus outstanding reservations. Allow
  room for the declared push length or, for chunked uploads, the full `--max-pack-size`. Creation
  reserves 64 KiB, a merge 8 MiB, a contents write its payload plus a tree estimate and 8 MiB, and
  a native WAL object PUT its payload plus 8 KiB. Reads and repository deletion stay available.
  A 507 can mean a concurrent write was counted twice or the scan failed. Retry after writes finish,
  check directory access and free space, then reclaim storage or raise the budget if needed.

A scan costs time proportional to the owner's file count. Git can expand packs and create extra
objects. Mergeability probes and maintenance can also write, and trash, logs and SQLite consume
space outside live repositories. Use a filesystem quota for a hard limit and monitor free space.

## Stopping

SIGTERM (or SIGINT) closes the listening socket, closes idle keep-alive connections, lets requests in flight finish for up to
`--shutdown-timeout` seconds (default 30), then cancels the git transports and maintenance runs still going (SIGTERM, then SIGKILL after a second) and
waits up to 10 s for them to be reaped. Exit code 0. A second signal is ignored (only SIGKILL ends the drain early); the longest
stop is `--shutdown-timeout` + 12 s. API-side git (contents writes, merges) is not cancelled; merges are journalled and settle at the next start. Set the orchestrator's grace period to `--shutdown-timeout` plus about 15 s
(Kubernetes `terminationGracePeriodSeconds`, `docker stop -t`). The listening socket closes at once, while a load balancer
or Service takes a few seconds to stop sending traffic: add a `preStop` sleep of a few seconds. A SIGKILL is also safe: the next start kills orphaned git processes
of the data directory, removes their ref locks and quarantine directories, and settles interrupted creates, deletes and merges
(`docs/THREAT-MODEL.md`, F2a and F4c).

## Logs

One JSON object per line on stderr, shaped for Cloud Logging: `time` (RFC 3339 UTC), `severity` (`INFO`, `WARNING`, `ERROR`) and
`message`, plus fields. A `serve` that fails to start (bind, second server, migration) logs its error the same way; a Rust panic
still prints plain text. Every request except a successful health probe logs `message: "request"` with `method`, `path` (no query
string), `status`, `ms` (to the response head; a git transfer streams after it) and `source` (the client address after the trusted-proxy
rule). Lines go through a bounded queue to one writer thread: if nothing reads stderr, lines are dropped (and counted in the next
line that fits) rather than stalling requests. Headers, bodies, credentials and query strings are never logged, and a string longer than 512 bytes is cut. Operator
commands (`admin ...`) print plain text to stdout and stderr, not log lines.

## Maintenance (garbage collection)

Aborted merges, refused writes and force-pushed history leave unreferenced objects; the server collects them itself.

- `--maintenance-interval` seconds (default 86400, 0 = off) and `POST /api/v1/admin/cron/git_gc_repos` (site admin, `admin` write
  scope; 204 at once, the pass runs in the background, one at a time). Both are logged.
- Stage 1 repacks (`git gc --prune=never`), stage 2 prunes unreferenced objects older than `--gc-prune-expire` (default 14 days;
  not below twice `--git-timeout` and an hour). Writers to the repository can wait on its write gate while stage 2 runs
  (`--gc-timeout` bounds stage 1, the prune has its own 10-minute limit).
- Stage 1 needs free disk of about the repository's size plus `--min-free-bytes`; below that the repository is skipped and not pruned.
  Unreachable objects are stored loose until pruned (no cruft packs), so a history that is rewritten often costs disk for up to
  `--gc-prune-expire`.
- A pass also removes stale ref locks, commit-graph locks and quarantine directories of killed git processes, only when nothing can
  own them.

## Native sc stores in `refs/sc/*`

A repository can carry an sc bucket store (`sc+git::` remotes keep each key as a parentless commit at `refs/sc/<key>`). The server
accepts pushes to exactly the `refs/sc/` prefix; other namespaces outside `refs/heads/*` and `refs/tags/*` stay refused.

- Every repository writer can create, overwrite and delete `refs/sc/*`. There is no per-repository switch.
- Branch protection does not apply to it.
- It is advertised to every reader. Plain `git clone` and `git fetch` skip it unless asked for the exact refspec.
- A deleted or replaced value stays fetchable by object id until a maintenance pass prunes it (`--gc-prune-expire`). The live
  values are reachable from their refs, so gc and prune keep them.
- `receive.maxInputSize` (`--max-pack-size`, default 2 GiB) bounds one pushed value.

## Resource limits (cgroups)

The server bounds its own git children (timeouts, `RLIMIT_CPU`/`RLIMIT_FSIZE`, output caps, `--git-memory-limit` as `RLIMIT_DATA` on
Linux only). Those are per-process; the hard bound for the whole service is the container's cgroup. Starting points, *estimates*:

| Limit | Basis | Starting value |
|---|---|---|
| `pids.max` | per transport about 8 processes (http-backend, upload-pack or receive-pack, pack-objects or index-pack, the hook, helpers) plus up to 4 pack threads each (`pack.threads` is pinned to 4 for transports; maintenance uses 2), `--git-concurrency` x 4 for API-side git, up to `--max-connections` request threads, 64 spare | `12 x max_transports + 4 x git_concurrency + max_connections + 64` = 1376 with the defaults |
| `memory.max` | a transport needs a few hundred MiB for a large repository, a maintenance pass about 0.5 GiB more (`pack.windowMemory` 256 MiB x 2 threads), each password check holds the Argon2 memory (about 19 MiB with the crate defaults) x `--argon2-concurrency`, the server itself under 100 MiB | 4 GiB with `--max-transports 16`; scale the transports with the memory, not the other way round |
| `cpu.max` | git packing is CPU bound; no hard need | 2 to 4 CPUs |
| disk | optional owner admission budgets supplement the filesystem quota. `--min-free-bytes` and `--push-reserve` refuse pushes before the disk fills | a volume you can grow; alert at 80% |

The default `--git-memory-limit` (8 GiB per child) is far above any sensible `memory.max / max_transports`: set it explicitly
below that quotient or the cgroup OOM-kills first. A cgroup OOM kill of a git child
behaves like any killed git process (the transfer fails, the next maintenance pass or start cleans up).

## Backup and restore

1. Block new traffic and admin writes, send SIGTERM and wait for a clean exit. Keep all writers stopped through the copy.
   Record the binary revision, schema (`PRAGMA user_version`) and each bare repository's `git show-ref` output.
2. Copy the **whole** data directory as one generation, including `forge.db`, any SQLite WAL and sidecars, and
   `repos/<id>.git` with hidden refs. Preserve ownership, permissions and symlinks, including `hooks/pre-receive`.
   Protect the backup like the original data.
   A Git mirror alone misses private retention refs and database metadata.
3. Restore that generation to an empty volume writable by the service user. Keep the backup untouched. Before startup,
   compare the refs and schema, run SQLite `PRAGMA integrity_check` (expect `ok`) and `PRAGMA foreign_key_check`
   (expect no rows), and run `git fsck --full` in each bare repository.
4. Start one matching binary with ingress still fenced. Startup reconciles creates, deletes and PR refs. Check logs,
   `/api/healthz`, repository metadata and a PR whose source branch was deleted. Verify its retained head and contents.
   Clone over smart HTTP, compare branches, tags and file contents, push a designated test branch in a scratch repo,
   restart and clone again to confirm persistence. Investigate discrepancies before reopening traffic.

## Upgrades

Take the stopped backup above before upgrading and keep the old binary. Start the new binary alone and check the new
schema and recovered state before admitting writes. Startup migrates forward only, then rewrites hooks.

If the first start of the new binary fails, what failed decides the way back:

- **The Git check, or the schema upgrade itself** (a full disk, a kill): the schema is as it was, because the upgrade is
  one transaction after the Git check. The old binary still opens the directory.
- **Anything after the upgrade** (installing hooks, reconciling, binding the port), even if the cause is also a full disk:
  the schema is already new and the old binary refuses it. Fix the cause and start the new binary again, or roll back
  with the backup from before the upgrade.

`PRAGMA user_version` shows which case it is. For rollback with the backup, stop the new version, set its volume
aside and restore the **pre-upgrade** generation to a fresh volume with the old binary.
Writes after the backup will be absent. Never mix generations or run two versions against one data directory.

### Schema 6 to 10 rehearsal

Build the old forge from `b1034de701849f54eb49c054d4450e8d5a36fbde`
and the new forge from the candidate revision in separate source exports.
Run the following against the actual binaries on a disposable Linux host
where /dev/shm is a separate filesystem.

```sh
python3 -I crates/forge/tests/recovery.py /path/to/schema6 /path/to/schema10 /dev/shm
```

The rehearsal verifies an empty initial journal, persists a new status event
across restore and restart, checks Git reads and writes, requires the old
binary to refuse schema 10 and restores the stopped schema 6 backup.

### Historical schema 5 to 6 rehearsal (#408, 2026-12-14)

Both `scl-forge` 0.1.0 debug builds used Rust 1.96.1 on Linux x86_64, Git 2.53.0 and Python 3.14.4.
To repeat, use separate source exports of `220e9db632c0ce3d472a5833ea247d6f072821b7` (schema 5, before #335)
and `5ed0abe12e0788f7ff29c68a33f680d4630c2a7c` (schema 6) in `old/` and `current/`. Include each revision's
locked workspace and the old vendored patch. Run the following in a disposable directory with the
[historical rehearsal script](https://github.com/git-agentic/src-control/blob/b1034de701849f54eb49c054d4450e8d5a36fbde/crates/forge/tests/recovery.py) in `current/crates/forge/tests/`.

```sh
(cd old && cargo build --locked -p scl-forge && cp target/debug/sc-forge ../old-forge)
(cd current && cargo build --locked -p scl-forge && cp target/debug/sc-forge ../current-forge)
cp current/crates/forge/tests/recovery.py .
printf '%s\n' 'FROM ubuntu:26.04' 'RUN apt-get update -qq && apt-get install -y --no-install-recommends git python3' |
  docker build -t sc-forge-rehearsal -
docker run --rm --network none --tmpfs /tmp:exec --volume /restore \
  --volume "$PWD:/fixture:ro" -w /fixture sc-forge-rehearsal \
  python3 -I recovery.py ./old-forge ./current-forge /restore
```

The script used loopback servers and one private repo. It pushed `main` and tag `v1` at `8c4e59b92226`, opened PR #1
and deleted its topic branch. The stopped schema 5 copy retained `refs/forge/pull/1/head` at `f6e9c2175f90`.
Starting schema 6 on the original populated directory added `repos.pull_floor = 0` and reconciled the PR base ref
at `8c4e59b92226`. A push moved only `main` to `14545d24544a`. The script stopped the server, copied the entire
directory again and removed the original before either restore.

| Generation restored | Healthy | Push confirmed by ls-remote | Restart and fresh clone verified |
|---|---:|---:|---:|
| Schema 6 with upgraded main | 0.094 s | 0.462 s | 0.728 s |
| Pre-upgrade schema 5 with original main | 0.122 s | 0.502 s | 0.749 s |

Both passed the database, Git integrity and exact ref checks above. The original token worked, repository ID, privacy,
default branch, closed PR title and head SHA matched, and the retained commit still held its distinct file.
Both startups kept or reconstructed the PR base ref. Each second clone read the new probe commit and file.
The schema 5 server explicitly refused the restored schema 6 directory before recovery from the earlier copy.

Times are cumulative from starting each local directory copy, including preflight checks, excluding initial backup,
provisioning and traffic cutover. The source and backups lived on tmpfs. The two restores used distinct empty
directories on a fresh anonymous Docker volume. The script checks that the source and restore filesystems differ.
This single small run covers clean shutdown only. It establishes no production recovery objective, snapshot or
power-loss guarantee, cross-host recovery or consumer deployment acceptance (#316/F6).

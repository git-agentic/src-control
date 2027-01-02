# Upgrading an sc repository

Only [`main` receives security fixes](../SECURITY.md#supported-versions); tagged
`0.x` developer previews (`v0.1.0`–`v0.15.0`) carry no long-term backport or
in-place downgrade guarantee. Always upgrade all writers, servers, and peers
together with writers stopped, and take a consistent backup before upgrading.

## Sealed content in v0.15

v0.15.0 changes how protected files and private branches are
sealed. Older clients cannot read what it writes. Upgrade every reader, then

1. run `sc rewrap --identity <key>` on each public branch with protected paths.
   Check every file it skips, then name it or its directory with
   `--allow-unbound <path>`, or remove it with `--drop-unbound <path>`. Until
   then, commits and merges that change those files refuse
2. compare the full id of each private branch with a member and run
   `sc branch trust <name> --tip <id>` once in every clone, now and for each new
   clone. After that, `sc fetch` and `sc branch update <name>` bring in changes.
   Leave the private branch before upgrading, so that a clone that is behind can
   move to the confirmed version

Before you commit in a checkout where an older release ran `sc undo` on or after a
private branch, look at `sc status`. Private files can be left there as new files.
Move them away. Finish or abort a stopped merge, pick or rebase with the older
release first. A protected file whose name holds `%25`, `%09`, `%0A` or `%0D` reads
as changed until it is committed once.

A Git import from an older release can hold a directory where two names that are
not UTF-8 became the same one. It no longer opens. Rename one of the files in Git
and import into a new repository.

Set `SC_HTTP_REMOTE` wherever you set `SC_HTTP_TOKEN`, to the scheme, host and
port of the server the token is for. Without it the token is not sent.

Servers and forges need no change for this. See
[ADR-0078](adr/0078-path-bound-files.md) and
[ADR-0079](adr/0079-verified-private-branches.md).

## Sandbox receipts after v0.15

Receipts from `sc ws sandbox --profile large` or `--proofs` carry fields that
v0.15.0 and older refuse to parse. Upgrade every machine that runs
`sc verify-execution` before you start using either option. Receipts made
without them are unchanged and verify in both directions. After an upgrade that
raises the sandbox revision, `--proofs` runs each check once more.

## Native forge & `sc-forge` version boundaries

- **`sc-forge` database schema (currently schema 10):** schema 6 added
  `pull_floor`, schema 7 added `repo_events` for `/sc/events`, schema 8
  added the `block_on_outdated_branch` protection setting, schema 9 added
  signed checks (ADR-0080) and schema 10 added approvals and the record of who
  pushed which commit (ADR-0081). `sc forge-signer` needs a forge that answers
  `GET /sc/checks`, so upgrade the forge first. Older
  `sc-forge` binaries refuse an upgraded data directory. See
  [Forge operations — Upgrades](FORGE-OPERATIONS.md#upgrades) and
  [Compose backup and upgrade](FORGE-OPERATIONS.md#compose-backup-and-upgrade).
- **Publisher rotation (`v0.9.0` → `v0.10.0`, ADR-0071):** Upgrade all clients
  before [rotating publishers](FORGE-OPERATIONS.md#rotate-native-publishers).
  `v0.9.0` clients cannot read the new `v2` policy or signed updates after
  rotation. Keep stopped backups of the store and corresponding client policies
  before and after rotation. Restoring old trust can authorize a removed key
  again. Inspect older backups in isolation with writes disabled.
- **Trust bundles (`v0.11.0`, ADR-0072):** Exporting, comparing, and importing
  signed transition checkpoints require `v0.11.0` or newer.
- **Private pull requests & encrypted checks (`v0.12.0` → `v0.13.0`, ADR-0073,
  ADR-0074):** Native private pull journals (`sc-pr-*`) require `v0.12.0+`;
  upgrade both author and reviewer clients to `v0.13.0+` before opening a
  check-gated pull.
- **Approval thresholds & check workers (`v0.14.0`, ADR-0075, ADR-0077):**
  Multi-reviewer `reviewers`/`approvals` policies and `workers` require
  upgrading all participating clients before use. Existing single-`reviewer`
  policies and journals keep working with older clients; changing policy
  members, their order, or the threshold hides earlier journals until the old
  policy file is restored.

## Before changing binaries

1. Record each binary's build revision and checksum, branch tips, `sc status`,
   `sc ws list` where available and `sc verify` for signed history. Keep the
   old binaries. Finish active operations with the original build if possible.
   Save uncommitted edits and conflict resolutions separately before any abort.
2. Stop writers, scheduled GC, agents and servers. Take a consistent backup of
   each entire checkout including hidden files, `.sc`, dirty files and session
   directories, preserving permissions and links. Back up serve homes and
   backing stores together. Keep identities outside the checkout, backed up
   separately and securely. A clone omits local state. A partial repository
   also needs its promisor to recover omitted content.
3. Rehearse in a disposable VM or separate filesystem namespace with only
   copies of the checkouts, session directories and remotes accessible.
   At revision `9e53b748`, copying checkout A to B leaves absolute paths
   to A in B’s session manifests. In B, `sc ws refresh` can write to A
   and `sc ws abandon 1` or harvest can delete A’s workspace. For older
   binaries, map the original absolute paths to the copies inside the
   isolated environment and verify every path before use. With this build,
   follow the relocation procedure below. Even opening a repository can
   import signatures.
4. Upgrade all clients and servers
   together, including the remote `sc` invoked by SSH. Wire v6 requires an
   exact match. Never mix writers across the #264 directory bucket locking
   change. Check tips, status, signatures, workspace edits and protected and
   private reads with the intended identity before resuming writes or GC.
   Review recipients before accepting them for a new seal (ADR-0059).

## Moving or copying a repository with open workspaces

Stop writers and agents first. Use an independent copy including hidden
files, without hard links, bind mounts or symlinks back to the original.
In the destination, run `sc doctor`. A stale manifest blocks session use
and GC. Check that the numbered directories in `.sc/ws` or `.sc/ws-NAME`
contain the intended edits. Restore missing directories from backup.

Run `sc ws relocate` for the unnamed session or `sc ws relocate --session NAME`
for a named one. Repeat `sc doctor` until every session passes. Relocation
only rewrites the selected local manifest. It never fetches missing files
from the old location. It refuses busy workspaces and symlinked session
or checkout directories. Finish any pending refresh before harvesting.
Check remotes separately before fetching or pushing.

## Recovery

A nonzero `sc work` agent exit still leaves successfully harvested edits on
the reported branch. For public work that fails harvest, including scanner
rejections, look for a `recover-…` session in `sc doctor`. Inspect with
`sc ws list --session NAME`. The retained directory may contain plaintext,
including rejected files. Keep it private. Fix the files and run
`sc ws harvest --session NAME` on the original branch to land the edits,
or discard them with `sc ws abandon --session NAME`. Successful siblings
already have their normal results. After a process crash, stop surviving
children and compare branches before retrying. If a launch was interrupted
before the child PID was recorded, the printed `running-N` file contains
`launching`. Remove that marker only after confirming no agent survives.

Sessions using `--with-secrets` or an identity with wrapped file keys
retain their ephemeral teardown behavior. Use a durable `sc ws fork`
session from the start if those edits must survive a failed harvest.

On a handshake mismatch, align both peers and retry. For a stopped merge
or rebase, inspect `sc conflicts`, resolve the files, then use `sc commit -m
"resolved"` or `sc rebase --continue`, respectively. For an unfinished
refresh, restore write access and rerun `sc ws refresh` (add `--session NAME`
for a named session) with a refresh-capable build before harvest. Keep the
manifest. For missing partial content, reconnect the matching origin and
use `sc backfill --all` before disabling sparse checkout.

If validation fails, stop all access again. Quarantine the upgraded copies,
including any new edits. Restore the complete pre-upgrade backup to empty
locations with the original paths and permissions, restore matching peers
and binaries, and repeat the recorded checks before reopening. Changes
since backup need separate reconciliation. **Never run old GC on upgraded
data.** Pre-ADR-0056 GC can lose named bases, pre-#257 GC can sweep v2-only
signatures, and pre-refresh readers cannot parse an unfinished base.

## Measured scope, 2026-12-14

The candidate was source commit `5ed0abe12e0788f7ff29c68a33f680d4630c2a7c`.
Each row passed twice on separate extractions of the same pre-upgrade backup,
first with the candidate, then with the original writer after restore.

| Historical writer | Cases and observed outcomes |
| --- | --- |
| `f79af5fda283e22224aa6983361f581801ec86d3` (v5, before named sessions) | GC followed by unnamed harvest landed the original dirty edit. |
| `a1332ddcffa64444186b72f4faae0db71b256d80` (v6, parent of b27236c) | The candidate imported the legacy signature into v2. Both runs verified two trusted commits after signing again and collecting garbage. Keyless checkout omitted protected content. Keyed switches read the protected and private bytes. |
| Same a1332dd | A filtered clone reported a gap, backfilled and widened. A full sparse clone read the omitted path without backfill and widened. Both restored the expected bytes. |
| Same a1332dd | Named harvest landed the edit after GC trimmed the amended-away base from the oplog. Public merge and rebase conflict stops retained their conflict lists, completed with resolved content and cleared the stops. |
| `3055da8e25a2ef3248beb653ba59f1e8f826cce8` (v6, refresh) | A denied write to workspace 2 after workspace 1 advanced left a real unfinished refresh. Harvest refused. After GC, refresh resumed, both checkouts advanced and harvest retained the dirty edit. |

The native SSH transport ran over a local `SC_SSH` stand-in invoking the
selected server's `sc serve --stdio`. Each success checked checkout bytes.
Each refusal required exit 1, the exact unsupported-version diagnostic
naming both versions and no checked-out file.

| Client ↓ / server → | f79af5f v5 | a1332dd v6 | 5ed0abe v6 |
| --- | --- | --- | --- |
| f79af5f v5 | cloned | refused | refused |
| a1332dd v6 | refused | cloned | cloned |
| 5ed0abe v6 | refused | cloned | cloned |

| Platform | Result |
| --- | --- |
| Ubuntu 26.04.1 x86_64, local disk, Rust 1.96.1, Python 3.14.4 | Passed, locked debug builds with debug info disabled |
| macOS, Windows, other Linux targets and architectures | Skipped |

At the time of this 2026-12-14 rehearsal, tagged installers and staged release
binaries were not yet available; Linux amd64 candidate staging and rehearsal
(`sc`, Tauri `.deb`, and `sc-forge` Docker archive) now live in
[`release/README.md`](../release/README.md). Regenerating a separate backup also
passed. As a negative control, supplying a1332dd as the candidate failed the v2
index assertion even though it speaks wire v6.

No evidence here for other wire versions, real SSH authentication, HTTP/TLS,
bucket recovery, desktop clients, private conflict aborts, arbitrary crashes
or concurrent writers. The merge and rebase stops are ordinary conflict
stops. The refresh interruption is an I/O failure, not a power cut.

## Repeat the rehearsal

Use the trusted [fixture](../demo/upgrade.tar.gz) and [driver](../demo/upgrade.py)
as a non-root user on Linux with Python 3.12+ and a local writable filesystem.
The archive contains disposable synthetic key material. Never reuse it.
The driver sets an isolated home, supplies only its own local endpoint,
and removes the temporary trees. It normalizes tar owner metadata and the
absolute workspace `dir` prefixes to `/fixture` for storage, then binds those
prefixes to each extraction. Objects, operation state and signatures come
from the historical CLIs. Never run these commands against your own data.

From the source checkout, export the four revisions and copy the inputs to a
fresh isolated Linux build directory (replace `<target-dir>` with an empty
directory on your rehearsal host). Use the full revisions above if
abbreviations become ambiguous.

```bash
set -euo pipefail
inputs=$(mktemp -d)
for rev in f79af5f a1332dd 3055da8 5ed0abe; do
  git archive --prefix="$rev/" "$rev" > "$inputs/$rev.tar"
done
cp demo/upgrade.{py,tar.gz} "$inputs/"
# Copy "$inputs/" to an isolated Linux working directory, then run below there.
```

In that isolated directory, build each revision with its own
target directory. Sharing a Cargo target between archives of the same
package versions can silently reuse the wrong executable.

```bash
set -euo pipefail
source ~/.cargo/env
export CARGO_PROFILE_DEV_DEBUG=0 TMPDIR="$PWD"
for rev in f79af5f a1332dd 3055da8 5ed0abe; do
  tar xf "$rev.tar"
  (cd "$rev" && CARGO_TARGET_DIR="$PWD/target" cargo build --locked --bin sc)
  cp "$rev/target/debug/sc" "sc-$rev"
done
python3 -I upgrade.py sc-f79af5f sc-a1332dd sc-3055da8 sc-5ed0abe
```

To check a separately staged executable, replace only the last argument
with its absolute path. Record its origin and SHA-256, platform, output and
exit status. Require both passes, the wire outcomes above and exit zero.
To regenerate and test a separate archive, append `--generate fresh.tar.gz`
with a new filename. Random keys, timestamps and process IDs vary. Keep
the original backup for comparisons. Remove the disposable build and
transfer directories after collecting results.

SHA-256 values for the recorded run (build paths can affect binary hashes)

```text
4a4b8cd5eb609b816e194ec00b65d5825c0ad81f53c5092d79ba2fa753d5a064  sc-f79af5f
902746f5e296bd942588e331819c36b686ab76cd7861b7cf10e5a5ea292923ea  sc-a1332dd
ab375c51efe15e5525cd8f7f90aeaaca09e1da869c3f743af90e9a2104f97fae  sc-3055da8
b1100c1e058b5b9a5aeb0f3cbb1f223f5bbea299ff54473ced17f48093fdf5a5  sc-5ed0abe
d6654ee0a295329c6aa457460a428dc70eef779978a2a05645eec03d1db066f1  upgrade.tar.gz
```

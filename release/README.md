# Linux candidate rehearsal

The initial candidate target is Ubuntu 24.04 x86-64, GNU libc, for the raw
`sc` executable, native Tauri `.deb` and Linux amd64 Docker image. No other OS or architecture is
qualified here. In particular the macOS dev bundle is outside this matrix.

1. Dispatch **stage Linux candidates** on main with the reviewed 40-character
   main SHA. A moved branch fails the dispatch check. The hosted runner uses
   the pinned Rust toolchain, locked Cargo builds and npm ci. It stages the
   versioned CLI, package and Docker archive, three target-specific Rust CycloneDX inventories,
   the frontend lockfile inventory and their SHA-256 checksums in
   `provenance.json`. The desktop SBOM adds the actual deb payload files,
   including Tauri’s GStreamer plugin. The forge inventory adds installed Debian
   packages and the SHA-256 of the executable in the reloaded image. Cargo and
   npm inventories describe build inputs and can include unused dependencies.
2. Require a successful run. Inspect the CLI checkout, independent residue and
   switch checks, browser CSP check, installed application picker checks,
   Compose recovery, embedded forge UI asset checks (`cmp` against checkout;
   interactive UI smoke lives in `crates/forge/ui/smoke.py`) and the encrypted
   workflow against the reloaded image.
   Download the **unsigned** artifact from that run to an empty directory.
   The separate provenance job issues and verifies GitHub build attestations
   for each staged file. The maintainer signature is still required for release.
   Compare the archive digest with the Actions upload digest before extracting.
   Record the run URL, artifact ID, archive digest and revision independently.
   Never sign an arbitrary supplied directory. With `DIR` set to the extracted
   directory and `SHA` to the reviewed revision, independently verify each file.

   ```bash
   for file in "$DIR"/*; do
     gh attestation verify "$file" --repo git-agentic/src-control \
       --signer-workflow git-agentic/src-control/.github/workflows/candidate.yml \
       --source-digest "$SHA" --source-ref refs/heads/main --deny-self-hosted-runners || exit 1
   done
   ```
3. On a trusted Linux workstation with Python 3.11+ and OpenSSH, use a clean
   checkout of the reviewed revision. Set `DIR` to the extracted directory,
   `SHA` to the independently reviewed commit, `KEY` to the authorized offline
   signer and `TRUST` to an independently distributed allowed-signers file
   containing `release ssh-ed25519 <public-key>`. Keep these outside the artifact.
   Without a designated signer and trusted public key, stop at unsigned staging.

   ```bash
   python3 release/candidate.py sign "$DIR" "$SHA" --key "$KEY" --allowed-signers "$TRUST"
   python3 release/candidate.py verify "$DIR" "$SHA" --allowed-signers "$TRUST"
   ```

   If the key lives on a separate trusted signing device, keep it there.
   After step 2, check the unsigned inventory on the Linux workstation
   from the clean checkout of `SHA` and record its manifest digest.

   ```bash
   test "$(git rev-parse HEAD)" = "$SHA" && git diff --exit-code HEAD &&
   python3 -B - "$DIR" "$SHA" <<'PY'
   from pathlib import Path
   import sys, tomllib
   from release.candidate import check, digest
   directory = Path(sys.argv[1])
   version = tomllib.loads(Path("Cargo.toml").read_text())["workspace"]["package"]["version"]
   check(directory, sys.argv[2], version)
   print(digest(directory / "provenance.json"))
   PY
   ```

   Transfer only `provenance.json` to an empty directory on the signing
   device. Compare its SHA-256 with the recorded digest and confirm the
   revision before signing. Stop on any mismatch. In the signing device's
   shell, set `KEY` to the absolute path of the authorized private key on
   that device. Run this command from the directory containing the manifest.

   ```bash
   ssh-keygen -Y sign -f "$KEY" -n src-control-candidate provenance.json
   ```

   Return only `provenance.json.sig` to `DIR` and run the same
   `candidate.py verify` command above with the independent trust file.

   Keep the resulting detached `provenance.json.sig` beside the manifest.
   Verification checks the release principal and namespace, source revision,
   lockfile hashes, expected filenames, SBOM identities, versions and bytes.
   Use only the listed files. On a disposable copy append one byte to the CLI,
   rerun verify and require a checksum failure. Repeat with the package and forge archive.
   On a fresh copy change the first base64 character after the SSH signature
   header from `U` to `V` and require signature verification to fail. OpenSSH
   can ignore bytes appended after the footer. Discard the copies. CI rehearses these failure modes with an
   isolated test key. The maintainer signature authenticates the inventory.
   Record the successful build attestation verification separately. Reproducibility
   and publication remain open under T-24.

## Packaged forge gate

After verification, use a disposable Linux amd64 Docker host with the
[Compose prerequisites](../docs/FORGE-OPERATIONS.md#local-compose-quickstart),
Git, OpenSSL and curl 8.3+ for the native forge client. The commands pull the [pinned BusyBox image](../docs/adr/0062-isolated-agent-execution.md).
Loading a Docker archive can replace an existing tag. Use a clean daemon
and load the previous verified forge archive (v0.14.0 for the v0.15.0 preview)
under its original versioned tag. From the matching release checkout,
set `PREVIOUS_IMAGE` to that previous tag and run

```bash
set -eo pipefail
version=$(python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml","rb"))["workspace"]["package"]["version"])')
image=sc-forge:$version
docker load -i "$DIR/sc-forge-$version-linux-amd64.tar.gz"
test "$(docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$image")" = "$SHA"
docker run --rm --network none "$image" --version
bash crates/forge/docker/quickstart.sh rehearse "$image" "${PREVIOUS_IMAGE:?set previous tag}"
bin=$(mktemp -d)
trap 'rm -rf "$bin"' EXIT
install -m755 "$DIR/sc-$version-x86_64-unknown-linux-gnu" "$bin/sc"
docker pull busybox@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4
PATH="$bin:$PATH" python3 -B crates/forge/tests/agent_workflows.py --forge-image "$image"
```

The rehearsal compares the served HTML, JavaScript and CSS with the matching
checkout after upgrade, then restores the stopped backup into a new volume
and starts the previous image on it.
Record both image IDs, the version and revision, recovery and restart results,
the 503 and 507 admission checks, encrypted collaboration and signed
publisher enrollment, key replacement and stale-client refusal results.
Require the private pull lifecycle to pass, including the plaintext scan,
both stale-tip refusals and a fresh clone after the signed squash.
Require encrypted checks to exercise both CLI and MCP, policy mismatch,
failed and passing runs, sealed logs and the exact merged tree.
Require the team workflow to pass, including an objection, two workers
competing for one check and takeover after a killed worker.
Run the same workflow without `--forge-image`
with the matching forge binary to check refusal of pre-revocation history,
explicit recovery and signed catch-up after compaction. Preserve pre-rotation
data and client policies for rollback if rolling back across v0.9.0 (v0.9.0
cannot read rotated history; v0.10.0+ can). The
hosted job exercises restore with the same image. Require a separate upgrade
and rollback rehearsal with the previous image before publication.

## Packaged application gate

Use a candidate that includes the picker focus fix (#403) and read-only
inspection (#400). CI checks first open and dismissal only. Verify reopening
on the installed candidate, both from the welcome screen and with a snapshot
selected. Escape should return focus to the Open button. Press Enter directly
to reopen it. Tab moves focus away from that button.

On a fresh target VM verify the original download again before executing
anything. Install the exact verified deb with apt, install the matching CLI
with mode 0755, and run `bash release/desktop-tour.sh /absolute/path/to/sc`
as an ordinary desktop user. The script builds temporary repositories, prints
their location and launches the installed application. Close it to clean up.

| Interaction | Required observation |
| --- | --- |
| Enter, Escape, Enter | Native picker cancels and reopens. Cancel again and verify the selected snapshot and file are unchanged. |
| Open history | 1,000 snapshots. Arrow keys move selection, counter and diff update. Record load and navigation times. |
| Switch to partial | Included counter opens, outside.txt is unavailable. No stale full-repository content. |
| Switch to readonly | History and public file must open without writable repository access. |
| Switch to sealed | locked/note and its diff stay locked. The embargo branch exposes no private file, history or message. |

Note: `release/desktop-tour.sh` and `release/smoke-desktop.sh` exercise the
repository-browser mode only; the stdin-piped incognito modes (`--agent-watch`,
`--agent-review`, `--private-pulls`) are covered by unit/frontend tests and
can be spot-checked separately when changing those viewers.

Record tester, date, OS/WebKit versions, package and CLI digests, SSH signer
fingerprint, signature verification output, negative controls and per-row
observations with the run evidence. Record the deb as unsigned at package
level and Apple notarization as inapplicable on Linux. No native package
signature, repository signature, notarization or live qualification follows
from the CI smoke. Missing evidence or a failed row blocks release. This
workflow never publishes.

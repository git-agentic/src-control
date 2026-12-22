# src-control desktop development

The desktop app is a Tauri v2 browser for native `.sc` repositories and a
keyless piped viewer for verified agent and private-pull reports. The Rust
backend calls the workspace crates directly (`scl_repo::Inspection::query` for
read-only repository browsing, using the five repository queries plus
`agent_input` mode dispatch documented in
[`docs/design/phase-35-desktop-app.md`](../../docs/design/phase-35-desktop-app.md)).

## Prerequisites

- Rust via rustup (the workspace pins 1.96.1)
- Node.js 24 with npm, matching CI
- Tauri v2 platform prerequisites. On macOS, install the Xcode command-line
  tools with `xcode-select --install`. Linux and Windows need the WebView and
  build packages listed in the [Tauri v2 prerequisites guide](https://v2.tauri.app/start/prerequisites/).

## Install and run

A Git checkout of this project has no `.sc` directory. If you already have
a native repository, use the folder containing its `.sc` directory. Otherwise,
run these commands from the source root in a POSIX shell to create a separate
sample repository with one snapshot. Save the printed path for the picker.

```sh
(
  set -e
  cargo build --locked --bin sc --target-dir target
  sc="$PWD/target/debug/sc"
  sample=$(mktemp -d)
  cd "$sample"
  "$sc" init
  echo "Hello from src-control" > README.md
  "$sc" commit -m "First snapshot"
  if command -v cygpath >/dev/null 2>&1; then
    cygpath -aw .
  else
    pwd -P
  fi
)
```

In Git Bash on Windows, the final command uses `cygpath` to print the native
Windows path for the picker.

Launch the native app from the source root. Opening a repository requires
the native directory picker, which is unavailable in a standalone browser.

```sh
cd apps/desktop
npm ci
npm run tauri dev
```

In the directory picker, choose the repository root (the printed path for
the sample). Leave `.sc` inside that folder. For the sample, select `main`
then “First snapshot” → “Files” → `README.md` to see the greeting. The app
reads the repository through the Rust library without invoking `sc`.

## Watch and review agent proposals

On the runner, pipe progress from one local plan to the installed app.
Start the run separately. Closing the window does not stop the jobs.

```sh
sc watch --plan "$PLAN" | scl-desktop --agent-watch
```

The view shows the batch prefix and each agent's completion marker. A
marker can represent a failure and can arrive before private results are
sealed. An interrupted stream leaves unfinished slots unknown. Wait for
the run to exit and use `sc agent --plan "$PLAN" status` to check results.
Only the CLI verifies receipts. The watch window accepts up to ten UTF-8
JSON lines of 512 bytes each, including newlines, in a private WebView
session with no repository or execution commands.

Pipe the comparison directly to the installed app on a trusted machine.

```sh
sc agent --plan "$PLAN" review --compare | scl-desktop --agent-review
```

Select an agent and a file to compare the original and proposed text.
Conflict labels identify files with different proposals. The desktop displays
the supplied report as local data. Verify the plan and full receipt digest
with the CLI before accepting. A different program can fabricate a report.

Review mode reads one UTF-8 report (up to 16 MiB and 4,096 paths) from stdin
at launch. It uses a private WebView session and a one-time report command.
Repository commands and the folder picker are unavailable. The app does not
save the report or load an identity. Treat the plaintext as sensitive and
avoid redirecting it to files. The development server cannot receive reports or progress.

## View native private pull requests

Pipe a verified private-pull report from the CLI on a member's machine (see
[ADR-0076](../../docs/adr/0076-desktop-private-pulls.md) and
[Forge operations](../../docs/FORGE-OPERATIONS.md#desktop-view)):

```sh
sc forge private_report | scl-desktop --private-pulls
# Or inspect one pull (open, closed, or merged):
sc forge private_pull '{"id":"<journal>"}' | scl-desktop --private-pulls
```

The window displays verified open pulls, approval status, encrypted check
results and logs, signed discussion, and per-file diffs (capped at 5,000 lines
per file in the renderer, with control and bidirectional characters escaped).
Like `--agent-review`, `--private-pulls` reads one non-empty UTF-8 JSON report
up to 16 MiB from stdin (refusing a TTY or dev-server mode), runs in an
incognito WebView with only `agent_input` registered (no repository queries,
folder picker, or write commands), and never loads identities or saves the
report. Sign verdicts and merge with the CLI.

## Checks and production build

```sh
cd apps/desktop
npm run typecheck
npm test
npm run build
npm run tauri build -- --bundles app  # macOS application bundle
# npm run tauri build                 # platform's full configured bundle set

cd ../..
cargo test -p scl-desktop
cargo test --workspace
```

Track packaged application qualification in [#402](https://github.com/git-agentic/src-control/issues/402).
On macOS, the unsigned development bundle is written under
`target/release/bundle/macos/src-control.app`. Other platforms use Tauri's
corresponding bundle directory.

## Security boundary

The desktop app is keyless and read-only. In repository-browser mode it loads
public signer keys for verification, never loads identity files or sends
private-key bytes over IPC, returns a fieldless `protected_locked` state for
protected blobs, stops private refs at public manifest metadata, and excludes
transcript bodies from the read model. In stdin-piped viewer modes
(`--agent-watch`, `--agent-review`, `--private-pulls`) it renders already-
decrypted data piped by the local CLI inside an incognito WebView with only
`agent_input` registered, without writing to disk or loading identities. The
WebView has no filesystem or shell capability and all scripts are bundled.

`@pierre/trees` and `@pierre/diffs` are public npm packages installed from the
default npm registry and are presentation adapters only. `@pierre/trees` is
pinned to stable 1.4.0. Their input is mapped from local DTOs in
`src/components/`, keeping both packages replaceable without changing the
native read model.

## Screenshots

The checked-in screenshots use deterministic development-only fixtures so the
public, protected, and private states remain reproducible without embedding
repository content or identities:

- [`screenshots/main-browser.png`](screenshots/main-browser.png)
- [`screenshots/protected-change.png`](screenshots/protected-change.png)
- [`screenshots/private-branch.png`](screenshots/private-branch.png)

With `npm run dev` running, regenerate them from `?demo=main`, `?demo=locked`,
and `?demo=private` at `http://127.0.0.1:1420/`. Demo fixtures are gated by
`import.meta.env.DEV` and are removed from the production entry path.

For the Linux x86-64 candidate, see the [packaged application
checks](../../release/README.md). These include the native picker and a
guided tour using disposable repositories created by the candidate CLI.

# Third-party dependency and tool inventory

The human-readable list of what this project is built from, spanning both
ecosystems. The machine-precise versions live in `Cargo.lock` and
`apps/desktop/package-lock.json` (both committed, integrity-hashed, and CI
verified); the CI-generated SBOM artifacts are the shareable form. Written as
OSTIF-audit follow-up T-11 (G-020/G-033).

Tauri’s Linux GTK3 stack now uses upstream `glib` from crates.io. The Rust
SBOM reports the version in `Cargo.lock` without a local patch annotation.

## Rust workspace — direct dependencies by crate

Architectural quarantine rules (which crate may use what) are in
[`CLAUDE.md`](../../CLAUDE.md); this is the inventory view.

| Crate | Direct third-party deps | Role |
|---|---|---|
| `scl-core` | blake3, hex, thiserror, zstd, windows-sys (Windows only); dev: proptest | Content addressing, object model; `windows-sys` gives secret files an owner-only DACL (`winacl.rs`, `owner_only`, #214, #281) |
| `scl-vfs` | thiserror | In-RAM worktrees |
| `scl-gitio` | gix, anyhow, thiserror | Git interop (gix quarantined here) |
| `scl-crypto` | chacha20poly1305, x25519-dalek, ed25519-dalek, p256 (verifies security keys, ADR-0081), sha2, hkdf, argon2, rand_core, zeroize, blake3, hex, thiserror; dev: rand_chacha | All cryptography (RustCrypto quarantined here) |
| `scl-repo` | blake3, hex, libc, regex, serde, serde_json, thiserror, toml | Persistent store, merge, transports, policy, native forge trust & private pulls |
| `scl-tlsio` | rustls, rustls-native-certs, rcgen, ring, rustls-pki-types, hex, thiserror | TLS (quarantined leaf); `rustls-native-certs` loads the platform roots for `SC_HTTPS_CA=system` (ADR-0054) |
| `scl-objio` | aws-config, aws-sdk-s3, tokio, blake3, hex, thiserror | Object-store buckets for `sc+wal://`, `sc+s3://`, `sc+git::` (spawns system `git`), and `sc+forge::` (spawns `curl`); quarantined leaf — S3 SDK and its async runtime live only here (ADR-0046, 0060, 0068) |
| `scl-cli` | clap, anyhow, serde, serde_json, toml, hex | The `sc` binary |
| `scl-forge` | clap, anyhow, socket2; unix: hyper, hyper-util, http-body-util, tokio, rusqlite (`bundled`, `functions`: compiles SQLite from C), flate2, hex, libc, serde_json, thiserror, url | `sc-forge` Git & native-WAL forge (P38/P49/P50, unix-only): HTTP, SQLite, browser UI and process supervision are confined here; password hashing lives in `scl-crypto` |
| `scl-desktop` | tauri, tauri-build, tauri-plugin-dialog, serde, toml | Desktop backend (keyless read-only repository browser + incognito piped viewers for `--agent-watch`, `--agent-review`, `--private-pulls`) |
| `scl-fuzz` (`fuzz/`, excluded standalone workspace) | libfuzzer-sys | 6 cargo-fuzz targets (`wire_decode`, `pack_decode`, `pack_stream`, `walfmt_decode`, `http_opening`, `text_files`) |

Transitive tree: ~`Cargo.lock` (includes the Tauri/GTK3 Linux stack, source of
most accepted advisories in `audit.yml`'s documented ignore list).

## Desktop frontend (npm, `apps/desktop`) — direct dependencies

| Package | Kind | Notes |
|---|---|---|
| react, react-dom (19.x) | runtime | Renderer |
| @tauri-apps/api | runtime | IPC bindings to the Tauri backend |
| @pierre/diffs, @pierre/trees | runtime | Diff/tree rendering of repository content. **Watch items**: small-publisher, `@pierre/trees` is pinned to stable `1.4.0` (`@pierre/diffs` `^1.7.3`) — in the untrusted-content render path (audit G-006 note) |
| typescript, vite, vitest, @vitejs/plugin-react, jsdom, @testing-library/*, @types/*, @tauri-apps/cli | dev | Build/test toolchain |

## Tools and services

| Tool | Where | Purpose |
|---|---|---|
| GitHub Actions (SHA-pinned: actions/checkout, dtolnay/rust-toolchain, Swatinem/rust-cache, rustsec/audit-check, github/codeql-action, ossf/scorecard-action, actions/setup-node, actions/upload-artifact, actions/download-artifact, actions/attest) | `.github/workflows/` | CI, advisory audit, CodeQL, Scorecard, SBOMs, candidate staging & SLSA attestations |
| Dependabot | `.github/dependabot.yml` | Version + security updates: cargo, npm, github-actions |
| system `git` / `ssh` | runtime (P12/P18/P38/P39) | Spawned for `ssh://` transport, hosted-Git bridge, `sc forge-signer`, `sc-forge` CGI/Git (≥2.40), and `sc+git::` carrier (`SC_SSH`/`SC_GIT`/`SC_FORGE_GIT` override) |
| system `curl` (≥8.3) | runtime (P50 / forge CLI) | Spawned by `objio::ForgeBucket` (`sc+forge::`) and `sc watch`/`forge`/`forge-trust`/`forge-worker`/`forge-signer`/`mcp` |
| `docker`, GNU `tar`, `bash`, GNU `timeout`/`head`, `/bin/sh`, `ps` | runtime (Linux/Unix) | Spawned by `sc ws sandbox`, `sc agent`, `private_check`, `sc forge-worker`, `sc forge-signer`, `crates/forge/ci/check.sh`, `objio::GitBucket` watchdog (`/bin/sh`), and `sc-forge` orphan cleanup (`ps`) |
| Container base & test images | `crates/forge/Dockerfile`, CI/sandbox | Digest-pinned `rust:1.96.1-bookworm`, `debian:trixie-slim` (with Debian `git`, `ca-certificates`, `tini`, `sqlite3`), and pinned `busybox` |
| Rust toolchain 1.96.1 (plus `nightly` + `cargo-fuzz` in `fuzz.yml`), Node.js 24, `cargo-cyclonedx` | `rust-toolchain.toml`, `.github/workflows/` | Pinned build, fuzz, and CycloneDX SBOM toolchain |

## Maintenance

Update this file in the same PR that adds/removes a direct dependency, a
vendored copy, a CI action, or a tool. Transitive churn is Dependabot's job,
not this file's.

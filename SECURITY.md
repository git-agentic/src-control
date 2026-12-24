# Security Policy

## ⚠️ Pre-1.0, pre-audit — do not trust production secrets to it yet

src-control is a **pre-1.0 (`0.15.0`)** system whose cryptography has **not had an
independent security audit**. It implements real cryptographic features —
committed-secret envelope encryption, encrypted protected paths, private
branches, Ed25519 signed provenance, and in-binary TLS — but they are MVP
implementations reviewed only by the project's own process. **Do not commit real
production secrets to a src-control repository yet**, and do not rely on it as
your only line of defense for confidential data.

Known, deliberate boundaries you should understand before trusting anything to
it are consolidated in [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md). In brief:

- **Protected paths use randomized sealing since P33** (fresh random DEK +
  nonce per seal). Content sealed *before* P33 used convergent encryption and
  remains **equality-confirmable forever** — rotation cannot erase ciphertext
  already in history.
- **Two confidential sc-native transports ship:** `sc+https://` (in-binary
  TLS; by default accept-new TOFU pinning, so the *first* connection to a host
  is unverified by construction, and `SC_HTTPS_FINGERPRINT`, `sc tls pin` or
  `SC_HTTPS_STRICT=1` close that window; `SC_HTTPS_CA_FILE` / `SC_HTTPS_CA=system`
  switch a client to CA validation instead, with no revocation checking) and
  `ssh://`. Plain `sc serve --http` remains **plaintext** and its bearer
  tokens (which can carry an expiry and be rotated) cross the wire in the
  clear — use it only on loopback or behind the documented stream-mode proxy
  setup; prefer `sc+https://` for any public bind.
- **Bucket remotes (`sc+wal://`, `sc+s3://`, `sc+git::`, `sc+forge::`) put the
  storage ACL on the perimeter.** Public content sits in the store as plaintext
  at rest and anyone with write access to the backing store can move refs
  outside `sc` (client-pinned rollback detection for `sc+forge::` requires
  enrolling `sc forge-trust`, ADR-0070–0072); sealed content stays ciphertext.
  `sc remote compact` deletes bucket objects (and `sc forge-storage` compacts a
  stopped `sc-forge` native store offline), so delete rights belong only to a
  dedicated maintenance role — except on `sc+git::`, where every Git pusher
  holds delete rights and deleting a ref is not erasure. A bucket cannot judge
  a transcript drop tombstone, so it serves a dropped transcript's body next to
  the tombstone; the receiver honors the drop only for a signer in its
  `[signers] trusted` list.
- **`sc-forge`, private pulls, and isolated checks:** `sc-forge` stores user
  accounts, emails, Argon2id password hashes, token hashes, and ordinary Git
  repositories in SQLite + bare Git; native private pulls, encrypted checks,
  and worker runs keep decryption and verification on clients, while the forge
  still observes encrypted branch/journal metadata. Disposable Docker checks
  (`sc ws sandbox`, `sc agent`, `private_check`, `sc forge-worker`, `check.sh`)
  trust the local Docker daemon and pinned container image.
- Committed secrets injected by `sc run` live in an **authorized local process
  context, not strong isolation** — same-user processes can observe the child
  environment. `sc run --secrets-fd N` (unix only; other platforms refuse it) keeps them
  out of the environment but is still not isolation.
- **`sc transcript drop` is not erasure either.** A drop travels as a signed
  tombstone that a peer honors only when the signature comes from a key in its
  `[signers] trusted` list; an unsigned drop is local-only, and any trusted
  signer can hide transcripts on every peer that trusts them. Peers without
  the tombstone keep the sealed body.
- **Rotation/revocation ≠ erasure.** They cut off *future* reads through the
  current registry but cannot erase ciphertext already in history and copied to
  other clones; real cutover of a leaked credential always means rotating the
  underlying external credential too.

## Supported Versions

The project is pre-1.0. Tagged `0.x` developer previews (`v0.1.0`–`v0.15.0`)
are cut from `main`, but only `main` (and the next preview cut from it)
receives security fixes — older `0.x` tags do not receive backports.

| Version | Supported          |
| ------- | ------------------ |
| `main`  | :white_check_mark: |
| `0.x` tags (up to `v0.15.0`) | :x: (no backports; upgrade to latest / `main`) |

## Reporting a Vulnerability

Please **do not** open public GitHub issues for security vulnerabilities. Report
them privately, either by:

- **Email** to **toni@git-agentic.com**, or
- GitHub's [private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing/privately-reporting-a-security-vulnerability)
  on this repository (enabled).

Include as much of the following as is available:

- A description of the vulnerability and the impact you believe it has.
- Steps to reproduce, ideally with a minimal proof-of-concept.
- The commit hash affected.
- Any suggested mitigations.

You can expect:

- An acknowledgement within **3 business days** of receipt.
- A status update within **7 business days** confirming whether the report is
  accepted, asking for more information, or explaining why it's out of scope
  (e.g. a documented boundary in `docs/THREAT-MODEL.md`).
- A coordinated-disclosure timeline once a fix is identified; the default is
  **90 days** from accepted report to public disclosure, shorter if a fix lands
  sooner.

In return, we ask that you **hold the report in confidence** — please do not
share it with third parties or disclose it publicly until a fix has shipped or
the agreed disclosure date passes, whichever comes first. We will credit you in
the disclosure unless you prefer otherwise.

## Safe harbor for good-faith research

We will not pursue or support legal action against you for good-faith,
non-destructive security research on this project conducted within this policy:
testing against your own clones and deployments, no access to or exfiltration of
other people's data, no degradation of infrastructure you do not own, and
private reporting through the channels above. This is a statement of intent by
the maintainers, not a legal opinion; if you are unsure whether something is in
scope, ask first via the reporting channels.

## Bug bounty

There is **no bug bounty program** at this time — no monetary rewards are
offered. Reports are credited in the disclosure and in release notes.

Reports about the documented, deliberate boundaries above are welcome as
hardening suggestions, but they are known limitations rather than
vulnerabilities.

## Internal process and further reading

How reports are handled internally, how incidents are managed, and what the
project stores and can never delete are documented in
[`docs/security/`](docs/security/): [vulnerability
response](docs/security/vulnerability-response.md) · [incident
response](docs/security/incident-response.md) · [data handling &
retention](docs/security/data-handling.md) · [third-party
inventory](docs/security/third-party-inventory.md) · [opsec
baseline](docs/security/opsec-baseline.md) · [cryptographic
specification](docs/security/crypto-spec.md) · [independent audit
scope](docs/security/audit-scope.md). The access inventory lives at
[`docs/agents/ACCESS.md`](docs/agents/ACCESS.md).

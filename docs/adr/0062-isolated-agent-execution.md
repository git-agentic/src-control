# ADR-0062 — Disposable workspace execution

Accepted for [#447](https://github.com/git-agentic/src-control/issues/447).

## Decision

Use `sc ws sandbox` for a check or patch proposal that should leave the
workspace unchanged. Existing `sc work` and `sc ws run` still execute trusted
commands on the host. This first backend requires Linux, GNU tar, a local
Docker Engine with cgroup v2 and a trusted, preloaded image pinned by digest.
It never falls back to running the command on the host.

```bash
image=busybox@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4
docker pull "$image"
sc ws fork --agents 1 --name check
umask 077
sc ws sandbox --session check 1 --image "$image" --seconds 60 -- sh -c 'ls -la' > ../receipt.json
sc verify-execution ../receipt.json --signer "$trusted_signing_key"
sc ws abandon --session check
```

Use a v2 identity outside the workspace. Obtain the expected `scl-sig-` key
independently. For private branches use the [private fork](0044-per-branch-access-control.md)
with an explicit recipient. Start with a clean, dedicated workspace. All its
files, including untracked files and any previously decrypted content, are
inputs except directories and files named `.sc` or `.git`. Check the contents
before launch. The runner reserves the workspace while copying, then releases
it. It streams a USTAR archive (64 MiB maximum, normalized ownership and
timestamps) into memory-backed storage. No host paths are mounted.

Repeat `--secret NAME` before `--` to grant individual secrets. The child
gets NUL-terminated `NAME=value` records on descriptor 3 and EOF when there
are no grants. Public grants require HEAD to match the workspace base.
Private grants require the pinned source tip and current authorization.
Revocation cannot recall input already copied. Never put secrets in arguments.
The agent can disclose any input through its output.

The image must provide /bin/sleep, /bin/sh, cat, mkdir and /bin/tar, declare no
volumes and contain no credentials. PID 1 sleeps as root for the deadline
(300 seconds by default, maximum 600). The agent runs as UID/GID 65534.
The root filesystem is read-only. Docker disables external networking, drops
capabilities, prevents privilege escalation and limits the container to one
CPU, 512 MiB RAM, zero swap, 64 tasks and a 256 MiB /work tmpfs. Docker
removes the container when the timer exits even if the CLI dies. A CLI crash
during the initial copy may require [workspace recovery](../UPGRADES.md).
The daemon, host kernel, runtime image and operator are trusted. Use a
dedicated disposable worker when a shared kernel is inappropriate.

## Evidence

Standard output is one JSON receipt. A completed command returns its exit
code, including nonzero exits. Setup errors, interruptions and output over 1 MiB fail the
run without a receipt. The shell must confirm the exit status reported by Docker.
Exit codes 126 and 127 are reserved for launch failures. Even a program that
deliberately returns either code gets no receipt and the CLI exits 1.
The receipt contains command arguments, grant names, the image digest,
archive hash, deadline, exit status and hex-encoded combined output. Treat
it as sensitive, untrusted data. Review proposed patches before applying.
The signature covers the BLAKE3 digest of the compact JSON execution struct
in field order under the domain `sc-execution-v1`. Verification authenticates
the operator's report. It cannot prove the daemon was honest or the command
succeeded. Check the signed exit status separately.

Linux CI exercises a real container, including secret selection, receipt
tampering, output limits, timeout and parent death.

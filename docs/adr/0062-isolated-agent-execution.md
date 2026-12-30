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
independently. For private branches use the [private
fork](0044-per-branch-access-control.md) with an explicit recipient. Start
with a clean, dedicated workspace. All its files, including untracked files
and any previously decrypted content, are inputs except directories and files
named `.sc` or `.git`. Check the contents before launch. The runner reserves
the workspace while copying, then releases it. It streams a USTAR archive (64
MiB maximum, normalized ownership and timestamps) into memory-backed storage.
No workspace or credential is mounted from the host. Docker adds only its own
init binary and generated files such as `/etc/hostname`.

Repeat `--secret NAME` before `--` to grant individual secrets. The child
gets NUL-terminated `NAME=value` records on descriptor 3 and EOF when there
are no grants. Public grants require HEAD to match the workspace base.
Private grants require the pinned source tip and current authorization.
Revocation cannot recall input already copied. Never put secrets in arguments.
The agent can disclose any input through its output.

The image must provide /bin/sleep, /bin/sh, cat, mkdir and /bin/tar, declare
no volumes and contain no credentials. PID 1 is Docker's init, which reaps
orphans. A root timer holds the deadline (300 seconds by default, maximum
600). When it ends it kills every other process before PID 1 exits, so a job
that keeps spawning cannot delay the end. That needs `CAP_KILL` for root. The
agent runs as UID/GID 65534. The root filesystem is read-only. Docker disables
external networking, drops all other capabilities, gives the agent none,
prevents privilege escalation and limits the container to one CPU, 512 MiB
RAM, zero swap, 64 tasks and a 256 MiB /work tmpfs. Docker removes the
container when the timer exits even if the CLI dies. A CLI crash during the
initial copy may require [workspace recovery](../UPGRADES.md). The daemon,
host kernel, runtime image and operator are trusted. Use a dedicated
disposable worker when a shared kernel is inappropriate.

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

## Addendum: container sizes

The original limits cannot compile and test a real project. `--profile large`
gives a job 4 CPUs, 16 GiB RAM, zero swap, 4096 tasks and a 12 GiB `/work`
tmpfs, which counts against the RAM. It also lets programs in `/work` run.
Docker mounts a tmpfs `noexec` by default, so the standard size refuses
compiled test programs. Every other restriction is unchanged: no network,
read-only root, memory-only storage and the 600 second maximum. The host
needs at least four CPUs. Docker does not reserve the memory, so leave enough
free for the jobs you run at once.

The sizes are fixed rather than adjustable, so the receipt can name one and a
reviewer knows what it means. The signature covers the name. Receipts for the
standard size omit it and keep their earlier encoding. An older `sc` refuses
to parse a receipt with the field, so upgrade verifiers first. `sc agent` and
encrypted checks for private pulls always use the standard size, because their
signed plans and policies have no field for it.

Prebuilt dependencies belong in the image. Copy them into `/work` before
building, since the root filesystem is read-only, and make them readable by
UID 65534. Bake in no compiled output from the project itself. The archive
sets every file time to 1970, so a build tool that compares times could take
changed source for already built.

## Addendum: reusing a signed pass

`--proofs <dir>` looks for an earlier receipt before it starts a container. It
reuses one only when the active identity signed it, the exit status is zero
and the image digest, archive hash, command, deadline, size and sandbox
revision are all equal. The revision is a number in `sc` that must go up when
the container flags, scripts or limits change. Receipts kept for reuse sign
it. Other receipts omit it and keep their encoding. Otherwise it runs the job
and keeps the receipt if the job passed. A reused receipt is printed unchanged
and noted on standard error.

The directory must be outside the repository, because receipts contain the
job's output. Keep it out of other checkouts too. It is not trusted. Its file
names are only an index, so a forged, edited or misplaced receipt causes a
rerun. Someone who can write there can delay a run, never change its result.
The archive hash covers file contents, names and modes and no file times.
Failures always run again. Jobs with `--secret` cannot use the option, because
a receipt records which secrets were granted but not their values.

A reused pass says the job passed once. It cannot show that a flaky check
would pass again, and a command that reads the clock can go stale. Delete the
directory to force new runs. The signature is as trustworthy as whoever holds
the key: an agent that can sign with it can also approve its own work, so keep
the key with a separate runner. Kept receipts are written for the owner only
and never expire.

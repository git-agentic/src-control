"""Replay the pre-upgrade backup with a candidate and the original writers.

See docs/UPGRADES.md for pinned build inputs. Never supply a user repository.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import time
import tomllib


BACKUP = Path(__file__).with_name("upgrade.tar.gz")
URL = "ssh://fixture/origin"


def sc(binary, repo, *args, failure=None, server=None):
    env = dict(HOME=str(repo.parent), PATH=os.defpath, SC_AUTHOR="fixture",
               SC_SSH=str(repo.parent / "ssh"), SERVER=str(server or binary),
               ORIGIN=str(repo.parent / "origin"))
    result = subprocess.run([binary, *args], cwd=repo, env=env, text=True,
                            capture_output=True, timeout=30)
    if result.returncode != (1 if failure else 0) or (
        failure and failure not in result.stderr + result.stdout
    ):
        raise RuntimeError(f"{repo.name}: {result.args} exited {result.returncode}\n"
                           f"{result.stdout}{result.stderr}")
    return result.stdout


def init(binary, repo):
    repo.mkdir()
    sc(binary, repo, "init")
    (repo / "file").write_text("base\n")
    sc(binary, repo, "commit", "-m", "base")


def generate(root, v5, legacy, refresh):
    init(v5, root / "unnamed")
    sc(v5, root / "unnamed", "ws", "fork", "--agents", "1")
    (root / "unnamed/.sc/ws/1/edit").write_text("unnamed")

    signed = root / "signed"
    signed.mkdir()
    sc(legacy, signed, "init")
    key = root / "test.key"
    keys = sc(legacy, signed, "keygen", "--out", key)
    public = keys.split("public key:")[1].split()[0]
    signer = keys.split("signing key:")[1].split()[0]
    (signed / ".sc/recipients.toml").write_text(
        f'[signing]\nalice = "{signer}"\n[signers]\ntrusted = ["alice"]\n')
    (signed / "file").write_text("signed")
    sc(legacy, signed, "commit", "--sign", "--identity", key, "-m", "signed")
    sc(legacy, signed, "verify", "--require")

    sealed = root / "sealed"
    init(legacy, sealed)
    sc(legacy, sealed, "branch", "plain")
    (sealed / ".sc/recipients.toml").write_text(f'[recipients]\nalice = "{public}"\n')
    sc(legacy, sealed, "protect", "hidden", "--to", "alice")
    (sealed / "hidden").write_text("protected")
    sc(legacy, sealed, "commit", "-m", "protected", "--identity", key)
    sc(legacy, sealed, "switch", "plain", "--identity", key)
    sc(legacy, sealed, "branch", "draft", "--private", "--to", "alice", "--identity", key)
    sc(legacy, sealed, "switch", "draft", "--identity", key)
    (sealed / "draft").write_text("private")
    sc(legacy, sealed, "commit", "-m", "private", "--identity", key)
    sc(legacy, sealed, "switch", "plain", "--identity", key)

    origin = root / "origin"
    init(legacy, origin)
    (origin / "other").write_text("outside")
    sc(legacy, origin, "commit", "-m", "outside")
    sc(legacy, origin, "clone", "--filter", "file", URL, root / "partial")
    sc(legacy, origin, "clone", URL, root / "sparse")
    sc(legacy, root / "sparse", "sparse", "set", "file")

    for op in ("merge", "rebase"):
        repo = root / op
        init(legacy, repo)
        sc(legacy, repo, "branch", "side")
        for branch in ("side", "main"):
            sc(legacy, repo, "switch", branch)
            (repo / "file").write_text(branch + "\n")
            sc(legacy, repo, "commit", "-m", branch)
        sc(legacy, repo, op, "side", failure="conflict")
        assert op + " in progress" in sc(legacy, repo, "status")

    named = root / "named"
    init(legacy, named)
    (named / "shared").write_text("shared")
    sc(legacy, named, "commit", "-m", "session base")
    sc(legacy, named, "ws", "fork", "--name", "team", "--agents", "1")
    (named / ".sc/ws-team/1/edit").write_text("named")
    # Move the branch off the session base and put a newer record in the oplog.
    sc(legacy, named, "amend", "-m", "replacement")
    (named / "next").write_text("next")
    sc(legacy, named, "commit", "-m", "next")

    repo = root / "refresh"
    init(refresh, repo)
    sc(refresh, repo, "ws", "fork", "--agents", "2")
    (repo / ".sc/ws/1/edit").write_text("dirty")
    (repo / "next").write_text("new")
    sc(refresh, repo, "commit", "-m", "advance")
    # Force a real I/O stop after workspace 1. Never synthesize a manifest.
    second = repo / ".sc/ws/2"
    mode = second.stat().st_mode
    second.chmod(0o500)
    try:
        sc(refresh, repo, "ws", "refresh", failure="Permission denied")
    finally:
        second.chmod(mode)
    assert (repo / ".sc/ws/1/next").read_text() == "new"
    assert not (second / "next").exists()
    assert "refresh-unfinished" in (repo / ".sc/ws/session.toml").read_text()


def relocate(root, source, destination):
    # Historical readers use absolute checkout paths, even for harvest cleanup.
    for manifest in root.glob("*/.sc/ws*/session.toml"):
        text = manifest.read_text()
        for entry in tomllib.loads(text)["workspace"]:
            relative = manifest.parent.relative_to(root) / str(entry["index"])
            assert Path(entry["dir"]) == source / relative
            old = "dir = " + json.dumps(entry["dir"], ensure_ascii=False)
            assert text.count(old) == 1
            new = json.dumps(str(destination / relative), ensure_ascii=False)
            text = text.replace(old, "dir = " + new)
        manifest.write_text(text)


def anonymous(member):
    member.uid = member.gid = 0
    member.uname = member.gname = ""
    return member


def replay(root, v5, legacy, refresh, upgrading):
    signed = root / "signed"
    key = root / "test.key"
    index = signed / ".sc/signatures.v2"
    old_entry = (signed / ".sc/signatures").read_text().strip()
    assert not index.exists() and old_entry
    sc(legacy, signed, "verify", "--require")
    assert index.exists() == upgrading
    (signed / "file").write_text("second")
    sc(legacy, signed, "commit", "--sign", "--identity", key, "-m", "second")
    sc(legacy, signed, "gc", "--prune-expire", "0s")
    assert "2 trusted" in sc(legacy, signed, "verify", "--require")
    if upgrading:
        assert old_entry in index.read_text()

    sealed = root / "sealed"
    sc(legacy, sealed, "switch", "main")
    assert not (sealed / "hidden").exists()
    sc(legacy, sealed, "switch", "plain")
    sc(legacy, sealed, "switch", "main", "--identity", key)
    assert (sealed / "hidden").read_text() == "protected"
    if upgrading:
        # Branches from before versions proved their origin are confirmed once.
        sc(legacy, sealed, "switch", "draft", "--identity", key, failure="not verified")
        tip = sc(legacy, sealed, "branch", "trust", "draft").split()[1]
        sc(legacy, sealed, "branch", "trust", "draft", "--tip", tip)
    sc(legacy, sealed, "switch", "draft", "--identity", key)
    assert (sealed / "draft").read_text() == "private"
    sc(legacy, sealed, "switch", "plain", "--identity", key)
    assert not (sealed / "draft").exists()

    for kind in ("partial", "sparse"):
        repo = root / kind
        assert (repo / "file").read_text() == "base\n" and not (repo / "other").exists()
        if kind == "partial":
            sc(legacy, repo, "cat", "main:other", failure="backfill")
            sc(legacy, repo, "backfill", "--all")
            assert not (repo / ".sc/promisor").exists()
        assert sc(legacy, repo, "cat", "main:other") == "outside"
        sc(legacy, repo, "sparse", "disable")
        assert (repo / "other").read_text() == "outside"

    for op in ("merge", "rebase"):
        repo = root / op
        assert op + " in progress" in sc(legacy, repo, "status")
        assert "file" in sc(legacy, repo, "conflicts")
        (repo / "file").write_text("resolved\n")
        if op == "merge":
            sc(legacy, repo, "commit", "-m", "resolved")
        else:
            sc(legacy, repo, "rebase", "--continue")
        assert "in progress" not in sc(legacy, repo, "status")
        assert sc(legacy, repo, "cat", "main:file") == "resolved\n"

    for name, binary in (("unnamed", v5), ("named", legacy)):
        repo = root / name
        sc(binary, repo, "gc", "--prune-expire", "0s")
        if name == "named":
            manifest = tomllib.loads((repo / ".sc/ws-team/session.toml").read_text())
            assert manifest["base_snapshot"] not in (repo / ".sc/oplog").read_text()
            sc(binary, repo, "ws", "harvest", "--session", "team")
        else:
            sc(binary, repo, "ws", "harvest")
        assert sc(binary, repo, "cat", "main:edit") == name

    repo = root / "refresh"
    sc(refresh, repo, "ws", "harvest", failure="did not finish")
    sc(refresh, repo, "gc", "--prune-expire", "0s")
    sc(refresh, repo, "ws", "refresh")
    for i in (1, 2):
        assert (repo / f".sc/ws/{i}/next").read_text() == "new"
    sc(refresh, repo, "ws", "harvest")
    assert sc(refresh, repo, "cat", "main:edit") == "dirty"


def wire(root, v5, legacy, candidate):
    peers = ((v5, 5), (legacy, 6), (candidate, 6))
    for i, (server, sv) in enumerate(peers):
        origin = root / "origin"
        init(server, origin)
        for j, (client, cv) in enumerate(peers):
            dest = root / f"clone-{j}-{i}"
            error = None if sv == cv else f"unsupported protocol version {cv} (server speaks {sv})"
            sc(client, origin, "clone", URL, dest, server=server, failure=error)
            if error:
                assert not (dest / "file").exists()
            else:
                assert (dest / "file").read_text() == "base\n"
            print(f"{client.name} -> {server.name}: {error or 'cloned'}")
        origin.rename(root / f"origin-{i}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("v5", "legacy", "refresh", "candidate"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--generate", type=Path, help="write and check a new backup")
    args = parser.parse_args()
    if not __debug__ or os.getuid() == 0:
        parser.error("run without -O as an unprivileged user")
    binaries = [p.resolve(strict=True) for p in (args.v5, args.legacy, args.refresh, args.candidate)]
    for binary in binaries:
        print(binary, hashlib.sha256(binary.read_bytes()).hexdigest())
    backup = args.generate or BACKUP
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        # Fixed disposable endpoint; only replace ssh, leaving both wire peers real.
        shim = work / "ssh"
        shim.write_text('#!/bin/sh\nexec "$SERVER" serve --stdio "$ORIGIN"\n')
        shim.chmod(0o700)
        if args.generate:
            source = work / "source"
            source.mkdir()
            (source / "ssh").symlink_to(shim)
            generate(source, *binaries[:3])
            (source / "ssh").unlink()
            relocate(source, source, Path("/fixture"))
            with tarfile.open(backup, "x:gz") as archive:
                archive.add(source, arcname=".", filter=anonymous)
            time.sleep(1)  # gc trims records strictly older than its whole-second cutoff
        print(backup, hashlib.sha256(backup.read_bytes()).hexdigest())
        for label, writers in (("upgrade", binaries[3:] * 3), ("restore", binaries[:3])):
            root = work / label
            with tarfile.open(backup) as archive:
                archive.extractall(root, filter="data")
            relocate(root, Path("/fixture"), root)
            (root / "ssh").symlink_to(shim)
            replay(root, *writers, upgrading=label == "upgrade")
            print(label, "passed")
        wire(work, binaries[0], binaries[1], binaries[3])
    assert not work.exists()


if __name__ == "__main__":
    main()

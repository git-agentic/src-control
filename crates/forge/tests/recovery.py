"""Disposable schema 6 -> 10 rehearsal. See docs/FORGE-OPERATIONS.md."""

import base64
import contextlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time


def run(*args, **kwargs):
    return subprocess.check_output(args, text=True, timeout=30, **kwargs).strip()


def serve_args(binary, data):
    return [binary, "serve", "--data-dir", data, "--listen", "127.0.0.1:0",
            "--public-url", "http://127.0.0.1"]


@contextlib.contextmanager
def serve(binary, data, port=0):
    args = serve_args(binary, data)
    args[args.index("--listen") + 1] = f"127.0.0.1:{port}"
    with tempfile.TemporaryFile() as log:
        child = subprocess.Popen(args, stderr=log)
        try:
            deadline = time.monotonic() + 15
            while True:
                lines = os.pread(log.fileno(), 65536, 0)
                match = re.search(rb"listening on 127\.0\.0\.1:(\d+)", lines)
                if match:
                    break
                if child.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError(lines.decode())
                time.sleep(0.01)
            port = int(match[1])
            api(port, "/api/healthz")
            yield port
        finally:
            child.terminate()
            try:
                code = child.wait(timeout=40)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                raise
            assert code == 0, os.pread(log.fileno(), 65536, 0)


def api(port, path, method="GET", body=None):
    with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=10)) as conn:
        conn.request(method, path, None if body is None else json.dumps(body),
                     {"Authorization": "token " + token, "Content-Type": "application/json"})
        response = conn.getresponse()
        raw = response.read()
        assert 200 <= response.status < 300, (path, response.status, raw)
        return json.loads(raw) if raw and path != "/api/healthz" else None


def git(work, *args):
    return run("git", "-C", work, *args, env=git_env)


def clone(port, name):
    work = root / name
    git(root, "clone", "-q", f"http://127.0.0.1:{port}/siteadmin/sample.git", work)
    return work


def commit(work, value):
    (work / "payload").write_text(value)
    git(work, "add", "payload")
    git(work, "commit", "-qm", value)
    return git(work, "rev-parse", "HEAD")


def inspect(data, version):
    assert (data / "hooks/pre-receive").is_symlink()
    with contextlib.closing(sqlite3.connect(f"{data.as_uri()}/forge.db?mode=ro", uri=True)) as db:
        assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
        assert db.execute("PRAGMA user_version").fetchone() == (version,)
        assert db.execute("SELECT id, pull_floor FROM repos").fetchall() == [(repo_id, 0)]
    bare = data / "repos" / f"{repo_id}.git"
    git(bare, "fsck", "--full")
    assert git(bare, "show", "refs/forge/pull/1/head:payload") == "retained"
    return {name: oid for oid, name in (line.split() for line in git(bare, "show-ref").splitlines())}


def verify(port, label, tip):
    repo = api(port, path)
    assert (repo["id"], repo["private"], repo["default_branch"]) == (repo_id, True, "main")
    pr = api(port, path + "/pulls/1")
    assert (pr["title"], pr["state"], pr["head"]["sha"]) == ("Keep me", "closed", retained)
    work = clone(port, label)
    assert git(work, "rev-parse", "HEAD") == tip
    assert git(work, "rev-parse", "v1") == base
    assert (work / "payload").read_text() == ("initial" if tip == base else "upgrade")
    return work


def restore(label, backup, binary, version, tip, refs):
    start = time.monotonic()
    data = shutil.copytree(backup, destination / label, symlinks=True)
    assert inspect(data, version) == refs
    with serve(binary, data) as port:
        ready = time.monotonic()
        actual = inspect(data, version)
        # Both versions reconcile the PR base on startup, even after branch deletion.
        assert actual == {**refs, "refs/forge/pull/1/base": base}, actual
        work = verify(port, label + "-read", tip)
        new = commit(work, label)
        git(work, "push", "-q", "origin", "HEAD:probe")
        assert git(work, "ls-remote", "origin", "refs/heads/probe").split()[0] == new
        written = time.monotonic()
    with serve(binary, data) as port:
        assert inspect(data, version) == {**actual, "refs/heads/probe": new}
        if version == 10:
            assert api(port, path + "/sc/events") == events
        work = verify(port, label + "-restart", tip)
        assert git(work, "rev-parse", "origin/probe") == new
        assert git(work, "show", "origin/probe:payload") == label
        print(f"{label}: health {ready-start:.3f}s, verified push {written-start:.3f}s, "
              f"restart and fresh clone {time.monotonic()-start:.3f}s")
    return data


if __name__ == "__main__":
    if not __debug__ or len(sys.argv) != 4:
        sys.exit("usage: python3 recovery.py SCHEMA_6_BINARY SCHEMA_10_BINARY RESTORE_PARENT (no -O)")
    old, current, parent = (Path(arg).resolve() for arg in sys.argv[1:])
    with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory(dir=parent) as dest:
        root = Path(tmp).resolve()
        destination = Path(dest)
        assert root.stat().st_dev != destination.stat().st_dev, "use a separate restore filesystem"
        source = root / "source"
        user = ["--data-dir", source, "--username", "siteadmin"]
        run(old, "admin", "user", "create", *user, "--password", secrets.token_hex(24),
            "--email", "admin@example.invalid", "--admin", "--must-change-password=false")
        token = run(old, "admin", "user", "generate-access-token", *user,
                    "--token-name", "fixture", "--scopes", "all", "--raw")
        basic = base64.b64encode(f"siteadmin:{token}".encode()).decode()
        git_env = dict(PATH=os.environ["PATH"], HOME=tmp, GIT_CONFIG_NOSYSTEM="1",
                       GIT_TERMINAL_PROMPT="0", GIT_CONFIG_COUNT="1",
                       GIT_CONFIG_KEY_0="http.extraHeader",
                       GIT_CONFIG_VALUE_0="Authorization: Basic " + basic,
                       GIT_AUTHOR_NAME="Fixture", GIT_AUTHOR_EMAIL="a@example.invalid",
                       GIT_COMMITTER_NAME="Fixture", GIT_COMMITTER_EMAIL="a@example.invalid")
        path = "/api/v1/repos/siteadmin/sample"
        with serve(old, source) as port:
            repo_id = api(port, "/api/v1/user/repos", "POST", {
                "name": "sample", "private": True, "default_branch": "main", "auto_init": True,
            })["id"]
            work = clone(port, "seed")
            base = commit(work, "initial")
            git(work, "tag", "v1")
            git(work, "push", "-q", "origin", "main", "v1")
            retained = commit(work, "retained")
            git(work, "push", "-q", "origin", "HEAD:topic")
            api(port, path + "/pulls", "POST", {"title": "Keep me", "head": "topic", "base": "main"})
            api(port, path + "/branches/topic", "DELETE")

        refs = inspect(source, 6)
        assert refs == {"refs/heads/main": base, "refs/tags/v1": base,
                        "refs/forge/pull/1/head": retained}, refs
        print(refs)
        backup = shutil.copytree(source, root / "pre-upgrade", symlinks=True)
        with serve(current, source) as port:
            # The first restart adds a retention ref for the stored PR base.
            migrated = inspect(source, 10)
            assert migrated == {**refs, "refs/forge/pull/1/base": base}, migrated
            assert api(port, path + "/sc/events") == []
            api(port, path + "/statuses/" + base, "POST", {"context": "probe", "state": "success"})
            events = api(port, path + "/sc/events")
            assert len(events) == 1 and events[0]["tip"] == base and events[0]["context"] == "probe"
            work = verify(port, "upgraded", base)
            upgraded = commit(work, "upgrade")
            git(work, "push", "-q", "origin", "main")
        upgraded_refs = inspect(source, 10)
        assert upgraded_refs == {**migrated, "refs/heads/main": upgraded}, upgraded_refs
        print(upgraded_refs)
        snapshot = shutil.copytree(source, root / "post-upgrade", symlinks=True)
        shutil.rmtree(source)
        restored = restore("current", snapshot, current, 10, upgraded, upgraded_refs)
        refusal = subprocess.run(serve_args(old, restored), capture_output=True, timeout=15)
        assert refusal.returncode != 0 and b"schema 10 is newer than this binary's 6" in refusal.stderr
        restore("rollback", backup, old, 6, base, refs)
    assert not root.exists() and not destination.exists()
    print("recovery rehearsal passed, fixture removed")

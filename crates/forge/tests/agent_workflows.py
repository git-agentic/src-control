"""Requires sc on PATH, sc-forge on PATH or --forge-image TAG, and pinned BusyBox."""
import argparse
import contextlib
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time

import recovery as fixture
from recovery import run

image = "busybox@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4"
check = Path(__file__).resolve().parents[1] / "ci/check.sh"
subprocess.run([sys.executable, "-B", check.with_name("check_test.py")], check=True)


@contextlib.contextmanager
def serve(data, tag):
    with contextlib.ExitStack() as cleanup:
        admin = ["sc-forge"]
        if tag:
            network = run("docker", "network", "create", "sc-proof-" + secrets.token_hex(8))
            cleanup.callback(run, "docker", "network", "rm", network)
            container = run("docker", "create", "--pull=never", "--network", network,
                            "-p", "127.0.0.1::3000", tag, "serve", "--data-dir", "/data",
                            "--listen", "0.0.0.0:3000", "--behind-proxy", "--public-url", "http://127.0.0.1",
                            "--max-transports-per-user", "1", "--admission-wait", "1", "--git-idle-timeout", "5",
                            "--owner-storage-bytes", str(64 << 20))
            cleanup.callback(run, "docker", "rm", "-fv", container)
            admin = ["docker", "run", "--rm", "-i", "--network", "none", "--volumes-from", container, tag]
        user = ["--data-dir", "/data" if tag else data, "--username", "siteadmin"]
        run(*admin, "admin", "user", "create", *user, "--password-stdin",
            "--email", "admin@example.invalid", "--admin", "--must-change-password=false",
            input=secrets.token_hex(24) + "\n")
        fixture.token = run(*admin, "admin", "user", "generate-access-token", *user, "--raw")
        reader = run(*admin, "admin", "user", "generate-access-token", *user, "--raw",
                     "--token-name", "reader", "--scopes", "read:repository")
        if not tag:
            yield cleanup.enter_context(fixture.serve("sc-forge", data)), None, reader
            return
        run("docker", "start", container)
        port = int(run("docker", "port", container, "3000/tcp").split(":")[-1])
        deadline = time.monotonic() + 15
        while True:
            try:
                fixture.api(port, "/api/healthz")
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.1)
        yield port, container, reader


def confirm(sc, branch, tip=None):
    """Confirm a private branch on its first use in a clone."""
    tip = tip or sc("branch", "trust", branch).split()[1]
    sc("branch", "trust", branch, "--tip", tip)


def check_limits(port):
    fixture.api(port, "/api/v1/user/repos", "POST", {"name": "other", "auto_init": True})
    auth = {"Authorization": "token " + fixture.token}
    path = "/api/v1/repos/siteadmin/other/contents/"
    body = {"content": "YQ==", "message": "add file"}
    fixture.api(port, path + "before", "POST", body)
    refs = "/siteadmin/other.git/info/refs?service=git-upload-pack"
    with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=10)) as conn:
        # 100 Continue means the server admitted the push and reserved its advertised bytes.
        with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=10)) as push:
            push.request("POST", "/siteadmin/sample.git/git-receive-pack",
                         headers={**auth, "Content-Type": "application/x-git-receive-pack-request",
                                  "Expect": "100-continue", "Content-Length": str(60 << 20)})
            with push.sock.makefile("rb") as stream:
                assert stream.readline().startswith(b"HTTP/1.1 100 ")
            conn.request("GET", refs, headers=auth)
            busy = conn.getresponse()
            assert busy.status == 503 and busy.getheader("Retry-After") == "5", busy.status
            busy.read()
            conn.request("POST", path + "during", json.dumps(body), {**auth, "Content-Type": "application/json"})
            full = conn.getresponse()
            assert full.status == 507, full.status
            full.read()
        # Disconnect detection can take until the idle deadline.
        deadline = time.monotonic() + 10
        while True:
            conn.request("GET", refs, headers=auth)
            response = conn.getresponse()
            response.read()
            if response.status == 200:
                break
            assert response.status == 503 and time.monotonic() < deadline, response.status
    fixture.api(port, path + "after", "POST", body)
    print("PASS per-user transport and per-owner storage admission across repositories")


def check_trust(root, port, env, reader, signer, recipient):
    repo = fixture.api(port, "/api/v1/user/repos", "POST", {"name": "trusted", "private": True})
    project = f"http://127.0.0.1:{port}/siteadmin/trusted"
    author = dict(env, SC_FORGE_REPO=project, SC_FORGE_SIGNING_IDENTITY=env["SC_IDENTITY"],
                  XDG_CONFIG_HOME=str(root / "author"))
    peer = dict(env, SC_FORGE_REPO=project, SC_FORGE_TOKEN=reader, SC_IDENTITY=str(root / "bob"),
                XDG_CONFIG_HOME=str(root / "reader"))
    source, clone = root / "native", root / "verified"
    url = "sc+forge::" + project

    def publish(*args):
        return run("sc", *args, cwd=source, env=author)

    def refuse(where, config, message, *args):
        result = subprocess.run(["sc", *args], cwd=where, env=config, capture_output=True, timeout=30)
        assert result.returncode and message in result.stderr, result.stderr

    publish("remote", "add", "trusted", url)
    publish("remote", "set", "trusted", "--allow-private-branches")
    publish("switch", "main")
    refuse(source, author, b"signing requested without enrollment", "push", "trusted")
    publish("forge-trust", "--pin", "empty", "--signer", signer)
    bad = dict(author, SC_FORGE_SIGNING_IDENTITY=str(root / "other"))
    refuse(source, bad, b"unauthorized publisher", "push", "trusted")
    publish("push", "trusted")
    first = publish("forge-trust")
    refuse(root, peer, b"independently supplied pin", "clone", url, clone)
    run("sc", "forge-trust", "--pin", first, "--signer", signer, cwd=root, env=peer)
    run("sc", "clone", url, clone, cwd=root, env=peer)
    def manifest_at(pin):
        with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=10)) as conn:
            conn.request("GET", "/api/v1/repos/siteadmin/trusted/sc/native/" + b"manifest".hex(),
                         headers={"Authorization": "token " + reader})
            raw = conn.getresponse().read()
            assert raw.startswith(b"SCWT") and raw[-32:].hex() == pin
            return raw

    def inspect(*args):
        return run("sc", "forge-trust", *args, cwd=clone, env=peer)

    def checkpoint(name):
        path = root / (name + ".json")
        fingerprint = publish("forge-trust", "--export", path)
        assert len(fingerprint) == 64
        return ("--import", path, "--confirm", fingerprint)

    refuse(source, author, b"cannot be used", "forge-trust", "--export", root / "mixed",
           "--rotate-from", first)
    initial = checkpoint("first")
    assert json.loads(initial[1].read_text()) == {
        "repository": project, "pin": first, "publishers": [signer]}
    late = dict(peer, XDG_CONFIG_HOME=str(root / "late"))
    def trust(*args):
        return run("sc", "forge-trust", *args, cwd=root, env=late)
    refuse(root, late, b"fingerprint mismatch", "forge-trust", *initial[:-1], "0" * 64)
    refuse(root, dict(late, SC_FORGE_REPO=project + "2"), b"wrong repository", "forge-trust", *initial)
    assert trust(*initial) == first
    assert f"common verified head {first}" in trust("--compare", initial[1])
    original = manifest_at(first)
    identity = str(root / "replacement")
    new = next(w for w in publish("keygen", "--out", identity).split() if w.startswith("scl-sig-"))
    rotate = ("forge-trust", "--rotate-from", first, "--signer", new)
    refuse(source, author, b"duplicate publisher", *rotate, "--signer", new)
    refuse(source, author, b"unauthorized publisher", *rotate)
    assert manifest_at(first) == original
    both = publish(*rotate, "--signer", signer)
    added = checkpoint("added")
    assert manifest_at(both)[:-32] == original[:-32]
    refuse(clone, peer, b"publisher policy changed", "fetch", "origin")
    refuse(clone, peer, b"publisher policy changed", *rotate, "--pin", both)
    refuse(clone, peer, f"unverified remote {both}".encode(), "forge-trust", "--status")
    assert inspect() == first
    assert inspect("--rotate-from", first, "--pin", both, "--signer", signer, "--signer", new) == both
    status = inspect("--status")
    assert signer in status and new in status
    # The offline client must verify ordinary updates between rotations.
    (source / "between.txt").write_text("between rotations")
    publish("commit", "-m", "between rotations")
    publish("push", "trusted")
    before_removal = publish("forge-trust")
    assert before_removal != both
    before_manifest = manifest_at(before_removal)
    run("sc", "fetch", "origin", cwd=clone, env=peer)
    assert inspect() == before_removal
    retired = dict(author)
    author["SC_FORGE_SIGNING_IDENTITY"] = identity
    refuse(source, author, b"current nonempty local pin", *rotate)
    # Forward the manifest swap, then discard its acknowledgement.
    shim = root / "curl"
    shim.write_text('''#!/bin/sh
for arg do
    case "$arg" in
        *"?expected="*) "$REAL_CURL" "$@" >/dev/null; exit 1 ;;
    esac
done
exec "$REAL_CURL" "$@"
''')
    shim.chmod(0o700)
    interrupted = dict(author, PATH=f"{root}:{author['PATH']}", REAL_CURL=shutil.which("curl"))
    replace = ("forge-trust", "--rotate-from", before_removal, "--signer", new)
    result = subprocess.run(["sc", *replace], cwd=source, env=interrupted, capture_output=True, timeout=30)
    assert result.returncode and b"rotation outcome unknown" in result.stderr, result.stderr
    single = result.stderr.split(b"candidate pin ")[1][:64].decode()
    assert publish("forge-trust") == before_removal
    assert manifest_at(single)[:-32] == before_manifest[:-32]
    assert publish(*replace, "--pin", single) == single
    removed = checkpoint("removed")
    publish("switch", "sealed")
    refuse(source, retired, b"unauthorized publisher", "push", "trusted")
    publish("push", "trusted")
    old = publish("forge-trust")
    backup = manifest_at(old)
    newest = checkpoint("newest")
    refuse(root, late, b"policies differ", "forge-trust", "--compare", newest[1])
    refuse(root, late, b"next rotation checkpoint", "forge-trust", *removed)
    refuse(root, late, b"next rotation checkpoint", "forge-trust", *added, *newest)
    assert trust() == first
    assert trust(*added, *removed) == single
    assert f"common verified head {old}" in trust("--compare", newest[1])
    status_json = json.loads(trust("--status", "--json"))
    assert status_json == {"local": json.loads(removed[1].read_text()), "remote": old}
    def tool(args):
        req = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": "trust_status", "arguments": args}}
        return json.loads(run("sc", "mcp", input=json.dumps(req)+"\n", cwd=root, env=late))["result"]
    assert json.loads(tool({})["content"][0]["text"]) == status_json
    assert tool({"repository": project})["isError"]
    assert trust() == single
    refuse(root, late, b"fetch and confirm", "forge-trust", "--export", root / "stale")
    assert trust(*newest) == old
    refuse(root, late, b"rollback or divergent", "forge-trust", *removed)
    assert trust() == old
    print("PASS independent onboarding, ordered rotation recovery, comparison and JSON/MCP status")
    fresh = dict(peer, XDG_CONFIG_HOME=str(root / "fresh-profile"))
    refuse(root, fresh, b"publisher policy changed", "forge-trust", "--pin", old,
           "--signer", signer, "--signer", new)
    assert run("sc", "forge-trust", "--pin", old, "--signer", new, cwd=root, env=fresh) == old
    # A peer can confirm the transition after more updates, but cannot skip it.
    refuse(clone, peer, b"rotation must preserve", "forge-trust", "--rotate-from", before_removal,
           "--signer", new, "--pin", old)
    assert inspect("--rotate-from", before_removal, "--signer", new, "--pin", single) == single
    status = inspect("--status")
    assert new in status and signer not in status and f"remote verified {old}" in status
    assert inspect() == single
    print("PASS publisher addition, rotation, stale policy refusal and non-mutating status")
    publish("branch", "revoke", "sealed", "--recipient-id", recipient)
    publish("push", "trusted")
    current = publish("forge-trust")
    latest_bundle = checkpoint("latest")
    assert len({first, old, current}) == 3
    run("sc", "fetch", "origin", cwd=clone, env=peer)
    assert run("sc", "forge-trust", cwd=clone, env=peer) == current
    print("PASS signed native push, independent enrollment, private revocation and catch-up")

    def restore(data):
        native = data / "repos" / f"{repo['id']}.git" / ".sc-native"
        manifest = native / b"manifest".hex()
        latest = manifest.read_bytes()
        with fixture.serve("sc-forge", data, port):
            # Same endpoint, distinct configured URL.
            wrong = dict(peer, SC_FORGE_REPO=f"http://127.0.0.1:0{port}/siteadmin/trusted")
            refuse(clone, wrong, b"invalid publisher signature", "forge-trust",
                   "--pin", current, "--signer", new)
        manifest.write_bytes(original)
        with fixture.serve("sc-forge", data, port):
            refuse(clone, peer, b"publisher policy changed", "forge-trust",
                   "--recover-from", current, "--pin", first)
            assert inspect() == current
        for replacement, message in [
            (latest[:-32] + bytes.fromhex(old), b"branch tips differ"),
            (b"SCWM" + latest[4:-32], b"unsigned manifest"),
            (latest[:-32] + bytes(32), b"missing signed update"),
            (None, b"missing pinned manifest"),
        ]:
            if replacement is None:
                manifest.unlink()
            else:
                manifest.write_bytes(replacement)
            with fixture.serve("sc-forge", data, port):
                refuse(clone, peer, message, "fetch", "origin")
                assert run("sc", "forge-trust", cwd=clone, env=peer) == current
        manifest.write_bytes(backup)
        with fixture.serve("sc-forge", data, port):
            refuse(root, late, b"rollback or divergent", "forge-trust", "--compare", latest_bundle[1])
            assert trust() == old
            refuse(clone, peer, b"rollback or divergent", "fetch", "origin")
            refuse(clone, peer, b"already enrolled", "forge-trust", "--recover-from", first, "--pin", old)
            assert run("sc", "forge-trust", cwd=clone, env=peer) == current
            run("sc", "forge-trust", "--recover-from", current, "--pin", old, cwd=clone, env=peer)
            run("sc", "fetch", "origin", cwd=clone, env=peer)
        manifest.write_bytes(latest)
        run("sc", "forge-storage", "--data-dir", data, "--repo-id", str(repo["id"]), "--apply")
        with fixture.serve("sc-forge", data, port):
            run("sc", "fetch", "origin", cwd=clone, env=peer)
            assert run("sc", "forge-trust", cwd=clone, env=peer) == current
        print("PASS pre-revocation rollback refusal, explicit recovery and compacted catch-up")

    return restore


def check_private_pulls(root, port, env, alice, bob, signer, reviewer):
    fixture.api(port, "/api/v1/user/repos", "POST", {"name": "reviews", "private": True})
    project = f"http://127.0.0.1:{port}/siteadmin/reviews"
    url = "sc+forge::" + project
    config = root / "review.json"
    config.write_text(json.dumps({"repository": project,
                                  "author": {"encryption": alice, "signing": signer},
                                  "reviewer": {"encryption": bob, "signing": reviewer}}))
    signers = ("--signer", signer, "--signer", reviewer)

    def client(name, identity, pin=None):
        work = root / name
        profile = dict(env, SC_FORGE_REPO=project, SC_FORGE_REVIEW=str(config),
                       XDG_CONFIG_HOME=str(root / (name + "-config")),
                       SC_IDENTITY=identity, SC_FORGE_SIGNING_IDENTITY=identity)
        if pin:
            run("sc", "forge-trust", "--pin", pin, *signers, cwd=root, env=profile)
            run("sc", "clone", url, work, "--allow-private-branches", cwd=root, env=profile)
        else:
            work.mkdir()

        def sc(*args, **kwargs):
            return run("sc", *args, cwd=work, env=profile, **kwargs)

        return sc

    author = client("writer", env["SC_IDENTITY"])
    writer = root / "writer"
    author("init")
    (writer / ".sc/recipients.toml").write_text(f'[recipients]\nbob = "{bob}"\n')
    (writer / "shared").write_text("base\n")
    author("commit", "-m", "base")
    author("remote", "add", "origin", url, "--allow-private-branches")
    author("forge-trust", "--pin", "empty", *signers)
    author("push", "origin")

    def edit(branch, content):
        author("switch", branch)
        path = writer / (branch + ".txt")
        path.write_text(content)
        if branch == "candidate":
            path.chmod(0o755)
        author("commit", "-m", "private edit")
        author("push", "origin")
        author("switch", "main")

    title, comment, incoming, existing = (secrets.token_hex(12) for _ in range(4))
    for branch, content in (("topic", incoming), ("release", existing)):
        author("branch", branch, "--private", "--to", "bob")
        edit(branch, content)

    def clone(name):
        pin = json.loads(author("forge-trust", "--status", "--json"))["remote"]
        return client(name, str(root / "bob"), pin)

    review = clone("critic")

    def call(sc, tool, **args):
        return json.loads(sc("forge", "private_" + tool, json.dumps(args)))

    def denied(sc, tool, **args):
        try:
            call(sc, tool, **args)
        except subprocess.CalledProcessError:
            return
        raise AssertionError("unexpected private " + tool)

    def mcp(tool, *flags, error=False, **args):
        req = dict(jsonrpc="2.0", id=1, method="tools/call",
                   params=dict(name="private_" + tool, arguments=args))
        result = json.loads(review("mcp", *flags, input=json.dumps(req)+"\n"))["result"]
        assert result["isError"] == error, result
        if not error:
            return json.loads(result["content"][0]["text"])

    def at(summary):
        return {"id": summary["id"], "revision": summary["revision"]}

    pair = dict(source="topic", target="release", title=title)
    opened = json.loads(author("forge", "private_open", "-", input=json.dumps(pair)))
    denied(client("outside-review", str(root / "other"), json.loads(author("forge-trust", "--status", "--json"))["remote"]),
           "pull", id=opened["id"])
    pins = config.read_text()
    swapped = json.loads(pins)
    swapped["author"], swapped["reviewer"] = swapped["reviewer"], swapped["author"]
    config.write_text(json.dumps(swapped))
    denied(review, "pull", id=opened["id"])
    config.write_text(pins)
    closed = call(author, "close", **at(opened))
    assert closed["state"] == "closed"
    denied(review, "comment", **at(closed), text=comment)
    pull = call(author, "open", **pair)
    assert pull["state"] == "open" and not pull["stale"] and pull["check"] is None
    mcp("pulls", "--allow-write", error=True)
    assert incoming in mcp("pull", "--private-pulls", id=pull["id"])["diff"]
    mcp("comment", "--private-pulls", error=True, **at(pull), text=comment)
    changed = mcp("comment", "--private-pulls", "--allow-write", **at(pull), text=comment)
    assert changed["revision"] != pull["revision"]
    denied(author, "close", **at(pull))
    denied(author, "verdict", **at(changed), verdict="approve")
    positive = call(review, "verdict", **at(changed), verdict="approve")
    current = call(review, "verdict", **at(positive), verdict="request_changes")
    denied(author, "merge", **at(positive))
    assert current["verdict"] == "request_changes"
    denied(author, "merge", **at(current))
    for branch, content in (("topic", incoming), ("release", existing)):
        approved = call(review, "verdict", **at(current), verdict="approve")
        assert approved["verdict"] == "approve"
        edit(branch, content + " updated")
        assert next(p for p in call(author, "pulls") if p["id"] == pull["id"])["stale"]
        denied(author, "merge", **at(approved))
        current = call(author, "update", **at(approved))
        assert not current["stale"] and current["verdict"] is None
        denied(author, "merge", **at(current))
    approved = call(review, "verdict", **at(current), verdict="approve")
    merged = call(author, "merge", **at(approved))
    assert merged["state"] == "merged"
    # A clone that saw an event the remote no longer holds, or a pull that is gone, stops.
    tips = root / "critic/.sc/private-tips"
    seen = tips.read_text()
    head = next(line for line in seen.splitlines() if "/" + pull["id"] in line)
    gone = head.replace(pull["id"], "sc-pr-" + "0" * 32)
    for line in (head.split()[0] + " " + "0" * 64, gone):
        tips.write_text(seen.replace(head, line))
        denied(review, "pulls")
        denied(review, "pull", id=pull["id"])
    tips.write_text(seen)
    assert call(review, "pulls")
    fresh = clone("after-review")
    assert comment in str(call(fresh, "pull", id=pull["id"])["events"])
    confirm(fresh, "release")
    fresh("switch", "release")
    checkout = root / "after-review"
    assert (checkout / "topic.txt").read_text() == incoming + " updated"
    assert (checkout / "release.txt").read_text() == existing + " updated"
    # Reuse the same source after a squash, then revert its original addition.
    edit("topic", incoming + " follow-up")
    follow = call(author, "open", **pair)
    assert follow["integrated"] == approved["source_tip"]
    assert "+%s follow-up" % incoming in call(review, "pull", id=follow["id"])["diff"]
    accepted = call(review, "verdict", **at(follow), verdict="approve")
    call(author, "merge", **at(accepted))
    author("switch", "topic")
    (writer / "topic.txt").unlink()
    author("commit", "-m", "revert addition")
    author("push", "origin")
    author("switch", "main")
    revert = call(author, "open", **pair)
    assert revert["integrated"] == follow["source_tip"]
    assert "-%s follow-up" % incoming in call(review, "pull", id=revert["id"])["diff"]
    print("PASS private pull lifecycle, MCP gates, exact approvals, stale tips and sealed merge")

    # CI runs the proposed squash, including the target-only file, with no grants.
    marker = secrets.token_hex(12)
    for branch, content in (("candidate", "broken"), ("stable", marker)):
        author("branch", branch, "--private", "--to", "bob")
        edit(branch, content)
    check = dict(image=image, seconds=30, command=["sh", "-ec", """
        test "$(wc -c <&3)" -eq 0
        test -z "${SC_FORGE_TOKEN-}"
        test -x candidate.txt
        test ! -x stable.txt
        cat stable.txt
        cat candidate.txt >&2
        test "$(cat candidate.txt)" = fixed || { head -c 8192 /dev/zero; exit 17; }
    """])
    policy = dict(json.loads(pins), check=check)
    config.write_text(json.dumps(policy))
    assert any(p["id"] == merged["id"] for p in call(review, "pulls"))
    ci = call(author, "open", source="candidate", target="stable", title=title)
    assert ci["check"] == "required"
    approved = call(review, "verdict", **at(ci), verdict="approve")
    denied(author, "merge", **at(approved))
    denied(author, "check", **at(approved))
    for override in (dict(command=["true"]), dict(image=image), dict(grants=["API_TOKEN"])):
        denied(review, "check", **at(approved), **override)
    mcp("check", "--private-pulls", "--allow-write", error=True, **at(approved))
    failed = call(review, "check", **at(approved))
    assert failed["check"] == "failed"
    denied(author, "merge", **at(failed))

    def receipt(sc, summary, code, output):
        view = call(sc, "pull", id=summary["id"])
        event = view["events"][-1]
        assert event["source_tip"] == summary["source_tip"] and event["target_tip"] == summary["target_tip"]
        result = event["action"]["check"]
        assert result["exit"] == code and bytes.fromhex(result["output_hex"]) == output.encode()[:8192]
        assert result["truncated"] == (len(output.encode()) > 8192)
        assert len(result["tree"]) == len(result["archive"]) == 64
        return result

    receipt(author, failed, 17, marker + "broken" + "\0" * 8192)
    edit("candidate", "fixed")
    denied(review, "check", **at(failed))
    updated = call(author, "update", **at(failed))
    assert updated["check"] == "required" and updated["verdict"] is None
    passed = mcp("check", "--private-pulls", "--allow-write", "--allow-checks", **at(updated))
    assert passed["check"] == "passed"
    first = receipt(author, passed, 0, marker + "fixed")
    denied(author, "merge", **at(passed))
    approved = call(review, "verdict", **at(passed), verdict="approve")
    edit("stable", marker + "2")
    stale = call(author, "pull", id=ci["id"])
    assert stale["check"] == "stale" and stale["verdict"] is None
    denied(author, "merge", **at(approved))
    updated = call(author, "update", **at(approved))
    assert updated["check"] == "required" and updated["verdict"] is None
    passed = call(review, "check", **at(updated))
    second = receipt(author, passed, 0, marker + "2fixed")
    assert first["tree"] != second["tree"] and first["archive"] != second["archive"]
    approved = call(review, "verdict", **at(passed), verdict="approve")
    for altered in (pins, json.dumps(dict(policy, check=dict(check, command=["true"])))):
        config.write_text(altered)
        denied(author, "merge", **at(approved))
    config.write_text(json.dumps(policy))
    assert call(author, "merge", **at(approved))["state"] == "merged"
    fresh = clone("after-ci")
    confirm(fresh, "stable")
    fresh("switch", "stable")
    assert (root / "after-ci/candidate.txt").read_text() == "fixed"
    assert (root / "after-ci/stable.txt").read_text() == marker + "2"
    print("PASS encrypted CI, pinned policy, CLI/MCP gates, sealed logs and exact squash")
    return tuple(value.encode() for value in (title, comment, incoming, existing, marker, marker.encode().hex()))


def check_team(root, port, env):
    """Two of three reviewers approve while two workers share one check queue."""
    fixture.api(port, "/api/v1/user/repos", "POST", {"name": "team", "private": True})
    project = f"http://127.0.0.1:{port}/siteadmin/team"
    url = "sc+forge::" + project
    config = root / "team.json"
    names = ["author", "rita", "saul", "tess", "worker1", "worker2", "outsider"]
    keys = {}
    for name in names:
        words = run("sc", "keygen", "--out", root / (name + ".key")).split()
        keys[name] = {kind: next(w for w in words if w.startswith(prefix))
                      for kind, prefix in (("encryption", "scl-pk-"), ("signing", "scl-sig-"))}
    members = names[:-1]
    marker, note = secrets.token_hex(12), secrets.token_hex(12)
    policy = dict(repository=project, author=keys["author"], approvals=2,
                  reviewers=[keys[n] for n in names[1:4]], workers=[keys[n] for n in names[4:6]],
                  check=dict(image=image, seconds=30,
                             command=["sh", "-ec", "cat topic.txt; sleep 4; test ! -e broken.txt"]))
    config.write_text(json.dumps(policy))
    signers = [arg for n in members for arg in ("--signer", keys[n]["signing"])]
    profiles = {}

    def sc(name, *args, **kwargs):
        return run("sc", *args, cwd=root / ("team-" + name), env=profiles[name], **kwargs)

    def call(name, tool, **args):
        return json.loads(sc(name, "forge", "private_" + tool, json.dumps(args)))

    def denied(name, tool, **args):
        done = subprocess.run(["sc", "forge", "private_" + tool, json.dumps(args)], timeout=60,
                              cwd=root / ("team-" + name), env=profiles[name], capture_output=True)
        assert done.returncode, (name, tool)
        return done.stderr

    def at(summary):
        return {"id": summary["id"], "revision": summary["revision"]}

    def work(name, *args):
        return subprocess.Popen(["sc", "forge-worker", *args], cwd=root / ("team-" + name),
                                env=profiles[name], stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True)

    def until(state):
        deadline = time.monotonic() + 40
        while True:
            pull, = call("author", "pulls")
            if pull["check"] == state:
                return pull
            assert time.monotonic() < deadline, pull
            time.sleep(0.2)

    for name in names:
        identity = str(root / (name + ".key"))
        profiles[name] = dict(env, SC_FORGE_REPO=project, SC_FORGE_REVIEW=str(config),
                              XDG_CONFIG_HOME=str(root / ("team-" + name + "-config")),
                              SC_IDENTITY=identity, SC_FORGE_SIGNING_IDENTITY=identity)
    writer = root / "team-author"
    writer.mkdir()
    sc("author", "init")
    (writer / ".sc/recipients.toml").write_text("[recipients]\n" + "".join(
        f'{n} = "{keys[n]["encryption"]}"\n' for n in members))
    (writer / "shared").write_text("base\n")
    sc("author", "commit", "-m", "base")
    sc("author", "remote", "add", "origin", url, "--allow-private-branches")
    sc("author", "forge-trust", "--pin", "empty", *signers)

    def edit(branch, path, text):
        sc("author", "switch", branch)
        (writer / path).write_text(text)
        sc("author", "commit", "-m", "edit")
        sc("author", "push", "origin")
        sc("author", "switch", "main")

    sc("author", "push", "origin")
    for branch in ("topic", "release", "unrelated"):
        sc("author", "branch", branch, "--private", "--to", ",".join(members[1:]))
        edit(branch, branch + ".txt", marker)
    pin = json.loads(sc("author", "forge-trust", "--status", "--json"))["remote"]
    for name in names[1:]:
        run("sc", "forge-trust", "--pin", pin, *signers, cwd=root, env=profiles[name])
        run("sc", "clone", url, root / ("team-" + name), "--allow-private-branches",
            cwd=root, env=profiles[name])

    pull = call("author", "open", source="topic", target="release", title=note)
    assert (pull["check"], pull["approvals_required"], pull["verdicts"]) == ("required", 2, [None] * 3)
    denied("outsider", "pulls")
    denied("rita", "check", **at(pull))
    denied("worker1", "verdict", **at(pull), verdict="approve")
    denied("worker1", "comment", **at(pull), text=note)
    denied("worker1", "close", **at(pull))

    # Both workers see one job. The signed start lets exactly one of them run it.
    racing = [work(name, "--once") for name in ("worker1", "worker2")]
    until("pending")
    # Work elsewhere and an approval during the run must not discard the result.
    edit("unrelated", "other", "x")
    call("rita", "verdict", **at(until("pending")), verdict="approve")
    out = [proc.communicate(timeout=60)[0] for proc in racing]
    assert "".join(out).count('"check":"passed"') == 1, out
    assert [proc.returncode for proc in racing] == [0, 0]
    view = call("tess", "pull", id=pull["id"])
    kinds = [e["action"] if isinstance(e["action"], str) else next(iter(e["action"])) for e in view["events"]]
    assert kinds == ["open", "check_started", "verdict", "check"], kinds
    assert bytes.fromhex(view["events"][-1]["action"]["check"]["output_hex"]) == marker.encode()
    assert view["check"] == "passed" and view["verdicts"] == ["approve", None, None] and view["verdict"] is None

    assert b"enough current approvals" in denied("author", "merge", **at(view))
    again = call("rita", "verdict", **at(view), verdict="approve")
    denied("author", "merge", **at(again))
    objected = call("saul", "verdict", **at(again), verdict="request_changes")
    enough = call("tess", "verdict", **at(objected), verdict="approve")
    assert enough["verdict"] == "request_changes"
    denied("author", "merge", **at(enough))

    # A changed pair starts over. An abandoned claim passes to another worker.
    edit("topic", "topic.txt", marker + "2")
    updated = call("author", "update", **at(enough))
    assert updated["verdicts"] == [None] * 3 and updated["check"] == "required"
    scratch = set(Path("/dev/shm").glob("sc-agent-*"))
    crashed = work("worker1", "--once")
    until("pending")
    crashed.kill()
    crashed.communicate(timeout=15)
    for left in set(Path("/dev/shm").glob("sc-agent-*")) - scratch:
        if (left / "tree/topic.txt").is_file() and (left / "tree/topic.txt").read_text() == marker + "2":
            shutil.rmtree(left)
    assert until("pending")["revision"] != updated["revision"]
    assert work("worker2", "--once").wait(timeout=30) == 0
    claim = until("pending")["revision"]
    # A claim may still be running, so it stays with its worker until the limit.
    patient = work("worker2", "--interval", "1", "--takeover-after", "300")
    time.sleep(6)
    assert patient.poll() is None
    patient.terminate()
    patient.communicate(timeout=15)
    assert until("pending")["revision"] == claim
    # Discussion must not keep renewing the abandoned claim.
    service = work("worker2", "--interval", "1", "--takeover-after", "6")
    for _ in range(4):
        pull, = call("author", "pulls")
        if pull["check"] == "pending":
            subprocess.run(["sc", "forge", "private_comment", json.dumps(dict(at(pull), text=note))],
                           cwd=writer, env=profiles["author"], capture_output=True, timeout=30)
        time.sleep(1)
    try:
        done = until("passed")
    finally:
        service.terminate()
        service.communicate(timeout=15)
    report, = call("saul", "report")
    assert report["id"] == pull["id"] and "+" + marker + "2" in report["diff"] and "diff_error" not in report
    for name in ("saul", "tess"):
        done = call(name, "verdict", **at(done), verdict="approve")
    # Raising or lowering the threshold in one local file changes no signed history.
    config.write_text(json.dumps(dict(policy, approvals=1)))
    assert call("author", "pulls") == []
    denied("author", "merge", **at(done))
    config.write_text(json.dumps(policy))
    assert call("author", "merge", **at(done))["state"] == "merged"
    assert call("saul", "report") == []
    print("PASS review quorum, objections, worker claims, takeover and approval during a run")
    return marker.encode(), note.encode()


def check_native(root, port, env, reader, alice, bob, signer, recipient):
    unsigned_config = root / "unsigned-config"
    env = dict(env, XDG_CONFIG_HOME=str(unsigned_config))
    source, peer, outsider = root / "native", root / "peer", root / "uninvited"
    source.mkdir()
    url = "sc+forge::" + env["SC_FORGE_REPO"]
    read_env = dict(env, SC_FORGE_TOKEN=reader, SC_IDENTITY=str(root / "bob"))
    other_env = dict(read_env, SC_IDENTITY=str(root / "other"))
    other_env.pop("API_TOKEN", None)

    def request(expected, key="manifest", body=None, token=fixture.token, query=""):
        path = "/api/v1/repos/siteadmin/sample/sc/native/" + key.encode().hex() + query
        with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=10)) as conn:
            conn.request("GET" if body is None else "PUT", path, body,
                         {"Authorization": "token " + token} if token else {})
            response = conn.getresponse()
            raw = response.read()
            assert response.status == expected, (key, response.status)
            return raw

    def write(*args):
        return run("sc", *args, cwd=source, env=env)

    def read(*args):
        return run("sc", *args, cwd=peer, env=read_env)

    # Together these incompressible files exceed the default 1 MiB request limit.
    public = secrets.token_bytes(600_000)
    second = secrets.token_bytes(600_000)
    protected, secret, private = (secrets.token_hex(12) for _ in range(3))
    write("init")
    (source / ".sc/recipients.toml").write_text(f'[recipients]\nalice = "{alice}"\nbob = "{bob}"\n')
    write("protect", "config/", "--to", "alice,bob")
    (source / "config").mkdir()
    (source / "config/settings").write_text(protected)
    (source / "public.bin").write_bytes(public)
    (source / "second.bin").write_bytes(second)
    write("secret", "add", "API_TOKEN", "--to", "bob", "--value", secret)
    write("commit", "-m", "protected")
    write("remote", "add", "origin", url)
    mismatch = subprocess.run(["sc", "push", "origin"], cwd=source,
                              env=dict(env, SC_FORGE_REPO=env["SC_FORGE_REPO"] + "-other"),
                              capture_output=True, timeout=15)
    assert mismatch.returncode and b"SC_FORGE_REPO" in mismatch.stderr
    request(204)
    # Hold the enrollment lock between observing an empty remote and saving its policy.
    failed = subprocess.run(["sc", "forge-trust", "--pin", "empty", "--signer", signer],
                            cwd=source, env=dict(env, SC_FORGE_TOKEN=""), capture_output=True, timeout=15)
    assert failed.returncode
    lock, = unsigned_config.glob("sc/forge-trust/*.lock")
    with lock.open("r+") as guard:
        fcntl.flock(guard, fcntl.LOCK_EX)
        racing = subprocess.run(["sc", "push", "origin"], cwd=source, env=env, capture_output=True, timeout=30)
        assert racing.returncode and b"forge trust lock" in racing.stderr, racing.stderr
        request(204)
    write("push", "origin")
    env["XDG_CONFIG_HOME"] = str(root / "legacy")
    signed = subprocess.run(["sc", "push", "origin"], cwd=source, capture_output=True, timeout=15,
                            env=dict(env, SC_FORGE_SIGNING_IDENTITY=env["SC_IDENTITY"]))
    assert not (root / "legacy").exists()
    assert signed.returncode and b"signing requested without enrollment" in signed.stderr, signed.stderr
    original = request(200, token=reader)
    assert original.startswith(b"SCWM")
    compact = subprocess.run(["sc", "remote", "compact", "origin"], cwd=source, env=env,
                             capture_output=True, timeout=15)
    assert compact.returncode and b"do not support compaction" in compact.stderr
    request(403, token=None)
    request(403, body=b"refused", token=reader)
    request(400, key="../config", body=b"refused")
    request(400, key="log/00000000000000000001", body=b"refused", query="?expected=" + "0"*64)
    request(413, body=b"x" * ((1 << 20) + 1))
    request(412, body=b"refused")
    request(412, body=b"refused", query="?expected=" + "0"*64)
    write("branch", "sealed", "--private", "--to", "bob")
    write("switch", "sealed")
    (source / "payload").write_text(private)
    write("commit", "-m", "sealed")
    blocked = subprocess.run(["sc", "push", "origin"], cwd=source, env=env,
                             capture_output=True, timeout=15)
    assert blocked.returncode and b"--allow-private-branches" in blocked.stderr
    assert request(200) == original
    write("remote", "set", "origin", "--allow-private-branches")
    write("push", "origin")
    assert request(200) != original
    run("sc", "clone", url, peer, cwd=root, env=read_env)
    read("switch", "main")
    assert (peer / "config/settings").read_text() == protected
    assert read("run", "--", "sh", "-c", 'printf %s "$API_TOKEN"') == secret
    confirm(read, "sealed", write("branch", "trust", "sealed").split()[1])
    read("switch", "sealed")
    assert (peer / "payload").read_text() == private
    (source / "payload").write_text(private + " updated")
    write("commit", "-m", "update")
    tip = write("push", "origin").split()[-1]
    assert "origin/sealed -> " + tip in read("fetch", "origin")
    assert (peer / "payload").read_text() == private
    read("branch", "update", "sealed")
    assert (peer / "payload").read_text() == private + " updated"
    assert "up to date" in read("branch", "update", "sealed")
    run("sc", "clone", url, outsider, cwd=root, env=other_env)
    assert "sealed (private, no access)" in run("sc", "branch", "list", cwd=outsider, env=other_env)
    assert (outsider / "public.bin").read_bytes() == public
    assert (outsider / "second.bin").read_bytes() == second
    run("sc", "run", "--", "sh", "-c", 'test -z "${API_TOKEN-}"', cwd=outsider, env=other_env)
    assert not (outsider / "config/settings").exists() and not (outsider / "payload").exists()
    assert subprocess.run(["sc", "switch", "sealed"], cwd=outsider, env=other_env,
                          capture_output=True, timeout=15).returncode
    assert not (outsider / "payload").exists()
    restore = check_trust(root, port, env, reader, signer, recipient)
    before = request(200)
    write("switch", "main")
    (source / "oversized").write_bytes(secrets.token_bytes(1_100_000))
    write("commit", "-m", "single oversized object")
    refused = subprocess.run(["sc", "push", "origin"], cwd=source, env=env,
                             capture_output=True, timeout=30)
    assert refused.returncode and b"single object" in refused.stderr, refused.stderr
    assert request(200) == before
    return restore, public, (protected.encode(), secret.encode(), private.encode())


def check_signer(root, port, env, data):
    """sc forge-signer against a branch that needs its result. `data` is None for a container forge."""
    fixture.api(port, "/api/v1/user/repos", "POST", {"name": "gated", "private": True})
    base = "/api/v1/repos/siteadmin/gated/"
    url = f"http://127.0.0.1:{port}/siteadmin/gated"
    private_tmp = root / "signer-tmp"
    private_tmp.mkdir()
    key = root / "signer-key"
    env = dict(env, SC_FORGE_REPO=url, SC_IDENTITY=str(key), TMPDIR=str(private_tmp))
    signer = next(w for w in run("sc", "keygen", "--out", key, env=env).split() if w.startswith("scl-sig-"))
    work = root / "gated"
    git_env = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_COUNT="3",
                   GIT_CONFIG_KEY_0="http.extraHeader",
                   GIT_CONFIG_VALUE_0="Authorization: token " + fixture.token,
                   GIT_CONFIG_KEY_1="user.name", GIT_CONFIG_VALUE_1="Test",
                   GIT_CONFIG_KEY_2="user.email", GIT_CONFIG_VALUE_2="test@example.invalid")

    def git(*args):
        return run("git", "-C", work, *args, env=git_env)

    def propose(name, files, start="origin/main", index=()):
        """Push a branch with `files` and open a pull request for it."""
        git("fetch", "-q", "origin")
        git("checkout", "-q", "-B", name, start)
        for path, text in files.items():
            (work / path).write_text(text)
        git("add", "-A")
        for entry in index:
            git("update-index", "--add", "--cacheinfo", entry)
        git("commit", "-q", "-m", name)
        git("push", "-q", "origin", name)
        body = {"title": name, "head": name, "base": "main"}
        return fixture.api(port, base + "pulls", "POST", body)["number"]

    work.mkdir()
    git("init", "-q", "-b", "main")
    git("remote", "add", "origin", url + ".git")
    # Rules that a checkout or `git archive` would follow must not change what the check sees.
    (work / ".gitattributes").write_text("* text eol=crlf ident\nhidden export-ignore\nstamp export-subst\n")
    for path, text in {"value": "good", "hidden": "kept\n", "stamp": "$Format:%H$ $Id$\n"}.items():
        (work / path).write_text(text)
    (work / "run.sh").write_text("#!/bin/sh\n")
    (work / "run.sh").chmod(0o755)
    for name, target in {"link": "run.sh", "up": "../../outside", "root": "/etc/passwd"}.items():
        (work / name).symlink_to(target)
    git("add", "-A")
    git("commit", "-q", "-m", "base")
    git("push", "-q", "origin", "main")

    def policy(name, script, *args, seconds=30):
        path = root / (name + ".json")
        path.write_text(json.dumps({"context": "ci", "image": image, "seconds": seconds,
                                    "command": ["sh", "-ec", script, "sh", *args]}))
        return path

    listing = """
        test -z "$SC_FORGE_TOKEN$SC_IDENTITY" && test ! -e "$1" && test ! -e .git
        find . ! -type d | sort | while read -r f; do
            if test -L "$f"; then echo "link $f $(readlink "$f" | tr -d '\\n' | sha256sum)"
            else test -x "$f" && m=exec || m=file; echo "$m $f $(sha256sum <"$f")"; fi
        done
        test "$(cat value)" = good
    """
    ci = policy("ci", listing, str(key))

    def sign(number, policy=ci, **extra):
        return subprocess.run(["sc", "forge-signer", "--policy", policy, *([str(number)] if number else [])],
                              env=dict(env, **extra), cwd=root, capture_output=True, text=True, timeout=60)

    def signed(number, state, policy=ci, **extra):
        result = sign(number, policy, **extra)
        assert result.returncode == 0, result.stderr
        report = json.loads(result.stdout)
        assert report["check"]["state"] == state and report["pull"] == number, report
        assert key.read_text().strip() not in result.stdout + result.stderr
        assert fixture.token not in result.stdout + result.stderr
        return report

    def recorded(number):
        pull = fixture.api(port, f"{base}pulls/{number}")
        return fixture.api(port, f"{base}sc/checks?head={pull['head']['sha']}&base={pull['base']['sha']}")

    def nothing(number, why, policy=ci, **extra):
        before = recorded(number)
        result = sign(number, policy, **extra)
        assert result.returncode and not result.stdout and why in result.stderr, result
        assert recorded(number) == before

    def merge(number, why=None):
        with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=10)) as conn:
            conn.request("POST", f"{base}pulls/{number}/merge", json.dumps({"Do": "merge"}),
                         {"Authorization": "token " + fixture.token, "Content-Type": "application/json"})
            response = conn.getresponse()
            text = response.read().decode()
        assert response.status == (405 if why else 200) and (why or "") in text, (response.status, text)

    pin = json.loads(sign(None).stdout)
    assert pin["context"] == "ci" and pin["signer"] == signer, pin
    fixture.api(port, base + "branch_protections", "POST", {"branch_name": "main", "sc_signed_checks": [pin]})

    # A pass lands exactly the tree the check saw.
    first = propose("first", {"first": "1\r\n"})
    second = propose("second", {"second": "2\n"})
    merge(first, "has no result from its signer")
    report = signed(first, "success")
    tree = report["check"]["tree"]
    assert recorded(first) == [report["check"]]
    receipt = root / "signer-receipt"
    receipt.write_text(json.dumps(report["receipt"]))
    run("sc", "verify-execution", receipt, "--signer", signer, env=env)
    signed(second, "success")
    merge(first)
    git("fetch", "-q", "origin")
    assert git("rev-parse", "origin/main^{tree}") == tree
    expected = []
    for entry in git("ls-tree", "-r", tree).splitlines():
        mode, _, oid, path = entry.split(maxsplit=3)
        blob = subprocess.check_output(["git", "-C", work, "cat-file", "blob", oid])
        kind = {"120000": "link", "100755": "exec", "100644": "file"}[mode]
        expected.append(f"{kind} ./{path} {hashlib.sha256(blob).hexdigest()}  -")
    output = bytes.fromhex(report["receipt"]["execution"]["output_hex"]).decode().splitlines()
    assert sorted(output) == sorted(expected), (output, expected)
    # The other pass was for the old base. Checked again as the new merge, it lands.
    merge(second, "has no result from its signer")
    signed(second, "success")
    merge(second)

    # A host whose clock runs ahead passes a check that soon stops passing. This host's own pass would
    # have to be dated ahead too, and could be kept back and replayed over a failure it signs later.
    clock = root / "clock"
    clock.with_suffix(".c").write_text("""
#define _GNU_SOURCE
#include <stdlib.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
int clock_gettime(clockid_t id, struct timespec *t) {
    int r = syscall(SYS_clock_gettime, id, t);
    if (r == 0 && id == CLOCK_REALTIME) t->tv_sec += atoi(getenv("CLOCK_AHEAD"));
    return r;
}
""")
    run("cc", "-shared", "-fPIC", "-o", clock, clock.with_suffix(".c"))
    until = int(time.time()) + 30
    aging = policy("aging", f'test "$(date +%s)" -lt {until}')
    aged = propose("aged", {"aged": "1"})
    ahead = signed(aged, "success", aging, LD_PRELOAD=str(clock), CLOCK_AHEAD="200")["check"]["issued"]
    assert ahead > time.time() + 100
    nothing(aged, "dated ahead of this clock", aging)
    assert time.time() < until, "too slow to tell a refused pass from a failure"

    # A commit pushed after the pass was not checked.
    third = propose("third", {"third": "3\n"})
    signed(third, "success")
    (work / "third").write_text("changed\n")
    git("commit", "-q", "-a", "-m", "later")
    git("push", "-q", "origin", "third")
    merge(third, "has no result from its signer")

    # The candidate decides neither what runs nor what the result is.
    bad = propose("bad", {"value": "bad", "ci.json": '{"command": ["true"]}'})
    signed(bad, "failure")
    merge(bad, "did not succeed")
    # Another check on this host is another policy, and another key is not the pinned one.
    easy = policy("easy", "true")
    signed(bad, "success", easy)
    merge(bad, "did not succeed")
    stranger = root / "signer-stranger"
    run("sc", "keygen", "--out", stranger, env=env)
    nothing(bad, "the forge did not confirm it", SC_IDENTITY=str(stranger))

    # Unclear results, and trees the sandbox could not hold exactly, are not signed.
    nothing(bad, "sandbox", policy("slow", "sleep 30", seconds=2))
    nothing(bad, "sandbox", policy("noisy", "yes"))
    blob = git("rev-parse", "origin/main:value")
    commit = git("rev-parse", "origin/main")
    module = propose("module", {}, index=[f"160000,{commit},module"])
    nothing(module, "submodule")
    control = propose("control", {}, index=[f"100644,{blob},.sc/config"])
    nothing(control, "reserved or unsafe")
    clash = propose("clash", {"first": "other"}, start="origin/main~2")
    nothing(clash, "do not merge cleanly")
    for number in (module, control):
        merge(number, "has no result from its signer")

    # A failure is sent again until the forge has it, and says so if that never works.
    shim = root / "signer-shim"
    shim.mkdir()
    (shim / "curl").write_text("""#!/bin/sh
for arg do
    case "$arg" in
        *'"signature"'*) if mkdir "$LOST/$$" && test "$(ls "$LOST" | wc -l)" -le "$LOSE"; then exit 7; fi ;;
    esac
done
if [ -n "$RENAME" ]; then "$REAL_CURL" "$@" | sed "s#\"siteadmin/gated\"#\"$RENAME\"#g"; exit; fi
exec "$REAL_CURL" "$@"
""")
    (shim / "curl").chmod(0o700)

    def losing(count):
        lost = Path(tempfile.mkdtemp(dir=root))
        return dict(PATH=f"{shim}:{env['PATH']}", REAL_CURL=shutil.which("curl"), LOST=str(lost), LOSE=str(count))

    stuck = propose("stuck", {"value": "bad"})
    nothing(stuck, "the check FAILED but the forge did not confirm it", **losing(9))
    assert recorded(stuck) == []
    signed(stuck, "failure", **losing(2))
    for other in ("siteadmin/other", "gated"):
        nothing(stuck, "answered for another repository", RENAME=other, **losing(0))
    nothing(first, "not open")

    # The failure is dated after the pass from the fast clock, so that pass stops counting.
    patch = {"sc_signed_checks": [json.loads(sign(None, aging).stdout)]}
    fixture.api(port, base + "branch_protections/main", "PATCH", patch)
    time.sleep(max(0, until + 1 - time.time()))
    assert signed(aged, "failure", aging)["check"]["issued"] == ahead + 1
    merge(aged, "did not succeed")

    if data:
        db = data / "forge.db"
        assert db.exists(), list(data.iterdir())

        def rewrite(number, state, issued):
            head = fixture.api(port, f"{base}pulls/{number}")["head"]["sha"]
            with contextlib.closing(sqlite3.connect(db, timeout=10)) as conn, conn:
                changed = conn.execute("UPDATE signed_checks SET state = ?, issued = ? WHERE head = ? AND policy = ?",
                                       (state, issued, head, pin["policy"]))
                assert changed.rowcount == 1

        # A recorded time this key did not sign is never built on.
        rewrite(stuck, "success", int(time.time()) + 200)
        nothing(stuck, "in this signer's name that it did not sign")

        # A pass must not replace a failure that was recorded while its check ran.
        good = propose("good", {"good": "1"})
        wait = policy("wait", "sleep 4")
        patch = {"sc_signed_checks": [json.loads(sign(None, wait).stdout)]}
        fixture.api(port, base + "branch_protections/main", "PATCH", patch)
        pin["policy"] = patch["sc_signed_checks"][0]["policy"]
        signed(good, "success", wait)
        with subprocess.Popen(["sc", "forge-signer", "--policy", wait, str(good)], env=env, cwd=root,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as child:
            deadline = time.monotonic() + 15
            while not run("docker", "ps", "-q", "--filter", f"label=sc.sandbox.pid={child.pid}"):
                assert child.poll() is None and time.monotonic() < deadline
                time.sleep(0.05)
            time.sleep(1.1)
            rewrite(good, "failure", int(time.time()))
            out, err = child.communicate(timeout=30)
        assert child.returncode and not out and "the forge did not confirm the pass" in err, (out, err)
        merge(good, "did not succeed")

    assert not list(private_tmp.iterdir())
    print("PASS signed checks: exact tree, moved base, failure delivery, wrong policy or key, unclear runs unsigned")


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--forge-image")
args = parser.parse_args()
with tempfile.TemporaryDirectory() as tmp:
    data = Path(tmp) / "data"
    with serve(data, args.forge_image) as (port, container, reader_token):
        sample = fixture.api(port, "/api/v1/user/repos", "POST",
                             {"name": "sample", "private": True, "auto_init": True, "default_branch": "main"})
        maintenance = ["sc", "forge-storage", "--data-dir", data, "--repo-id", str(sample["id"])]
        if container:
            check_limits(port)
        url = f"http://127.0.0.1:{port}/siteadmin/sample"
        mirror = Path(tmp) / "mirror"
        run("git", "clone", "-q", "--bare", url + ".git", mirror,
            env=dict(os.environ, GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="http.extraHeader",
                     GIT_CONFIG_VALUE_0="Authorization: token " + fixture.token))
        sha = run("git", "-C", mirror, "rev-parse", "HEAD")
        env = dict(os.environ, SC_FORGE_REPO=url, SC_FORGE_TOKEN=fixture.token,
                   SC_IDENTITY=tmp + "/identity")
        work = Path(tmp) / "work"
        work.mkdir()

        def sc(*args, **kwargs):
            return run("sc", *args, cwd=work, env=env, **kwargs)

        owner = sc("keygen", "--out", env["SC_IDENTITY"])
        signer = next(w for w in owner.split() if w.startswith("scl-sig-"))
        grant = next(line.split()[-1] for line in owner.splitlines() if line.startswith("recipient id:"))
        reviewer = sc("keygen", "--out", tmp + "/bob")
        bob = next(w for w in reviewer.split() if w.startswith("scl-pk-"))
        other = sc("keygen", "--out", tmp + "/other")
        third = next(w for w in other.split() if w.startswith("scl-pk-"))
        alice = next(w for w in owner.split() if w.startswith("scl-pk-"))
        recipient = next(line.split()[-1] for line in reviewer.splitlines() if line.startswith("recipient id:"))
        restore, public, sentinels = check_native(Path(tmp), port, env, reader_token, alice, bob, signer, recipient)
        bob_signer = next(w for w in reviewer.split() if w.startswith("scl-sig-"))
        sentinels += check_private_pulls(Path(tmp), port, env, alice, bob, signer, bob_signer)
        sentinels += check_team(Path(tmp), port, env)
        check_signer(Path(tmp), port, env, None if container else data)
        if not container:
            busy = subprocess.run([*maintenance, "--apply"], capture_output=True, timeout=15)
            assert busy.returncode and b"stop sc-forge" in busy.stderr
        sc("init")
        (work / "payload").write_text("base")
        sc("commit", "-m", "base")
        sc("branch", "embargo", "--private")
        sc("switch", "embargo")
        (work / "payload").write_text("restricted")
        sc("commit", "-m", "restricted")
        config = Path(tmp) / "gitconfig"
        config.write_text(f'[http "http://127.0.0.1:{port}/"]\n extraHeader = Authorization: token {fixture.token}\n')
        env["GIT_CONFIG_GLOBAL"] = str(config)
        assert run("git", "ls-remote", url + ".git", "HEAD", "refs/sc/*", env=env) == sha + "\tHEAD"
        remote = "sc+git::" + url + ".git"
        sc("switch", "main")
        sc("remote", "add", "origin", remote, "--allow-private-branches")
        sc("push", "origin")
        sc("switch", "embargo")
        (work / ".sc/recipients.toml").write_text(f'[recipients]\nbob = "{bob}"\nother = "{third}"\n')
        sc("branch", "grant", "embargo", "--to", "bob,other")
        sc("push", "origin")
        tip = json.loads(sc("forge", "private_tip"))["tip"]
        plan = Path(tmp) / "plan.json"
        agent = ["agent", "--plan", plan]
        proposal = secrets.token_hex(16)

        def job(value):
            script = 'test "$(cat payload)" = restricted && echo ' + repr(json.dumps({"payload": value}))
            return dict(command=["sh", "-ec", script], seconds=20, private_recipient=grant, write=["payload"])

        def denied(*args):
            assert subprocess.run(["sc", *args], env=env, cwd=work, capture_output=True,
                                  timeout=15).returncode != 0, args

        def tool(name, *flags, error=False):
            req = dict(jsonrpc="2.0", id=1, method="tools/call", params=dict(name=name, arguments={}))
            result = json.loads(sc(*agent, "mcp", *flags, input=json.dumps(req)+"\n"))["result"]
            assert result["isError"] == error, result
            if not error:
                return json.loads(result["content"][0]["text"])

        marker = secrets.token_hex(24)
        config = dict(run="private", base=tip, signer=signer, image=image,
                      private=dict(proposal=proposal, reviewer=bob),
                      agents=[job(marker), job("alternative"), job("AKIAIOSFODNN7EXAMPLE")])
        config["agents"][1]["private_recipient"] = "0"*32
        plan.write_text(json.dumps(config))
        denied(*agent, "run")
        config["agents"][1]["private_recipient"] = grant
        outsider = sc("keygen", "--out", tmp + "/outsider")
        config["private"]["reviewer"] = next(w for w in outsider.split() if w.startswith("scl-pk-"))
        plan.write_text(json.dumps(config))
        denied(*agent, "run")
        assert not list((work / ".sc").glob("agent-*"))
        config["private"]["reviewer"] = bob
        with (work / ".sc/recipients.toml").open("a") as recipients:
            recipients.write(f'[escrow]\nkey = "{bob}"\n')
        plan.write_text(json.dumps(config))
        status = tool("agent_run", "--allow-run")
        assert all(row.get("state") == "verified" for row in status["agents"]), status
        assert marker not in str(status)
        claim = work / ".sc" / ("agent-" + status["batch"])
        assert {p.name for p in claim.iterdir()} == {"manifest", "done-1", "done-2", "done-3"}
        assert all(not p.read_bytes() for p in claim.glob("done-*"))
        tool("agent_push", error=True)
        pinned = (claim / "manifest").read_text()
        (claim / "manifest").write_text(tip)
        denied(*agent, "push")
        (claim / "manifest").write_text(pinned)
        sc("clone", remote, str(Path(tmp) / "reviewer"), "--allow-private-branches")
        assert tool("agent_push", "--allow-push")["manifest"] == (claim / "manifest").read_text()
        assert marker not in sc(*agent, "push")
        if container:
            run("docker", "cp", container + ":/data", data)
        found_public = False
        for root in (work / ".sc", data):
            for path in root.rglob("*"):
                if path.is_file():
                    raw = path.read_bytes()
                    assert marker.encode() not in raw and marker.encode().hex().encode() not in raw
                    if root == data:
                        found_public |= public[:24] in raw
                        assert all(value not in raw for value in sentinels)
        assert found_public, "hosted pack scan missed the public control"
        print("PASS native push/clone/fetch, private opt-in, recipient isolation, token scopes, CAS, separate Git refs")

        env["SC_IDENTITY"] = tmp + "/bob"
        work = Path(tmp) / "reviewer"
        sc("fetch", "origin")
        confirm(sc, "embargo", tip)
        sc("switch", "embargo")
        assert (work / "payload").read_text() == "restricted"
        env["SC_IDENTITY"] = tmp + "/other"
        assert json.loads(sc("forge", "private_tip"))["tip"] == tip
        denied(*agent, "review")
        env["SC_IDENTITY"] = tmp + "/bob"
        review = tool("agent_review")
        assert review["conflicts"] == {"payload": [1, 2, 3]}
        first, second, flagged = review["agents"]
        assert first["files"]["payload"] == marker
        config["run"] = "substituted"
        plan.write_text(json.dumps(config))
        assert marker not in sc(*agent, "review")
        denied(*agent, "accept", first["digest"])
        config["run"] = "private"
        plan.write_text(json.dumps(config))
        denied(*agent, "accept", flagged["digest"])
        tool("agent_accept", error=True)
        accepted = tool("agent_accept", "--approve", first["digest"])
        denied(*agent, "accept", first["digest"])
        assert (work / "payload").read_text() == "restricted"
        sc("switch", accepted["branch"])
        assert (work / "payload").read_text() == marker
        assert json.loads(sc("forge", "private_tip"))["tip"] == accepted["snapshot"]
        sc("switch", "embargo")
        env["SC_IDENTITY"] = tmp + "/identity"
        denied("switch", accepted["branch"])
        env["SC_IDENTITY"] = tmp + "/bob"
        # Set up, share and receive a separate operator-approved plan.
        work = Path(tmp) / "work"
        env["SC_IDENTITY"] = tmp + "/identity"
        generated = Path(tmp) / "generated.json"
        creator = ["agent", "--plan", generated]
        setup = ["setup", "--reviewer", bob, "--image", image, "--write", "payload",
                 "--job", job("quick")["command"][-1],
                 "--job", "sleep 3; " + job("delayed")["command"][-1]]
        denied("agent", "--plan", work / "invalid", *setup)
        git_dir = Path(tmp) / "git-tree"
        run("git", "init", "-q", git_dir)
        denied("agent", "--plan", git_dir / "invalid", *setup)
        assert not (git_dir / "invalid").exists()
        created = json.loads(sc(*creator, *setup))
        assert generated.stat().st_mode & 0o077 == 0
        denied(*creator, *setup)
        shared = json.loads(sc(*creator, "share"))
        assert shared["batch"] == created["batch"] and shared == json.loads(sc(*creator, "share"))
        denied(*creator, "run")
        denied(*creator, "run", "--approve-plan", "0"*64)
        watch = ["watch", "--plan", generated]
        assert not json.loads(sc(*watch, "--once"))["started"]
        req = dict(jsonrpc="2.0", id=1, method="tools/call",
                   params=dict(name="agent_run", arguments={}, _meta=dict(progressToken="trial")))
        assert json.loads(sc(*creator, "mcp", "--allow-run", input=json.dumps(req)+"\n"))["result"]["isError"]
        with subprocess.Popen(["sc", *watch], cwd=work, env=env, text=True, stdout=subprocess.PIPE) as stream:
            try:
                lines = sc(*creator, "mcp", "--allow-run", "--approve-plan", created["batch"],
                           input=json.dumps(req)+"\n").splitlines()
                progress, done, response = map(json.loads, lines)
                assert progress["method"] == "notifications/progress"
                assert progress["params"] == dict(progressToken="trial", progress=1, total=2)
                assert done["params"]["progress"] == 2 and not response["result"]["isError"]
                snapshots = list(map(json.loads, stream.communicate(timeout=10)[0].splitlines()))
                assert any(row["finished"] == [1] for row in snapshots)
                assert snapshots[-1]["finished"] == [1, 2]
            finally:
                if stream.poll() is None:
                    stream.kill()
        # No reader remains when the first MCP progress notification is sent.
        offline = ["agent", "--plan", Path(tmp) / "offline.json"]
        approved = json.loads(sc(*offline, *setup[:-2]))
        read_end, write_end = os.pipe()
        os.close(read_end)
        with os.fdopen(write_end, "wb") as disconnected:
            subprocess.run(["sc", *offline, "mcp", "--allow-run", "--approve-plan", approved["batch"]],
                           input=json.dumps(req)+"\n", text=True, env=env, cwd=work,
                           stdout=disconnected, check=True, timeout=30)
        assert json.loads(sc(*offline, "review"))["agents"][0]["files"] == {"payload": "quick"}
        sc(*creator, "push")
        work = Path(tmp) / "reviewer"
        env["SC_IDENTITY"] = tmp + "/other"
        sc("fetch", "origin")
        imported = Path(tmp) / "received.json"
        reader = ["agent", "--plan", imported]
        receive = [*reader, "receive", created["proposal"], "--digest"]
        denied(*receive, created["batch"])
        env["SC_IDENTITY"] = tmp + "/bob"
        denied(*receive, "0"*64)
        assert not imported.exists()
        linked = Path(tmp) / "linked"
        linked.mkdir()
        (linked / ".git").write_text(f"gitdir: {git_dir}/.git/worktrees/linked\n")
        denied("agent", "--plan", linked / "invalid", "receive", created["proposal"], "--digest", created["batch"])
        assert not (linked / "invalid").exists()
        assert json.loads(sc(*receive, created["batch"])) == created
        assert imported.read_bytes() == generated.read_bytes()
        denied(*receive, created["batch"])
        denied(*reader, "run", "--approve-plan", created["batch"])
        report = json.loads(sc(*reader, "review", "--compare"))
        assert report["originals"] == {"payload": "restricted"}
        assert report["conflicts"] == {"payload": [1, 2]}
        display = sc(*reader, "review", "--interactive", input="1\nq\n")
        assert "restricted" in display and "quick" in display and report["agents"][0]["digest"] in display
        assert (work / "payload").read_text() == "restricted"
        verdict = json.dumps({"tip": tip, "state": "approve"})
        sc("forge", "private_review", verdict)
        # Fetch a newer source while keeping the reviewer's checkout pinned.
        work = Path(tmp) / "work"
        env["SC_IDENTITY"] = tmp + "/identity"
        sc("branch", "grant", "embargo", "--to", "bob")
        sc("push", "origin")
        work = Path(tmp) / "reviewer"
        env["SC_IDENTITY"] = tmp + "/bob"
        sc("fetch", "origin")
        assert json.loads(sc("forge", "private_tip"))["tip"] == tip
        denied(*agent, "accept", second["digest"])
        (work / "payload").write_text("amended")
        sc("commit", "-m", "restricted")
        denied(*agent, "accept", second["digest"])
        assert subprocess.run(["sc", "forge", "private_review", verdict], env=env, cwd=work,
                              capture_output=True, timeout=10).returncode != 0
        event = json.loads(sc("watch", "--once"))
        assert event["tip"] == tip and event["kind"] == "private_review"
        assert "embargo" not in str(event) and "restricted" not in str(event)
        messages = [
            ("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}}),
            ("tools/list", {}),
            ("tools/call", {"name": "events"}),
            ("tools/call", {"name": "set_status", "arguments": {
                "sha": sha, "context": "ci", "state": "success"}}),
        ]
        lines = "".join(json.dumps(dict(jsonrpc="2.0", id=i, method=m, params=p)) + "\n"
                        for i, (m, p) in enumerate(messages))
        init, tools, events, denied = [json.loads(line)["result"]
                                      for line in sc("mcp", input=lines).splitlines()]
        assert "tools" in init["capabilities"]
        assert "set_status" not in [t["name"] for t in tools["tools"]]
        assert json.loads(events["content"][0]["text"]) == [event] and denied["isError"]
        for command, expected in [('test -z "$SC_FORGE_TOKEN" && test ! -e .git && test -f README.md',
                                   "success"), ("exit 1", "failure")]:
            result = subprocess.run([check, sha, image, "sh", "-ec", command],
                                    cwd=mirror, env=env, timeout=35)
            assert result.returncode == (0 if expected == "success" else 1)
            assert json.loads(sc("forge", "status", json.dumps({"sha": sha})))["state"] == expected
        noisy = subprocess.run(
            [check, sha, image, "sh", "-ec",
             "head -c 524288 /dev/zero; head -c 524289 /dev/zero >&2"],
            cwd=mirror, env=env, timeout=35, capture_output=True)
        assert noisy.returncode == 1
        assert len(noisy.stdout) == 1 << 20
        assert b"check output exceeded 1048576 bytes" in noisy.stderr
        status = json.loads(sc("forge", "status", json.dumps({"sha": sha})))
        assert status["state"] == "failure"
        assert status["statuses"][0]["status"] == "error"
        with open(os.devnull, "rb") as unreadable:
            unwritable = subprocess.run(
                [check, sha, image, "sh", "-ec", "printf output"],
                cwd=mirror, env=env, timeout=35, stdout=unreadable, stderr=subprocess.PIPE)
        assert unwritable.returncode == 1
        assert b"failed to forward check output" in unwritable.stderr
        status = json.loads(sc("forge", "status", json.dumps({"sha": sha})))
        assert status["state"] == "failure"
        assert status["statuses"][0]["status"] == "error"
        real_docker = shutil.which("docker")
        assert real_docker
        docker_wrapper = Path(tmp) / "docker-wrapper"
        docker_wrapper.mkdir()
        captured_cid = docker_wrapper / "cid"
        wrapper = docker_wrapper / "docker"
        wrapper.write_text(f'''#!/usr/bin/env python3
import os
from pathlib import Path
import subprocess
import sys
import sys
import time

real_docker = {json.dumps(real_docker)}
capture = Path({json.dumps(str(captured_cid))})
args = sys.argv[1:]
if args and args[0] == "run" and "--cidfile" in args:
    cidfile = Path(args[args.index("--cidfile") + 1])
    process = subprocess.Popen([real_docker, *args])
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if cidfile.exists():
            cid = cidfile.read_text().strip()
            if len(cid) == 64:
                capture.write_text(cid)
                break
        if process.poll() is not None:
            break
        time.sleep(0.01)
    status = process.wait()
    if not capture.exists() and cidfile.exists():
        cid = cidfile.read_text().strip()
        if len(cid) == 64:
            capture.write_text(cid)
    sys.exit(status)
os.execv(real_docker, [real_docker, *args])
''')
        wrapper.chmod(0o755)
        capped_env = dict(env, PATH=str(docker_wrapper) + os.pathsep + env["PATH"])
        started = time.monotonic()
        try:
            capped = subprocess.run(
                [check, sha, image, "sh", "-ec",
                 "head -c 1048577 /dev/zero; sleep 300"],
                cwd=mirror, env=capped_env, timeout=35, capture_output=True)
            elapsed = time.monotonic() - started
            assert capped.returncode == 1
            assert elapsed < 15
            assert len(capped.stdout) == 1 << 20
            assert b"check output exceeded 1048576 bytes" in capped.stderr
            status = json.loads(sc("forge", "status", json.dumps({"sha": sha})))
            assert status["state"] == "failure"
            assert status["statuses"][0]["status"] == "error"
            cid = captured_cid.read_text().strip()
            assert len(cid) == 64 and all(c in "0123456789abcdef" for c in cid)
            remaining = subprocess.run(
                [real_docker, "container", "ls", "--all", "--quiet", "--filter", f"id={cid}"],
                timeout=10, capture_output=True)
            assert remaining.returncode == 0, remaining.stderr
            assert not remaining.stdout.strip(), remaining.stdout
        finally:
            if captured_cid.exists():
                subprocess.run(
                    [real_docker, "rm", "-f", captured_cid.read_text().strip()],
                    timeout=10, capture_output=True)
        events = [json.loads(line) for line in sc("watch", "--after", "1", "--once").splitlines()]
        assert all(e["context"] == "sc/isolated" and e["tip"] == sha for e in events)
        assert [e["state"] for e in events] == [
            "pending", "success", "pending", "failure", "pending", "error",
            "pending", "error", "pending", "error"]
        print("PASS sealed agent proposals, sealed verdict, stale tip refusal, MCP, isolated success/failure/output limit, replay")

        if container:
            run("docker", "stop", "-t", "20", container)
            shutil.rmtree(data)
            run("docker", "cp", container + ":/data", data)

    if not container:
        restore(data)

    # Work on a stopped copy and keep the original generation for rollback.
    backup = Path(tmp) / "backup"
    shutil.copytree(data, backup, symlinks=True)
    assert (backup / "hooks/pre-receive").is_symlink()
    native = data / "repos" / f"{sample['id']}.git" / ".sc-native"
    old = native / ("packs/" + "a"*64 + ".pack").encode().hex()
    young = native / ("packs/" + "b"*64 + ".idx").encode().hex()
    old.write_bytes(b"interrupted")
    os.utime(old, (1, 1))
    young.write_bytes(b"recent")

    def snapshot():
        return {p.name: p.read_bytes() for p in native.iterdir()}

    before = snapshot()
    plan = run(*maintenance)
    assert "[dry run]" in plan and "would merge 0" not in plan and snapshot() == before
    manifest = native / b"manifest".hex()
    for path in (manifest, next(p for p in native.iterdir() if public[:24] in p.read_bytes())):
        path.write_bytes(b"corrupt")
        damaged = snapshot()
        failed = subprocess.run([*maintenance, "--apply"], capture_output=True, timeout=15)
        assert failed.returncode and snapshot() == damaged
        path.write_bytes(before[path.name])
    applied = run(*maintenance, "--apply")
    assert "merged 0" not in applied and "after:" in applied
    assert young.exists() and not old.exists() and manifest.read_bytes() != before[manifest.name]
    assert "would merge 0" in run(*maintenance)
    print("PASS offline native accounting, corruption refusal, compaction and aged orphan sweep")

    if not container:
        for generation in (data, backup):
            with fixture.serve("sc-forge", generation) as port:
                url = f"http://127.0.0.1:{port}/siteadmin/sample"
                reader = dict(env, SC_FORGE_REPO=url, SC_FORGE_TOKEN=reader_token, SC_IDENTITY=tmp + "/bob")
                clone = Path(tmp) / ("cold-" + generation.name)
                run("sc", "clone", "sc+forge::" + url, clone, cwd=tmp, env=reader)
                run("sc", "switch", "main", cwd=clone, env=reader)
                assert (clone / "public.bin").read_bytes() == public
                assert (clone / "config/settings").read_bytes() == sentinels[0]
                confirm(lambda *a: run("sc", *a, cwd=clone, env=reader), "sealed")
                run("sc", "switch", "sealed", cwd=clone, env=reader)
                assert (clone / "payload").read_bytes() == sentinels[2] + b" updated"
        print("PASS fresh encrypted clone from compacted and backup generations")

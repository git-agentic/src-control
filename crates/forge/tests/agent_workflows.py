"""Run with the built sc and sc-forge on PATH and the pinned BusyBox image."""
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile

import recovery as fixture
from recovery import run

image = "busybox@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4"
check = Path(__file__).resolve().parents[1] / "ci/check.sh"
with tempfile.TemporaryDirectory() as tmp:
    data = Path(tmp) / "data"
    user = ["--data-dir", data, "--username", "siteadmin"]
    run("sc-forge", "admin", "user", "create", *user, "--password-stdin",
        "--email", "admin@example.invalid", "--admin", "--must-change-password=false",
        input=secrets.token_hex(24) + "\n")
    fixture.token = run("sc-forge", "admin", "user", "generate-access-token", *user, "--raw")
    with fixture.serve("sc-forge", data) as port:
        fixture.api(port, "/api/v1/user/repos", "POST",
                    {"name": "sample", "private": True, "auto_init": True, "default_branch": "main"})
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
        assert list(claim.iterdir()) == [claim / "manifest"]
        tool("agent_push", error=True)
        pinned = (claim / "manifest").read_text()
        (claim / "manifest").write_text(tip)
        denied(*agent, "push")
        (claim / "manifest").write_text(pinned)
        sc("clone", remote, str(Path(tmp) / "reviewer"), "--allow-private-branches")
        assert tool("agent_push", "--allow-push")["manifest"] == (claim / "manifest").read_text()
        assert marker not in sc(*agent, "push")
        for root in (work / ".sc", data):
            for path in root.rglob("*"):
                if path.is_file():
                    raw = path.read_bytes()
                    assert marker.encode() not in raw and marker.encode().hex().encode() not in raw

        env["SC_IDENTITY"] = tmp + "/bob"
        work = Path(tmp) / "reviewer"
        sc("fetch", "origin")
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
        events = [json.loads(line) for line in sc("watch", "--after", "1", "--once").splitlines()]
        assert all(e["context"] == "sc/isolated" and e["tip"] == sha for e in events)
        assert [e["state"] for e in events] == ["pending", "success", "pending", "failure"]
        print("PASS sealed agent proposals, sealed verdict, stale tip refusal, MCP, isolated success/failure, replay")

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

        sc("keygen", "--out", env["SC_IDENTITY"])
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
        sc("push", "origin")
        tip = json.loads(sc("forge", "private_tip"))["tip"]
        sc("clone", remote, str(Path(tmp) / "reviewer"), "--allow-private-branches")
        work = Path(tmp) / "reviewer"
        sc("switch", "embargo")
        assert (work / "payload").read_text() == "restricted"
        verdict = json.dumps({"tip": tip, "state": "approve"})
        sc("forge", "private_review", verdict)
        (work / "payload").write_text("amended")
        sc("commit", "-m", "restricted")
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
        print("PASS sealed verdict, stale tip refusal, MCP, isolated success/failure, replay")

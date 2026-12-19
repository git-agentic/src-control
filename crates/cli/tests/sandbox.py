"""Linux integration proof. Requires sc on PATH and the pinned image already pulled."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

IMAGE = "busybox@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4"

with tempfile.TemporaryDirectory() as tmp:
    repo = Path(tmp) / "repo"
    repo.mkdir()
    identity = Path(tmp) / "key"
    env = dict(os.environ, SC_IDENTITY=str(identity), SC_FORGE_TOKEN="host-only",
               FIRST="inherited", OTHER="second", HTTPS_PROXY="http://host.invalid")

    def sc(*args, expected=0, data=None):
        p = subprocess.run(["sc", *args], env=env, cwd=repo, input=data, capture_output=True,
                           timeout=30, text=True)
        assert p.returncode == expected, (args, p.returncode, p.stderr, p.stdout[:300])
        return p.stdout

    keys = sc("keygen", "--out", identity)
    public = next(w for w in keys.split() if w.startswith("scl-pk-"))
    signer = next(w for w in keys.split() if w.startswith("scl-sig-"))
    grant = next(line.split()[-1] for line in keys.splitlines() if line.startswith("recipient id:"))
    sc("init")
    (repo / ".sc/recipients.toml").write_text(f'[recipients]\nalice = "{public}"\n')
    (repo / "payload").write_text("base")
    sc("commit", "-m", "base")
    sc("secret", "add", "FIRST", "--to", "alice", data="one")
    sc("secret", "add", "OTHER", "--to", "alice", data="two")
    sc("branch", "review", "--private")
    sc("switch", "review")
    sc("ws", "fork", "--agents", "1", "--private-recipient", grant)
    box = ["ws", "sandbox", "1", "--image", IMAGE]
    probe = r'''
        test "$(id -u)" = 65534
        test "$(ls /sys/class/net)" = lo
        test ! -e /var/run/docker.sock
        test ! -e .sc
        test ! -e "$1"
        test -z "$SC_IDENTITY$SC_FORGE_TOKEN$HTTPS_PROXY$FIRST$OTHER"
        test "$(cat payload)" = base
        echo changed > payload
        if touch /tmp/probe 2>/dev/null; then exit 2; fi
        test "$(cat /sys/fs/cgroup/memory.max)" = 536870912
        test "$(cat /sys/fs/cgroup/pids.max)" = 64
        test "$(cat /sys/fs/cgroup/cpu.max)" = "100000 100000"
        test "$(tr '\000' '\n' <&3)" = FIRST=one
        echo result
    '''
    raw = sc(*box, "--secret", "FIRST", "--", "sh", "-ec", probe, "sh", identity)
    record = json.loads(raw)
    assert bytes.fromhex(record["execution"]["output_hex"]) == b"result\n"
    assert (repo / ".sc/ws/1/payload").read_text() == "base"
    receipt = Path(tmp) / "receipt"
    receipt.write_text(raw)
    sc("verify-execution", receipt, "--signer", signer)
    record["execution"]["exit"] = 42
    receipt.write_text(json.dumps(record))
    sc("verify-execution", receipt, "--signer", signer, expected=1)
    sc(*box, "--secret", "UNDEFINED", "--", "true", expected=1)
    sc(*box[:-1], "busybox:latest", "--", "true", expected=1)
    for cmd in (["missing-executable"], ["./payload"], ["sh", "-c", "exit 127"]):
        assert not sc(*box, "--", *cmd, expected=1)
    raw = sc(*box, "--", "sh", "-c", 'test -z "$(cat <&3)" && exit 7', expected=7)
    assert json.loads(raw)["execution"]["exit"] == 7
    sc(*box, "--", "yes", expected=1)
    # The independent timer owns cleanup even if the CLI cannot run Drop.
    def containers(pid):
        return subprocess.check_output(["docker", "ps", "-aq", "--filter",
                                        f"label=sc.sandbox.pid={pid}"], text=True).strip()

    for crash in (False, True):
        with subprocess.Popen(["sc", *box, "--seconds", "4", "--", "sleep", "60"],
                              cwd=repo, env=env, stdout=subprocess.PIPE) as child:
            deadline = time.monotonic() + 12
            while not containers(child.pid) and time.monotonic() < deadline:
                assert child.poll() is None
                time.sleep(0.1)
            assert containers(child.pid)
            if crash:
                child.kill()
            stdout, _ = child.communicate(timeout=10)
            assert not stdout, "interrupted jobs must not produce signed receipts"
            assert child.returncode != 0
            while containers(child.pid) and time.monotonic() < deadline:
                time.sleep(0.1)
            assert not containers(child.pid)
    sc("ws", "abandon")
    sc("switch", "main")
    sc("ws", "fork", "--agents", "1")
    sc(*box, "--", "test", "-f", "payload")
    if os.environ.get("SC_TEST_GNU_IMAGE"):
        sc(*box[:-1], os.environ["SC_TEST_GNU_IMAGE"], "--", "test", "-f", "payload")
    (repo / "payload").write_text("different")
    sc("commit", "-m", "advance")
    sc(*box, "--secret", "FIRST", "--", "true", expected=1)
    sc("ws", "abandon")
    assert not (repo / ".sc/ws").exists()

    # One immutable public input. The batch cannot see uncommitted changes.
    plan = Path(tmp) / "plan.json"
    agent = ["agent", "--plan", plan]
    def job(script, grants=()):
        return dict(command=["sh", "-ec", script], seconds=20, secrets=grants, write=["payload"])

    jobs = [
        job(r"""test "$(cat payload)" = different
            test "$(tr '\000' '\n' <&3)" = FIRST=one
            sleep 2
            echo '{"payload":"first"}'""", ["FIRST"]),
        job("""test -z "$(cat <&3)"
            sleep 2
            echo '{"payload":"second"}'"""),
        job("""echo '{"../escape":"denied"}'"""),
        job("exit 7"),
        job("missing-executable"),
        job("""echo '{"payload":"AKIAIOSFODNN7EXAMPLE"}'"""),
    ]
    base = json.loads(sc("log", "--json"))[0]["id"]
    config = dict(run="trial", base=base, signer=signer, image=IMAGE, agents=jobs)
    plan.write_text(json.dumps(config))
    (repo / "payload").write_text("local")
    with subprocess.Popen(["sc", *agent, "run"], cwd=repo, env=env, stdout=subprocess.PIPE,
                          text=True, umask=0o077) as batch:
        deadline = time.monotonic() + 15
        while len(containers(batch.pid).splitlines()) < 2:
            assert batch.poll() is None and time.monotonic() < deadline
            time.sleep(.1)
        assert "pending" in sc(*agent, "status")
        status = json.loads(batch.communicate(timeout=25)[0])
        assert batch.returncode == 0
    assert "files" not in status["agents"][0]
    assert not list((repo / ".sc").glob("agent-checkout-*"))
    sc(*agent, "run", expected=1)
    review = json.loads(sc(*agent, "review"))
    assert review["conflicts"] == {"payload": [1, 2, 6]}, review
    first, second, forbidden, failed, missing, flagged = review["agents"]
    assert first["files"] == {"payload": "first"} and second["files"] == {"payload": "second"}
    assert forbidden["error"] == "undeclared export" and failed["exit"] == 7
    assert missing["error"] == "execution failed"
    result = repo / ".sc" / ("agent-" + status["batch"]) / "1"
    original = result.read_bytes()
    result.write_bytes(result.with_name("2").read_bytes())
    sc(*agent, "accept", first["digest"], expected=1)
    result.write_bytes(original)
    sc(*agent, "accept", "0" * 64, expected=1)
    sc(*agent, "accept", flagged["digest"], expected=1)
    assert not (repo / ".sc/refs/heads" / ("agent-" + flagged["digest"])).exists()
    stopped = repo / ".sc/MERGE_HEAD"
    stopped.write_text(base)
    sc(*agent, "accept", first["digest"], expected=1)
    stopped.unlink()

    def mcp(tool, *flags, arguments=None, error=False):
        req = dict(jsonrpc="2.0", id=1, method="tools/call",
                   params=dict(name=tool, arguments=arguments or {}))
        response = json.loads(sc(*agent, "mcp", *flags, data=json.dumps(req)+"\n"))["result"]
        assert response["isError"] == error, response
        return response["content"][0]["text"]

    assert json.loads(mcp("agent_review")) == review
    assert json.loads(mcp("agent_status")) == status
    mcp("agent_accept", error=True)
    mcp("agent_run", error=True)
    mcp("agent_run", "--allow-run", arguments={"command": "ignored"}, error=True)
    previous = os.umask(0o022)
    try:
        approved = json.loads(mcp("agent_accept", "--approve", first["digest"]))
    finally:
        os.umask(previous)
    sc(*agent, "accept", first["digest"], expected=1)
    assert (repo / "payload").read_text() == "local" and not (repo / "escape").exists()
    sc("commit", "-m", "advance again")
    sc(*agent, "accept", second["digest"], expected=1)
    sc("switch", approved["branch"])
    assert (repo / "payload").read_text() == "first"
    (repo / "report:final").write_text("draft")
    sc("commit", "-m", "Unix filename")
    report = job("""echo '{"report:final":"done"}'""")
    report["write"] = ["report:final"]
    config.update(run="new", base=json.loads(sc("log", "--json"))[0]["id"], agents=[report])
    plan.write_text(json.dumps(config))
    assert json.loads(mcp("agent_run", "--allow-run"))["agents"][0]["state"] == "verified"
    new = json.loads(sc(*agent, "review"))["agents"][0]
    accepted = json.loads(sc(*agent, "accept", new["digest"]))
    report["write"] = ["../escape"]
    plan.write_text(json.dumps(config))
    sc(*agent, "run", expected=1)
    sc("switch", accepted["branch"])
    assert (repo / "report:final").read_text() == "done"
    assert not list((repo / ".sc").glob("agent-checkout-*"))

assert not Path(tmp).exists()
print("sandbox checks passed")

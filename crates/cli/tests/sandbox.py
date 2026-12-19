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

assert not Path(tmp).exists()
print("sandbox checks passed")

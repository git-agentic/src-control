"""Controller regressions with disposable Git and command shims. No Docker required."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

check = Path(__file__).with_name("check.sh").resolve()
real_head = shutil.which("ghead") or shutil.which("head")
real_timeout = shutil.which("gtimeout") or shutil.which("timeout")
assert real_head and real_timeout
with tempfile.TemporaryDirectory() as temporary:
    root = Path(temporary)
    subprocess.run(["git", "init", "-q", root], check=True)
    (root / "payload").write_text("fixture")
    subprocess.run(["git", "-C", root, "add", "payload"], check=True)
    subprocess.run(["git", "-C", root, "-c", "user.name=CI", "-c",
                    "user.email=ci@example.invalid", "commit", "-qm", "fixture"], check=True)
    sha = subprocess.check_output(["git", "-C", root, "rev-parse", "HEAD"], text=True).strip()
    commands = root / "bin"
    commands.mkdir()
    def script(name, contents):
        path = commands / name
        path.write_text("#!/usr/bin/env python3\n" + contents)
        path.chmod(0o700)
    # The reader is compatible without depending on a vendor/version string.
    script("ghead", "import os,sys\nos.execv(" + repr(real_head) + ", [" + repr(real_head) + ", *sys.argv[1:]])\n")
    script("gtimeout", '''import os,sys
args = [{"600s":"2s", "610s":"3s", "5s":"1s", "2s":"1s", "10s":"1s"}.get(a,a) for a in sys.argv[1:]]
os.execv(''' + repr(real_timeout) + ", [" + repr(real_timeout) + ", *args])\n")
    script("sc", "import os,sys\nwith open(os.environ['STATUS_FILE'], 'a') as f: f.write(sys.argv[-1]+'\\n')\n")
    script("docker", '''import os,sys,time
from pathlib import Path
if sys.argv[1] == "rm":
    if os.environ.get("STALL_REMOVE"): time.sleep(20)
    sys.exit(0)
Path(sys.argv[sys.argv.index("--cidfile")+1]).write_text("fixture")
sys.stdin.buffer.read()
if os.environ["MODE"] == "success": sys.exit(0)
sys.stdout.buffer.write(b"x" * (1048576+1))
sys.stdout.buffer.flush()
time.sleep(20)
''')
    status_file = root / "statuses"
    env = dict(os.environ, PATH=str(commands) + os.pathsep + os.environ["PATH"],
               SC_FORGE_TOKEN="fixture", STATUS_FILE=str(status_file))
    def run(mode, stall_remove=False):
        status_file.write_text("")
        return subprocess.run([check, sha, "fixture", "true"], cwd=root,
                              env=dict(env, MODE=mode, **({"STALL_REMOVE":"1"} if stall_remove else {})),
                              capture_output=True, timeout=10)
    assert run("success").returncode == 0
    for stalled in (False, True):
        result = run("overflow", stalled)
        assert result.returncode == 1, result.stderr
        assert len(result.stdout) == 1048576
        assert b"exceeded" in result.stderr
        if stalled:
            assert b"could not confirm removal of container fixture" in result.stderr
        assert '"state":"error"' in status_file.read_text()
    status_file.write_text("")
    # Deliberately leave stdout unread, so the limiter blocks on its consumer.
    process = subprocess.Popen([check, sha, "fixture", "true"], cwd=root,
                               env=dict(env, MODE="overflow"), stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL)
    try:
        assert process.wait(timeout=10) == 1
        assert '"state":"error"' in status_file.read_text()
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        process.stdout.close()
print("PASS byte-reader selection, overflow, stalled removal and blocked stdout")

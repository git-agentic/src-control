"""Extend the forge's Cargo inventory with the installed runtime and executable."""
import json
from pathlib import Path
import subprocess
import sys
from urllib.parse import quote


def inspect(command, *args):
    return subprocess.check_output([
        "docker", "run", "--rm", "--network", "none", "--pull=never",
        "--entrypoint", command, sys.argv[1], *args,
    ], text=True)


bom = json.loads(Path("crates/forge/sc-forge_bin.cdx.json").read_bytes())
packages = inspect("dpkg-query", "-W", "-f=${db:Status-Status} ${Package} ${Version} ${Architecture}\\n")
for line in packages.splitlines():
    status, name, version, arch = line.split()
    if status == "installed":
        bom["components"].append({
            "type": "library", "name": name, "version": version,
            "purl": f"pkg:deb/debian/{quote(name)}@{quote(version)}?arch={arch}",
        })

binary = "/usr/local/bin/sc-forge"
digest = inspect("sha256sum", binary).split()[0]
bom["components"].append({
    "type": "file", "name": binary,
    "hashes": [{"alg": "SHA-256", "content": digest}],
})
json.dump(bom, sys.stdout, indent=2)

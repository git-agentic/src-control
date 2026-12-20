"""Bind a fixed Linux candidate set to its source and verify it before use."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tomllib

TARGET = "x86_64-unknown-linux-gnu"
BOMS = {"sc.cdx.json": "sc", "desktop.cdx.json": "scl-desktop",
        "frontend.cdx.json": "desktop", "forge.cdx.json": "sc-forge"}


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def manifest(directory, revision, version):
    """Derive expected names and hashes independently of the downloaded list."""
    if not re.fullmatch("[0-9a-f]{40}", revision):
        raise ValueError("expected full commit SHA")
    files = [f"sc-{version}-{TARGET}", f"src-control_{version}_amd64.deb",
             f"sc-forge-{version}-linux-amd64.tar.gz", *BOMS]
    allowed = {*files, "provenance.json", "provenance.json.sig"}
    for path in directory.iterdir():
        if path.name not in allowed or path.is_symlink() or not path.is_file():
            raise ValueError(f"unexpected candidate entry: {path.name}")
    for filename, name in BOMS.items():
        bom = json.loads((directory / filename).read_bytes())
        component = bom["metadata"]["component"]
        if (bom["bomFormat"] != "CycloneDX" or not bom["components"]
                or component["name"] != name or component["version"] != version):
            raise ValueError(f"wrong SBOM: {filename}")
    return {
        "source": "https://github.com/git-agentic/src-control",
        "revision": revision, "version": version, "target": TARGET,
        "workflow": ".github/workflows/candidate.yml",
        "locks": {name: digest(Path(name)) for name in
                  ["Cargo.lock", "apps/desktop/package-lock.json"]},
        "sha256": {name: digest(directory / name) for name in files},
    }


def check(directory, revision, version):
    expected = manifest(directory, revision, version)
    if json.loads((directory / "provenance.json").read_bytes()) != expected:
        raise ValueError("candidate provenance or checksum mismatch")


def signature(directory, allowed):
    subprocess.run(["ssh-keygen", "-Y", "verify", "-f", allowed, "-I", "release",
                    "-n", "src-control-candidate", "-s", directory / "provenance.json.sig"],
                   input=(directory / "provenance.json").read_bytes(), check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["stage", "sign", "verify"])
    parser.add_argument("directory", type=Path)
    parser.add_argument("revision")
    parser.add_argument("--allowed-signers", type=Path)
    parser.add_argument("--key", type=Path)
    args = parser.parse_args()
    if subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip() != args.revision:
        parser.error("check out the expected revision first")
    subprocess.run(["git", "diff", "--exit-code", "HEAD"], check=True)
    version = tomllib.loads(Path("Cargo.toml").read_text())["workspace"]["package"]["version"]
    path = args.directory / "provenance.json"
    if args.mode == "stage":
        inventory = manifest(args.directory, args.revision, version)
        with path.open("x") as stream:
            json.dump(inventory, stream, indent=2)
            stream.write("\n")
        check(args.directory, args.revision, version)
    else:
        if not args.allowed_signers:
            parser.error("provide the trusted --allowed-signers file")
        if args.mode == "sign":
            if not args.key:
                parser.error("provide --key")
            check(args.directory, args.revision, version)
            subprocess.run(["ssh-keygen", "-Y", "sign", "-f", args.key,
                            "-n", "src-control-candidate", path], check=True)
        signature(args.directory, args.allowed_signers)
        check(args.directory, args.revision, version)

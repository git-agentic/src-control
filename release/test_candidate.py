"""Rehearse the operator commands. No test key or signature leaves the fixture."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import unittest

import candidate


class Verification(unittest.TestCase):
    def test_signed_inventory(self):
        revision = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
        version = tomllib.loads(Path("Cargo.toml").read_text())["workspace"]["package"]["version"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "download"
            root.mkdir()
            self.assertEqual(candidate.BOMS["forge.cdx.json"], "sc-forge")
            for filename, name in candidate.BOMS.items():
                (root / filename).write_text(json.dumps({
                    "bomFormat": "CycloneDX", "components": [{"name": "dependency"}],
                    "metadata": {"component": {"name": name, "version": version}},
                }))
            cli = root / f"sc-{version}-{candidate.TARGET}"
            cli.write_bytes(b"cli fixture")
            deb = root / f"src-control_{version}_amd64.deb"
            deb.write_bytes(b"desktop fixture")
            forge = root / f"sc-forge-{version}-linux-amd64.tar.gz"
            forge.write_bytes(b"forge image fixture")
            key = Path(tmp) / "fixture"
            allowed = Path(tmp) / "allowed"
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True)
            allowed.write_text("release " + key.with_suffix(".pub").read_text())

            def run(mode, *args, sha=revision, failure=None):
                result = subprocess.run([sys.executable, "release/candidate.py", mode, root,
                                         sha, "--allowed-signers", allowed, *args],
                                        capture_output=True, text=True)
                if failure:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(failure, result.stderr)
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)

            run("stage")
            run("sign", "--key", key)
            run("verify")
            run("verify", sha="0" * 40, failure="expected revision")
            for artifact in [cli, deb, forge, *(root / name for name in candidate.BOMS)]:
                original = artifact.read_bytes()
                artifact.write_bytes(original + b" ")
                run("verify", failure="checksum mismatch")
                artifact.write_bytes(original)
            signature = root / "provenance.json.sig"
            original = signature.read_bytes()
            self.assertTrue(original.startswith(b"-----BEGIN SSH SIGNATURE-----\nU"))
            signature.write_bytes(original.replace(b"\nU", b"\nV", 1))
            run("verify", failure="ssh-keygen")
            signature.write_bytes(original)
            path = root / "provenance.json"
            path.write_bytes(path.read_bytes() + b" ")
            run("verify", failure="ssh-keygen")
        self.assertFalse(Path(tmp).exists())

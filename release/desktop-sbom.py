"""Include the files Tauri adds or patches after the Cargo build."""
import hashlib
import json
from pathlib import Path
import sys

bom = json.loads(Path("apps/desktop/src-tauri/scl-desktop_bin.cdx.json").read_bytes())
payload = Path("payload")
for path in sorted(payload.rglob("*")):
    if path.is_file():
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        bom["components"].append({
            "type": "file",
            "name": "/" + str(path.relative_to(payload)),
            "hashes": [{"alg": "SHA-256", "content": digest}],
        })
json.dump(bom, sys.stdout, indent=2)

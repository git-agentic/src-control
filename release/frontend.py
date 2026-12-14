"""Exercise the actual Vite output with the production WebView policy in Chrome."""
import json
import os
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import subprocess
import tempfile
from threading import Thread

desktop = Path(__file__).resolve().parents[1] / "apps/desktop"
dist = desktop / "dist"
policy = json.loads((desktop / "src-tauri/tauri.conf.json").read_text())["app"]["security"]["csp"]

# A same-origin probe lets the browser check rendered content and applied CSS.
probe = b"""
addEventListener('securitypolicyviolation', () => document.body.dataset.blocked = 'yes');
addEventListener('load', () => setTimeout(() => {
  const button = document.querySelector('.welcome-shell button');
  if (button?.textContent === 'Open Repository' &&
      getComputedStyle(document.querySelector('.welcome-shell')).display === 'grid')
    document.body.dataset.ready = 'yes';
}, 100));
"""


class Handler(SimpleHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/probe.js":
            data = probe
            mime = "text/javascript"
        elif self.path == "/?demo=main":
            data = (dist / "index.html").read_bytes().replace(
                b"<head>", b'<head><script src="/probe.js"></script>')
            mime = "text/html"
        else:
            return super().do_GET()
        self.send_response(200)
        self.send_header("Content-Security-Policy", policy)
        self.send_header("Content-Type", mime)
        self.end_headers()
        self.wfile.write(data)


os.chdir(dist)
for asset in dist.rglob("*"):
    if asset.is_file() and (asset.suffix == ".map" or b"ada@src-control.dev" in asset.read_bytes()):
        raise SystemExit(f"development asset in production: {asset}")

with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server, tempfile.TemporaryDirectory() as profile:
    Thread(target=server.serve_forever, daemon=True).start()
    dom = subprocess.check_output([
        os.environ.get("CHROME", "google-chrome"), "--headless", "--disable-gpu",
        f"--user-data-dir={profile}", "--virtual-time-budget=3000", "--dump-dom",
        f"http://127.0.0.1:{server.server_port}/?demo=main",
    ], timeout=30)
    server.shutdown()
    if b'data-ready="yes"' not in dom or b'data-blocked=' in dom:
        raise SystemExit("production welcome screen, CSS or CSP check failed")

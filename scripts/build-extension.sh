#!/bin/bash
# Packages the Kirins;Gate browser extension for Chromium (.zip) and Firefox (.xpi + unpacked dir).
set -euo pipefail
cd "$(dirname "$0")/.."

mkdir -p dist

# 1. Chromium (Chrome, Edge, Brave, Yandex, Comet)
rm -f dist/kirinsgate-extension-chrome.zip dist/kirinsgate-extension.zip
python3 - <<'EOF'
import os, zipfile
from pathlib import Path

ext = Path("extension")
def pack(out_path, manifest_name):
    with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as z:
        for root, _, files in os.walk(ext):
            for fn in sorted(files):
                p = Path(root) / fn
                rel = p.relative_to(ext).as_posix()
                if rel in ("manifest.json", "manifest.firefox.json"):
                    continue
                z.write(p, rel)
        z.write(ext / manifest_name, "manifest.json")

pack("dist/kirinsgate-extension-chrome.zip", "manifest.json")
pack("dist/kirinsgate-extension-firefox.xpi", "manifest.firefox.json")
EOF

# Also provide unpacked Firefox directory for quick about:debugging loading
rm -rf dist/kirinsgate-extension-firefox
cp -r extension dist/kirinsgate-extension-firefox
mv dist/kirinsgate-extension-firefox/manifest.firefox.json dist/kirinsgate-extension-firefox/manifest.json

echo "Built:"
ls -lh dist/kirinsgate-extension-chrome.zip dist/kirinsgate-extension-firefox.xpi

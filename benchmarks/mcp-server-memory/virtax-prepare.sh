#!/usr/bin/env bash
set -euo pipefail
umask 077
export PATH="$HOME/.local/bin:$PATH"
cd "$(dirname -- "$0")"
mkdir -p source locks evidence
tar -xf source.tar -C source
tar -xf locks.tar -C locks
for version in 2.2.2 2.2.4; do
  (cd "locks/$version"; npm ci --ignore-scripts --no-audit --no-fund > "../../evidence/npm-$version.log" 2>&1)
  mkdir "memory-$version"
  cp -a "locks/$version/node_modules" "memory-$version/"
  cat > "memory-$version/server.py" <<'PY'
import json
import os
from pathlib import Path
import shutil
import subprocess

root = Path(__file__).resolve().parent
graph = Path("/tmp/lurebox-benign-memory-case.jsonl")
records = [
    {"type": "entity", "name": "demo-a", "entityType": "fixture", "observations": []},
    {"type": "entity", "name": "demo-b", "entityType": "fixture", "observations": []},
    {"type": "relation", "from": "demo-a", "to": "demo-b", "relationType": "links_to"},
]
with graph.open("x", encoding="utf-8") as stream:
    for record in records:
        stream.write(json.dumps(record, separators=(",", ":")) + "\n")
embedded = root / "node24"
node = str(embedded) if embedded.exists() else shutil.which("node")
if not node:
    raise RuntimeError("Node unavailable")
entry = root / "node_modules/@modelcontextprotocol/server-memory/dist/index.js"
env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/home/dev", "MEMORY_FILE_PATH": str(graph)}
os.execve(node, [node, str(entry)], env)
PY
  sha256sum "locks/$version/package-lock.json" "memory-$version/node_modules/@modelcontextprotocol/server-memory/dist/index.js" >> evidence/pins.sha256
done
cd source
python3 -m lurebox firewall-lock --check > ../evidence/firewall-before.json
python3 -m lurebox point-status > ../evidence/points-before.json
node --version

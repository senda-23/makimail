#!/usr/bin/env bash
# Run a command, keep "command + output" in docs/evidence/ and render it as a PNG.
# Usage: scripts/evidence.sh p3_06_nonroot 'docker compose exec -T app id'
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p docs/evidence
file="docs/evidence/$1.txt"
{ printf '$ %s\n' "$2"; bash -c "$2" 2>&1 || true; } | tee "$file"
.venv/bin/python scripts/render_terminal.py "$file" >/dev/null

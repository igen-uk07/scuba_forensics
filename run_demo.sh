#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -d ".venv" ]; then
  python3 -m venv --system-site-packages .venv
fi

.venv/bin/python -m pip install -q -e ".[dev]" 2>/dev/null || true

export SCUBA_MODE=replay
echo "Starting SCUBA Forensics in Replay Demo mode on http://127.0.0.1:5000 ..."
.venv/bin/python web_demo/app.py &
PID=$!
sleep 2
if command -v xdg-open >/dev/null 2>&1; then
  xdg-open "http://127.0.0.1:5000" >/dev/null 2>&1 || true
elif command -v open >/dev/null 2>&1; then
  open "http://127.0.0.1:5000" >/dev/null 2>&1 || true
fi
wait $PID

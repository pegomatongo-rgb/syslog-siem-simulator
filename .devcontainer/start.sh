#!/usr/bin/env bash
# Runs automatically when someone opens this repository in GitHub Codespaces:
# fills the SIEM with an hour of simulated history, keeps live demo traffic flowing,
# and serves the dashboard on port 8000 (Codespaces opens it in a browser tab).
cd "$(dirname "$0")/../Backend" || exit 1
PY=python
[ -x .venv/bin/python ] && PY=.venv/bin/python

if curl -sf http://127.0.0.1:8000/api/health > /dev/null 2>&1; then
  echo "The SIEM is already running. Open the Ports tab and click the globe icon next to port 8000."
  exit 0
fi

export SYSLOG_HOST=127.0.0.1  # accept syslog only from inside this codespace
if [ ! -f siem.db ]; then
  echo "First start: adding an hour of simulated history..."
  "$PY" log_generator.py --backfill 60
fi

# Live demo traffic, started as soon as the dashboard answers; stopped with the server.
(
  until curl -sf http://127.0.0.1:8000/api/health > /dev/null 2>&1; do sleep 1; done
  exec "$PY" log_generator.py --quiet
) > /tmp/siem-log-generator.log 2>&1 &
GENERATOR_PID=$!
trap 'kill "$GENERATOR_PID" 2>/dev/null' EXIT

echo "Starting the SIEM dashboard on port 8000..."
"$PY" -m uvicorn app.main:app --host 127.0.0.1 --port 8000

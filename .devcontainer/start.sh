#!/usr/bin/env bash
# Runs automatically when someone opens this repository in GitHub Codespaces
# (postStartCommand runs it with --daemon, so it keeps going without a browser attached):
# fills the SIEM with an hour of simulated history, keeps live demo traffic flowing,
# and serves the dashboard on port 8000 (Codespaces opens it in a browser tab).
SELF="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
cd "$(dirname "$0")/../Backend" || exit 1
PY=python
[ -x .venv/bin/python ] && PY=.venv/bin/python

up() { curl -sf http://127.0.0.1:8000/api/health > /dev/null 2>&1; }

# --daemon: used by postStartCommand. Starts everything in its own session and waits
# until the dashboard answers, so it keeps running whether or not a browser is
# attached (Codespaces kills anything a lifecycle hook leaves in its session).
if [ "$1" = "--daemon" ]; then
  up && exit 0
  setsid -f bash "$SELF" > /tmp/siem.log 2>&1 < /dev/null
  for _ in $(seq 1 180); do up && { echo "SIEM is up on port 8000."; exit 0; }; sleep 1; done
  echo "SIEM did not start; see /tmp/siem.log"; cat /tmp/siem.log; exit 0
fi

# --attach: used when the editor attaches. The server is normally already being
# started by postStartCommand, so wait for it (the first start backfills history).
if [ "$1" = "--attach" ]; then
  for _ in $(seq 1 90); do up && break; sleep 1; done
fi

if up; then
  echo "The SIEM is running. If no browser tab opened, open the Ports tab and click the globe icon next to port 8000."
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

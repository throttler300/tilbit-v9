#!/bin/bash
# Start the Tilbit revocation witness supervisor if it is not running. Local only; publishes nothing.
# Called from ~/.bashrc (every new shell) and ~/.config/autostart (desktop login), because this
# computer has no systemd/cron boot hook (PID 1 is tini). Safe to call repeatedly: does nothing when
# the supervisor is already running. Runs as the owner user and uses sudo -n for the root supervisor.
RUN=/run/tilbit-witness-supervisor
TREE=/workspace/tilbit-plan/work/security-fix-6abbbdf
PY=/workspace/tilbit-v9/.venv/bin/python
if [ -r "$RUN/pid" ] && sudo -n kill -0 "$(cat "$RUN/pid" 2>/dev/null)" 2>/dev/null; then
  exit 0
fi
if pgrep -f '^/workspace/tilbit-v9/\.venv/bin/python .*tilbit_witness_supervisor\.py' >/dev/null 2>&1; then
  exit 0
fi
(
  flock -n 9 || exit 0
  if pgrep -f '^/workspace/tilbit-v9/\.venv/bin/python .*tilbit_witness_supervisor\.py' >/dev/null 2>&1; then exit 0; fi
  cd "$TREE" || exit 0
  sudo -n env PYTHONPATH="$TREE/src" setsid nohup "$PY" "$TREE/scripts/tilbit_witness_supervisor.py" \
    >>/workspace/tilbit-plan/scratch/tilbit-witness-autostart.log 2>&1 < /dev/null &
  echo "$(date '+%F %T %Z') autostart: supervisor was not running; started it" >> /workspace/tilbit-plan/scratch/tilbit-witness-autostart.log
) 9>/tmp/tilbit-witness-autostart.lock
exit 0

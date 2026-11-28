#!/usr/bin/env bash
# Run the whole T1021 pipeline against the LANL log on a laptop, for days, without
# the laptop being the reason it fails.
#
#   ./run_lanl.sh                 start the run in the background
#   ./run_lanl.sh status          scripts/status.py (changes nothing)
#   ./run_lanl.sh watch           tail -f the log
#   ./run_lanl.sh stop            stop it cleanly, so the checkpoint is written
#
# What it does about the three ways a laptop loses a multi-day run:
#
#   closing the terminal / dropping an ssh session  -> setsid + nohup, so the run has
#       no controlling terminal and never sees SIGHUP.
#   closing the lid, or the machine going idle      -> systemd-inhibit with
#       --what=handle-lid-switch:sleep:idle, which tells logind to leave the machine
#       alone for as long as the run holds the inhibitor. If that is unavailable or
#       refused, the run still starts and the manual logind.conf alternative is
#       printed instead of being silently skipped.
#   a second copy started by accident               -> a pid file, checked for a live
#       process, and a refusal. Two copies would write the same auth.jsonl and the
#       same checkpoint, and the result would be neither run.
#
# Standard library Python, bash, coreutils and systemd. Nothing to install.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOGDIR="$ROOT/logs"
LOG="$LOGDIR/lanl_run.log"
PIDFILE="$LOGDIR/lanl_run.pid"

LANL="${LANL:-$ROOT/../_shared_data/lanl/auth.txt.gz}"
REDTEAM="${REDTEAM:-$ROOT/../_shared_data/lanl/redteam.txt.gz}"
TAG="${TAG:-lanl}"
MAX_EVENTS="${MAX_EVENTS:-20000000}"
CHECKPOINT_EVERY="${CHECKPOINT_EVERY:-5000000}"
PROGRESS_SECONDS="${PROGRESS_SECONDS:-180}"
HEARTBEAT="${HEARTBEAT:-30}"
BUDGET="${BUDGET:-9}"
SEEDS="${SEEDS:-5}"
N_ANCHORS="${N_ANCHORS:-1}"
BUNDLE="${BUNDLE:-1}"
PY="${PY:-python3}"

CMD="start"
while [ $# -gt 0 ]; do
  case "$1" in
    start|stop|status|watch) CMD="$1"; shift ;;
    --tag)              TAG="$2"; shift 2 ;;
    --lanl)             LANL="$2"; shift 2 ;;
    --redteam)          REDTEAM="$2"; shift 2 ;;
    --max-events)       MAX_EVENTS="$2"; shift 2 ;;
    --checkpoint-every) CHECKPOINT_EVERY="$2"; shift 2 ;;
    --progress-seconds) PROGRESS_SECONDS="$2"; shift 2 ;;
    --heartbeat)        HEARTBEAT="$2"; shift 2 ;;
    --budget)           BUDGET="$2"; shift 2 ;;
    --seeds)            SEEDS="$2"; shift 2 ;;
    --n-anchors)        N_ANCHORS="$2"; shift 2 ;;
    --no-bundle)        BUNDLE=0; shift ;;
    --restart)          RESTART=1; shift ;;
    -h|--help)
      sed -n '2,30p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
      exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
RESTART="${RESTART:-0}"

mkdir -p "$LOGDIR"

# ---------------------------------------------------------------- is one running?
read_pidfile() {
  RUN_PID=""; RUN_PGID=""
  [ -f "$PIDFILE" ] || return 1
  RUN_PID="$(sed -n 's/^pid=//p'  "$PIDFILE" | head -1)"
  RUN_PGID="$(sed -n 's/^pgid=//p' "$PIDFILE" | head -1)"
  [ -n "$RUN_PID" ] || return 1
  return 0
}

is_alive() {
  [ -n "${1:-}" ] || return 1
  kill -0 "$1" 2>/dev/null
}

case "$CMD" in
  status)
    exec "$PY" "$ROOT/scripts/status.py"
    ;;
  watch)
    [ -f "$LOG" ] || { echo "no log yet at $LOG"; exit 1; }
    exec tail -n 40 -f "$LOG"
    ;;
  stop)
    if ! read_pidfile || ! is_alive "$RUN_PID"; then
      echo "nothing to stop: no live process in $PIDFILE"
      exit 1
    fi
    echo "sending SIGTERM to process group $RUN_PGID (pid $RUN_PID)."
    echo "the python stage catches it, writes its checkpoint, says what it saved,"
    echo "and exits - give it a few seconds."
    kill -TERM "-$RUN_PGID" 2>/dev/null || kill -TERM "$RUN_PID"
    for _ in $(seq 1 60); do
      is_alive "$RUN_PID" || break
      sleep 1
    done
    if is_alive "$RUN_PID"; then
      echo "still alive after 60s. It is probably inside a long uninterruptible read."
      echo "wait, or force it with:  kill -KILL -$RUN_PGID"
      echo "a -KILL loses whatever has happened since the last checkpoint, no more."
      exit 1
    fi
    echo
    tail -n 12 "$LOG"
    echo
    echo "stopped. check it with: $PY $ROOT/scripts/status.py"
    exit 0
    ;;
esac

# ---------------------------------------------------------------- start
if read_pidfile && is_alive "$RUN_PID"; then
  echo "REFUSING to start: a run is already going (pid $RUN_PID, pgid $RUN_PGID)." >&2
  echo "  Two copies would write the same data/auth.jsonl and the same checkpoint," >&2
  echo "  and the result would be neither run." >&2
  echo >&2
  echo "  watch it:   $0 watch" >&2
  echo "  status:     $0 status" >&2
  echo "  stop it:    $0 stop" >&2
  exit 1
fi
if [ -f "$PIDFILE" ]; then
  echo "note: $PIDFILE is stale (pid ${RUN_PID:-?} is gone); replacing it."
fi

for f in "$LANL" "$ROOT/scripts/01_make_auth_data.py" "$ROOT/scripts/02_run_experiment.py"; do
  [ -e "$f" ] || { echo "missing: $f" >&2; exit 2; }
done
[ -e "$REDTEAM" ] || echo "note: no red-team label file at $REDTEAM - every row will be benign."

# ---------------------------------------------------------------- lid and sleep
# A block inhibitor is probed rather than assumed: if logind refuses it,
# systemd-inhibit exits without running the command, which would mean the run never
# started at all. Probing with `true` costs nothing and keeps the failure visible.
INHIBIT=()
INHIBIT_NOTE="none"
if command -v systemd-inhibit >/dev/null 2>&1; then
  if systemd-inhibit --what=handle-lid-switch:sleep:idle --mode=block \
        --who="T1021 LANL run" --why="multi-day experiment" true >/dev/null 2>&1; then
    INHIBIT=(systemd-inhibit --what=handle-lid-switch:sleep:idle --mode=block
             --who="T1021 LANL run" --why="multi-day LANL pass must not be suspended")
    INHIBIT_NOTE="systemd-inhibit handle-lid-switch:sleep:idle (block)"
  else
    INHIBIT_NOTE="systemd-inhibit present but refused a block inhibitor"
  fi
else
  INHIBIT_NOTE="systemd-inhibit not found"
fi

# ---------------------------------------------------------------- the pipeline
RESTART_FLAG=""
[ "$RESTART" = "1" ] && RESTART_FLAG=" --restart"
# The pid file is written by the run ITSELF, from inside the new session, so the pid
# and pgid in it are the ones a signal has to go to. Deriving them from $! here would
# be a guess: setsid may or may not fork, and nohup and systemd-inhibit each exec over
# the top of it.
INNER="set -o pipefail
cd '$ROOT'
printf 'pid=%s\npgid=%s\nstarted=%s\ntag=%s\nmax_events=%s\nlog=%s\ninhibit=%s\ncommand=%s\n' \\
  \"\$\$\" \"\$(ps -o pgid= -p \$\$ | tr -d ' ')\" \"\$(date -Is)\" \\
  '$TAG' '$MAX_EVENTS' '$LOG' '$INHIBIT_NOTE' '01 -> 02 -> 03, tag $TAG' > '$PIDFILE'
echo \"=== $(date -Is) starting: tag $TAG, max-events $MAX_EVENTS ===\"
$PY scripts/01_make_auth_data.py --lanl '$LANL' --lanl-redteam '$REDTEAM' \\
    --max-events $MAX_EVENTS --checkpoint-every $CHECKPOINT_EVERY \\
    --heartbeat $HEARTBEAT$RESTART_FLAG || exit \$?
$PY scripts/02_run_experiment.py --tag '$TAG' --budget $BUDGET --seeds $SEEDS \\
    --n-anchors $N_ANCHORS --progress-seconds $PROGRESS_SECONDS \\
    --heartbeat $HEARTBEAT || exit \$?"
if [ "$BUNDLE" = "1" ]; then
  INNER="$INNER
$PY scripts/03_bundle_results.py --tag '$TAG' || exit \$?"
fi
INNER="$INNER
printf 'finished=%s\n' \"\$(date -Is)\" >> '$PIDFILE'
echo \"=== \$(date -Is) finished ===\""

{
  echo "=============================================================="
  echo "run_lanl.sh starting at $(date -Is)"
  echo "  tag              $TAG"
  echo "  lanl             $LANL"
  echo "  redteam          $REDTEAM"
  echo "  max-events       $MAX_EVENTS"
  echo "  checkpoint-every $CHECKPOINT_EVERY"
  echo "  lid/sleep        $INHIBIT_NOTE"
  echo "=============================================================="
} >> "$LOG"

# setsid: a new session, so there is no controlling terminal to send SIGHUP when the
# terminal or the ssh connection goes away. nohup on top of it costs nothing and
# covers a setsid that cannot detach. </dev/null so a read on stdin cannot stop it.
setsid nohup ${INHIBIT[@]+"${INHIBIT[@]}"} bash -c "$INNER" >> "$LOG" 2>&1 < /dev/null &
LAUNCH_PID=$!
# Wait for the run to write its own pid file, then trust that. If it never appears the
# run failed before it started, and saying so beats printing a pid that means nothing.
RUN_PID=""; RUN_PGID=""
for _ in $(seq 1 50); do
  if read_pidfile && is_alive "$RUN_PID"; then break; fi
  sleep 0.2
done
if ! read_pidfile || [ -z "$RUN_PID" ]; then
  echo "the run did not write $PIDFILE within 10s - it failed before it started." >&2
  echo "last of $LOG:" >&2
  tail -n 15 "$LOG" >&2
  exit 1
fi

cat <<EOT

started.

  pid              $RUN_PID   (process group $RUN_PGID; launcher $LAUNCH_PID)
  log              $LOG
  pid file         $PIDFILE
  lid and sleep    $INHIBIT_NOTE

  watch it         tail -f $LOG
                   $0 watch
  check status     $PY $ROOT/scripts/status.py
                   $0 status
  partial result   $ROOT/results/PROGRESS_$TAG.md      (rewritten every ${PROGRESS_SECONDS}s;
                   this is the file to send someone for a mid-run sanity check)
  stop cleanly     $0 stop
                   kill -TERM -$RUN_PGID
                   either one lets the python stage write its checkpoint first, so
                   the next start resumes instead of beginning again.

  closing this terminal is now safe: the run has its own session.
EOT

if [ "$INHIBIT_NOTE" != "systemd-inhibit handle-lid-switch:sleep:idle (block)" ]; then
cat <<'EOT'

  WARNING: no lid/sleep inhibitor is held (see the line printed above), so closing
  may still suspend the machine. The run survives a suspend - it just stops making
  progress until the machine wakes, and the checkpoint is intact either way - but if
  you want it to keep going with the lid shut, set it manually:

      sudo mkdir -p /etc/systemd/logind.conf.d
      sudo tee /etc/systemd/logind.conf.d/99-t1021-nosleep.conf >/dev/null <<'CONF'
      [Login]
      HandleLidSwitch=ignore
      HandleLidSwitchExternalPower=ignore
      HandleLidSwitchDocked=ignore
      IdleAction=ignore
      CONF
      sudo systemctl restart systemd-logind

  Undo it by deleting that file and restarting systemd-logind again. The blunter
  alternative, if something else is suspending the machine:

      sudo systemctl mask sleep.target suspend.target hibernate.target hybrid-sleep.target
      # and to undo:
      sudo systemctl unmask sleep.target suspend.target hibernate.target hybrid-sleep.target
EOT
fi
exit 0

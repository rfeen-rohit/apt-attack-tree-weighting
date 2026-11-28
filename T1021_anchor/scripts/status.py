#!/usr/bin/env python3
"""Where is the run, right now? Read-only.

Prints what can be read from whatever checkpoint and progress files exist:

  data/.lanl_progress.json      the streaming pass in 01_make_auth_data.py
  results/PROGRESS_<tag>.json   each experiment in 02_run_experiment.py
  logs/lanl_run.pid             the run_lanl.sh wrapper, and whether it is alive

It opens every file read-only and writes nothing, creates nothing and deletes
nothing, so it is safe to run as often as you like against a live multi-day run -
including from a second terminal while the run holds the first.
"""
import json, os, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
RESULTS = ROOT / "results"
LOGS = ROOT / "logs"


def fmt_dur(seconds):
    if seconds is None:
        return "unknown"
    seconds = int(max(0, seconds))
    d, rem = divmod(seconds, 86400)
    h, rem = divmod(rem, 3600)
    m, s = divmod(rem, 60)
    if d:
        return f"{d}d{h:02d}h"
    if h:
        return f"{h}h{m:02d}m"
    if m:
        return f"{m}m{s:02d}s"
    return f"{s}s"


def load(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def alive(pid):
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return None
    if pid <= 0:
        return None
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return None


def age(path):
    try:
        return time.time() - os.path.getmtime(path)
    except OSError:
        return None


def bar(pct, width=34):
    if pct is None:
        return "[" + "?" * width + "]"
    pct = max(0.0, min(100.0, float(pct)))
    k = int(round(width * pct / 100.0))
    return "[" + "#" * k + "." * (width - k) + f"] {pct:6.2f}%"


def head(t):
    print()
    print(t)
    print("-" * len(t))


def show_wrapper():
    pidfile = LOGS / "lanl_run.pid"
    if not pidfile.exists():
        return
    head("run_lanl.sh wrapper")
    try:
        txt = pidfile.read_text()
    except OSError as e:
        print(f"  cannot read {pidfile}: {e}")
        return
    info = {}
    for line in txt.splitlines():
        if "=" in line:
            k, _, v = line.partition("=")
            info[k.strip()] = v.strip()
    pid, pgid = info.get("pid"), info.get("pgid")
    a = alive(pid)
    if info.get("finished"):
        state = f"FINISHED at {info['finished']}"
    else:
        state = {True: "RUNNING", False: "not running, and it never recorded a finish "
                 "- it was killed or the machine went down (the checkpoint survives)",
                 None: "unknown"}[a]
    print(f"  pid {pid}  pgid {pgid}  {state}")
    for k in ("started", "tag", "max_events", "log", "inhibit", "command"):
        if info.get(k):
            print(f"  {k:11s} {info[k]}")
    if a:
        print(f"  stop it cleanly with:  kill -TERM -{pgid}")
        print(f"     (negative pgid = the whole process group, so the python process")
        print(f"      gets the signal and writes its checkpoint before exiting)")
    logf = LOGS / "lanl_run.log"
    if logf.exists():
        print(f"  log {logf}  ({logf.stat().st_size:,} bytes, last written "
              f"{fmt_dur(age(logf))} ago)")
        try:
            tail = logf.read_text(errors="replace").splitlines()[-3:]
            for t in tail:
                print(f"    | {t[:150]}")
        except OSError:
            pass


def show_lanl():
    p = load(DATA / ".lanl_progress.json")
    head("stage 1 - 01_make_auth_data.py, the LANL streaming pass")
    if p is None:
        print("  no checkpoint at data/.lanl_progress.json")
        auth = DATA / "auth.jsonl"
        meta = load(DATA / "auth_meta.json")
        if auth.exists():
            print(f"  data/auth.jsonl exists ({auth.stat().st_size:,} bytes"
                  + (f", source {meta.get('source')}, {meta.get('n_rows'):,} rows"
                     if meta else "") + ")")
        return
    st = p.get("status")
    pct_rows = p.get("pct_of_max_events")
    print(f"  status      {st}" + (f"   ({p.get('note')})" if p.get("note") else ""))
    live = alive(p.get("pid"))
    if st == "running":
        print(f"  pid {p.get('pid')} " + ("is alive" if live else
              "is NOT alive - the pass died without catching a signal (OOM, a hard "
              "kill -9, or the machine went down). The checkpoint is still good: "
              "re-run the resume command."))
    print(f"  rows        {bar(pct_rows)}  {p.get('lines_read', 0):,} of "
          f"{p.get('max_events', 0):,} input rows")
    print(f"  gzip        {bar(p.get('pct_of_gzip'))}  "
          f"{(p.get('compressed_consumed') or 0):,} of "
          f"{(p.get('compressed_total') or 0):,} bytes")
    print(f"  written     {p.get('rows_written', 0):,} logons -> "
          f"{p.get('out_bytes', 0):,} bytes of data/auth.jsonl")
    print(f"  reached     timestamp {p.get('last_time')}  (day {p.get('day')})")
    print(f"  elapsed     {p.get('elapsed_human')}   remaining "
          f"{p.get('est_remaining_human')}  ({p.get('est_remaining_basis')})")
    print(f"  rate        {p.get('rows_per_second', 0):,.0f} input rows/s"
          + (f"   after {p['resumes']} resume(s)" if p.get("resumes") else ""))
    print(f"  red team    {p.get('redteam_matched')} of "
          f"{p.get('redteam_label_rows_in_file')} label rows matched so far")
    s = p.get("stats") or {}
    if s:
        print(f"  dropped     {s.get('self_logons_dropped', 0):,} src==dst, "
              f"{s.get('malformed', 0):,} malformed; kept "
              f"{s.get('successful_logons', 0):,} ok / {s.get('failed_logons', 0):,} failed")
    print(f"  checkpoint  written {fmt_dur(age(DATA / '.lanl_progress.json'))} ago")
    if st != "complete":
        print(f"  resume      {p.get('resume_command')}")


def show_experiments():
    files = sorted(RESULTS.glob("PROGRESS_*.json"),
                   key=lambda f: f.stat().st_mtime, reverse=True)
    if not files:
        head("stage 2 - 02_run_experiment.py")
        print("  no results/PROGRESS_*.json yet")
        return
    shown = 0
    for f in files:
        p = load(f)
        if p is None:
            continue
        shown += 1
        if shown > 3:
            print()
            print(f"({len(files) - 3} older PROGRESS_*.json not shown)")
            return
        head(f"stage 2 - 02_run_experiment.py, tag '{p.get('tag')}'  ({f.name})")
        print(f"  {p.get('banner')}")
        live = alive(p.get("pid"))
        if p.get("status") == "running":
            print(f"  pid {p.get('pid')} " + ("is alive" if live else
                  "is NOT alive - it died without catching a signal. There is no "
                  "resume for this stage; the numbers below are what survived."))
        print(f"  stage       {p.get('stage')}")
        po = p.get("pass_of") or {}
        if po.get("total"):
            print(f"  passes      {bar(p.get('work_done_pct'))}  {po.get('done')} of "
                  f"{po.get('total')} finished"
                  + (f", running '{po.get('current')}' at {po.get('rows'):,}/"
                     f"{po.get('rows_total'):,} rows" if po.get("current") else ""))
        ld = p.get("log_load") or {}
        if ld:
            print(f"  log loaded  {bar(ld.get('pct'))}  {ld.get('rows', 0):,} logons")
        print(f"  elapsed     {p.get('elapsed_human')}   remaining "
              f"{p.get('est_remaining_human')}")
        print(f"  updated     {fmt_dur(age(f))} ago")
        a = p.get("assumption_check_so_far")
        if a:
            print(f"  ASSUMPTION  {a.get('server_like_hosts')} server-like hosts "
                  f"initiate {a.get('logons_initiated_by_them', 0):,} of "
                  f"{a.get('total_logons', 0):,} logons "
                  f"({a.get('share_of_all_logons')}, {a.get('per_day')}/day over "
                  f"{a.get('days')} day(s))")
            for cls, c in (a.get("by_class") or {}).items():
                print(f"              {cls:5s} {c['hosts']:5d} hosts, "
                      f"{c['in_server_like_class']:5d} server-like, initiate "
                      f"{c['logons_initiated']:,} ({c['per_day']}/day), receive "
                      f"{c['logons_received']:,}")
        b = p.get("baseline_partial")
        if b:
            print(f"  BASELINE SO FAR (budget only, over the {b.get('days_complete')} "
                  f"day(s) that have finished; day {b.get('day_in_progress')} still open)")
            print(f"              {b.get('alerts_over_complete_days'):,} alerts = "
                  f"{b.get('alerts_per_day_so_far')}/day")
            print(f"              red team: {b.get('redteam_events_caught')}/"
                  f"{b.get('redteam_events_seen')} events "
                  f"(recall {b.get('redteam_recall_over_events_so_far')}), "
                  f"{b.get('redteam_paths_caught')}/{b.get('redteam_paths_seen')} paths "
                  f"(recall {b.get('redteam_recall_over_paths_so_far')})")
        done = p.get("settings_complete") or {}
        main = {k: v for k, v in done.items() if not k.startswith("sweep_")}
        if main:
            print(f"  FINISHED SETTINGS ({len(done)} pass(es), "
                  f"{len(done) - len(main)} of them confidence-sweep points)")
            print(f"    {'setting':26s} {'alerts/day':>10s} {'ev recall':>10s} "
                  f"{'path recall':>11s} {'anchored':>9s}")
            for name, v in main.items():
                print(f"    {name:26s} {str(v.get('alerts_per_day')):>10s} "
                      f"{str(v.get('redteam_recall_over_events')):>10s} "
                      f"{str(v.get('redteam_recall_over_paths')):>11s} "
                      f"{str(v.get('anchored_paths')):>9s}")
        print(f"  send this for a sanity check:  {(f.parent / (f.stem + '.md'))}")


def main():
    print(f"T1021_anchor run status   {time.strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"kit {ROOT}")
    show_wrapper()
    show_lanl()
    show_experiments()
    print()
    print("this command changed nothing.")


if __name__ == "__main__":
    main()

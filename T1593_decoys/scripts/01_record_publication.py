"""Record when a decoy became publicly discoverable.

The interval between publication and first use is one of the numbers the design
recovers, so it has to be written down at the moment you publish.
"""
import argparse, datetime, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import load_plan, log, save_plan

UTC = datetime.timezone.utc


def parse_at(s):
    """Parse --at into a UTC-aware timestamp.

    A naive string is read as UTC and made aware here, at entry. Grading compares
    publication times against tz-aware event times, so a naive value stored in the
    plan raises a TypeError only once the exposure is over and the run is already
    spent. Rejecting or fixing it now is the only safe place to do it.
    """
    try:
        t = datetime.datetime.fromisoformat(s.strip().replace("Z", "+00:00"))
    except ValueError as e:
        raise SystemExit(f"--at {s!r} is not an ISO timestamp ({e}). "
                         "Use e.g. 2026-10-04T13:05:00 or 2026-10-04T13:05:00+05:30.")
    if t.tzinfo is None:
        t = t.replace(tzinfo=UTC)
    return t.astimezone(UTC)


FAR_FUTURE = datetime.datetime(9999, 1, 1, tzinfo=UTC)


def record_outage(plan, a):
    """Write down an interval during which the decoy was unreachable.

    Downtime is not exposure. The exposure window is the denominator of every rate
    this kit reports, and a decoy that cannot be reached cannot be used, so leaving
    dead time in the denominator understates every rate by exactly that fraction.

    Recorded here rather than inferred at grading time, because the evidence for when
    service stopped is the last logged event plus the service journal, and both are
    easiest to read while the outage is fresh. Months later they are gone.
    """
    outages = plan.setdefault("outages", [])

    # --outage-end alone closes the outage that is still open
    if a.outage_end and not a.outage_start:
        open_ones = [o for o in outages if not o.get("end")]
        if not open_ones:
            raise SystemExit("no open outage to close - pass --outage-start as well")
        o = open_ones[-1]
        end = parse_at(a.outage_end)
        start = parse_at(o["start"])
        if end <= start:
            raise SystemExit(f"end {end.isoformat()} is not after start {start.isoformat()}")
        o["end"] = end.isoformat(timespec="seconds")
        if a.outage_cause:
            o["cause"] = a.outage_cause
        save_plan(plan)
        log(f"closed outage {o['start']} -> {o['end']} "
            f"({(end - start).total_seconds() / 3600:.2f} h)")
        return

    start = parse_at(a.outage_start)
    end = parse_at(a.outage_end) if a.outage_end else None
    if end is not None and end <= start:
        raise SystemExit(f"outage end {end.isoformat()} is not after "
                         f"start {start.isoformat()}")

    new_end = end if end is not None else FAR_FUTURE
    for o in outages:
        o_start = parse_at(o["start"])
        o_end = parse_at(o["end"]) if o.get("end") else FAR_FUTURE
        if start < o_end and o_start < new_end:
            raise SystemExit(
                f"this overlaps an outage already recorded "
                f"({o['start']} -> {o.get('end') or 'still open'}). Close or remove "
                f"that record first: two overlapping intervals would each be "
                f"subtracted from the exposure window, removing the shared hours twice.")

    outages.append({
        "start": start.isoformat(timespec="seconds"),
        "end": end.isoformat(timespec="seconds") if end else None,
        "cause": a.outage_cause,
        "recorded_at": datetime.datetime.now(UTC).isoformat(timespec="seconds"),
    })
    save_plan(plan)
    if end:
        log(f"outage recorded: {start.isoformat()} -> {end.isoformat()} "
            f"({(end - start).total_seconds() / 3600:.2f} h), which grading will "
            f"subtract from the exposure window")
    else:
        log(f"outage recorded as STILL OPEN from {start.isoformat()}. Grading treats it "
            f"as running to --until; re-run with --outage-end when service is back.")


def list_outages(plan):
    outages = plan.get("outages") or []
    if not outages:
        log("no outages recorded")
        return
    total = 0.0
    for o in outages:
        s = parse_at(o["start"])
        e = parse_at(o["end"]) if o.get("end") else None
        if e:
            h = (e - s).total_seconds() / 3600
            total += h
            dur = f"{h:.2f} h"
            shown_end = o["end"]
        else:
            dur = "(open)"
            shown_end = "STILL OPEN"
        log(f"  {o['start']} -> {shown_end:25s} {dur:>10s}  {o.get('cause', '')}")
    log(f"total closed downtime: {total:.2f} h")
    if any(not o.get("end") for o in outages):
        log("an outage is still open, so the total above is a lower bound")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--channel", choices=["ct", "web", "repo", "social"],
                    help="required unless recording or listing an outage")
    ap.add_argument("--at", help="ISO timestamp, naive values read as UTC; default now (UTC)")
    ap.add_argument("--note", default="")
    ap.add_argument("--outage-start",
                    help="ISO time the decoy became unreachable. Use the LAST LOGGED "
                         "EVENT before the gap, not the moment you noticed: that is the "
                         "last point at which there is evidence it was reachable.")
    ap.add_argument("--outage-end",
                    help="ISO time service was restored. Given alone, closes the outage "
                         "that is still open.")
    ap.add_argument("--outage-cause", default="",
                    help="one line, carried into the methodology")
    ap.add_argument("--list-outages", action="store_true",
                    help="print recorded outages and the hours they remove")
    a = ap.parse_args()

    plan = load_plan()

    if a.list_outages:
        list_outages(plan)
        return
    if a.outage_start or a.outage_end:
        record_outage(plan, a)
        return
    if not a.channel:
        raise SystemExit("--channel is required unless you are recording an outage")
    when_dt = parse_at(a.at) if a.at else datetime.datetime.now(UTC)
    when = when_dt.isoformat(timespec="seconds")
    for d in plan["decoys"]:
        if d["channel"] == a.channel:
            if d["published_at"]:
                log(f"note: {a.channel} was already recorded as published at {d['published_at']}")
            d["published_at"] = when
            if a.note:
                d["note"] = a.note
            save_plan(plan)
            log(f"{a.channel} published at {when}")
            return
    raise SystemExit(f"no decoy for channel {a.channel}")


if __name__ == "__main__":
    main()

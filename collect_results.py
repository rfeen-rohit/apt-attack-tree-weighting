#!/usr/bin/env python3
"""Collect every kit's results into one comparison table.

Run this after the kits have run. It answers the question the paper's results
section has to answer: what did we measure, what has anyone else published, and
which of those two things may honestly be put side by side.

    python3 collect_results.py                 # readable table
    python3 collect_results.py --json out.json # machine-readable, for the LaTeX table

It reads, per kit:
  results/operating_point_*.json   the standard hand-off record (tpr, fpr, denominators)
  results/experiment_*.json        the kit's own full results
  results/anchors_*.jsonl          anchors emitted, with their derived confidence
and joins them against common/published_baselines.json.

NOTHING here computes a new metric. If a number is missing it is reported missing,
because a results table that silently omits a kit is worse than one that says so.
"""
import argparse, json, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "common"))

KITS = [
    ("T1190", "T1190_aggregation", "Exploit Public-Facing Application", 2, "operating_point_linear_fixed.json"),
    ("T1021", "T1021_anchor",      "Remote Services",                   3, "operating_point_pooled.json"),
    ("T1486", "T1486_sessions",    "Data Encrypted for Impact",         4, "operating_point_overwrite.json"),
    ("T1070", "T1070_logchain",    "Indicator Removal",                 5, "operating_point_multiset.json"),
    ("T1593", "T1593_decoys",      "Search Open Websites/Domains",      1, "operating_point_live1.json"),
]


def newest(d: Path, pattern: str):
    if not d.exists():
        return None
    fs = sorted(d.glob(pattern), key=lambda p: p.stat().st_mtime, reverse=True)
    return fs[0] if fs else None


def load(p):
    try:
        return json.loads(p.read_text()) if p else None
    except Exception as e:
        return {"_error": str(e)}


def gather():
    out = {}
    for tid, folder, name, stage, preferred_op in KITS:
        res = ROOT / folder / "results"
        # Prefer the canonical Table II operating point for each kit when present;
        # otherwise fall back to the newest primary operating_point*.json.
        pref = res / preferred_op
        if pref.exists():
            op_f = pref
        else:
            cands = [f for f in (sorted(res.glob("operating_point*.json")) if res.exists() else [])
                     if "chisq" not in f.name and "separab" not in f.name]
            op_f = max(cands, key=lambda p: p.stat().st_mtime) if cands else None
        ex_f = newest(res, "experiment*.json")
        an_f = newest(res, "anchors*.jsonl")
        op = load(op_f)
        if isinstance(op, dict) and "_error" in op:
            op = None            # unreadable is not "ran"
        secondary_op = None
        if tid == "T1486":
            alt = res / "operating_point_links_ransmap.json"
            if alt.exists() and alt != op_f:
                secondary_op = load(alt)
        anchors = []
        if an_f and an_f.exists():
            for line in an_f.read_text().splitlines():
                line = line.strip()
                if line:
                    try:
                        anchors.append(json.loads(line))
                    except Exception:
                        pass
        out[tid] = {
            "technique": tid, "stage": stage, "name": name, "folder": folder,
            "has_run": op is not None,
            "operating_point": op,
            "secondary_operating_point": secondary_op,
            "operating_point_file": str(op_f.relative_to(ROOT)) if op_f else None,
            "experiment_file": str(ex_f.relative_to(ROOT)) if ex_f else None,
            "n_anchors": len(anchors),
            "anchor_confidence": sorted({round(a.get("confidence", 0), 4) for a in anchors}),
            "anchor_links": sorted({a.get("link") for a in anchors if a.get("link")}),
            "derived_confidence": any("operating_point" in (a.get("evidence") or {})
                                      for a in anchors),
            "derived_from_standin": any(
                any(w in str(((a.get("evidence") or {}).get("operating_point") or {})
                             .get("detector", "")).lower()
                    for w in ("hand-written", "handwritten", "stand-in", "not a measurement"))
                for a in anchors),
        }
    return out


def fmt(v, nd=4):
    if v is None:
        return "-"
    if isinstance(v, float):
        return f"{v:.{nd}f}"
    return str(v)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", help="also write the whole thing here")
    ap.add_argument("--baselines", default=str(ROOT / "common" / "published_baselines.json"))
    a = ap.parse_args()

    kits = gather()
    base = load(Path(a.baselines)) or {}

    print("=" * 100)
    print("WHAT WE MEASURED".center(100))
    print("=" * 100)
    print(f"{'stage':<6}{'tech':<7}{'detector':<34}{'TPR':>8}{'FPR':>10}{'LR+':>10}"
          f"{'n_pos':>8}{'n_neg':>9}")
    print("-" * 100)
    for tid, k in sorted(kits.items(), key=lambda kv: kv[1]["stage"]):
        op = k["operating_point"]
        if not op:
            print(f"{k['stage']:<6}{tid:<7}{'NOT RUN YET':<34}"
                  f"{'-':>8}{'-':>10}{'-':>10}{'-':>8}{'-':>9}")
            continue
        det = op.get("detector") or ""
        lr = op.get("lr_plus")
        warn = []
        if op.get("lr_plus_refused"):
            warn.append("REFUSED: not evidence")
        if lr is not None and lr <= 1.0:
            warn.append("LR+ <= 1: ANTI-EVIDENCE")
        if op.get("confidence_is_lower_bound") or op.get("confidence_is_upper_bound") or op.get("fpr_is_floored"):
            warn.append("FPR floored (rule of three) -> LR+ and confidence are 95% LOWER bounds, and move with run length")
        low = det.lower()
        if any(w in low for w in ("hand-written", "handwritten", "stand-in", "standin",
                                 "placeholder", "worked example", "not a measurement")):
            warn.append("*** NOT A MEASUREMENT -- this row is fabricated ***")
        if "synthetic" in low or "invented" in low:
            warn.append("synthetic input")
        print(f"{k['stage']:<6}{tid:<7}{'':<34}"
              f"{fmt(op.get('tpr')):>8}{fmt(op.get('effective_fpr') or op.get('fpr'), 5):>10}"
              f"{fmt(lr, 1):>10}{fmt(op.get('n_pos')):>8}{fmt(op.get('n_neg')):>9}")
        print(f"      {'':<7}{det}")
        for w in warn:
            print(f"      {'':<7}!! {w}")
        sec = k.get("secondary_operating_point")
        if isinstance(sec, dict) and "_error" not in sec:
            print(f"      {'':<7}[note: earlier session content gate ({sec.get('detector','')}) "
                  f"TPR={fmt(sec.get('tpr'))}, FPR={fmt(sec.get('fpr'), 5)}, "
                  f"n_pos={sec.get('n_pos')}, n_neg={sec.get('n_neg')} -> REFUSED]")

    print()
    print("=" * 100)
    print("THE ANCHOR CHAIN".center(100))
    print("=" * 100)
    EXPECTED = {1: "A1", 2: "A2", 3: "A3", 4: "A4", 5: None}
    for tid, k in sorted(kits.items(), key=lambda kv: kv[1]["stage"]):
        want = EXPECTED[k["stage"]]
        if not k["n_anchors"]:
            if want:
                print(f"  {tid}  emits NO anchors -- link {want} is claimed in CONSUMER_POLICY"
                      f" but nothing implements it")
            continue
        if not k["derived_confidence"]:
            src = "ASSERTED (a number someone chose) -- fix before publishing"
        elif k["derived_from_standin"]:
            src = ("DERIVED -- but from a HAND-WRITTEN stand-in, not a measurement. "
                   "This confidence is fiction with arithmetic applied to it.")
        else:
            src = "DERIVED from the previous stage's measured operating point"
        print(f"  {tid}  {k['n_anchors']:>4} anchors  links {','.join(k['anchor_links']) or '-'}"
              f"  confidence {k['anchor_confidence']}")
        print(f"        {src}")
    if not any(k["n_anchors"] for k in kits.values()):
        print("  no anchors emitted yet")

    print()
    print("=" * 100)
    print("WHAT OTHERS PUBLISHED, AND WHETHER IT MAY SIT BESIDE OURS".center(100))
    print("=" * 100)
    for group, rows in base.items():
        if group.startswith("_"):
            continue
        print(f"\n{group}")
        for r in rows:
            mark = {"YES": "++", "yes": "+ ", "partly": "~ ", "no": "x "}.get(
                str(r.get("comparable_to_us", "")).split(" ")[0], "? ")
            val = r.get("value")
            val = "-" if val is None else (", ".join(map(str, val)) if isinstance(val, list) else val)
            ver = "" if r.get("verified") else "   [UNVERIFIED - check the PDF]"
            print(f"  {mark} {r['key']:<22} tier {r['tier']}  {r.get('metric','')}: {val}{ver}")
            print(f"       {r.get('why','')}")

    unver = sum(1 for g, rows in base.items() if not g.startswith("_")
                for r in rows if not r.get("verified"))
    notrun = [t for t, k in kits.items() if not k["has_run"]]
    asserted = [t for t, k in kits.items() if k["n_anchors"] and not k["derived_confidence"]]

    print()
    print("=" * 100)
    print("BEFORE THIS GOES IN THE PAPER".center(100))
    print("=" * 100)
    if notrun:
        print(f"  [ ] kits not yet run: {', '.join(notrun)}")
    if asserted:
        print(f"  [ ] anchors with an ASSERTED confidence: {', '.join(asserted)}"
              f" -- rerun with --emitter-operating-point")
    if unver:
        print(f"  [ ] {unver} published figures still unverified against their PDF")
    print("  [ ] every Tier-2 row carries the caption: different data, different operating")
    print("      points, listed for orientation and not as a benchmark")
    print("  [ ] precision/F1 reported only with a stated base rate, or not at all")
    print("  [ ] every rate carries its denominator and a confidence interval")

    if a.json:
        Path(a.json).write_text(json.dumps(
            {"kits": kits, "published_baselines": base}, indent=2, default=str))
        print(f"\nwrote {a.json}")


if __name__ == "__main__":
    main()

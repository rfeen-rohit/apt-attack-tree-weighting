"""Write results/BUNDLE_<tag>.md for the T1070 run."""
import argparse, json, platform, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import RESULTS, log
import detect

NAMES = {
    "none": "no tampering (the collector only dropped records under load)",
    "clear_whole_log": "the whole local log cleared, Windows records event 1102",
    "selective_renumbered": "individual records removed and the rest renumbered",
    "removed_before_forward": "records removed before the collector ever received them",
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", default="default")
    ap.add_argument("--experiment", default=None)
    a = ap.parse_args()
    p = Path(a.experiment) if a.experiment else RESULTS / f"experiment_{a.tag}.json"
    if not p.exists():
        raise SystemExit(f"{p} not found - run 01_run_scenarios.py --tag {a.tag} first")
    R = json.loads(p.read_text())
    cfg, S = R["config"], R["summary"]

    L = [f"# T1070 log-tampering experiment - results ({cfg.get('tag', a.tag)})\n",
         "Question: does comparing local records against a forwarded copy **by content**",
         "detect selective clearing that the maintained clearing rules miss? (Sect. 9.)\n",
         "Three detectors on the same data: the second track's clearing rules, a check for",
         "breaks in the sequence numbers, and the design's content comparison.\n"]

    L.append("## Setup\n")
    src = R.get("source", cfg.get("source", "synthetic"))
    corpus = R.get("corpus")
    L.append(f"- machine: {platform.platform()}, python {platform.python_version()}")
    L.append(f"- **record source: {src}** - {R.get('source_note', '')}")
    L.append(f"- {cfg['records']} events per run, {cfg['seeds']} runs")
    L.append(f"- attacker removes {cfg['remove']} records")
    L.append(f"- collector drops {cfg['drop_prob']:.0%} of what it is sent while under load")
    d = [r["dropped_in_transit"] for r in R["runs"]]
    L.append(f"- records dropped in transit: {min(d)}-{max(d)} per run")
    cs = R.get("collision_summary", {})
    rates = [x for x in (cs.get("observed_collision_rate_per_run") or []) if x is not None]
    req = cs.get("collision_rate_requested")
    L.append(f"- content collisions: {cs.get('surplus_colliding_records_min')}-"
             f"{cs.get('surplus_colliding_records_max')} surplus records per run"
             + (f" at a requested rate of {req}" if req is not None
                else f", **observed** rate {min(rates):.4f}-{max(rates):.4f} - not requested"
                     if rates else ""))
    L.append("  (records identical apart from the sequence number, as a real Security log")
    L.append("  produces constantly; the comparison is over multisets, so removing one of a")
    L.append("  colliding pair is still detected. This is what makes that testable.)")
    if corpus:
        L.append(f"- corpus: `{corpus['corpus']}`, read with {corpus['parser']}")
        L.append(f"- {corpus['pooled_security_records']} real {corpus['channel']}-channel "
                 f"records pooled from {len(corpus['source_files'])} `.evtx` files into "
                 f"{corpus['same_instant_groups']} same-millisecond groups; event ids "
                 f"{', '.join(str(i) for i in corpus['excluded_event_ids'])} are excluded "
                 f"from the population so a stray clearing event cannot become a false "
                 f"positive manufactured by the corpus")
        pc = corpus.get("population_collisions", {})
        L.append(f"- the population itself holds {pc.get('surplus_colliding_records')} "
                 f"surplus colliding records in {pc.get('colliding_content_groups')} "
                 f"groups (rate {pc.get('collision_rate')}): about a quarter of real "
                 f"Security records are identical in content to another record written "
                 f"in the same millisecond")
        L.append(f"- `clear_whole_log` uses the **real 1102** from "
                 f"`{corpus['clear_record_source']}` "
                 f"(EventRecordID {corpus['clear_record'].get('_record_id')}, provider "
                 f"{corpus['clear_record'].get('_provider')}), not a hand-built dict")
        L.append("")
        L.append("| real Security records | source `.evtx` file |")
        L.append("|---|---|")
        for f, n in sorted(corpus["records_per_source_file"].items(),
                           key=lambda kv: -kv[1]):
            L.append(f"| {n} | `{f}` |")
    L.append(f"- load: {R.get('load_note', '')}\n")

    L.append("## Detection\n")
    L.append("| scenario | detector | alerted | records recovered | false positives |")
    L.append("|---|---|---|---|---|")
    for mode, label in NAMES.items():
        if S[mode]["not_exercised"]:
            L.append(f"| {mode} | - | **not exercised** | - | - |")
            continue
        for name in detect.DETECTORS:
            s = S[mode]["detectors"][name]
            rec = ("n/a" if name not in detect.RECOVERS_RECORDS
                   else ("-" if s["recall_mean"] is None else f"{s['recall_mean']*100:.1f}%"))
            L.append(f"| {mode} | {name} | {s['alerted_in_runs']} | {rec} | "
                     f"{s['false_positives_mean']} |")
    L.append("")
    L.append("*Records recovered* is the share of the records the attacker removed that the")
    L.append("detector could name. The clearing rules and the gap check raise a flag but")
    L.append("cannot say which records went missing, so the column does not apply to them.\n")

    skipped = [m for m in NAMES if S[m]["not_exercised"]]
    if skipped:
        L.append("### Scenarios not exercised\n")
        L.append("A scenario that found nothing it could remove is **not a clean result**. It")
        L.append("produced no attack at all, so no statement about any detector follows from it.\n")
        for m in skipped:
            L.append(f"- **{m}** — {'; '.join(S[m]['skip_reasons']) or 'no candidates'}")
        L.append("")

    svm = R.get("set_vs_multiset") or {}
    if svm:
        L.append("## Multiset against set, on the same tampered logs\n")
        L.append("`content_compare` counts how many copies of each content hash the")
        L.append("collector holds against how many the local log holds. Its earlier form")
        L.append("compared the two as sets. A record removed from a colliding pair leaves")
        L.append("its hash present locally on the surviving copy, so set subtraction finds")
        L.append("nothing missing. Both comparisons were run on the same tampered logs and")
        L.append("scored against the same ground truth.\n")
        L.append("| scenario | records removed | multiset recovered | set recovered | "
                 "invisible to the set comparison |")
        L.append("|---|---|---|---|---|")
        for mode in NAMES:
            b = svm.get(mode) or {}
            if b.get("not_exercised"):
                L.append(f"| {mode} | **not exercised** | - | - | - |")
                continue
            def _pct(x):
                # None where nothing was removed (`none`), so there is no denominator.
                return "-" if x is None else f"{x * 100:.1f}%"
            L.append(f"| {mode} | {b['records_removed']} | "
                     f"{b['multiset_true_positives']} "
                     f"({_pct(b['multiset_recall'])}) | "
                     f"{b['set_true_positives']} ({_pct(b['set_recall'])}) | "
                     f"**{b['removals_invisible_to_set_comparison']}** |")
        L.append("")
        L.append(R.get("set_vs_multiset_note", ""))
        L.append("")
        for mode in NAMES:
            b = svm.get(mode) or {}
            # removed_before_forward is meant to be invisible to everything; that is the
            # design's own stated limit, not a leak needing this explanation.
            if mode == "removed_before_forward":
                continue
            if b.get("not_exercised") or not b.get("removals_no_comparison_can_see"):
                continue
            L.append(f"On `{mode}`, {b['removals_no_comparison_can_see']} of "
                     f"{b['records_removed']} removed records are invisible to **both**")
            L.append("comparisons. Those are removals that landed on content the collector")
            L.append("held fewer copies of than the local log did, because it had dropped some")
            L.append("in transit: the surviving local copies still account for every copy the")
            L.append("collector holds, so no surplus exists to find. That is")
            L.append("`removed_before_forward` leaking into this scenario through `tamper.py`'s")
            L.append("set-membership candidate filter - the same mistake this section measures -")
            L.append("and it is why recall is below 1.0 here rather than any detector failing.")
            L.append("")

    L.append("## What precision and F1 would mean here, and why they are absent\n")
    L.append(R.get("structural_note", ""))
    L.append("")
    L.append("Concretely: `content_compare` reports as removed exactly the content the")
    L.append("collector holds in greater multiplicity than the local log, and the ground")
    L.append("truth in `tamper.py` is built from the same definition. The two cannot disagree,")
    L.append("so the false-positive column for that detector is zero **because of how the")
    L.append("experiment is defined**, not because the detector was accurate. Anyone quoting a")
    L.append("precision, an F1 or an AUC for this row would be quoting an artefact. Recall,")
    L.append("the alert behaviour and the not-forwarded accounting are the figures this run")
    L.append("legitimately supports.\n")

    L.append("## What each row means\n")
    for mode, label in NAMES.items():
        L.append(f"- **{mode}** — {label}")
    L.append("")

    L.append("## Reading it\n")
    sel = S["selective_renumbered"]
    if sel["not_exercised"]:
        L.append("- Selective removal with renumbering was **not exercised** in this run, so the")
        L.append("  design's central claim is untested here. Re-run with more records.")
    else:
        ok_sel = sel["detectors"]["content_compare"]["recall_mean"]
        miss_rule = sel["detectors"]["clearing_rules"]["alerted_in_runs"]
        miss_gap = sel["detectors"]["gap_check"]["alerted_in_runs"]
        L.append(f"- Selective removal with renumbering: the clearing rules alerted {miss_rule} and")
        L.append(f"  the gap check alerted {miss_gap}, because renumbering leaves the local log")
        L.append(f"  looking continuous. The content comparison recovered "
                 f"{'-' if ok_sel is None else f'{ok_sel*100:.1f}%'} of the removed records.")
        L.append("  That is the claim the design makes.")
    rbf = S["removed_before_forward"]
    if rbf["not_exercised"]:
        L.append("- The pre-forwarding case was **not exercised**: "
                 + ("; ".join(rbf["skip_reasons"]) or "no candidates") + ".")
    else:
        L.append("- Records removed before they were forwarded are missed by all three. The design")
        L.append("  states this residual barrier and this measures it.")
    cc = S["none"]["detectors"]["content_compare"]
    fp_none = cc["false_positives_mean"]
    L.append(f"- With no tampering the content comparison raised {fp_none} false positives, so")
    L.append("  ordinary collector drops do not masquerade as removals: a drop shows up as a")
    L.append("  record the collector never received, reported with the load at that moment.")
    r0 = R["runs"][0]["scenarios"]["none"]["detectors"]["content_compare"]
    L.append(f"- 'Under load' now means at least {r0.get('load_threshold_records_per_second')}")
    L.append(f"  records a second, which is {r0.get('load_threshold_multiplier')}x the median")
    L.append(f"  second's rate of {r0.get('load_median_records_per_second')}. Of "
             f"{r0.get('not_forwarded')} records the collector never received in the first run,")
    L.append(f"  {r0.get('not_forwarded_under_load')} fell in a busy second, "
             f"{r0.get('not_forwarded_not_under_load')} in a second that was NOT busy, and "
             f"{r0.get('not_forwarded_load_unknown')} carried no load information.")
    L.append("  The second of those three is the number that carries information: a record")
    L.append("  the collector never received while it was not busy is not explained by load.")
    dist = r0.get("load_distribution") or {}
    if dist:
        L.append(f"  Per-second distribution: p50 {dist.get('p50')}, p75 {dist.get('p75')}, "
                 f"p90 {dist.get('p90')}, p99 {dist.get('p99')}, max {dist.get('max')}; "
                 f"{dist.get('busy_seconds')} of {dist.get('seconds')} seconds are busy "
                 f"({dist.get('busy_second_share')}).")
    L.append("  The earlier threshold was the 90th percentile over seconds, which in a log")
    L.append("  this quiet marked almost every second busy and made the figure tautological.\n")

    L.append("## Files\n")
    L.append(f"- `results/experiment_{cfg.get('tag', a.tag)}.json` (full, machine readable)")
    for f in R.get("per_record_files", []):
        L.append(f"- `results/{f}` (one row per record any detector flagged or ground truth"
                 " removed: needed for any confusion matrix or error analysis)")
    L.append("")

    L.append("## Limits\n")
    if corpus:
        L.append("- The **records** are real: real Windows Security events, real event ids,")
        L.append("  users, hosts, share names, command lines and the real 1102. The **log** is")
        L.append("  not: it is assembled by sampling same-millisecond groups out of 17 capture")
        L.append("  files and laying them on a synthetic timeline, so the ordering and the")
        L.append("  arrival rate are this kit's, not a host's.")
        n_files = len(corpus["records_per_source_file"])
        L.append(f"- The records come from {n_files} capture files from one lab domain, and")
        L.append("  each keeps its own `Computer` value, so the 'local log' mixes several")
        L.append("  hosts rather than being one machine's. Collapsing them onto one hostname")
        L.append("  would have merged distinct machines into one identity space and")
        L.append("  manufactured collisions, so the collision rate measured here is a lower")
        L.append("  bound.")
        L.append("- The forwarding, the drops and the renumbering are still modelled from what")
        L.append("  the sources describe, not observed on a host.")
    else:
        L.append("- The logs are generated, not captured from Windows. The forwarding, the drops and")
        L.append("  the renumbering are modelled from what the sources describe, not observed.")
        L.append("- Run with `--source real` to build the log from real Windows Security records")
        L.append("  instead; the detector table and the collision rate are both reported there.")
    L.append("- The renumbering imitates the behaviour Fox-IT documented for `eventlogedit`;")
    L.append("  it is not that tool.")
    L.append("- No real host, agent or SIEM is involved, so nothing here measures the latency")
    L.append("  of Windows Event Forwarding, which the feasibility note names as the real")
    L.append("  barrier on Windows.\n")

    out = RESULTS / f"BUNDLE_{cfg.get('tag', a.tag)}.md"
    out.write_text("\n".join(L))
    log(f"wrote {out}")
    log(f"Send back {out.name} and results/experiment_{cfg.get('tag', a.tag)}.json.")


if __name__ == "__main__":
    main()

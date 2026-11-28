"""Write results/BUNDLE_<tag>.md for the T1021 run."""
import argparse, json, platform, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import RESULTS, log


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", default="default")
    ap.add_argument("--experiment", default=None)
    a = ap.parse_args()
    p = Path(a.experiment) if a.experiment else RESULTS / f"experiment_{a.tag}.json"
    if not p.exists():
        raise SystemExit(f"{p} not found - run 02_run_experiment.py --tag {a.tag} first")
    R = json.loads(p.read_text())
    cfg, D, A, res = R["config"], R["data"], R["assumption_check"], R["results"]
    tag = cfg.get("tag", a.tag)
    anc = R.get("anchor_setup", {})
    curve = R.get("anchor_cost_curve", {})
    sweep = R.get("confidence_sweep", {})

    L = [f"# T1021 lateral-movement experiment - results ({tag})\n",
         "Question: what does routing anchored login paths to rules instead of the budgeted",
         "anomaly score cost in alerts, and what could it buy? (Sect. 7.)\n"]

    L.append("## Data\n")
    L.append(f"- source: **{D['source']}**" + (f" (`{D.get('path','')}`)" if D.get("path") else ""))
    L.append(f"- {D['n_rows']} logons, {D.get('redteam_events', 0)} red-team events")
    L.append(f"- {D.get('successful_logons', '?')} successful, {D.get('failed_logons', '?')} failed."
             " Failed logons are kept: a failed attempt is part of the lateral-movement")
    L.append("  signal and part of the red-team labels.")
    if D["source"] == "lanl":
        L.append(f"- `src == dst` rows dropped: **{D.get('self_logons_dropped')}**, of which "
                 f"**{D.get('redteam_rows_dropped_self_logon')}** carried a red-team label and")
        L.append("  are therefore labels this evaluation can never score.")
        L.append(f"- red-team label file: {D.get('redteam_label_rows_in_file')} rows, "
                 f"{D.get('redteam_label_rows_matched')} matched a kept logon, "
                 f"{D.get('redteam_label_rows_unmatched')} matched nothing in this slice.")
    L.append(f"- machine: {platform.platform()}, python {platform.python_version()}")
    L.append(f"- alert budget: {cfg['budget']} a day\n")

    L.append("## Anchors\n")
    L.append(f"Anchors are typed records from `{anc.get('module')}`, link **{anc.get('link')}**")
    L.append("(stage 2 foothold, T1190, to stage 3 lateral movement, T1021), emitted to")
    L.append(f"`results/{anc.get('anchors_file')}` and matched by subject, time and confidence.\n")
    L.append(f"- emitted at: `{anc.get('emitted_at')}` — {anc.get('emitted_at_basis')}")
    L.append(f"- validity window: {anc.get('ttl_seconds')} s")
    L.append(f"- confidence: {anc.get('confidence')}")
    L.append(f"- **{anc.get('window_note', '')}**")
    L.append(f"- {anc.get('wrong_origin_note', '')}\n")

    L.append("## The assumption the design rests on\n")
    L.append("§7 says: *\"We expect few added alerts, because web servers rarely initiate")
    L.append("interactive logons; the implementation must test that assumption.\"* This is that")
    L.append("test, and it uses no attack label at all.\n")
    L.append(f"- hosts classed as server-like (mostly receive logons, rarely start one): "
             f"**{A['server_like_hosts']}**")
    L.append(f"- logons they initiate: **{A['logons_initiated_by_them']}**, "
             f"{A['share_of_all_logons']*100:.2f}% of all traffic, "
             f"**{A['per_day']} a day**\n")
    by = A.get("by_class") or {}
    if by:
        L.append("The pooled figure above is not the figure that applies to the anchored host,")
        L.append("so it is split by class. The anchor in §7 is a **WEB** host; the pooled number")
        L.append("is dominated by **SRV**.\n")
        L.append("| class | hosts | of them server-like | logons initiated | per day | logons received |")
        L.append("|---|---|---|---|---|---|")
        for cls, c in by.items():
            L.append(f"| {cls} | {c['hosts']} | {c['in_server_like_class']} | "
                     f"{c['logons_initiated']} | {c['per_day']} | {c['logons_received']} |")
        L.append("")
        web = by.get("WEB")
        if web is not None and web["hosts"] and web["in_server_like_class"] < web["hosts"]:
            L.append(f"**Warning:** only {web['in_server_like_class']} of {web['hosts']} WEB hosts")
            L.append("fall inside the server-like class, so the base rate above is not this")
            L.append("host's base rate and the result rows are not measuring the same rule.\n")
    L.append("That per-day figure is the volume the anchor rule diverts from the budget to the")
    L.append("rules. If it is small, the rule is cheap. If it is large, the design has a problem")
    L.append("that no amount of attack data will fix.\n")

    L.append("## Alerts and detections\n")
    L.append("Recall is given **over logon events** and **over attack paths**. Hopper reports")
    L.append("per-path recall, so only the path column can be set beside its numbers.\n")
    L.append("| setting | anchored host in server-like class? | alerts/day | recall (events) | recall (paths) | stealthy caught |")
    L.append("|---|---|---|---|---|---|")
    b = res["none"]
    L.append(f"| baseline, budget only | n/a | {b['alerts_per_day']} | "
             f"{b['redteam_detected_events']}/{b['redteam_total_events']} | "
             f"{b['redteam_detected_paths']}/{b['redteam_total_paths']} | "
             f"{b['stealthy_detected']}/{b['stealthy_total']} |")
    if "true_origin" in res:
        t = res["true_origin"]
        sl = ", ".join(f"{h}: {'yes' if v else '**NO**'}"
                       for h, v in t["anchor_hosts_server_like"].items())
        L.append(f"| anchored at the **true** origin | {sl} | {t['alerts_per_day']} | "
                 f"{t['redteam_detected_events']}/{t['redteam_total_events']} | "
                 f"{t['redteam_detected_paths']}/{t['redteam_total_paths']} | "
                 f"{t['stealthy_detected']}/{t['stealthy_total']} |")
    if "wrong_origin" in res:
        w = res["wrong_origin"]
        L.append(f"| anchored at a **wrong** origin ({len(w['runs'])} draws) | varies by draw | "
                 f"{w['alerts_per_day_mean']} (sd {w['alerts_per_day_sd']}) | "
                 f"{w['redteam_recall_over_events_mean']} | "
                 f"{w['redteam_recall_over_paths_mean']} | - |")
    L.append("")
    L.append(f"This log contains **{b['redteam_total_paths']}** attack path(s) of sizes "
             f"{b['redteam_path_sizes']}, so the path recall is coarse here; it becomes the")
    L.append("informative figure on LANL, where the red team runs many separate paths.\n")

    if curve.get("true_origin") or curve.get("wrong_origin"):
        L.append("## Cost as a function of how many hosts are anchored\n")
        L.append("§7's claim is about a host *class*, not one host, so anchoring exactly one")
        L.append("host is too weak a test. `--n-anchors` sweeps it.\n")
        for name, label in (("true_origin", "true origin (ceiling)"),
                            ("wrong_origin", "wrong origin (honest cost)")):
            if not curve.get(name):
                continue
            L.append(f"**{label}**\n")
            L.append("| hosts anchored | alerts/day | extra/day | anchored logons | recall (events) | recall (paths) |")
            L.append("|---|---|---|---|---|---|")
            for c in curve[name]:
                L.append(f"| {c['n_anchors']} | {c['alerts_per_day']} | "
                         f"{c['extra_alerts_per_day']} | {c['anchored_paths']} | "
                         f"{c['redteam_recall_over_events']} | {c['redteam_recall_over_paths']} |")
            L.append("")

    if sweep.get("true_origin") or sweep.get("wrong_origin"):
        L.append("## Cost at each confidence threshold\n")
        L.append(f"The anchors in this run all carry confidence {sweep.get('anchor_confidence')}.")
        L.append(sweep.get("note", ""))
        L.append("")
        L.append("| min confidence | true origin alerts/day | extra | wrong origin alerts/day | extra |")
        L.append("|---|---|---|---|---|")
        tmap = {c["min_confidence"]: c for c in sweep.get("true_origin", [])}
        wmap = {c["min_confidence"]: c for c in sweep.get("wrong_origin", [])}
        for thr in sweep.get("grid", []):
            tc, wc = tmap.get(thr), wmap.get(thr)
            L.append(f"| {thr} | {tc['alerts_per_day'] if tc else '-'} | "
                     f"{tc['extra_alerts_per_day'] if tc else '-'} | "
                     f"{wc['alerts_per_day'] if wc else '-'} | "
                     f"{wc['extra_alerts_per_day'] if wc else '-'} |")
        L.append("")

    L.append("## How to read this, and what it is not\n")
    L.append("**The 'true origin' row is a ceiling, not a result.** The evaluator hands the")
    L.append("detector the host the attack really started from. Of course it helps. What the row")
    L.append("legitimately shows is the *most* the anchor could buy, and at what alert cost.\n")
    if "true_origin" in res:
        t = res["true_origin"]
        extra = round(t["alerts_per_day"] - b["alerts_per_day"], 2)
        gain = t["stealthy_detected"] - b["stealthy_detected"]
        L.append(f"- Extra alerts from anchoring: **{extra} a day**.")
        L.append(f"- Stealthy paths recovered: **{gain}** more than the budget alone found.")
        L.append("  Those are the class Hopper missed: every logon used an edge the legitimate")
        L.append("  user had already used on three or more earlier days, so the anomaly score")
        L.append("  never ranked them high enough to fit inside the budget.")
        L.append("- The cost is measured only inside the anchor's validity window. Before this")
        L.append("  was enforced the anchor was applied to the whole log, including logons that")
        L.append("  predate the foothold, which charged the rule for alerts it could not raise.\n")
    if "wrong_origin" in res:
        w = res["wrong_origin"]
        L.append(f"- Anchoring on a host that was **not** compromised costs "
                 f"{round(w['alerts_per_day_mean'] - b['alerts_per_day'], 2)} extra alerts a day")
        L.append("  and changes nothing about what is caught. That is the honest cost of a wrong")
        L.append("  anchor, and it needs no attack label to measure.\n")

    L.append("## What would make this a real result\n")
    L.append("An end-to-end emulated intrusion in which the origin is produced by the **stage-2**")
    L.append("design — a web shell detected on a host — rather than handed over by the evaluator.")
    L.append("Until then this measures the cost honestly and the benefit only as a ceiling. The")
    L.append("paper says exactly this in §12.\n")

    L.append("## Files\n")
    L.append(f"- `results/experiment_{tag}.json` (full, machine readable)")
    L.append(f"- `results/{anc.get('anchors_file')}` (every anchor emitted, with its window,")
    L.append("  confidence and evidence)")
    L.append(f"- `results/{R.get('per_logon_file')}` (one row per scored logon: time, user,")
    L.append("  src, dst, label, score, rank, alerted, anchored, anchor id and confidence,")
    L.append("  setting. This is what any ROC curve, alternative budget or error analysis")
    L.append(f"  needs. Settings included: {', '.join(R.get('per_logon_settings', []))})")
    L.append("")

    L.append("## Limits\n")
    if D["source"] == "synthetic":
        L.append("- **The log is generated.** Host roles, habits and the red-team campaign are")
        L.append("  modelled, so the numbers describe the model, not an enterprise. Re-run with")
        L.append("  `--lanl` on the LANL 2015 data for figures that mean something, especially")
        L.append("  the assumption check, which is the part that transfers.")
        L.append("- The generator produces a single connected attack path, so path recall is")
        L.append("  almost binary here. It is reported for comparability with Hopper, not")
        L.append("  because this data can discriminate on it.")
    else:
        L.append("- Only the first slice of the LANL log was read; the assumption check is over")
        L.append("  that slice.")
    L.append("- The anomaly scorer is a stand-in for Hopper's, not Hopper. It ranks on unseen")
    L.append("  edges, unseen destinations and server-initiated origins. Hopper's own data is")
    L.append("  private and its causal inference is richer.")
    L.append("- 'The destination then does something' is approximated by the destination")
    L.append("  appearing as the source of a later logon, because no process events are present.")
    L.append("- Attack paths are grouped by a shared host chain with a "
             f"{cfg.get('path_gap')} s silence cutoff. That is an operational definition, not")
    L.append("  Hopper's; the two are comparable in kind, not identical.")
    L.append("- LANL's red-team labels do not say which paths were stealthy, so that split is")
    L.append("  available only on the synthetic data.\n")

    out = RESULTS / f"BUNDLE_{tag}.md"
    out.write_text("\n".join(L))
    log(f"wrote {out}")
    log(f"Send back {out.name} and results/experiment_{tag}.json.")


if __name__ == "__main__":
    main()

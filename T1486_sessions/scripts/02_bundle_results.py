"""Write results/BUNDLE.md, comparing both content-aggregation settings."""
import argparse, json, platform, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import RESULTS, log

LABEL = {"mean_agg": "content test on the MEAN of the window's writes",
         "maxagg": "content test on the MOST encrypted-looking write (fair baseline)"}


def pct(x):
    return "-" if x is None else f"{x*100:.1f}%"


def ci(d):
    """A rate with its Wilson 95% interval, or a dash when the denominator is empty."""
    if d is None or d.get("rate") is None:
        return "-"
    return (f"{d['rate']*100:.1f}% [{d['lo']*100:.1f}, {d['hi']*100:.1f}] "
            f"({d['k']}/{d['n']})")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tags", nargs="*", default=["mean_agg", "maxagg"])
    a = ap.parse_args()

    loaded = {}
    for t in a.tags:
        p = RESULTS / f"experiment_{t}.json"
        if p.exists():
            loaded[t] = json.loads(p.read_text())
    if not loaded:
        raise SystemExit("no experiment_*.json found - run 01_run_experiment.py first")
    first = next(iter(loaded.values()))
    cfg = first["config"]
    first_tag = next(iter(loaded))
    warnings = []

    def levels(R):
        """The concurrency levels this tag actually ran.

        Taken from the tag's own config, not from the first tag's: two tags run with
        different --concurrency used to raise a KeyError here, after the experiment
        had already been paid for.
        """
        return R["config"]["concurrency"]

    for t, R in loaded.items():
        if R["config"]["concurrency"] != cfg["concurrency"]:
            warnings.append(f"- `{t}` ran concurrency {R['config']['concurrency']}, "
                          f"not `{first_tag}`'s {cfg['concurrency']}. Each table "
                          f"reports its own tag's levels, so the rows are not aligned "
                          f"between tags.")

    L = ["# T1486 ransomware experiment - results\n",
         "Question: does keying the file-server stream by **client session** keep the detector",
         "working while benign sessions run at the same time? (Sect. 8.)\n",
         "RanSMAP's authors report that their storage-only detector failed when Office",
         "applications and browsers ran alongside the ransomware. The design answers that by",
         "aggregating per client session instead of per server. The baseline here is the",
         "per-server version, on exactly the same operations.\n"]

    L.append("## Setup\n")
    L.append(f"- machine: {platform.platform()}, python {platform.python_version()}")
    L.append(f"- {cfg['seeds']} seeds, {cfg['duration']:.0f} s of activity per run")
    L.append(f"- concurrency levels: {cfg['concurrency']} benign sessions")
    L.append(f"- {cfg['negative_runs']} runs with no ransomware per level, which is what "
             "the false-alarm rate is measured on")
    L.append(f"- ransomware {'slowed and partial (intermittent)' if cfg['intermittent'] else 'running normally'}")
    L.append(f"- anchor A3 modes: {', '.join(cfg['anchor_mode'])} "
             f"(confidence {cfg['anchor_confidence']}, ttl {cfg['anchor_ttl']:.0f}s, "
             f"trusted from {cfg['anchor_min_confidence']})")
    L.append("- benign sessions are document editing, bulk copying and archive compression;")
    L.append("  the malicious one is a simulator writing high-entropy bytes, never real malware\n")

    for tag, R in loaded.items():
        modes = R["config"]["anchor_mode"]
        L.append(f"## {LABEL.get(tag, tag)}\n")
        # which payload model produced these numbers. Without it the content-stage
        # rates are uninterpretable: `synthetic` invents its payloads and the content
        # test separates them almost perfectly, while `ransmap` draws every write's
        # entropy from real measured storage traces.
        pm = R.get("payload_model")
        if pm:
            det = R.get("payload_model_detail") or {}
            L.append(f"**Payload model: `{pm}`.** "
                     + ("Write entropy drawn from RanSMAP measured traces "
                        f"(`{det.get('profiles_file', '')}`, labels "
                        f"`{det.get('label_source')}`, ground truth "
                        f"`{det.get('is_ground_truth')}`). The chi-square half of the "
                        "content test is NOT measured data - see the profiles file."
                        if pm == "ransmap" else
                        "INVENTED payloads (zlib of eleven repeated English words for the "
                        "benign archive, `rng.randbytes` for the ransomware). The content "
                        "test separates these far too easily, so the content-stage numbers "
                        "below measure the generator, not the detector. Kept only as the "
                        "comparison baseline."))
            L.append("")
        L.append("Per run, over the runs at each level: did the run alert at all. These are "
                 "RUN-LEVEL rates with Wilson 95% intervals and their denominators, not the "
                 "window-level TPR and FPR in the next table. `true` is a ceiling, not a result: "
                 "the evaluator hands the detector the answer. `wrong` anchors a benign "
                 "session instead, and is the honest cost measurement.\n")
        L.append("| benign sessions | anchor | keying | run-level detection rate | "
                 "run-level false alarms | names the session |")
        L.append("|---|---|---|---|---|---|")
        for n in levels(R):
            s = R["summary"][str(n)]
            for mode in modes:
                for keyed_by in ("server", "session"):
                    d = s[mode][keyed_by]
                    L.append(f"| {n} | {mode} | {keyed_by} | "
                             f"{ci(d['run_level_detection_rate_ci'])} | "
                             f"{ci(d['run_level_false_alarm_rate_ci'])} | "
                             f"{'yes' if keyed_by == 'session' else 'no'} |")
        L.append("")
        L.append("Per one-second window, session-keyed, with Wilson 95% intervals. These are "
                 "the rates to quote: the per-run figures above are booleans over a handful "
                 "of runs.\n")
        L.append("| benign sessions | anchor | window TPR | window FPR | precision | alerts/hour |")
        L.append("|---|---|---|---|---|---|")
        for n in levels(R):
            for mode in modes:
                w = R["summary"][str(n)][mode]["window_level"]["session"]
                a_h = w["alerts_per_hour"]
                rate = a_h["rate"]
                shown_rate = "-" if rate is None else f"{rate:.1f} [{a_h['lo']:.1f}, {a_h['hi']:.1f}]"
                L.append(f"| {n} | {mode} | {ci(w['tpr'])} | {ci(w['fpr'])} | "
                         f"{ci(w['precision'])} | {shown_rate} |")
        L.append("")
        for mode in modes:
            lats = [(n, R["summary"][str(n)][mode]["detection_latency_s"]) for n in levels(R)]
            shown = [f"{n} benign -> {l['mean']}s (sd {l['sd']})"
                     for n, l in lats if l["mean"] is not None]
            if shown:
                L.append(f"Session-keyed detection latency from the onset of the malicious "
                         f"session, anchor `{mode}`: " + ", ".join(shown))
        L.append("")
        if any(R["summary"][str(n)][m].get("anchors_inapplicable_on_server")
               for n in levels(R) for m in modes):
            L.append("Anchors were supplied for server-keyed runs and could not apply: the "
                     "baseline's key is the constant `SERVER`, not a session, so an anchored "
                     "baseline run is identical to an unanchored one. Recorded as "
                     "`anchors_inapplicable_on_server`.\n")
        if "confidence_sweep" in R:
            worst = str(levels(R)[-1])
            L.append(f"The cost of anchoring against the confidence it is trusted at, at "
                     f"{worst} benign sessions:\n")
            L.append("| anchor | min confidence | run detection | run false alarms | window TPR | window FPR |")
            L.append("|---|---|---|---|---|---|")
            for mode in modes:
                for pt in R["confidence_sweep"][worst][mode]:
                    w = pt["window_level"]
                    L.append(f"| {mode} | {pt['anchor_min_confidence']:.1f} | "
                             f"{pct(pt['session']['run_level_detection_rate'])} | "
                             f"{pct(pt['session']['run_level_false_alarm_rate'])} | "
                             f"{pct(w['tpr']['rate'])} | {pct(w['fpr']['rate'])} |")
            L.append("")

    L.append("## Reading it\n")
    shared = sorted(set(loaded.get("mean_agg", {}).get("config", {}).get("concurrency", []))
                    & set(loaded.get("maxagg", {}).get("config", {}).get("concurrency", [])))
    if "mean_agg" in loaded and "maxagg" in loaded and shared:
        m, x = loaded["mean_agg"], loaded["maxagg"]
        worst_n = str(shared[-1])
        base = "none" if "none" in loaded["mean_agg"]["config"]["anchor_mode"] else \
            loaded["mean_agg"]["config"]["anchor_mode"][0]
        L.append(f"- With the content test on the **mean** of a window's writes, the per-server")
        L.append(f"  baseline collapses under concurrency "
                 f"({pct(m['summary'][worst_n][base]['server']['run_level_detection_rate'])} at "
                 f"{worst_n} benign sessions) while per-session keying holds at "
                 f"{pct(m['summary'][worst_n][base]['session']['run_level_detection_rate'])}. "
                 f"Benign writes drag")
        L.append("  the window's average entropy below the threshold and hide the encryption.")
        L.append(f"- With the content test on the **most encrypted-looking write**, the baseline")
        L.append(f"  recovers "
                 f"({pct(x['summary'][worst_n][base]['server']['run_level_detection_rate'])}). "
                 f"A single")
        L.append("  encrypted burst survives mixing, so per-session keying no longer decides")
        L.append("  whether the encryption is noticed at all.")
        L.append("- **What per-session keying still buys is attribution.** The per-server detector")
        L.append("  can only say that something on the share is encrypting. The design has to emit")
        L.append("  anchor A4 — the encrypting host, the account and the onset time — and a stream")
        L.append("  that mixes every client cannot supply it. Scene recovery needs the same thing.")
        L.append("- That is the honest result to report: per-session keying is about naming the")
        L.append("  session, not about raw detection, once the baseline is implemented fairly.")
    elif "mean_agg" in loaded and "maxagg" in loaded:
        L.append("- Both aggregations were run, but at no shared concurrency level, so they "
                 "cannot be compared. Rerun them with the same `--concurrency`.")
    else:
        L.append("- Run both aggregations to get the full picture: "
                 "`--content-agg mean --tag mean_agg` and `--content-agg max --tag maxagg`.")
    L.append("")

    L.append("## Limits\n")
    L.append("- The operations are generated, not captured from a real file server. Timing,")
    L.append("  sizes and mixes are modelled on what the sources describe.")
    L.append("- The 'ransomware' is a simulator: it writes random bytes to new paths inside its")
    L.append("  own sandbox. No real ransomware, no key handling, no destruction of anything.")
    L.append("- Only one malicious session per run, and one benign mix.")
    L.append("- RanSAP and RanSMAP are real public datasets of storage access patterns and would")
    L.append("  be the next step, but neither contains concurrent client sessions, which is the")
    L.append("  condition being tested here.\n")

    if warnings:
        L.append("## Mismatched runs\n")
        L += warnings
        L.append("")

    out = RESULTS / "BUNDLE.md"
    out.write_text("\n".join(L))
    log(f"wrote {out}")
    log("Send back results/BUNDLE.md and both results/experiment_*.json.")


if __name__ == "__main__":
    main()

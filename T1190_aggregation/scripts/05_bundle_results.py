"""Write results/BUNDLE.md: one compact file that reports the whole run."""
import argparse, json, platform, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import DATA, RESULTS, log, read_jsonl


def fmt(g, field, pct=True):
    if not g or g.get(field) is None:
        return "-"
    d = g[field]
    m, s = d["mean"], d["sd"]
    return f"{m*100:.2f} ± {s*100:.2f}" if pct else f"{m:.4f} ± {s:.4f}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", default="linear")
    a = ap.parse_args()
    p = RESULTS / f"experiment_{a.tag}.json"
    if not p.exists():
        sys.exit(f"{p} not found - run 04_run_experiment.py first")
    R = json.loads(p.read_text())
    cfg, S = R["config"], R.get("summary")
    if not S:
        sys.exit(f"{p} holds the per-seed results but no summary, so 04_run_experiment.py "
                 "did not finish aggregating - re-run it before bundling")

    L = []
    L.append(f"# T1190 aggregation experiment - results ({a.tag})\n")
    L.append("Question: at the same false-positive rate, does alerting on **mean OR max** chunk score")
    L.append("catch diluted web shells that **max only** (Kwon 2026) or **mean only** (Wang et al. 2025) miss?\n")
    L.append("One chunk scorer per seed, held fixed; only the file-level aggregation rule changes.")
    L.append("Thresholds are chosen on the calibration split and applied unchanged to test.\n")

    L.append("## Setup\n")
    L.append(f"- machine: {platform.platform()}, python {platform.python_version()}")
    L.append(f"- scorer: hashed char {cfg['ngram'][0]}-{cfg['ngram'][1]}-grams, 2^{cfg['features']} features, logistic regression")
    L.append(f"- chunks: {cfg['chunk_bytes']} bytes, stride {cfg['stride']}, max {cfg['max_chunks']} per file")
    L.append(f"- seeds: {cfg['seeds']} (base {cfg['seed_base']}), {cfg['train_fraction']:.0%} of train files sampled per seed")
    for name, d in R["splits"].items():
        L.append(f"- {name}: {d['n']} files from {d['sources']}")
    L.append(f"- diluted files: calib {R['n_diluted']['calib']}, test {R['n_diluted']['test']}")
    secs = [r["seconds"] for r in R["runs"]]
    L.append(f"- runtime per seed: {min(secs):.0f}-{max(secs):.0f} s\n")

    L.append("## Test-split results (mean ± sd over seeds, %)\n")
    L.append("| FP budget | rule | FPR | recall: diluted | recall: plain shell | F1 |")
    L.append("|---|---|---|---|---|---|")
    for B, s in S.items():
        for rule in ("mean", "max", "mean_or_max"):
            g = s[rule]
            L.append(f"| {B} | {rule} | {fmt(g,'fpr')} | {fmt(g,'recall_diluted')} | "
                     f"{fmt(g,'recall_normal_shell')} | {fmt(g,'f1')} |")
    L.append("")

    L.append("## Diluted recall, mean_or_max minus max (percentage points)\n")
    L.append("| FP budget | gain | sd | per-seed | paired t-test |")
    L.append("|---|---|---|---|---|")
    for B, s in S.items():
        g = s["diluted_recall_gain_over_max"]
        t = s.get("paired_t_test_vs_max", {})
        tt = f"t={t['t']:.2f}, p={t['p']:.4f}" if "t" in t else t.get("note", t.get("error", "-"))
        if g is None:
            L.append(f"| {B} | - | - | - | {s.get('diluted_recall_gain_over_max_reason', '-')} |")
            continue
        vals = ", ".join(f"{v*100:+.2f}" for v in g["values"])
        L.append(f"| {B} | {g['mean']*100:+.2f} | {g['sd']*100:.2f} | {vals} | {tt} |")
    L.append("")

    L.append("## Diluted recall by achieved injected fraction (first seed, largest budget)\n")
    # "largest" means numerically largest, which is not the insertion order.
    first, big = R["runs"][0], max(S.keys(), key=float)
    L.append("| achieved injected fraction | n | mean | max | mean_or_max |")
    L.append("|---|---|---|---|---|")
    rules = first["budgets"][big]
    # Bins are keyed by range and already in ascending order; largest first reads better.
    key = ("recall_diluted_by_achieved_ratio" if "recall_diluted_by_achieved_ratio"
           in rules["max"] else "recall_diluted_by_ratio")
    for r in reversed(list(rules["max"][key].keys())):
        row = [r, str(rules["max"][key][r]["n"])]
        for rule in ("mean", "max", "mean_or_max"):
            row.append(f"{rules[rule][key][r]['recall']*100:.1f}")
        L.append("| " + " | ".join(row) + " |")
    L.append("")

    A = R.get("auc_summary")
    if A:
        L.append("## Ranking quality, threshold-free (mean ± sd over seeds)\n")
        L.append("| positives | file score | ROC AUC | average precision |")
        L.append("|---|---|---|---|")
        for subset in ("all_positives", "plain_positives", "diluted_positives"):
            if subset not in A:
                continue
            for score in ("mean_score", "max_score"):
                b = A[subset][score]
                L.append(f"| {subset} | {score} | {fmt(b,'roc_auc',pct=False)} | "
                         f"{fmt(b,'average_precision',pct=False)} |")
        L.append("")

    L.append("## Chosen thresholds (per seed, largest budget)\n")
    L.append("| seed | t_mean (mean rule) | t_max (max rule) | mean_or_max (t_mean, t_max) |")
    L.append("|---|---|---|---|")
    for run in R["runs"]:
        b = run["budgets"][big]
        L.append(f"| {run['seed']} | {b['mean']['t_mean']:.4f} | {b['max']['t_max']:.4f} | "
                 f"({b['mean_or_max']['t_mean']:.4f}, {b['mean_or_max']['t_max']:.4f}) |")
    L.append("")

    dr = DATA / "dilution_report.json"
    if dr.exists():
        L.append("## Dilution set construction\n```json")
        L.append(dr.read_text().strip())
        L.append("```\n")

    L.append("## Files to keep\n")
    L.append(f"- `results/experiment_{a.tag}.json` (full, machine readable)")
    L.append(f"- `results/summary_{a.tag}.csv`")
    L.append(f"- `results/scores_{a.tag}.jsonl` (per-file scores, one row per file per seed;"
             " needed for any later ROC/PR curve or other FPR budget)")
    L.append("- `data/split_summary.json`, `data/dilution_report.json`")
    L.append("- this file\n")

    out = RESULTS / f"BUNDLE_{a.tag}.md"
    out.write_text("\n".join(L))
    log(f"wrote {out}")
    log("\nSend this file back: it is small enough to paste, and it sits in the project folder.")


if __name__ == "__main__":
    main()

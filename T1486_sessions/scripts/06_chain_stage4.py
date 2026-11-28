#!/usr/bin/env python3
"""Stage 4 of the five-stage chain, on REAL RanSMAP traces.

The orchestrator (tools/run_chain.py) calls every kit with flat flags; this wrapper
turns that call into 05_overwrite_detector.py's evaluate + emit, then binds the
emitted anchors to stage 5's namespace with tools/rebind_anchors.py, so there is one
code path for binding in the whole chain.

    --tag T --prior P --bridge B [--no-bridge]
    [--anchor-file A3.jsonl] [--emitter-operating-point op.json]
    --anchors-out results/anchors_a4_T.jsonl

Writes results/experiment_T.json and results/operating_point_T.json.

Link A3 (stage 3 -> 4) is RECORDED, NOT CONSUMED, and the result file says so. The
overwrite detector has no content-confirmation gate, so the A3 policy ("accept the
behavioural flag without the content confirmation") has nothing to relax, and
RanSMAP guests share no host or session with the LANL log stage 3 reads. In the
ablation this stage is therefore identical in all three modes by construction; any
difference would be a defect.
"""
import argparse
import importlib.util
import json
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
KIT = HERE.parent
IMPL = KIT.parent
RESULTS = KIT / "results"
spec = importlib.util.spec_from_file_location("ow", HERE / "05_overwrite_detector.py")
ow = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ow)


def count(p):
    p = Path(p)
    return sum(1 for l in p.read_text().splitlines() if l.strip()) if p.exists() else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--tag", required=True)
    ap.add_argument("--prior", type=float, default=0.01)
    ap.add_argument("--bridge", default=None)
    ap.add_argument("--no-bridge", action="store_true")
    ap.add_argument("--anchor-file", default=None, help="A3 anchors (recorded, not consumed)")
    ap.add_argument("--emitter-operating-point", default=None)
    ap.add_argument("--anchors-out", required=True)
    ap.add_argument("--rule", default="R_winshare", choices=["R_winshare", "R_share"])
    ap.add_argument("--scheme", default="LOAO", choices=["LOAO", "LOCO", "STRICT"])
    ap.add_argument("--ttl", type=float, default=3600.0)
    a = ap.parse_args()

    feats = ow.features_path("original")
    if count(feats) < 1400:
        sys.exit(f"{feats} has {count(feats)} runs; extract first:\n"
                 f"  python3 scripts/05_overwrite_detector.py extract --split original")
    if not (RESULTS / "overwrite_frozen.json").exists():
        sys.exit("results/overwrite_frozen.json missing: run evaluate and freeze first")
    ow.cmd_evaluate(argparse.Namespace())
    ow.cmd_emit(argparse.Namespace(rule=a.rule, scheme=a.scheme, prior=a.prior, ttl=a.ttl))
    raw = RESULTS / "anchors_a4_overwrite.jsonl"

    out = KIT / a.anchors_out if not Path(a.anchors_out).is_absolute() else Path(a.anchors_out)
    out.parent.mkdir(parents=True, exist_ok=True)
    binding = {"bridge": a.bridge, "no_bridge": a.no_bridge}
    if a.no_bridge or not a.bridge:
        shutil.copyfile(raw, out)            # subjects stay ransmap:<run>; nothing can match
        binding["what"] = ("anchors passed UNBOUND (subject = the RanSMAP run), so no "
                           "stage-5 host can match them")
    else:
        cmd = [sys.executable, str(IMPL / "tools" / "rebind_anchors.py"), "--in", str(raw),
               "--out", str(out), "--bridge", str(Path(a.bridge).resolve()), "--link", "A4",
               "--consumer-prior", str(a.prior),
               "--reason", "emitter run fresh on real RanSMAP traces; rebinding maps the "
                           "trace subject onto stage 5's host namespace"]
        p = subprocess.run(cmd, capture_output=True, text=True)
        binding.update(rebind_returncode=p.returncode, rebind_stdout_tail=p.stdout[-1500:],
                       rebind_report=str(out) + ".rebind_report.json")
        if p.returncode != 0:
            sys.exit(f"rebind failed:\n{p.stdout}\n{p.stderr}")

    op_src = RESULTS / "operating_point_overwrite.json"
    shutil.copyfile(op_src, RESULTS / f"operating_point_{a.tag}.json")
    ev = json.loads((RESULTS / "overwrite_eval_original.json").read_text())
    mix_p = RESULTS / "overwrite_eval_mix.json"
    mix = json.loads(mix_p.read_text())["rules"].get(a.rule) if mix_p.exists() else None
    res = {
        "source": "real",
        "source_note": "RanSMAP dataset/original (1,439 runs) for the operating point; "
                       "dataset/mix for recall under concurrent benign load",
        "detector": f"high-entropy in-place overwrite, {a.rule} (SSD-Insider's signal, "
                    f"Baek et al. 2018), {a.scheme} held out by application",
        "operating_point_emitted": json.loads(op_src.read_text()),
        "summary": {"original_held_out": {k: ev["rules"][a.rule][a.scheme][k]
                                          for k in ("tp", "fn", "fp", "tn", "tpr", "fpr",
                                                    "lr_plus", "per_app_flagged")},
                    "mix_frozen_threshold": mix},
        "anchor_a3_consumed": {
            "file": a.anchor_file, "n_in_file": count(a.anchor_file) if a.anchor_file else 0,
            "used": False,
            "why": "recorded, not consumed: no content gate for A3 to relax, and RanSMAP "
                   "guests share no host or session with the LANL log. Stage 4 is "
                   "identical in every ablation mode by construction."},
        "upstream_operating_point_received": a.emitter_operating_point,
        "anchor_a4_emitted": {"raw_file": str(raw), "n_raw": count(raw),
                              "file": str(out), "n_passed_on": count(out), **binding},
        "caveats": json.loads(op_src.read_text()).get("caveats", []) + [
            "share rules lose recall when an encryptor, archiver or wiper runs concurrently "
            "(mix: AESCrypt 2/20, Zip 4/20, SDelete 7/20); the operating point overstates "
            "recall there"],
    }
    (RESULTS / f"experiment_{a.tag}.json").write_text(json.dumps(res, indent=1))
    print(f"stage 4: {count(raw)} anchors emitted, {count(out)} passed on to stage 5 "
          f"({'unbound' if a.no_bridge or not a.bridge else 'bound via ' + str(a.bridge)})")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Run all five stages as one chain, so every anchor is a MEASURED hand-off.

Why this script exists
----------------------
Each kit could already emit an anchor and consume one, and `common/bridge.py`
already declared the entity binding between neighbouring kits. What did not
exist was a run in which stage N's own measured operating point produced the
confidence that stage N+1 actually consumed, end to end, across all four links.
Every anchor-consuming result in the repository before this script was produced
one of two ways:

  * on T1021's SYNTHETIC auth generator (the `links`, `chain`, `wired` tags), so
    the data was invented even though the anchor was threaded; or
  * on real data (the `lanl_*` tags) with the anchor's subject and sometimes its
    confidence supplied by hand, so the anchor was invented even though the data
    was real.

So no result had both. This script produces runs that have both: every stage on
its real dataset, and every anchor derived from the previous stage's measured
operating point by the shared rule in common/anchors.py.

What it does NOT fix
--------------------
It cannot make the ENTITY binding real. The five datasets share no entity, so
the identification of one kit's subject with the next kit's subject is still the
declared assumption in common/bridge.json, and three of the four links still
rest on it. The chain report prints, per link, whether the link is
entity-real or declared, and reproduces each binding's stated basis and whether
it was chosen using the consuming kit's ground truth. Read that table before
reading any number in the report.

Modes
-----
  anchored    every link live: stage N's operating point -> stage N+1's anchor
  no-anchor   no stage receives an anchor file at all. This is the ablation
              baseline: the unanchored numbers.
  no-bridge   anchors ARE passed, but the entity binding is off, so no subject
              can match. Must reproduce `no-anchor` exactly; if it does not,
              some anchor is being consumed through a path that does not go
              through the declared binding, which is a defect.

Usage
-----
  python3 tools/run_chain.py --mode anchored --tag chainreal
  python3 tools/run_chain.py --ablation            # runs all three modes
  python3 tools/run_chain.py --mode anchored --stages 3 4 5   # subset
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "tools" / "chain_results"

sys.path.insert(0, str(ROOT))
from common import anchors as anchors_mod          # noqa: E402
from common import bridge as bridge_mod            # noqa: E402


# --------------------------------------------------------------------- stages
# One entry per stage, in execution order. `emits` is the link this stage puts
# out; `consumes` is the link it takes in. `real_args` are the flags that point
# the stage at its REAL dataset rather than a generator - the whole point of the
# chain, so they are on by default and `--synthetic-ok` is needed to drop them.
STAGES = [
    {
        "n": 1, "kit": "T1593_decoys",
        "accepts_emitter_op": False, "technique": "T1593",
        "script": "scripts/02_grade_events.py",
        "consumes": None, "emits": "A1",
        # the decoy log is a real deployment; there is no synthetic mode to avoid
        "real_args": [],
        "real_basis": "live decoy deployment, real wall-clock, real internet sources",
        "result": "results/graded_{tag}.json",
        "result_arg": "--out",
        "op": None,              # stage 1 has no upstream operating point to read
        "emit_arg": "--anchors-out",
        "emit_file": "results/anchors_a1_{tag}.jsonl",
        "no_anchor_flag": "--no-anchors",
    },
    {
        "n": 2, "kit": "T1190_aggregation",
        "accepts_emitter_op": False, "technique": "T1190",
        "script": "scripts/04_run_experiment.py",
        "consumes": "A1", "emits": "A2",
        "real_args": [],         # the corpus IS the real webshell/benign corpus
        "real_basis": "real PHP corpus: WordPress/Joomla/Drupal core and the "
                      "tennc + JohnTroony webshell collections",
        "result": "results/experiment_{tag}.json",
        "result_arg": None,
        "op": "results/operating_point_{tag}.json",
        "emit_arg": "--anchors-out",
        "emit_file": "results/anchors_a2_{tag}.jsonl",
        # NOT "--no-anchors": in T1190 that flag means "emit no A2 anchors", so
        # passing it to go unanchored on A1 silently killed link A2 (found in the
        # first fresh stage-2 run, 28 Oct). T1190 is unanchored on A1 simply by
        # receiving no --anchor-file.
        "no_anchor_flag": None,
    },
    {
        "n": 3, "kit": "T1021_anchor",
        "accepts_emitter_op": True, "technique": "T1021",
        "script": "scripts/02_run_experiment.py",
        "consumes": "A2", "emits": "A3",
        # reads data/auth.jsonl, built from LANL by 01_make_auth_data.py. The per-logon
        # dump is switched off for the chain: 33.7 GB per run on the 8-day window, and
        # nothing downstream reads it (every chain number is in experiment_<tag>.json).
        # --budget 1000: the setting the paper's A3 operating point comes from
        # (experiment_lanl_d8_b1000). At the kit default of 9 a day it catches 0 of 10
        # paths and its LR+ is refused, which the paper also reports, but then A3 can
        # never carry anything. The first chain attempt (tag real28) ran at 9.
        "real_args": ["--logons-file", "none", "--budget", "1000"],
        "real_basis": ("LANL auth.txt.gz window with the published redteam.txt "
                       "labels; data/auth_meta.json records which window. NOTE: if "
                       "that metadata's derived_from says the window was chosen for "
                       "red-team density, the window itself is a LABEL-INFORMED "
                       "choice and every figure from it inherits that."),
        "result": "results/experiment_{tag}.json",
        "result_arg": None,
        "op": "results/operating_point_{tag}.json",
        "emit_arg": "--anchors-out",
        "emit_file": "results/anchors_a3_{tag}.jsonl",
        "no_anchor_flag": None,  # T1021 takes no anchor file at all to go unanchored
    },
    {
        "n": 4, "kit": "T1486_sessions",
        "accepts_emitter_op": True, "technique": "T1486",
        # 28 Oct: was scripts/01_run_experiment.py --payload-model ransmap (simulated
        # sessions, synthesised chi-square; refused at LR+ 1.16e-08). Now the
        # high-entropy in-place overwrite detector on the real traces. A3 is recorded,
        # not consumed - see the wrapper's docstring.
        "script": "scripts/06_chain_stage4.py",
        "consumes": "A3", "emits": "A4",
        "real_args": ["--rule", "R_winshare"],
        "real_basis": "RanSMAP dataset/original ata_write + ata_read traces (Hirano and "
                      "Kobayashi 2025), 1,439 real runs, held out by application; signal "
                      "after SSD-Insider (Baek et al. 2018). No simulated sessions.",
        "result": "results/experiment_{tag}.json",
        "result_arg": None,
        "op": "results/operating_point_{tag}.json",
        "emit_arg": "--anchors-out",
        "emit_file": "results/anchors_a4_{tag}.jsonl",
        "no_anchor_flag": None,
    },
    {
        "n": 5, "kit": "T1070_logchain",
        "accepts_emitter_op": False, "technique": "T1070",
        "script": "scripts/01_run_scenarios.py",
        "consumes": "A4", "emits": None,
        "real_args": ["--source", "real"],
        "real_basis": "EVTX-to-MITRE-Attack Windows Security records (CC0) supply the "
                      "event bodies; the removal and the collector loss are injected",
        "result": "results/experiment_{tag}.json",
        "result_arg": None,
        "op": "results/operating_point_{tag}.json",
        "emit_arg": None,
        "emit_file": None,
        "no_anchor_flag": None,
    },
]

MODES = ("anchored", "no-anchor", "no-bridge")


def log(msg: str = "") -> None:
    print(msg, flush=True)


# ------------------------------------------------------------- link reality
def link_reality(bridge_path: Path | None = None) -> dict:
    """Per link: is the entity binding real, or declared?

    A link is entity-real only if the emitting and consuming kits read the SAME
    dataset, so the subject string means the same thing on both sides without any
    binding. None of the five kits currently share a dataset, so every link is
    declared; this function reads the bindings rather than asserting that, so if a
    future kit pair does share one the report changes by itself.
    """
    bl = bridge_mod.Bridge.load(bridge_path) if bridge_path else bridge_mod.Bridge.load()
    out = {}
    kit_of_stage = {s["n"]: s["kit"] for s in STAGES}
    dataset_of_kit = {s["kit"]: s["real_basis"] for s in STAGES}
    for link, (from_stage, to_stage) in anchors_mod.LINKS.items():
        from_kit, to_kit = kit_of_stage[from_stage], kit_of_stage[to_stage]
        # entity-real means the two stages read the SAME dataset, so the subject
        # needs no binding. Compared rather than asserted, so that if a future kit
        # pair does share a dataset this report changes on its own.
        same = (from_kit != to_kit
                and dataset_of_kit[from_kit] == dataset_of_kit[to_kit])
        bindings = [asdict_binding(b) for b in bl.bindings if b.link == link]
        gt = [b for b in bindings if "ground_truth_derived" in (b.get("basis") or "")]
        out[link] = {
            "from_stage": from_stage, "to_stage": to_stage,
            "from_kit": from_kit, "to_kit": to_kit,
            "from_dataset": dataset_of_kit[from_kit],
            "to_dataset": dataset_of_kit[to_kit],
            "same_dataset": same,
            "entity_real": same,
            "why": (("the two kits read the same dataset, so a subject string means "
                     "the same thing on both sides and the binding is not needed")
                    if same else
                    ("the emitting and consuming kits read different datasets, so no "
                     "subject string means the same thing on both sides; the "
                     "identification is the declared binding below")),
            "n_bindings": len(bindings),
            "n_ground_truth_derived": len(gt),
            "bindings": bindings,
        }
    return out


def asdict_binding(b) -> dict:
    d = {}
    for f in ("link", "from_kit", "from_subject_kind", "from_subject", "to_kit",
              "to_subject_kind", "to_subject", "basis", "note", "to_valid_from",
              "to_ttl_seconds", "to_time_basis"):
        d[f] = getattr(b, f, None)
    return d


# ------------------------------------------------------------------ running
def build_argv(stage: dict, mode: str, tag: str, prior: float,
               prev: dict | None, synthetic_ok: bool,
               bridge_path: str | None = None,
               anchor_override: str | None = None) -> list[str]:
    kit = ROOT / stage["kit"]
    argv = [sys.executable, "-u", stage["script"], "--tag", tag, "--prior", str(prior)]
    argv_note: list[str] = []

    if not synthetic_ok:
        argv += stage["real_args"]

    # Every kit exposes --bridge via bridge.add_arguments. Not forwarding it meant
    # the report described common/bridge_real.json while the kits loaded
    # common/bridge.json, so a match could be reported against bindings that were
    # never loaded.
    if bridge_path:
        argv += ["--bridge", str(Path(bridge_path).resolve())]

    if stage["result_arg"]:
        argv += [stage["result_arg"], stage["result"].format(tag=tag)]

    # ---- consuming side
    if stage["consumes"]:
        if mode == "no-anchor":
            if stage["no_anchor_flag"]:
                argv.append(stage["no_anchor_flag"])
            # kits without the flag go unanchored simply by receiving no --anchor-file
        elif prev is None:
            raise SystemExit(
                f"stage {stage['n']} consumes {stage['consumes']} but no previous stage "
                f"ran. Run the stages in order, or use --mode no-anchor.")
        elif prev.get("returncode") not in (0, None):
            raise SystemExit(
                f"stage {stage['n']} consumes {stage['consumes']} but stage "
                f"{prev['stage']} did not succeed (returncode "
                f"{prev.get('returncode')!r}). Fix that stage before continuing; "
                f"running on from here would record its crash as an absence of "
                f"evidence.")
        elif not prev.get("emit_abs"):
            # The upstream stage ran and DETECTED NOTHING, so it had nothing to
            # anchor. That is not the same as the ablation: the link is live, the
            # evidence is simply absent. Run unanchored and say which it was, because
            # a reader must not mistake "no anchor was available" for "anchors do not
            # help". The real decoy log is the live case: 1455 events, no graded use.
            upstream_emitted = (prev.get("emitted") or {}).get("n", 0)
            rec_note = (f"link {stage['consumes']} carried nothing: stage {prev['stage']} "
                        f"({prev['technique']}) emitted {upstream_emitted} anchors, so "
                        f"there was no evidence to pass. Running this stage unanchored. "
                        f"This is an absence of upstream detection, NOT the ablation.")
            argv_note.append(rec_note)
            if stage["no_anchor_flag"]:
                argv.append(stage["no_anchor_flag"])
        else:
            src = anchor_override or prev["emit_abs"]
            if anchor_override:
                argv_note.append(
                    f"consuming anchor file {anchor_override} supplied by "
                    f"--anchor-override instead of stage {prev['stage']}'s own "
                    f"{prev['emit_abs']}; use this only for a file rebound into this "
                    f"consumer's namespace by tools/rebind_anchors.py, whose "
                    f"rebind_report records the provenance.")
            argv += ["--anchor-file", str(Path(src).resolve())]
            # confidence must be DERIVED from the emitter's measurement, never stated
            # only two of the five scripts expose this flag; the others derive
            # their confidence at emit time inside the anchor record itself
            if stage.get("accepts_emitter_op") and prev.get("op_abs"):
                argv += ["--emitter-operating-point", prev["op_abs"]]
            if mode == "no-bridge":
                argv.append("--no-bridge")

    # ---- emitting side
    if stage["emit_arg"]:
        argv += [stage["emit_arg"], stage["emit_file"].format(tag=tag)]

    return argv, argv_note


def run_stage(stage: dict, mode: str, tag: str, prior: float, prev: dict | None,
              synthetic_ok: bool, dry: bool, timeout: int,
              bridge_path: str | None = None,
              anchor_override: str | None = None) -> dict:
    kit = ROOT / stage["kit"]
    argv, argv_note = build_argv(stage, mode, tag, prior, prev, synthetic_ok,
                                 bridge_path, anchor_override)
    rec = {
        "stage": stage["n"], "kit": stage["kit"], "technique": stage["technique"],
        "consumes": stage["consumes"], "emits": stage["emits"],
        "mode": mode, "cwd": str(kit),
        "argv": argv,
        "command": " ".join(argv),
        "real_data": not synthetic_ok,
        "real_basis": stage["real_basis"],
        # symmetric with the reuse path, so a reader never has to infer it
        "fresh_measurement": True,
        "link_notes": argv_note,
        "consumed_anchor_file": next((argv[i+1] for i, x in enumerate(argv)
                                      if x == "--anchor-file"), None),
    }
    # AnchorStore.emit opens the file in append mode and no kit truncates it, so
    # re-running a stage under the same tag used to double its anchors silently.
    if not dry and stage["emit_file"]:
        _em = kit / stage["emit_file"].format(tag=tag)
        if _em.exists():
            _em.unlink()
            rec["emit_file_truncated_before_run"] = True

    if dry:
        rec["skipped"] = "dry run"
        # so the NEXT stage can still be planned, advertise where this stage
        # would have written its hand-off files
        if stage["emit_file"]:
            rec["emit_abs"] = str((kit / stage["emit_file"].format(tag=tag)).resolve())
        if stage["op"]:
            rec["op_abs"] = str((kit / stage["op"].format(tag=tag)).resolve())
        return rec

    log(f"\n--- stage {stage['n']} {stage['technique']} ({stage['kit']}) [{mode}]")
    log(f"    {' '.join(argv)}")
    t0 = time.time()
    try:
        p = subprocess.run(argv, cwd=kit, capture_output=True, text=True,
                           timeout=timeout)
        rec["returncode"] = p.returncode
        rec["stdout_tail"] = p.stdout[-4000:]
        rec["stderr_tail"] = p.stderr[-4000:]
    except subprocess.TimeoutExpired as e:
        # NOT None: None is the dry-run sentinel, and the completion guard treats it
        # as success, so a timed-out stage used to leave a clean-looking report.
        rec["returncode"] = "timeout"
        rec["timeout_seconds"] = timeout
        rec["error"] = f"timed out after {timeout}s"
        rec["stdout_tail"] = (e.stdout or b"")[-4000:] if isinstance(e.stdout, bytes) else (e.stdout or "")[-4000:]
    rec["wall_seconds"] = round(time.time() - t0, 1)
    log(f"    exit={rec.get('returncode')} in {rec['wall_seconds']}s")

    # ---- read back what the stage actually produced, from ITS OWN files
    res_p = kit / stage["result"].format(tag=tag)
    rec["result_file"] = str(res_p)
    rec["result_exists"] = res_p.exists()
    if res_p.exists():
        try:
            rec["result_summary"] = summarise_result(json.loads(res_p.read_text()))
        except Exception as e:
            rec["result_summary_error"] = str(e)

    if stage["op"]:
        op_p = kit / stage["op"].format(tag=tag)
        rec["op_file"] = str(op_p)
        rec["op_exists"] = op_p.exists()
        if op_p.exists():
            rec["op_abs"] = str(op_p.resolve())
            try:
                rec["operating_point"] = json.loads(op_p.read_text())
            except Exception as e:
                rec["op_read_error"] = str(e)

    if stage["emit_file"]:
        em_p = kit / stage["emit_file"].format(tag=tag)
        rec["emit_file_path"] = str(em_p)
        rec["emit_exists"] = em_p.exists()
        if em_p.exists():
            rec["emit_abs"] = str(em_p.resolve())
            st = anchors_mod.AnchorStore.load(em_p)
            rec["emitted"] = st.summary()
            rec["emitted_confidences"] = sorted({round(a.confidence, 6) for a in st})
            rec["emitted_derived_from_measurement"] = all(
                "operating_point" in (a.evidence or {}) for a in st) if len(st) else None
    return rec


def summarise_result(d: dict) -> dict:
    """Pull the few fields that matter for the chain out of a kit's result file.

    Deliberately shallow and key-driven: the kits' result schemas differ, and
    guessing at numbers would be worse than reporting that a key was absent.
    """
    keep = ("config", "data", "source", "source_note", "corpus",
            "anchor_setup", "anchor_source", "results",
            "anchor_a1_consumed", "anchor_a2_consumed", "anchor_a3_consumed",
            "anchor_a4_consumed", "anchor_a2_emitted", "anchor_a3_emitted",
            "anchor_a4_emitted", "operating_point_emitted", "operating_point_refused",
            "operating_point_note", "bridge", "assumption_check", "structural_note",
            "alerts", "grades", "summary", "totals")
    out = {}
    for k in keep:
        if k in d:
            v = d[k]
            out[k] = v
    out["_all_keys"] = sorted(d)
    return out


# -------------------------------------------------------------------- report
def chain_report(stage_recs: list[dict], mode: str, tag: str, prior: float,
                 reality: dict, bridge_path: str | None = None) -> dict:
    links = {}
    by_stage = {r["stage"]: r for r in stage_recs}
    for link, (fs, ts) in anchors_mod.LINKS.items():
        em, co = by_stage.get(fs), by_stage.get(ts)
        if em is None or co is None:
            continue
        op = em.get("operating_point") or {}
        consumed_key = f"anchor_{link.lower()}_consumed"
        consumed = (co.get("result_summary") or {}).get(consumed_key)
        links[link] = {
            "emitting_stage": fs, "consuming_stage": ts,
            "emitter_technique": em["technique"], "consumer_technique": co["technique"],
            "emitter_operating_point": {
                "tpr": op.get("tpr"), "fpr": op.get("fpr"),
                "effective_fpr": op.get("effective_fpr"),
                "lr_plus": op.get("lr_plus"),
                "lr_plus_refused": op.get("lr_plus_refused"),
                "fpr_is_floored": op.get("fpr_is_floored"),
                "n_pos": op.get("n_pos"), "n_neg": op.get("n_neg"),
            },
            "prior": prior,
            "anchors_emitted": (em.get("emitted") or {}).get("n"),
            "emitted_confidences": em.get("emitted_confidences"),
            "confidence_derived_from_measurement": em.get("emitted_derived_from_measurement"),
            "consumer_report": consumed,
            "policy": anchors_mod.CONSUMER_POLICY.get(link),
            "entity_real": reality[link]["entity_real"],
            "n_ground_truth_derived_bindings": reality[link]["n_ground_truth_derived"],
            # D17: whether either end of this link was a fresh measurement must be
            # visible in the link row, not only in stages[]
            "emitter_was_reused": bool(em.get("reused")),
            "emitter_fresh_measurement": em.get("fresh_measurement"),
            "emitter_real_data": em.get("real_data"),
            "emitter_reuse_warning": em.get("reuse_warning"),
            "confidence_chain_broken_here": bool(em.get("confidence_chain_broken_here")),
        }
    failed = [r["stage"] for r in stage_recs
              if r.get("returncode") not in (0, None)]
    expected = {st["n"] for st in STAGES}
    ran = {r["stage"] for r in stage_recs}
    broken = sorted(k for k, v in links.items()
                    if v.get("confidence_chain_broken_here"))
    n_gt = sum(v["n_ground_truth_derived"] for v in reality.values())
    return {
        "mode": mode, "tag": tag, "prior": prior,
        # D1: a report must say on its face whether the chain actually completed
        "chain_complete": (not failed and ran >= expected),
        "stages_failed": failed,
        "stages_run": sorted(ran),
        "stages_missing": sorted(expected - ran),
        "stages_reused": sorted(r["stage"] for r in stage_recs if r.get("reused")),
        "confidence_chain_broken_at_links": broken,
        "every_confidence_is_a_measurement": not broken,
        "bridge_file_passed_to_kits": (str(Path(bridge_path).resolve())
                                       if bridge_path else None),
        "anchor_overrides": {r["stage"]: n for r in stage_recs
                             for n in r.get("link_notes", [])
                             if "anchor-override" in n},
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "machine": f"{platform.platform()}, python {platform.python_version()}",
        "honesty_note": (
            ("Every confidence in this report is derived from the emitting stage's own "
             "measured operating point by the rule in common/anchors.py."
             if not broken else
             "NOT every confidence in this report is a measurement: at link(s) "
             + ", ".join(broken) + " the emitting stage is a REUSED run whose own "
             "anchor confidence was hand-set, so anchors descending from it are "
             "asserted, not measured. See links[*].emitter_reuse_warning.")
            + " The ENTITY binding between neighbouring kits is declared, not real: "
            "see link_reality, and "
            + (bridge_path or "common/bridge.json") +
            f" for each binding's basis. {n_gt} binding(s) there were chosen using the "
            "consuming kit's ground truth and are marked in their own basis text; "
            "results that depend on them are a ceiling, not a finding. Separately, "
            "stage 3's evaluation WINDOW was chosen for red-team density, which is a "
            "property of the labels: see T1021_anchor/data/auth_meta.json "
            "derived_from.why_this_window. That is a label-informed choice and is not "
            "counted among the bindings above."),
        "reused_stages": {r["stage"]: {"tag": r.get("reuse_tag"),
                                       "reason": r.get("reuse_reason")}
                          for r in stage_recs if r.get("reused")},
        "stages": stage_recs,
        "links": links,
        "link_reality": reality,
    }


# ------------------------------------------------------------------- reuse
# A stage can be REUSED instead of re-executed: its recorded result, measured
# operating point and emitted anchors from an earlier tag are taken as this
# chain's hand-off. This exists because T1190's chunk scorer is scikit-learn and
# scikit-learn cannot be installed on this machine (the package index is not
# reachable), while a real sklearn run of that stage over the real corpus already
# exists under the tag `linear`. Re-running it with the numpy stand-in would
# replace a measurement with an approximation the kit itself refuses to call a
# measurement, which is worse than reusing the measurement and saying so.
#
# A reused stage is NOT a fresh measurement and is labelled as such everywhere,
# with the file, its size, mtime and SHA-256 recorded so a reader can check that
# the artefact consumed here is the one the earlier run produced.

# candidate names an emitted-anchor file may carry, per kit
REUSE_EMIT_CANDIDATES = {
    "T1593_decoys":      ["results/anchors_a1_{tag}.jsonl", "results/anchors_{tag}.jsonl"],
    "T1190_aggregation": ["results/anchors_{tag}.jsonl", "results/anchors_a2_{tag}.jsonl"],
    "T1021_anchor":      ["results/anchors_a3_{tag}.jsonl", "results/anchors_{tag}.jsonl"],
    "T1486_sessions":    ["results/anchors_a4_{tag}.jsonl", "results/anchors_{tag}.jsonl"],
}


def provenance(q: Path) -> dict:
    import hashlib
    h = hashlib.sha256()
    with q.open("rb") as f:
        for blk in iter(lambda: f.read(1 << 20), b""):
            h.update(blk)
    st = q.stat()
    return {"path": str(q), "bytes": st.st_size,
            "mtime_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(st.st_mtime)),
            "sha256": h.hexdigest()}


def reuse_stage(stage: dict, reuse_tag: str, reason: str) -> dict:
    kit = ROOT / stage["kit"]
    rec = {
        "stage": stage["n"], "kit": stage["kit"], "technique": stage["technique"],
        "consumes": stage["consumes"], "emits": stage["emits"],
        "mode": "reused", "cwd": str(kit),
        "reused": True, "reuse_tag": reuse_tag, "reuse_reason": reason,
        "argv": None, "command": None,
        "fresh_measurement": False,
        # real_data and real_basis are filled in BELOW from the reused run's own
        # config. Hardcoding True here claimed a stage read real data when its
        # recorded config said otherwise.
        "real_data": None, "real_basis": None,
        "link_notes": [f"stage {stage['n']} was NOT re-executed in this chain; its "
                       f"recorded run under tag '{reuse_tag}' supplies the hand-off. "
                       f"Reason: {reason}"],
        "returncode": 0, "wall_seconds": 0.0,
    }
    res_p = kit / stage["result"].format(tag=reuse_tag)
    rec["result_file"] = str(res_p)
    rec["result_exists"] = res_p.exists()
    if res_p.exists():
        rec["result_provenance"] = provenance(res_p)
        try:
            _d = json.loads(res_p.read_text())
            rec["result_summary"] = summarise_result(_d)
            cfg = _d.get("config") or {}
            rec["reused_config"] = {k: cfg.get(k) for k in (
                "payload_model", "source", "seeds", "seed_base", "concurrency",
                "duration", "negative_runs", "records", "budget", "scorer",
                "anchor_confidence", "emitter_operating_point", "tag")}
            # what did that run actually read?
            src = _d.get("source") or cfg.get("source") or cfg.get("payload_model")
            synthetic_markers = {"synthetic", "simulated", None}
            rec["real_data"] = bool(src) and src not in synthetic_markers
            rec["real_basis"] = (
                f"reused run's own config says source/payload = {src!r}"
                + ("" if rec["real_data"] else
                   "  -- NOT real data: this stage's reused run used a synthetic or "
                   "simulated source, so the stage's declared real basis "
                   f"({stage['real_basis']!r}) does NOT apply to it"))
            # a reused run whose own anchor confidence was hand-set cannot support
            # any claim that every confidence in the chain is a measurement
            if cfg.get("anchor_confidence") is not None:
                rec["reuse_warning"] = (
                    f"the reused run was given a HAND-SET anchor_confidence of "
                    f"{cfg['anchor_confidence']} and no --emitter-operating-point, so "
                    f"its own input anchor was asserted, not measured. Any anchor it "
                    f"emitted inherits that. This stage cannot support an "
                    f"'every confidence is measured' claim.")
                rec["confidence_chain_broken_here"] = True
        except Exception as e:
            rec["result_summary_error"] = str(e)
    if stage["op"]:
        op_p = kit / stage["op"].format(tag=reuse_tag)
        rec["op_exists"] = op_p.exists()
        if op_p.exists():
            rec["op_abs"] = str(op_p.resolve())
            rec["op_provenance"] = provenance(op_p)
            rec["operating_point"] = json.loads(op_p.read_text())
        else:
            raise SystemExit(f"cannot reuse stage {stage['n']}: no operating point at {op_p}")
    for cand in REUSE_EMIT_CANDIDATES.get(stage["kit"], []):
        em_p = kit / cand.format(tag=reuse_tag)
        if em_p.exists():
            rec["emit_abs"] = str(em_p.resolve())
            rec["emit_provenance"] = provenance(em_p)
            st = anchors_mod.AnchorStore.load(em_p)
            rec["emitted"] = st.summary()
            rec["emitted_confidences"] = sorted({round(a.confidence, 6) for a in st})
            rec["emitted_derived_from_measurement"] = all(
                "operating_point" in (a.evidence or {}) for a in st) if len(st) else None
            # the declared validity window the consumer will enforce
            if len(st):
                rec["emitted_window"] = {
                    "valid_from_min": min(a.valid_from for a in st),
                    "valid_until_max": max(a.valid_until for a in st),
                }
            break
    if stage["emits"] and not rec.get("emit_abs"):
        raise SystemExit(f"cannot reuse stage {stage['n']}: no emitted anchor file found "
                         f"for tag {reuse_tag} among "
                         f"{REUSE_EMIT_CANDIDATES.get(stage['kit'])}")
    return rec


def state_path(out_dir: Path, tag: str) -> Path:
    return out_dir / f"state_{tag}.json"


def load_state(out_dir: Path, tag: str) -> list[dict]:
    q = state_path(out_dir, tag)
    if not q.exists():
        return []
    try:
        return json.loads(q.read_text())
    except Exception:
        return []


def save_state(out_dir: Path, tag: str, recs: list[dict]) -> None:
    state_path(out_dir, tag).write_text(json.dumps(recs, indent=2, default=str))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--mode", choices=MODES, default="anchored")
    ap.add_argument("--ablation", action="store_true",
                    help="run every mode in turn: the anchored chain, the unanchored "
                         "baseline, and the binding-off control")
    ap.add_argument("--tag", default="chainreal")
    ap.add_argument("--prior", type=float, default=0.01)
    ap.add_argument("--stages", nargs="*", type=int, default=None,
                    help="run only these stage numbers (for resuming a long chain)")
    ap.add_argument("--synthetic-ok", action="store_true",
                    help="drop the real-data flags. Only for a fast smoke test; a "
                         "chain run this way says nothing about real data.")
    ap.add_argument("--timeout", type=int, default=14400,
                    help="per-stage timeout in seconds")
    ap.add_argument("--bridge", default=None)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--reuse", nargs="*", default=[],
                    help="stages to take from an earlier run instead of executing, as "
                         "N=TAG (e.g. 2=linear). Use when a stage cannot be re-run on "
                         "this machine; the report labels it as not a fresh measurement.")
    ap.add_argument("--anchor-override", nargs="*", default=[],
                    help="N=PATH: feed stage N this anchor file instead of the "
                         "upstream stage's own. For an anchor rebound into the "
                         "consumer's namespace by tools/rebind_anchors.py; recorded "
                         "in the stage's link_notes.")
    ap.add_argument("--reuse-reason", default="",
                    help="why those stages are reused; recorded verbatim in the report")
    ap.add_argument("--out-dir", default=None)
    a = ap.parse_args()

    out_dir = Path(a.out_dir) if a.out_dir else RESULTS
    out_dir.mkdir(parents=True, exist_ok=True)

    reality = link_reality(Path(a.bridge) if a.bridge else None)

    override_map: dict[int, str] = {}
    for spec in a.anchor_override:
        if "=" not in spec:
            raise SystemExit(f"--anchor-override takes N=PATH, got {spec!r}")
        k, v = spec.split("=", 1)
        override_map[int(k)] = v

    reuse_map: dict[int, str] = {}
    for spec in a.reuse:
        if "=" not in spec:
            raise SystemExit(f"--reuse takes N=TAG, got {spec!r}")
        k, v = spec.split("=", 1)
        reuse_map[int(k)] = v

    modes = list(MODES) if a.ablation else [a.mode]
    written = []
    for mode in modes:
        tag = f"{a.tag}_{mode.replace('-', '')}"
        chosen = [s for s in STAGES if a.stages is None or s["n"] in a.stages]
        log(f"\n================ chain: mode={mode} tag={tag} "
            f"stages={[s['n'] for s in chosen]}")

        # Resume: earlier stages of this same tag may have run in an earlier
        # invocation (the chain takes longer than one shell session allows). Their
        # recorded hand-off is the real one, so it is reloaded rather than refetched.
        recs = [] if a.dry_run else load_state(out_dir, tag)
        recs = [r for r in recs if r["stage"] not in {s["n"] for s in chosen}]
        recs.sort(key=lambda r: r["stage"])
        by_stage = {r["stage"]: r for r in recs}

        for st in chosen:
            prev = by_stage.get(st["n"] - 1)
            # a predecessor that is marked --reuse but was not run in this
            # invocation is materialised from its earlier tag, so a subset of
            # stages can be run without re-executing the ones upstream
            if prev is None and (st["n"] - 1) in reuse_map:
                pstage = next(x for x in STAGES if x["n"] == st["n"] - 1)
                prev = reuse_stage(pstage, reuse_map[pstage["n"]],
                                   a.reuse_reason or "not re-runnable on this machine")
                log(f"\n--- stage {pstage['n']} {pstage['technique']} REUSED from tag "
                    f"'{reuse_map[pstage['n']]}' (predecessor; not a fresh measurement)")
                recs.append(prev)
                by_stage[pstage["n"]] = prev
                recs.sort(key=lambda x: x["stage"])
            if (st["consumes"] and prev is None and mode != "no-anchor"
                    and st["n"] not in reuse_map):
                raise SystemExit(
                    f"stage {st['n']} consumes {st['consumes']} but stage {st['n']-1} "
                    f"has no recorded run for tag {tag}. Run it first: "
                    f"--tag {a.tag} --stages {st['n']-1}")
            if st["n"] in reuse_map:
                r = reuse_stage(st, reuse_map[st["n"]], a.reuse_reason or
                                "not re-runnable on this machine")
                log(f"\n--- stage {st['n']} {st['technique']} REUSED from tag "
                    f"'{reuse_map[st['n']]}' (not a fresh measurement)")
            else:
                r = run_stage(st, mode, tag, a.prior, prev, a.synthetic_ok,
                              a.dry_run, a.timeout, a.bridge,
                              override_map.get(st["n"]))
            recs.append(r)
            by_stage[st["n"]] = r
            recs.sort(key=lambda x: x["stage"])
            if not a.dry_run:
                save_state(out_dir, tag, recs)
            if r.get("returncode") not in (0, None) and not a.dry_run:
                log(f"    stage {st['n']} FAILED; stopping this mode")
                break
        rep = chain_report(recs, mode, tag, a.prior, reality, a.bridge)
        p = out_dir / f"chain_{tag}.json"
        p.write_text(json.dumps(rep, indent=2, sort_keys=False, default=str))
        log(f"\nwrote {p}")
        written.append(str(p))

    log("\n".join(["", "chain reports:"] + written))


if __name__ == "__main__":
    main()

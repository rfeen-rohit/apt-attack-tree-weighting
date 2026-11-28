"""Does keying the stream by client session survive concurrent benign work?

Compared, on exactly the same operations:
  server-keyed   every client's activity in one stream (the baseline)
  session-keyed  one stream per client session (the design)

and, for the session-keyed detector, under three anchor settings, as T1021 reports
them:

  none     no anchor from stage 3 (the baseline for the anchor question)
  true     the anchor names the session that really is encrypting. A CEILING, not a
           result: the evaluator is handing the detector the answer.
  wrong    the anchor names a benign session instead. This is the honest cost
           measurement: what does relaxing the content test cost when stage 3
           merely suspected the wrong client?

Every rate is reported twice: per run, as before, and per one-second window with a
Wilson 95% interval, because a per-run rate over five runs can only take the values
0, 0.2, 0.4 ... and is comparable with nothing published.
"""
import argparse, json, random, statistics, sys
from collections import defaultdict
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
# The shared anchor record lives in common/anchors.py. The kit has
# its own scripts/common.py, which shadows the package name on sys.path, so the
# module's own directory is what gets added.
sys.path.append(str(Path(__file__).resolve().parents[2] / "common"))
from common import RESULTS, log, save_json, wilson
from anchors import (Anchor, AnchorError, AnchorStore, CONSUMER_POLICY, OperatingPoint,
                     confidence_from_operating_point, confidence_grid, policy_for)
import bridge
import detect, workload

RANSOM_KINDS = {"ransomware", "ransomware_intermittent"}
# "loaded" is the fourth setting: the anchors stage 3 ACTUALLY emitted, read from a
# file, instead of the three the evaluator synthesises from `truth` below.
ANCHOR_MODES = ("none", "true", "wrong", "loaded")
LINK_IN = "A3"
LINK_OUT = "A4"


def check_kind(store, kind, link):
    """Refuse an anchor whose link does not license this subject kind.

    T1021 has done this since the anchor module landed; this kit did not, so an A4
    record in an A3 file would have been matched on 'session' and relaxed under A4's
    policy. Every anchor in the store is checked once, at load, which is louder than
    discovering it per window.
    """
    for anc in store:
        requires = policy_for(anc)["requires"]
        if anc.link == link and requires != kind:
            raise AnchorError(
                f"link {anc.link} licenses relaxation only against subject_kind "
                f"{requires!r}, but this kit matches on {kind!r}")
        if anc.link != link:
            raise AnchorError(
                f"the anchor file holds a {anc.link} record (subject_kind "
                f"{anc.subject_kind!r}, subject {anc.subject!r}). This kit consumes "
                f"{link} only; a stray anchor of another link would be matched under "
                f"the wrong policy, so it is refused rather than filtered.")


def kind_of(truth, key):
    return (truth.get(key) or {}).get("kind")


def ransom_sessions(truth):
    return [k for k in truth if kind_of(truth, k) in RANSOM_KINDS]


def score(res, truth, keyed_by):
    """True/false positives at session level. The server-keyed baseline has one
    stream, so it can only say 'something is happening here', never which client."""
    if keyed_by == "server":
        alerted = res["per_key"].get("SERVER", {}).get("alert", False)
        has_ransom = bool(ransom_sessions(truth))
        return {
            "granularity": "server",
            "alerted": bool(alerted),
            "true_positive": bool(alerted and has_ransom),
            "false_positive": bool(alerted and not has_ransom),
            "identifies_session": False,
            "detected_sessions": [], "false_positive_sessions": [],
        }
    det = [k for k, v in res["per_key"].items() if v["alert"]]
    tp = [k for k in det if kind_of(truth, k) in RANSOM_KINDS]
    fp = [k for k in det if kind_of(truth, k) not in RANSOM_KINDS]
    return {
        "granularity": "session",
        "alerted": bool(det),
        "true_positive": bool(tp),
        "false_positive": bool(fp),
        "identifies_session": True,
        "detected_sessions": tp, "false_positive_sessions": fp,
    }


# ------------------------------------------------------------------- anchors
def make_store(mode, truth, path, rng, ttl, confidence, seed, n_benign,
               operating_point=None, prior=None, in_store=None):
    """Emit this run's A3 anchors as shared anchor records, or return None.

    An anchor is emitted at the onset of the session it names and expires `ttl`
    seconds later, so it cannot be applied to windows that predate the suspicion.
    One store per run, appending to one file: a store carries only its own run's
    anchors, so a session id that recurs across runs cannot match the wrong one.

    With `operating_point` and `prior` the confidence is COMPUTED from what stage 3
    measured about itself, by the shared rule in common/anchors.py, and its inputs are
    recorded in the anchor's evidence. `confidence` is then unused; it remains only for
    the fallback case, where the number is asserted rather than measured.
    """
    if mode == "none":
        return None, None
    if mode == "loaded":
        # The whole point of the link: these anchors were written by stage 3's detector,
        # not by this function. Nothing here invents a subject, a time or a confidence.
        # The subject that is REPORTED is whichever named session exists in this run, so
        # the summary can say what the anchor was pointing at; the detector sees the
        # whole store either way.
        if in_store is None:
            return None, None
        named = [x.subject for x in in_store if x.subject in truth]
        return in_store, (sorted(set(named))[0] if named else None)
    ransom = set(ransom_sessions(truth))
    if mode == "true":
        subjects = sorted(ransom)
    else:
        benign = sorted(k for k in truth if k not in ransom)
        subjects = [benign[rng.randrange(len(benign))]] if benign else []
    if not subjects:
        return None, None
    store = AnchorStore(path)
    for s in subjects:
        store.emit(Anchor.create(
            "A3", "session", s,
            emitted_at=truth[s]["start"], ttl_seconds=ttl,
            confidence=None if operating_point is not None else confidence,
            operating_point=operating_point, prior=prior,
            evidence={"anchor_mode": mode, "seed": seed, "benign_sessions": n_benign,
                      "subject_truth_kind": truth[s]["kind"],
                      "note": "evaluator-supplied stand-in for the stage 3 detector's "
                              "output; subject_truth_kind is bookkeeping, not an input "
                              "to the detector"},
            note=f"T1486 experiment, anchor_mode={mode}"))
    return store, subjects[0]


# ------------------------------------------------------- window-level tallies
def new_tally():
    return {"runs": 0, "windows": 0, "pos": 0, "neg": 0, "alerts": 0, "tp": 0, "fp": 0}


def window_is_positive(row, truth, onset, ransomware_present):
    """Is this window one the detector ought to alert on?

    Session-keyed, the window belongs to the malicious session or it does not.
    Server-keyed there is only one stream, and it is only malicious from the moment
    the ransomware started, so the windows before onset count as negatives rather
    than as misses - otherwise the baseline is charged for traffic that contains
    nothing to find.
    """
    if row["keyed_by"] == "session":
        return kind_of(truth, row["key"]) in RANSOM_KINDS
    return bool(ransomware_present and onset is not None and row["window_start"] >= onset)


def tally_run(t, rows, truth, onset, ransomware_present):
    t["runs"] += 1
    for row in rows:
        positive = window_is_positive(row, truth, onset, ransomware_present)
        t["windows"] += 1
        if positive:
            t["pos"] += 1
        else:
            t["neg"] += 1
        if row["alert"]:
            t["alerts"] += 1
            if positive:
                t["tp"] += 1
            else:
                t["fp"] += 1


def tally_metrics(t, duration, period):
    """Window-level rates, each with its Wilson interval.

    Alerts per hour is not a proportion, so the interval is taken on the per-window
    alert proportion, which is binomial, and scaled by the number of windows the
    run observes per hour of wall clock.
    """
    hours = t["runs"] * duration / 3600.0
    per_window = wilson(t["alerts"], t["windows"])
    aph = {"rate": None, "lo": None, "hi": None,
           "alerts": t["alerts"], "observed_hours": round(hours, 4)}
    if hours > 0 and t["windows"] and per_window["rate"] is not None:
        scale = t["windows"] / hours
        aph.update(rate=round(per_window["rate"] * scale, 3),
                   lo=round(per_window["lo"] * scale, 3),
                   hi=round(per_window["hi"] * scale, 3))
    return {"n_runs": t["runs"], "n_windows": t["windows"],
            "n_positive_windows": t["pos"], "n_negative_windows": t["neg"],
            "tpr": wilson(t["tp"], t["pos"]),
            "fpr": wilson(t["fp"], t["neg"]),
            "precision": wilson(t["tp"], t["alerts"]),
            "alerts_per_hour": aph}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, default=5)
    ap.add_argument("--seed-base", type=int, default=42)
    ap.add_argument("--negative-runs", type=int, default=200,
                    help="runs with no ransomware, which is what the false-alarm rate is "
                         "measured on. Five runs can only give multiples of 0.2, so the "
                         "denominator has to be bigger than the positive one.")
    ap.add_argument("--duration", type=float, default=120.0, help="seconds of activity")
    ap.add_argument("--concurrency", nargs="*", type=int, default=[0, 2, 4, 8],
                    help="benign sessions running alongside the ransomware")
    ap.add_argument("--intermittent", action="store_true",
                    help="the ransomware slows down and encrypts only part of each file")
    ap.add_argument("--content-agg", choices=["mean", "max"], default="mean",
                    help="how the content test combines the writes in a window. "
                         "'max' is the fair version of the server-keyed baseline: "
                         "run the experiment both ways and report both.")
    ap.add_argument("--payload-model", choices=list(workload.PAYLOAD_MODELS),
                    default=workload.DEFAULT_PAYLOAD_MODEL,
                    help="where the BYTES of each write come from. 'ransmap' (default) "
                         "draws every write's entropy from a distribution measured on "
                         "real RanSMAP storage traces; 'synthetic' is the kit's original "
                         "invented payloads, kept for comparison. The operation stream "
                         "is identical either way, so the two differ only in the content "
                         "the detector's second stage sees. 'ransmap' needs "
                         "data/entropy_profiles.json: build it with "
                         "python3 scripts/ransmap.py --build")
    ap.add_argument("--tag", default="mean_agg", help="names the output files")
    ap.add_argument("--anchor-mode", nargs="*", choices=list(ANCHOR_MODES),
                    default=["none", "true", "wrong"],
                    help="anchor A3 settings to run: none, true (the ceiling), "
                         "wrong (a benign session anchored instead - the cost control)")
    ap.add_argument("--anchor-ttl", type=float, default=600.0,
                    help="seconds an emitted anchor stays valid for")
    ap.add_argument("--anchor-confidence", type=float, default=None,
                    help="EXPLICIT OVERRIDE: assert the confidence the emitting stage "
                         "claims, rather than deriving it. Defaults to the kit's "
                         "historical 0.9 when no operating point is given. An asserted "
                         "confidence is not a measured one and is logged as such.")
    ap.add_argument("--emitter-operating-point",
                    help="path to the operating point the EMITTING stage measured for "
                         "itself (link A3, so stage 3 / T1021), e.g. "
                         "../T1021_anchor/results/operating_point_wired.json. Given this, "
                         "the anchor confidence is COMPUTED from the emitter's own TPR and "
                         "FPR and --prior by the shared rule in common/anchors.py.")
    ap.add_argument("--prior", type=float, default=0.01,
                    help="base rate of compromise among subjects of this kind. Turns an "
                         "operating point into a confidence, and is also used to report "
                         "what THIS kit's operating point is worth to the next stage.")
    ap.add_argument("--anchor-min-confidence", type=float, default=0.5,
                    help="the confidence the consuming detector insists on before the "
                         "behavioural flag alone is enough. The headline runs use this "
                         "value; the sweep reports the whole grid.")
    ap.add_argument("--anchor-file",
                    help="link A3: a T1021 anchors JSONL. Given this, the 'loaded' mode "
                         "runs on the sessions stage 3's detector ACTUALLY alerted on, "
                         "mapped to session keys by common/bridge.json, instead of "
                         "make_store() inventing them from this kit's own `truth` dict. "
                         "The none/true/wrong modes are unaffected and still run.")
    ap.add_argument("--anchors-out", default=None,
                    help="where the A4 anchors this kit EMITS go "
                         "(default results/anchors_a4_<tag>.jsonl)")
    ap.add_argument("--no-anchors-out", action="store_true",
                    help="emit no A4 anchor file")
    bridge.add_arguments(ap, link="A4")
    a = ap.parse_args()

    br = bridge.load(a.bridge, no_bridge=a.no_bridge)
    in_store, consumed = None, {"link": LINK_IN, "anchor_file": a.anchor_file,
                                "mode": "synthesised", "n_anchors": 0, "note": ""}
    if a.anchor_file:
        in_store = AnchorStore.load(a.anchor_file)
        # Hard requirement 2, which this kit did not do before: the policy names the
        # identifier the consumer is allowed to match on, and a mismatch is an error.
        check_kind(in_store, "session", LINK_IN)
        subs = sorted({x.subject for x in in_store})
        consumed.update(mode="loaded", n_anchors=len(in_store),
                        n_malformed=in_store.malformed_lines, subjects=subs,
                        confidences=sorted({round(x.confidence, 6) for x in in_store}),
                        policy=CONSUMER_POLICY[LINK_IN],
                        matched_on_subject_kind="session")
        log(f"link A3: loaded {len(in_store)} anchor(s) from {a.anchor_file} "
            f"({in_store.malformed_lines} malformed line(s)); sessions named: {subs}")
        log(f"  bridge: {br.status}")
        if not br.enabled:
            # Same reasoning as T1021: the session key an incoming A3 anchor names exists
            # only because a binding said a host plus an account stands for it, so the
            # ablation has to discard the file rather than keep using the assumption.
            consumed.update(mode="ignored_no_bridge", note=(
                "--no-bridge: every session key named in this file exists only because of "
                "a binding, so the file is discarded and the loaded mode is not run. That "
                "is the ablation."))
            log("  --no-bridge: the session subjects in this file are bridge-derived, so "
                "the file is DISCARDED and the loaded mode is not run. This is the "
                "ablation.")
            in_store = None
            a.anchor_mode = [m for m in a.anchor_mode if m != "loaded"]
        elif "loaded" not in a.anchor_mode:
            a.anchor_mode = list(a.anchor_mode) + ["loaded"]
    elif "loaded" in a.anchor_mode:
        log("WARNING: --anchor-mode loaded was asked for without --anchor-file, so there "
            "is nothing to load; the mode is dropped.")
        a.anchor_mode = [m for m in a.anchor_mode if m != "loaded"]

    # ---- where this run's anchor confidence comes from.
    # Stage 4's belief about a session should be the posterior implied by what stage 3
    # MEASURED, not a number chosen here. The flat 0.9 is still reachable and still
    # works, but it is now the exception and the log says so.
    emitter_op, anchor_prior = None, a.prior
    if a.emitter_operating_point:
        emitter_op = OperatingPoint.load(a.emitter_operating_point)
    if emitter_op is not None and a.anchor_confidence is not None:
        log("WARNING: --anchor-confidence was given together with "
            "--emitter-operating-point. The ASSERTED number wins and the measurement is "
            "discarded, so nobody can recompute this run's confidence from stage 3's "
            "performance. Drop --anchor-confidence to derive it instead.")
        emitter_op = None
    if emitter_op is not None:
        anchor_confidence = confidence_from_operating_point(emitter_op, anchor_prior)
        confidence_source = (f"derived from {a.emitter_operating_point} at prior "
                             f"{anchor_prior}")
        log(f"anchor confidence DERIVED from the emitter's operating point: tpr "
            f"{emitter_op.tpr}, fpr {emitter_op.fpr} (effective "
            f"{emitter_op.effective_fpr():.6g}; n_pos {emitter_op.n_pos}, n_neg "
            f"{emitter_op.n_neg}) -> LR+ {emitter_op.lr_plus():.6g}, prior {anchor_prior} "
            f"-> confidence {anchor_confidence:.4f}"
            + (f"   [{emitter_op.detector}]" if emitter_op.detector else ""))
    else:
        anchor_confidence = 0.9 if a.anchor_confidence is None else a.anchor_confidence
        confidence_source = ("asserted on the command line"
                             if a.anchor_confidence is not None else
                             "asserted: the kit's historical default of 0.9")
        if in_store is not None:
            confidence_source += (" -- but this applies ONLY to the synthesised true/wrong "
                                  "modes. The 'loaded' mode uses the confidence each "
                                  "anchor in the consumed file already carries, which "
                                  "stage 3 derived from its own measured operating point.")
        log(f"WARNING: anchor confidence {anchor_confidence} is ASSERTED, not measured "
            f"({confidence_source}). It applies to the synthesised true/wrong modes only "
            f"when an --anchor-file is given. It is not comparable with any other stage's "
            f"number. "
            f"Pass --emitter-operating-point "
            f"../T1021_anchor/results/operating_point_<tag>.json to derive it from stage "
            f"3's own measured TPR and FPR.")
    # written back so config and the bundle report the value actually used
    a.anchor_confidence = anchor_confidence

    # ---- the payload model, built ONCE: the ransmap block pool is expensive and is
    # meant to be shared by every run, and a per-run rebuild would also make the
    # content depend on run order.
    try:
        payloads = workload.make_payloads(a.payload_model)
    except FileNotFoundError as e:
        log(f"\nERROR: payload model 'ransmap' needs the fitted entropy profiles.\n{e}")
        raise SystemExit(2)
    payload_desc = payloads.describe()
    if a.payload_model == "synthetic":
        log("WARNING: --payload-model synthetic uses INVENTED payloads (zlib of eleven "
            "repeated English words for the benign archive, rng.randbytes for the "
            "ransomware). The content test separates those far too easily, so the "
            "content-stage numbers from this run measure the generator rather than the "
            "detector. It is kept only as the comparison baseline for "
            "--payload-model ransmap.")
    else:
        log(f"payload model 'ransmap': write entropy drawn from RanSMAP profiles in "
            f"{payload_desc.get('profiles_file')} "
            f"(labels: {payload_desc.get('label_source')}, ground truth: "
            f"{payload_desc.get('is_ground_truth')})")
        log(f"  class map {payload_desc.get('session_class_map')}")
        log(f"  CAVEAT: {payload_desc.get('caveat')}")

    modes = [m for m in ANCHOR_MODES if m in a.anchor_mode]
    grid = confidence_grid()
    period = 1.0

    windows_path = RESULTS / f"windows_{a.tag}.jsonl"
    anchors_path = RESULTS / f"anchors_{a.tag}.jsonl"
    RESULTS.mkdir(parents=True, exist_ok=True)
    for p in (windows_path, anchors_path):
        if p.exists():
            p.unlink()          # both files are appended to, so a rerun must start clean

    runs = []
    tallies = defaultdict(new_tally)        # (n_benign, mode, keyed_by) -> tally
    sweep_runs = defaultdict(lambda: {"pos": [], "neg": []})   # (n, mode, thr) -> scores
    sweep_tallies = defaultdict(new_tally)  # (n, mode, thr) -> tally
    inapplicable = defaultdict(bool)        # (n_benign, mode) -> anchors ignored by baseline
    wf = windows_path.open("a")

    def do_run(seed, n_benign, with_ransom, rng):
        ops, truth = workload.build(seed=seed, duration=a.duration, n_benign=n_benign,
                                    ransomware=with_ransom, intermittent=a.intermittent,
                                    payload_model=a.payload_model, payloads=payloads)
        rk = ransom_sessions(truth)
        onset = truth[rk[0]]["start"] if rk else None
        row = {"seed": seed, "benign_sessions": n_benign, "ransomware_present": with_ransom,
               "n_ops": len(ops), "ransomware_onset_s": onset, "modes": {}}
        for mode in modes:
            store, subject = make_store(mode, truth, anchors_path, rng, a.anchor_ttl,
                                        anchor_confidence, seed, n_benign,
                                        operating_point=emitter_op, prior=anchor_prior,
                                        in_store=in_store)
            m = {"anchor_subject": subject,
                 "anchor_subject_kind": kind_of(truth, subject) if subject else None}
            for keyed_by in ("server", "session"):
                res = detect.run(ops, keyed_by=keyed_by, anchor_store=store,
                                 anchor_min_confidence=a.anchor_min_confidence,
                                 period=period, content_agg=a.content_agg,
                                 link=LINK_IN)
                m[keyed_by] = score(res, truth, keyed_by)
                if not res["anchors_applicable"]:
                    inapplicable[(n_benign, mode)] = True
                    m["anchors_inapplicable"] = True
                tally_run(tallies[(n_benign, mode, keyed_by)], res["windows"], truth,
                          onset, with_ransom)
                for wrow in res["windows"]:
                    out = {"seed": seed, "benign_sessions": n_benign,
                           "ransomware_present": with_ransom, "anchor_mode": mode}
                    out.update(wrow)
                    out["truth_kind"] = (kind_of(truth, wrow["key"])
                                         if wrow["keyed_by"] == "session" else "server_stream")
                    wf.write(json.dumps(out, separators=(",", ":")) + "\n")
                if keyed_by == "session" and with_ransom and rk:
                    first = res["per_key"].get(rk[0], {}).get("first_alert_t")
                    # Latency from the onset of the malicious session, not from the
                    # start of the run: the session begins at a random offset, and
                    # measuring from zero mostly measures the generator. Measured to
                    # the END of the alerting window, because a window's decision is
                    # not available until the window closes; measured to its start it
                    # can come out before the onset, since the window the session
                    # began in started before it.
                    m["detection_latency_s"] = (None if first is None
                                                else round(first + period - onset, 3))
            # ---- the confidence sweep, session-keyed, on the same operations
            if store is None:
                # No anchor means the same answer at every threshold, so it is
                # evaluated once and counted into each cell rather than eleven times.
                res = detect.run(ops, keyed_by="session", anchor_store=None,
                                 period=period, content_agg=a.content_agg,
                                 link=LINK_IN)
                for thr in grid:
                    sc = score(res, truth, "session")
                    sweep_runs[(n_benign, mode, thr)]["pos" if with_ransom else "neg"].append(sc)
                    tally_run(sweep_tallies[(n_benign, mode, thr)], res["windows"], truth,
                              onset, with_ransom)
            else:
                for thr in grid:
                    res = detect.run(ops, keyed_by="session", anchor_store=store,
                                     anchor_min_confidence=thr, period=period,
                                     content_agg=a.content_agg, link=LINK_IN)
                    sc = score(res, truth, "session")
                    sweep_runs[(n_benign, mode, thr)]["pos" if with_ransom else "neg"].append(sc)
                    tally_run(sweep_tallies[(n_benign, mode, thr)], res["windows"], truth,
                              onset, with_ransom)
            row["modes"][mode] = m
        runs.append(row)

    rng = random.Random(a.seed_base)        # the wrong-anchor draw
    for k in range(a.seeds):
        seed = a.seed_base + k
        for n_benign in a.concurrency:
            do_run(seed, n_benign, True, rng)
        log(f"positive seed {seed} done")
    for j in range(a.negative_runs):
        seed = a.seed_base + j
        for n_benign in a.concurrency:
            do_run(seed, n_benign, False, rng)
        if (j + 1) % 10 == 0 or j + 1 == a.negative_runs:
            log(f"negative runs {j+1}/{a.negative_runs} done")
    wf.close()

    # ----------------------------------------------------------------- summary
    summary = {}
    for n_benign in a.concurrency:
        per_mode = {}
        for mode in modes:
            s = {}
            pos = [r for r in runs if r["benign_sessions"] == n_benign and r["ransomware_present"]]
            neg = [r for r in runs if r["benign_sessions"] == n_benign and not r["ransomware_present"]]
            for keyed_by in ("server", "session"):
                tp = sum(r["modes"][mode][keyed_by]["true_positive"] for r in pos)
                fp = sum(r["modes"][mode][keyed_by]["false_positive"] for r in neg)
                # "run_level_" because these are booleans per RUN - did this run
                # alert at all - not the window-level TPR and FPR below. The old
                # names invited exactly that confusion.
                s[keyed_by] = {
                    "run_level_detection_rate": (tp / len(pos)) if pos else None,
                    "run_level_false_alarm_rate": (fp / len(neg)) if neg else None,
                    "run_level_detection_rate_ci": wilson(tp, len(pos)),
                    "run_level_false_alarm_rate_ci": wilson(fp, len(neg)),
                    "n_positive_runs": len(pos), "n_negative_runs": len(neg),
                }
            lat = [r["modes"][mode].get("detection_latency_s") for r in pos
                   if r["modes"][mode].get("detection_latency_s") is not None]
            s["detection_latency_s"] = {
                "mean": round(statistics.mean(lat), 2) if lat else None,
                "sd": round(statistics.stdev(lat), 2) if len(lat) > 1 else 0.0,
                "n": len(lat),
                "measured_from": "the onset of the malicious session, to the close of the window that alerted"}
            s["window_level"] = {kb: tally_metrics(tallies[(n_benign, mode, kb)],
                                                   a.duration, period)
                                 for kb in ("server", "session")}
            s["anchors_inapplicable_on_server"] = bool(inapplicable[(n_benign, mode)])
            per_mode[mode] = s
        summary[str(n_benign)] = per_mode

    sweep = {}
    for n_benign in a.concurrency:
        per_mode = {}
        for mode in modes:
            curve = []
            for thr in grid:
                pos = sweep_runs[(n_benign, mode, thr)]["pos"]
                neg = sweep_runs[(n_benign, mode, thr)]["neg"]
                tp = sum(x["true_positive"] for x in pos)
                fp = sum(x["false_positive"] for x in neg)
                curve.append({
                    "anchor_min_confidence": thr,
                    "session": {"run_level_detection_rate": (tp / len(pos)) if pos else None,
                                "run_level_false_alarm_rate": (fp / len(neg)) if neg else None,
                                "run_level_detection_rate_ci": wilson(tp, len(pos)),
                                "run_level_false_alarm_rate_ci": wilson(fp, len(neg)),
                                "n_positive_runs": len(pos), "n_negative_runs": len(neg)},
                    "window_level": tally_metrics(sweep_tallies[(n_benign, mode, thr)],
                                                  a.duration, period)})
            per_mode[mode] = curve
        sweep[str(n_benign)] = per_mode

    # ---- what THIS kit hands the next stage (link A4, consumed by T1070).
    # Measured on the SESSION-KEYED detector with NO anchor, pooled over every
    # concurrency level: that is this design's own performance, whereas an anchored
    # run's is partly stage 3's and would be counted twice. The unit is the one-second
    # window, which is the unit the detector actually decides on.
    op_path = RESULTS / f"operating_point_{a.tag}.json"
    op_block, own_op, implied, op_refused = None, None, None, None
    if "none" not in modes:
        log(f"\nNOT writing {op_path.name}: the unanchored setting was not run "
            f"(--anchor-mode {a.anchor_mode}), and an anchored run's performance is "
            f"partly the emitting stage's, so it is not this kit's operating point.")
    else:
        tp = pos = fp = neg = 0
        for n_benign in a.concurrency:
            t = tallies[(n_benign, "none", "session")]
            tp += t["tp"]; pos += t["pos"]; fp += t["fp"]; neg += t["neg"]
        if not pos or not neg:
            log(f"\nNOT writing {op_path.name}: {pos} positive and {neg} negative "
                f"windows, so there is no measured tpr/fpr pair to hand on.")
        else:
            own_op = OperatingPoint(
                tpr=tp / pos, fpr=fp / neg, n_pos=pos, n_neg=neg,
                # two thresholds decide a window here (chi_max and ent_min), so there is
                # no single scalar to record; detect.py's defaults are the operating point
                threshold=None,
                detector=f"T1486 session-keyed (payload_model={a.payload_model})")
            own_op.save(op_path)
            # OperatingPoint is shared by every kit, so the payload model is merged into
            # the file here rather than added to the shared dataclass. Without it the
            # number is not interpretable: the same detector measures a very different
            # tpr/fpr pair under invented payloads than under RanSMAP-driven ones, and a
            # consuming kit turns this straight into an anchor confidence.
            rec = json.loads(op_path.read_text())
            rec["payload_model"] = a.payload_model
            rec["payload_model_detail"] = payload_desc
            rec["payload_model_note"] = (
                "the tpr/fpr above were measured with this payload model. They are not "
                "comparable with a run that used the other one.")
            op_path.write_text(json.dumps(rec, indent=2, sort_keys=True))
            op_block = own_op.as_dict()
            op_block["payload_model"] = a.payload_model
            # An operating point can be REFUSED as evidence (LR+ at or below 1, or a
            # measured FPR of zero with no negatives). anchors.py raises AnchorError for
            # both; catching it here keeps a completed run and emits no A4 anchor.
            try:
                implied = confidence_from_operating_point(own_op, a.prior)
            except AnchorError as e:
                op_refused = str(e)
                log(f"\nREFUSED: this kit's own operating point is not evidence, so "
                    f"link A4 emits nothing. {op_refused}")
            log(f"\n--- the operating point this kit hands to stage 5 (link A4) ---")
            log(f"  wrote {op_path.name}: tpr {own_op.tpr:.4f} ({tp}/{pos} windows), "
                f"fpr {own_op.fpr:.6g} ({fp}/{neg} windows), effective fpr "
                f"{own_op.effective_fpr():.6g}")
            if op_refused:
                # lr_plus() itself raises for a refused point, so it is not printed.
                log(f"  LR+ is REFUSED: {op_refused}")
                log(f"  no A4 anchor is derivable from this run, and none is emitted.")
            else:
                log(f"  LR+ {own_op.lr_plus():.6g}")
                log(f"  at prior {a.prior} an A4 anchor built from it would carry "
                    f"confidence {implied:.4f}; reporting only - this kit does not "
                    f"consume its own anchor")

    # ================================================== link A4, emitted
    # One anchor per SESSION this kit's detector alerted on, in the unanchored setting -
    # both the sessions that really were encrypting and the false positives, because a
    # detector's output is what it said, not what was true.
    #
    # The subject is a HOST, not a session. See the A4 note in common/anchors.py: stage
    # 5's unit of analysis is one host's event log and it has no session to match on, so
    # the policy keeps requires="host" and the EMITTER splits the host out of its
    # "HOST\\account" key. The full session key travels in the evidence, so nothing is
    # lost. Identifying that workstation with the host whose log T1070 reads is a
    # separate assumption and lives in common/bridge.json.
    a4_path = (Path(a.anchors_out) if a.anchors_out
               else RESULTS / f"anchors_a4_{a.tag}.jsonl")
    a4 = {"link": LINK_OUT, "emitted": 0, "alerting_sessions": 0, "unbound": 0,
          "refused": op_refused, "anchors_file": None, "by_subject": {},
          "unbound_hosts": [], "note": "",
          "subject_kind_note": ("emitted as subject_kind 'host' by splitting the host out "
                                "of this kit's HOST\\account session key, because link "
                                "A4's policy requires a host and stage 5 has no session "
                                "to match on. The session key is in the evidence.")}
    alerting = {}
    for r in runs:
        m = r["modes"].get("none", {}).get("session")
        if not m:
            continue
        for sess in list(m["detected_sessions"]) + list(m["false_positive_sessions"]):
            e = alerting.setdefault(sess, {"n_runs": 0, "as_true_positive": 0,
                                           "as_false_positive": 0,
                                           "first_benign_sessions": r["benign_sessions"]})
            e["n_runs"] += 1
            if sess in m["detected_sessions"]:
                e["as_true_positive"] += 1
            else:
                e["as_false_positive"] += 1
    a4["alerting_sessions"] = len(alerting)
    if a.no_anchors_out:
        a4["note"] = "--no-anchors-out: nothing emitted"
    elif own_op is None or op_refused:
        a4["note"] = ("no usable operating point, so there is no measured confidence to "
                      "put on an A4 anchor: " + (op_refused or "none was written"))
    elif not br.enabled:
        a4["note"] = ("--no-bridge: no workstation is bound to the host whose log stage 5 "
                      "reads, so nothing is emitted. This is the ablation.")
        log("\nlink A4: --no-bridge, so nothing is emitted")
    elif not alerting:
        a4["note"] = "the unanchored session-keyed detector alerted on nothing"
    else:
        a4_path.parent.mkdir(parents=True, exist_ok=True)
        a4_path.write_text("")
        out_store = AnchorStore(a4_path)
        for sess, info in sorted(alerting.items()):
            host = sess.rsplit("\\", 1)[0] if "\\" in sess else sess
            b = br.resolve("T1486", "host", host, "T1070")
            if b is None:
                a4["unbound"] += 1
                if host not in a4["unbound_hosts"]:
                    a4["unbound_hosts"].append(host)
                continue
            vf = b.to_valid_from if b.to_valid_from is not None else 0.0
            ttl = b.to_ttl_seconds if b.to_ttl_seconds is not None else a.anchor_ttl
            try:
                out_store.emit(Anchor.create(
                    LINK_OUT, "host", b.to_subject, emitted_at=float(vf),
                    ttl_seconds=float(ttl), operating_point=own_op, prior=a.prior,
                    evidence={
                        "emitting_stage": "stage 4 impact (T1486)",
                        "detection": "the unanchored session-keyed detector alerted on "
                                     "this session",
                        "session_key": sess, "session_host": host,
                        "runs_alerted_in": info["n_runs"],
                        "as_true_positive": info["as_true_positive"],
                        "as_false_positive": info["as_false_positive"],
                        "payload_model": a.payload_model,
                        "bridge_binding": b.as_dict(),
                        "bridge_status": br.status,
                        "window_basis": b.to_time_basis,
                        "projection": ("subject_kind is 'host': the host was split out of "
                                       "the session key above"),
                    },
                    note="real detector output: an alerting session in the unanchored run"))
                a4["emitted"] += 1
                a4["by_subject"][b.to_subject] = a4["by_subject"].get(b.to_subject, 0) + 1
            except AnchorError as e:
                a4["refused"] = str(e)
                log(f"  REFUSED one A4 anchor: {e}")
        a4["anchors_file"] = a4_path.name
        a4["loaded_anchor_summary"] = AnchorStore.load(a4_path).summary()
        log(f"\n--- link A4: anchors emitted for stage 5 (T1070) ---")
        log(f"  {a4['alerting_sessions']} session(s) alerted on by the unanchored "
            f"session-keyed detector; wrote {a4_path.name} with {a4['emitted']} "
            f"anchor(s), subject_kind 'host', confidence {implied:.4f} at prior {a.prior}")
        for sess, info in sorted(alerting.items()):
            log(f"    {sess:26s} alerted in {info['n_runs']:3d} run(s)  "
                f"(tp {info['as_true_positive']}, fp {info['as_false_positive']})  "
                f"-> host {sess.rsplit(chr(92), 1)[0]}")
        for subj, n in sorted(a4["by_subject"].items()):
            log(f"    T1070 host {subj:12s} {n:3d} anchor(s)")
        if a4["unbound"]:
            log(f"  {a4['unbound']} alerting session(s) are on workstations with no "
                f"binding, so they cannot reach stage 5: {a4['unbound_hosts']}")
        log(f"  next: python3 ../T1070_logchain/scripts/01_run_scenarios.py "
            f"--anchor-file {a4_path} --tag {a.tag}")
    a4.update(br.result_block(LINK_OUT, anchor_file=a4["anchors_file"], n_matched=0))
    # How many A3 anchors actually matched a session the detector was keyed on, counted
    # from the window rows the loaded mode produced. This is the consuming-side count
    # requirement 5 asks for.
    _ids = set()
    if in_store is not None and windows_path.exists():
        for line in windows_path.read_text().splitlines():
            if not line.strip():
                continue
            w = json.loads(line)
            if w.get("anchor_mode") == "loaded" and w.get("anchor_id"):
                _ids.add(w["anchor_id"])
    consumed["anchors_that_matched_a_window"] = len(_ids)
    consumed.update(br.result_block(LINK_IN, anchor_file=a.anchor_file,
                                    n_matched=len(_ids)))

    anchor_summary = AnchorStore.load(anchors_path).summary() if anchors_path.exists() else {}
    out = {"config": vars(a), "payload_model": a.payload_model,
           "payload_model_detail": payload_desc,
           "anchor_grid": grid, "anchors": anchor_summary,
           "runs": runs, "summary": summary, "confidence_sweep": sweep,
           "anchor_confidence_source": confidence_source,
           "emitter_operating_point_path": a.emitter_operating_point,
           "emitter_operating_point": (emitter_op.as_dict() if emitter_op else None),
           "anchor_prior": anchor_prior,
           "anchor_a3_consumed": consumed,
           "anchor_a4_emitted": a4,
           "anchor_source": ("REAL stage-3 detections read from " + str(a.anchor_file)
                             if in_store is not None else
                             "SYNTHESISED in this kit from the `truth` dict"),
           "make_store_synthesised_modes": [m for m in modes if m in ("true", "wrong")],
           "operating_point_emitted": op_block,
           "operating_point_refused": op_refused,
           "operating_point_file": (op_path.name if op_block else None),
           "operating_point_note": ("Measured session-keyed with no anchor, pooled over "
                                    "every concurrency level, at the window level. The "
                                    "next kit turns this into its anchor confidence, so "
                                    "stage 5 never has to assert a number."),
           "relaxation_note": ("detect.py now scales the content test by the graded "
                               "relaxation from common/anchors.py instead of bypassing it "
                               "outright: chi_max x (1+r) and ent_min pulled towards 6.0 "
                               "bits, with a full bypass only at r >= 0.99. Every window "
                               "row carries the r it was decided under."),
           "window_rows": str(windows_path.name)}
    save_json(RESULTS / f"experiment_{a.tag}.json", out)
    log(f"wrote {windows_path} and {anchors_path}")

    def pct(x):
        return "    -" if x is None else f"{x*100:5.1f}%"

    def ci(d):
        """Wilson interval and the denominator it was computed on."""
        if d["lo"] is None:
            return f"-  (0/{d['n']})"
        return f"[{d['lo']*100:4.1f},{d['hi']*100:5.1f}]% ({d['k']}/{d['n']})"

    log(f"\n--- payload model: {a.payload_model} ---")
    if a.payload_model == "ransmap":
        for kind, st in (payload_desc.get("pool_stats") or {}).items():
            log(f"  {kind:10s} <- {st['profile']:10s} realised entropy mean "
                f"{st['realised_entropy_mean']:.4f}  max abs error "
                f"{st['max_abs_entropy_error']:.4f}  chi2 mean "
                f"{st['chi_square_mean']:.0f}")
    log("\n--- RUN-LEVEL detection / false-alarm rate (did the run alert at all), "
        "by concurrent benign sessions ---")
    for n_benign in a.concurrency:
        log(f"  {n_benign} benign sessions")
        for mode in modes:
            s = summary[str(n_benign)][mode]
            for keyed_by in ("server", "session"):
                d = s[keyed_by]
                log(f"    {mode:5s} {keyed_by:8s} detection {pct(d['run_level_detection_rate'])} "
                    f"{ci(d['run_level_detection_rate_ci'])}   false alarms "
                    f"{pct(d['run_level_false_alarm_rate'])} "
                    f"{ci(d['run_level_false_alarm_rate_ci'])}")
            lt = s["detection_latency_s"]
            if lt["mean"] is not None:
                log(f"    {mode:5s} session-keyed latency from onset {lt['mean']}s "
                    f"(sd {lt['sd']}, n {lt['n']})")

    log("\n--- window-level rates, session-keyed, Wilson 95% intervals ---")
    for n_benign in a.concurrency:
        log(f"  {n_benign} benign sessions")
        for mode in modes:
            w = summary[str(n_benign)][mode]["window_level"]["session"]
            aph = w["alerts_per_hour"]
            log(f"    {mode:5s} TPR {pct(w['tpr']['rate'])} {ci(w['tpr'])}   "
                f"FPR {pct(w['fpr']['rate'])} {ci(w['fpr'])}   "
                f"precision {pct(w['precision']['rate'])} {ci(w['precision'])}   "
                f"alerts/h {'-' if aph['rate'] is None else aph['rate']} "
                f"[{'-' if aph['lo'] is None else aph['lo']}, "
                f"{'-' if aph['hi'] is None else aph['hi']}] "
                f"({aph['alerts']} alerts / {aph['observed_hours']} h)")

    log("\n--- cost of anchoring against the confidence it is trusted at (session-keyed) ---")
    worst = str(a.concurrency[-1])
    for mode in modes:
        log(f"  {mode} ({worst} benign sessions)")
        for pt in sweep[worst][mode]:
            w = pt["window_level"]
            log(f"    >= {pt['anchor_min_confidence']:.1f}  "
                f"run detection {pct(pt['session']['run_level_detection_rate'])}  "
                f"run false alarms {pct(pt['session']['run_level_false_alarm_rate'])}  "
                f"window TPR {pct(w['tpr']['rate'])}  window FPR {pct(w['fpr']['rate'])}")

    log("\nnext: python3 scripts/02_bundle_results.py")


if __name__ == "__main__":
    main()

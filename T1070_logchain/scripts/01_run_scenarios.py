"""Run every tampering scenario against every detector, several times.

The design's claim (Sect. 9) is that comparing records against a forwarded copy
detects selective clearing that the clearing rules miss. This measures that, and
also measures the case the design says it cannot catch.

`--source synthetic` (the default, so earlier results still reproduce) invents the
log. `--source real` builds it out of real Windows Security records read from the
EVTX-to-MITRE-Attack samples by `evtx_corpus.py`, uses the corpus's genuine 1102 for
`clear_whole_log`, and needs no `--collision-rate`: the duplicate records the multiset
comparison exists for are the corpus's own, and their rate is measured and reported
rather than requested.
"""
import argparse, json, math, random, statistics, sys
from collections import Counter
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
# The shared anchor module sits beside the kits. APPENDED, not inserted, so that this
# kit's own scripts/common.py keeps shadowing the common package.
sys.path.append(str(Path(__file__).resolve().parents[2] / "common"))
from common import RESULTS, WORK, content_hash, log, save_json, write_jsonl
import anchors
import bridge
import loggen, tamper, detect

SCENARIOS = ["none", "clear_whole_log", "selective_renumbered", "removed_before_forward"]

LINK_IN = "A4"       # stage 4 (impact, T1486) hands this to stage 5 (T1070)

# Why every scenario is handed the SAME load history.
# `load` is the collector's receive-rate history, measured while the host was
# forwarding. Every scenario in this kit tampers with the LOCAL log afterwards, so
# none of them can change how busy the collector was at the time. That holds even for
# clear_whole_log, where the local log no longer exists: the collector still received
# what it received, at the rate it received it. What does change is that the cleared
# log's single 1102 record carries no _load_second, so the detector reports it under
# not_forwarded_load_unknown rather than silently treating it as a quiet second.
LOAD_NOTE = ("load is the collector's receive-rate history during forwarding. Local "
             "tampering happens after forwarding, so it is identical across scenarios "
             "by construction, including clear_whole_log. Records with no _load_second "
             "(the 1102 written in place of the cleared log) are counted as "
             "not_forwarded_load_unknown.")

SOURCE_NOTE = {
    "synthetic": ("the log is invented by loggen.generate(): six event ids, seven "
                  "usernames, five hostnames, and duplicate records emitted on request "
                  "at --collision-rate."),
    "real": ("the log is sampled by loggen.build_log() from real Windows Security "
             "records in the EVTX-to-MITRE-Attack corpus (CC0). Same-millisecond groups "
             "are emitted whole on one synthetic timestamp, so the corpus's natural "
             "duplicates survive; --collision-rate is unused and the collision rate is "
             "measured. clear_whole_log uses the corpus's real 1102."),
}

# The structural limit that must travel with the numbers, not just with the paper.
STRUCTURAL_NOTE = (
    "content_compare's precision is 1.0 BY CONSTRUCTION, not as a result. Its positive "
    "set is defined as 'content the collector holds in greater multiplicity than the "
    "local log', and the ground truth 'removed' is defined the same way, so a false "
    "positive is not expressible. Precision, F1 and AUC are therefore not derivable "
    "for it from this experiment; only recall and the alert behaviour are. The two "
    "comparison detectors name no records at all, so the column does not apply to them.")


def score(found_hashes, truly_hashes, recovers):
    """Multiset scoring. Two records differing only in seq share a content hash, so a
    set intersection would undercount both the removals and the recoveries."""
    found, truly = Counter(found_hashes), Counter(truly_hashes)
    tp = sum(min(found[h], truly[h]) for h in found)
    fp = sum(max(0, found[h] - truly[h]) for h in found)
    n_truly = sum(truly.values())
    return {
        "true_positives": tp,
        "false_positives": fp,
        "records_removed": n_truly,
        "recall": (round(tp / n_truly, 6) if (n_truly and recovers) else None),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", choices=("synthetic", "real"), default="synthetic",
                    help="where the records come from. `synthetic` invents them, which "
                         "is the default so that every earlier result reproduces "
                         "unchanged. `real` samples them from the EVTX-to-MITRE-Attack "
                         "Windows Security samples via evtx_corpus.py.")
    ap.add_argument("--records", type=int, default=6000, help="events generated per run")
    ap.add_argument("--remove", type=int, default=12, help="records the attacker removes")
    ap.add_argument("--seeds", type=int, default=5)
    ap.add_argument("--seed-base", type=int, default=42)
    ap.add_argument("--drop-prob", type=float, default=0.06,
                    help="chance the collector drops a record while under load")
    ap.add_argument("--collision-rate", type=float, default=0.02,
                    help="chance a record duplicates the content of the one before it, as "
                         "real Windows Security logs do constantly")
    ap.add_argument("--load-multiplier", type=float, default=detect.LOAD_MULTIPLIER,
                    help="a second counts as busy at this multiple of the median rate")
    ap.add_argument("--tag", default="default",
                    help="names the output files, so a second run with different flags "
                         "does not overwrite the first")
    ap.add_argument("--max-record-rows", type=int, default=20000,
                    help="cap on per-record rows written per seed")
    ap.add_argument("--keep-work", action="store_true",
                    help="write one run's logs to work/ so you can look at them")
    ap.add_argument("--prior", type=float, default=0.01,
                    help="base rate of tampering among hosts. Reporting only: it turns "
                         "this kit's own operating point into the confidence an anchor "
                         "built from it would carry, so the author can see what this "
                         "detector's word is worth.")
    ap.add_argument("--anchor-file",
                    help="link A4: a T1486 anchors JSONL. Given this, the host whose log "
                         "is being checked is looked up in it, and a matching anchor "
                         "LOWERS the load multiplier by A4's licensed relaxation, so "
                         "fewer missing records are excused as collector load and more "
                         "are left as removal. Without it the detector behaves exactly as "
                         "it did before.")
    ap.add_argument("--anchor-min-confidence", type=float, default=0.0,
                    help="floor an A4 anchor must clear to be matched at all")
    ap.add_argument("--removal-min-surplus", type=int, default=detect.REMOVAL_MIN_SURPLUS,
                    help="how many surplus records the collector must hold before "
                         "content_compare CALLS it removal. 1, the default, is the "
                         "behaviour this kit has always had and reproduces every earlier "
                         "result exactly. It is the threshold link A4's policy names, so "
                         "it is a parameter rather than a literal; at 1 it is already at "
                         "its floor and an anchor cannot lower it, which is why the A4 "
                         "effect on it is only visible when a deployment runs it higher.")
    ap.add_argument("--anchor-host", default=None,
                    help="the host whose log this run represents, for the anchor lookup. "
                         "Defaults to the generator's host (SRV-APP02 for --source "
                         "synthetic) or, for --source real, the most common Computer "
                         "value in the sampled records.")
    bridge.add_arguments(ap, link="A4")
    a = ap.parse_args()

    br = bridge.load(a.bridge, no_bridge=a.no_bridge)
    in_store = None
    consumed = {"link": LINK_IN, "anchor_file": a.anchor_file, "n_anchors": 0,
                "n_matched": 0, "subject_kind_matched_on": "host", "host": None,
                "relaxation": 0.0, "anchor_id": None, "note": "",
                "policy": anchors.CONSUMER_POLICY[LINK_IN],
                "relax_target": ("the load multiplier: a missing record is excused as "
                                 "collector load only while the collector was busy, and "
                                 "'busy' is a multiple of the median second's rate. "
                                 "Lowering that multiple is what 'lower the threshold for "
                                 "treating a missing record as removal' means in this "
                                 "detector, which has no other threshold.")}
    if a.anchor_file:
        in_store = anchors.AnchorStore.load(a.anchor_file)
        # Hard requirement 2: the policy names the identifier this consumer is allowed to
        # match on, and anything else is an error rather than a quiet mismatch.
        requires = anchors.CONSUMER_POLICY[LINK_IN]["requires"]
        if requires != "host":
            raise anchors.AnchorError(
                f"link {LINK_IN} licenses relaxation only against subject_kind "
                f"{requires!r}, but this kit matches on 'host'")
        for anc in in_store:
            if anc.link != LINK_IN:
                raise anchors.AnchorError(
                    f"the anchor file holds a {anc.link} record (subject {anc.subject!r}). "
                    f"This kit consumes {LINK_IN} only; a stray anchor of another link "
                    f"would be relaxed under the wrong policy, so it is refused.")
            if anc.subject_kind != "host":
                raise anchors.AnchorError(
                    f"an {LINK_IN} anchor names subject_kind {anc.subject_kind!r}. A4's "
                    f"policy requires a host and this kit has no session to match on; "
                    f"the EMITTER must split the host out of its session key.")
        consumed.update(n_anchors=len(in_store), n_malformed=in_store.malformed_lines,
                        subjects=sorted({x.subject for x in in_store}),
                        confidences=sorted({round(x.confidence, 6) for x in in_store}))
        log(f"link A4: loaded {len(in_store)} anchor(s) from {a.anchor_file} "
            f"({in_store.malformed_lines} malformed line(s)); hosts named: "
            f"{consumed['subjects']}")
        log(f"  bridge: {br.status}")
        if not br.enabled:
            log("  --no-bridge: the anchors still name a host, but nothing in this kit is "
                "bound to it, so the lookup is not attempted and the run is unanchored")

    # ---- the real-record population, read once and shared by every seed.
    # Re-reading 1 MB of .evtx per seed would be slower and, worse, would let the two
    # runs differ in what they sampled from.
    population = groups = clear_record = None
    corpus_block = None
    if a.source == "real":
        import evtx_corpus
        population, pop_stats = evtx_corpus.load_population()
        groups = evtx_corpus.same_instant_groups(population)
        clear_record, clear_stats = evtx_corpus.load_clear_record()
        pop_collisions = evtx_corpus.collision_stats(population)
        corpus_block = {
            "corpus": str(evtx_corpus.CORPUS),
            "parser": evtx_corpus._import_evtx()[1],
            "source_files": [st["file"] for st in pop_stats],
            "records_per_source_file": {st["file"]: st["security_records"]
                                        for st in pop_stats},
            "pooled_security_records": len(population),
            "same_instant_groups": len(groups),
            "excluded_event_ids": sorted(evtx_corpus.EXCLUDED_EVENT_IDS),
            "population_collisions": pop_collisions,
            "clear_record_source": clear_stats["file"],
            "clear_record": {k: v for k, v in clear_record.items()},
            "channel": evtx_corpus.KEEP_CHANNEL,
        }
        log(f"source: real - {len(population)} Security records pooled from "
            f"{len(pop_stats)} .evtx files, {len(groups)} same-instant groups, "
            f"{pop_collisions['surplus_colliding_records']} surplus colliding records "
            f"in the population (rate {pop_collisions['collision_rate']})")
        log(f"  clear_whole_log will use the real 1102 from {clear_stats['file']} "
            f"(EventRecordID {clear_record['_record_id']})")
        for st in pop_stats:
            log(f"    {st['security_records']:5d}  {st['file'][:74]}")
    else:
        log(f"source: synthetic - {SOURCE_NOTE['synthetic']}")

    # ---------------------------------------------------------- link A4, consumed
    # The host this run's log belongs to, and what an anchor on it is worth. One lookup
    # per run of the kit, not per record: the load threshold is a property of the run.
    #
    # The anchor is evaluated at the FIRST second of the log. T1070's load seconds start
    # at zero and are unrelated to T1486's run clock, which also starts at zero, so the
    # moment is DECLARED by the binding (to_valid_from / to_ttl_seconds) rather than
    # observed. The validity window is therefore not a test in this link, and the
    # binding's to_time_basis says so.
    anchor_host = a.anchor_host or ("SRV-APP02" if a.source == "synthetic" else None)
    if anchor_host is None and a.source == "real":
        anchor_host = Counter(r.get("host") for r in population).most_common(1)[0][0]
    consumed["host"] = anchor_host
    anchor_relaxation, matched_anchor = 0.0, None
    if in_store is not None and br.enabled and anchor_host:
        matched_anchor = in_store.match("host", anchor_host, at=0.0,
                                       min_confidence=a.anchor_min_confidence,
                                       link=LINK_IN)
        if matched_anchor is None:
            log(f"  no live A4 anchor for host {anchor_host!r}: this run is unanchored")
            consumed["note"] = (f"no A4 anchor matched host {anchor_host!r}, so the load "
                                f"multiplier was left at {a.load_multiplier}")
        else:
            anchor_relaxation = anchors.relaxation(matched_anchor, at=0.0)
            back = br.reverse("T1070", "host", anchor_host, from_kit="T1486")
            consumed.update(
                n_matched=1, relaxation=round(anchor_relaxation, 6),
                removal_min_surplus=a.removal_min_surplus,
                anchor_id=matched_anchor.anchor_id,
                anchor_confidence=matched_anchor.confidence,
                anchor_link=matched_anchor.link,
                anchor_technique=matched_anchor.technique,
                anchor_evidence=matched_anchor.evidence,
                bridge_bindings_back=[b.as_dict() for b in back],
                load_multiplier_before=a.load_multiplier,
                load_multiplier_after=round(a.load_multiplier * (1 + anchor_relaxation), 6),
                load_multiplier_direction=("RAISED: excusing fewer losses as load means "
                                           "demanding a higher rate before a second "
                                           "counts as busy"),
                window_note=("evaluated at second 0 of this kit's own clock; the window "
                             "came from the binding, not from an observation"))
            log(f"  A4 anchor matched host {anchor_host!r}: confidence "
                f"{matched_anchor.confidence:.4f}, relaxation {anchor_relaxation:.4f} "
                f"(A4 max_drop {anchors.CONSUMER_POLICY[LINK_IN]['max_drop']}), so the "
                f"load multiplier rises {a.load_multiplier} -> "
                f"{a.load_multiplier * (1 + anchor_relaxation):.4f}, and the removal "
                f"threshold drops {a.removal_min_surplus} -> "
                f"{max(1, math.ceil(a.removal_min_surplus * (1 - anchor_relaxation)))}")
            log(f"    emitted by {matched_anchor.technique} from "
                f"{matched_anchor.evidence.get('session_key', '?')!r}")
    elif in_store is not None and not anchor_host:
        consumed["note"] = "no host could be determined for the lookup"
    consumed.update(br.result_block(LINK_IN, anchor_file=a.anchor_file,
                                    n_matched=consumed["n_matched"]))

    runs = []
    for k in range(a.seeds):
        seed = a.seed_base + k
        if a.source == "real":
            local0, collector, load, gen = loggen.build_log(
                population, a.records, random.Random(seed), groups=groups,
                drop_prob_under_load=a.drop_prob)
        else:
            local0, collector, load, gen = loggen.generate(
                a.records, seed=seed, drop_prob_under_load=a.drop_prob,
                collision_rate=a.collision_rate)
        if a.keep_work and k == 0:
            loggen.write(WORK, local0, collector, load)
            log(f"  wrote one run's logs to {WORK}")

        # metadata for every record the run ever held, so a removed record can still be
        # described after it is gone, with its ORIGINAL sequence number
        meta = {}
        for r in local0:
            meta.setdefault(content_hash(r), {"seq": r.get("seq"), "event_id": r.get("event_id")})

        run = {"seed": seed, "n_local": len(local0), "n_collector": len(collector),
               "dropped_in_transit": len(local0) - len(collector),
               "generator": gen, "scenarios": {}}
        record_rows, truncated = [], False
        for mode in SCENARIOS:
            local, gt = tamper.apply(mode, local0, collector, seed=seed,
                                     n_remove=a.remove, clear_record=clear_record)
            truly = list(gt["removed_content"])
            local_counts = Counter(content_hash(r) for r in local)
            coll_counts = Counter(content_hash(r) for r in collector)

            res, flagged_by = {}, {}
            for name, fn in detect.DETECTORS.items():
                kw = ({"load_multiplier": a.load_multiplier,
                       "anchor_relaxation": anchor_relaxation,
                       "removal_min_surplus": a.removal_min_surplus}
                      if name == "content_compare" else {})
                out = fn(local, collector, load, **kw)
                if name == "content_compare" and anchor_relaxation > 0:
                    # The same log, the same detector, with the anchor's relaxation set
                    # to zero: the difference IS the effect of the anchor, measured
                    # rather than argued, and it proves the unanchored path is untouched.
                    un = fn(local, collector, load, load_multiplier=a.load_multiplier,
                            anchor_relaxation=0.0,
                            removal_min_surplus=a.removal_min_surplus)
                    out["anchor_effect"] = {
                        "relaxation": round(anchor_relaxation, 6),
                        "load_multiplier": [a.load_multiplier,
                                            out["load_threshold_multiplier_effective"]],
                        "load_threshold_records_per_second":
                            [un["load_threshold_records_per_second"],
                             out["load_threshold_records_per_second"]],
                        "busy_seconds": [un["load_distribution"].get("busy_seconds"),
                                         out["load_distribution"].get("busy_seconds")],
                        "not_forwarded_under_load": [un["not_forwarded_under_load"],
                                                     out["not_forwarded_under_load"]],
                        "not_forwarded_not_under_load":
                            [un["not_forwarded_not_under_load"],
                             out["not_forwarded_not_under_load"]],
                        "newly_unexplained_records":
                            out["not_forwarded_not_under_load"]
                            - un["not_forwarded_not_under_load"],
                        "removal_min_surplus": [un["removal_min_surplus_effective"],
                                                out["removal_min_surplus_effective"]],
                        "alert": [un["alert"], out["alert"]],
                        "flagged": [un["flagged"], out["flagged"]],
                        "note": ("[without anchor, with anchor]. The surplus-count test "
                                 "for REMOVAL is exact and the anchor cannot change it, "
                                 "so `flagged` is identical by construction. What moves "
                                 "is how many records the collector never received are "
                                 "still excused as load: those are the losses an analyst "
                                 "now has to account for as possible removal."),
                    }
                flagged_by[name] = out.get("flagged_records", [])
                res[name] = {
                    "alert": out["alert"],
                    "flagged": out["flagged"],
                    "detail": out["detail"],
                    "recovers_records": name in detect.RECOVERS_RECORDS,
                    **score(out.get("missing_content", []), truly,
                            name in detect.RECOVERS_RECORDS),
                }
                if name in detect.RECOVERS_RECORDS:
                    res[name]["precision_is_structural"] = True
                # The hash LISTS travel with the counts: a count cannot be
                # investigated, and these two are the ones that were previously
                # reduced to lengths before anything could be done with them.
                for extra in ("not_forwarded", "not_forwarded_under_load",
                              "not_forwarded_not_under_load",
                              "not_forwarded_load_unknown",
                              "missing_content", "not_forwarded_content",
                              "load_threshold_records_per_second",
                              "load_median_records_per_second",
                              "load_threshold_multiplier",
                              "load_threshold_multiplier_effective",
                              "anchor_relaxation", "anchor_effect", "load_distribution",
                              "n_colliding_content_groups", "content_collision_surplus"):
                    if extra in out:
                        res[name][extra] = out[extra]

            # ---- the same tampered log, compared the WRONG way, for one number.
            # content_compare counts multiplicities; its earlier set-membership form
            # cannot see a removal that landed on one of a colliding pair, because the
            # surviving copy still carries the hash. Both are scored against the same
            # ground truth here so the difference is measured rather than argued.
            # Removals that NO comparison can see, counted rather than left to make
            # recall look like a detector failure. Removing a record is detectable only
            # if it leaves the collector holding a copy the local log cannot account
            # for. Where the local log held more copies of some content than the
            # collector - because the collector dropped some in transit - a removal
            # from that content leaves the surviving local copies still covering
            # everything the collector holds, and the loss is invisible by
            # construction. That is the `removed_before_forward` case leaking into
            # `selective_renumbered`, and it leaks because tamper.py picks its
            # candidates by SET membership in the forwarded hashes - the very mistake
            # this kit exists to expose, left in place so that the synthetic baseline
            # reproduces unchanged, and reported here instead of hidden.
            truly_counts = Counter(truly)
            pre_local = Counter(content_hash(r) for r in local0)
            unprotected = 0
            for h, k in truly_counts.items():
                surviving = pre_local[h] - k
                unprotected += k - min(k, max(0, coll_counts[h] - surviving))

            setwise = detect.content_compare_setwise(local, collector, load)
            set_scored = score(setwise["missing_content"], truly, True)
            multi_scored = {k: res["content_compare"][k]
                            for k in ("true_positives", "false_positives",
                                      "records_removed", "recall")}
            set_cmp = {
                "records_removed": len(truly),
                "records_removed_distinct_hashes": len(set(truly)),
                "multiset": multi_scored,
                "set": {**set_scored, "alert": setwise["alert"],
                        "flagged": setwise["flagged"]},
                "removals_invisible_to_set_comparison":
                    multi_scored["true_positives"] - set_scored["true_positives"],
            }

            run["scenarios"][mode] = {
                "records_removed": len(truly),
                "removals_no_comparison_can_see": unprotected,
                "set_vs_multiset": set_cmp,
                "records_left_locally": len(local),
                "skipped": gt["skipped"],
                "reason": gt["reason"],
                "detectors": res,
            }

            # ---- per-record decisions, so a confusion matrix needs no re-run
            if not gt["skipped"]:
                truly_set = set(truly)
                union = set(truly_set)
                for stubs in flagged_by.values():
                    union |= {s["content_hash"] for s in stubs}
                for name, stubs in flagged_by.items():
                    flagged_set = {s["content_hash"] for s in stubs}
                    for h in sorted(union):
                        if len(record_rows) >= a.max_record_rows:
                            truncated = True
                            break
                        m = meta.get(h, {})
                        record_rows.append({
                            "seed": seed, "scenario": mode, "detector": name,
                            "content_hash": h, "seq": m.get("seq"),
                            "event_id": m.get("event_id"),
                            "in_local": local_counts.get(h, 0) > 0,
                            "in_collector": coll_counts.get(h, 0) > 0,
                            "local_copies": local_counts.get(h, 0),
                            "collector_copies": coll_counts.get(h, 0),
                            "truly_removed": h in truly_set,
                            "flagged": h in flagged_set,
                        })
        run["record_rows_written"] = len(record_rows)
        run["record_rows_truncated"] = truncated
        rec_path = RESULTS / f"records_{a.tag}_{seed}.jsonl"
        write_jsonl(rec_path, record_rows)
        log(f"  wrote {rec_path} ({len(record_rows)} rows"
            + (", TRUNCATED" if truncated else "") + ")")
        runs.append(run)
        log(f"seed {seed}: {len(local0)} local, {len(collector)} forwarded, "
            f"{run['dropped_in_transit']} dropped in transit, "
            f"{gen['surplus_colliding_records']} surplus colliding records in "
            f"{gen['colliding_content_groups']} groups")

    summary = {}
    for mode in SCENARIOS:
        exercised = [r for r in runs if not r["scenarios"][mode]["skipped"]]
        summary[mode] = {
            "exercised_in_runs": f"{len(exercised)}/{len(runs)}",
            "not_exercised": not exercised,
            "skip_reasons": sorted({r["scenarios"][mode]["reason"] for r in runs
                                    if r["scenarios"][mode]["skipped"]}),
            "detectors": {},
        }
        for name in detect.DETECTORS:
            if not exercised:
                summary[mode]["detectors"][name] = {
                    "alerted_in_runs": None, "recall_mean": None, "recall_sd": None,
                    "false_positives_mean": None, "not_exercised": True}
                continue
            alerts = [r["scenarios"][mode]["detectors"][name]["alert"] for r in exercised]
            recs = [r["scenarios"][mode]["detectors"][name]["recall"] for r in exercised]
            recs = [x for x in recs if x is not None]
            fps = [r["scenarios"][mode]["detectors"][name]["false_positives"] for r in exercised]
            summary[mode]["detectors"][name] = {
                "alerted_in_runs": f"{sum(alerts)}/{len(alerts)}",
                "recall_mean": round(statistics.mean(recs), 4) if recs else None,
                "recall_sd": round(statistics.stdev(recs), 4) if len(recs) > 1 else 0.0,
                "false_positives_mean": round(statistics.mean(fps), 2),
                "not_exercised": False,
            }

    # ---- multiset against set, pooled over seeds.
    set_vs_multiset = {}
    for mode in SCENARIOS:
        ex = [r for r in runs if not r["scenarios"][mode]["skipped"]]
        if not ex:
            set_vs_multiset[mode] = {"not_exercised": True}
            continue
        blocks = [r["scenarios"][mode]["set_vs_multiset"] for r in ex]
        unprot = sum(r["scenarios"][mode]["removals_no_comparison_can_see"] for r in ex)
        n_rm = sum(b["records_removed"] for b in blocks)
        m_tp = sum(b["multiset"]["true_positives"] for b in blocks)
        s_tp = sum(b["set"]["true_positives"] for b in blocks)
        set_vs_multiset[mode] = {
            "runs": len(ex),
            "records_removed": n_rm,
            "multiset_true_positives": m_tp,
            "set_true_positives": s_tp,
            "removals_invisible_to_set_comparison": m_tp - s_tp,
            "multiset_recall": round(m_tp / n_rm, 6) if n_rm else None,
            "set_recall": round(s_tp / n_rm, 6) if n_rm else None,
            "set_alerted_in_runs": f"{sum(1 for b in blocks if b['set']['alert'])}/{len(ex)}",
            "removals_no_comparison_can_see": unprot,
            "not_exercised": False,
        }

    # ---- the operating point this kit measured for itself.
    # The primary operating point is content_compare, the design's own detector, on
    # selective_renumbered: that is the scenario the design claims to catch and the
    # clearing rules miss. The false-positive side cannot come from the same scenario,
    # because there a false positive is not expressible (see STRUCTURAL_NOTE); it comes
    # from the `none` scenario, where nothing was removed, so every record the collector
    # holds is a negative and any record named there is a false alarm. Both rates are
    # pooled over seeds, with the real denominators.
    sel = [r for r in runs if not r["scenarios"]["selective_renumbered"]["skipped"]]
    non = [r for r in runs if not r["scenarios"]["none"]["skipped"]]
    tp = sum(r["scenarios"]["selective_renumbered"]["detectors"]["content_compare"]
             ["true_positives"] for r in sel)
    n_pos = sum(r["scenarios"]["selective_renumbered"]["records_removed"] for r in sel)
    fp = sum(r["scenarios"]["none"]["detectors"]["content_compare"]
             ["false_positives"] for r in non)
    n_neg = sum(r["n_collector"] for r in non)
    op_path = RESULTS / f"operating_point_{a.tag}.json"
    op_block = None
    if not n_pos or not n_neg:
        log(f"\nNOT writing {op_path.name}: {n_pos} removed record(s) and {n_neg} "
            f"forwarded record(s), so there is no measured tpr/fpr pair.")
    else:
        own_op = anchors.OperatingPoint(
            tpr=tp / n_pos, fpr=fp / n_neg, n_pos=n_pos, n_neg=n_neg,
            # content_compare has no tunable threshold: a record the collector holds in
            # greater multiplicity than the local log either is missing or is not
            threshold=None, detector="T1070 content compare")
        own_op.save(op_path)
        # The provenance of the rates, written INTO the operating-point file. The next
        # stage reads this file and nothing else, so a tpr measured on real records and
        # one measured on invented records must not be indistinguishable here.
        # anchors.OperatingPoint.load() ignores keys it does not know, so adding this
        # block cannot break the hand-off.
        op_doc = json.loads(op_path.read_text())
        op_doc["provenance"] = {
            "source": a.source,
            "source_note": SOURCE_NOTE[a.source],
            "records_per_run": a.records,
            "seeds": a.seeds,
            "observed_surplus_colliding_records_per_run":
                [r["generator"]["surplus_colliding_records"] for r in runs],
            "observed_collision_rate_per_run":
                [r["generator"].get("observed_collision_rate") for r in runs],
            "collision_rate_requested": (a.collision_rate if a.source == "synthetic"
                                         else None),
            "source_files": (corpus_block["source_files"] if corpus_block else None),
            "records_per_source_file": (corpus_block["records_per_source_file"]
                                        if corpus_block else None),
            "pooled_population_records": (corpus_block["pooled_security_records"]
                                          if corpus_block else None),
            "clear_record_source": (corpus_block["clear_record_source"]
                                    if corpus_block else "fabricated in tamper.py"),
            "set_vs_multiset_on_selective_renumbered":
                set_vs_multiset.get("selective_renumbered"),
        }
        op_path.write_text(json.dumps(op_doc, indent=2, sort_keys=True))
        op_block = own_op.as_dict()
        implied = anchors.confidence_from_operating_point(own_op, a.prior)
        log(f"\n--- the operating point this kit measured for itself ---")
        log(f"  wrote {op_path.name}: tpr {own_op.tpr:.4f} ({tp}/{n_pos} removed records "
            f"on selective_renumbered), fpr {own_op.fpr:.6g} ({fp}/{n_neg} forwarded "
            f"records on the untampered scenario), effective fpr "
            f"{own_op.effective_fpr():.6g}, LR+ {own_op.lr_plus():.6g}")
        log(f"  at prior {a.prior} an anchor built from it would carry confidence "
            f"{implied:.4f}. Stage 5 is the last stage in the chain, so nothing consumes "
            f"this yet; it is written so the chain is complete and the number is on the "
            f"same scale as every other stage's.")

    collisions = [r["generator"]["surplus_colliding_records"] for r in runs]
    out = {"config": vars(a), "runs": runs, "summary": summary,
           "anchor_a4_consumed": consumed,
           "anchor_a4_note": ("A4 is the last link, so this kit only consumes. The "
                              "relaxation is applied to the LOAD multiplier, which is "
                              "the only threshold content_compare has; the surplus-count "
                              "test for removal is exact and cannot be relaxed. With no "
                              "anchor file the relaxation is 0.0 and every number is "
                              "bit-identical to the pre-anchor detector."),
           "source": a.source,
           "source_note": SOURCE_NOTE[a.source],
           "corpus": corpus_block,
           "set_vs_multiset": set_vs_multiset,
           "set_vs_multiset_note": (
               "The same tampered logs compared both ways. `multiset` is the detector "
               "the kit uses; `set` is the earlier set-membership form, scored against "
               "the same ground truth. `removals_invisible_to_set_comparison` is the "
               "number of removed records whose content hash was still present locally "
               "on a surviving duplicate, so set subtraction could not see the loss."),
           "operating_point_emitted": op_block,
           "operating_point_file": (op_path.name if op_block else None),
           "operating_point_prior_for_report": a.prior,
           "operating_point_note": ("content_compare on selective_renumbered for recall; "
                                    "the untampered `none` scenario for the false-positive "
                                    "rate, where every forwarded record is a negative. The "
                                    "two rates come from different scenarios on purpose: a "
                                    "false positive is not expressible in the first one."),
           "load_note": LOAD_NOTE, "structural_note": STRUCTURAL_NOTE,
           "collision_summary": {
               "source": a.source,
               "collision_rate_requested": (a.collision_rate if a.source == "synthetic"
                                            else None),
               "observed_collision_rate_per_run":
                   [r["generator"].get("observed_collision_rate") for r in runs],
               "surplus_colliding_records_min": min(collisions),
               "surplus_colliding_records_max": max(collisions),
               "note": ("Records whose content is identical apart from the sequence "
                        "number. The detector compares multisets, so removing one of a "
                        "colliding pair is still visible; this is the count that makes "
                        "that claim testable rather than assumed."),
           },
           "per_record_files": [f"records_{a.tag}_{r['seed']}.jsonl" for r in runs]}
    save_json(RESULTS / f"experiment_{a.tag}.json", out)

    log("\n--- detection by scenario (alerted in N of M runs; recall over removed records) ---")
    for mode in SCENARIOS:
        if summary[mode]["not_exercised"]:
            log(f"\n{mode}: NOT EXERCISED - "
                + "; ".join(summary[mode]["skip_reasons"]))
            continue
        log(f"\n{mode}  (exercised in {summary[mode]['exercised_in_runs']} runs)")
        for name in detect.DETECTORS:
            s = summary[mode]["detectors"][name]
            r = ("n/a" if name not in detect.RECOVERS_RECORDS
                 else ("-" if s["recall_mean"] is None else f"{s['recall_mean']*100:.1f}%"))
            log(f"  {name:16s} alerted {s['alerted_in_runs']:>5s}   recall {r:>7s}   "
                f"false positives {s['false_positives_mean']}")
    log("\n--- the same tampered logs, compared as MULTISETS and as SETS ---")
    log(f"  {'scenario':24s} {'removed':>8s} {'multiset TP':>12s} {'set TP':>8s} "
        f"{'invisible to set':>17s}")
    for mode in SCENARIOS:
        b = set_vs_multiset[mode]
        if b.get("not_exercised"):
            log(f"  {mode:24s} {'NOT EXERCISED':>8s}")
            continue
        log(f"  {mode:24s} {b['records_removed']:8d} {b['multiset_true_positives']:12d} "
            f"{b['set_true_positives']:8d} "
            f"{b['removals_invisible_to_set_comparison']:17d}")
    log("  `invisible to set` is removed records whose content hash was still present "
        "locally\n  on a surviving duplicate. A set comparison reports those as nothing "
        "missing.")
    for mode in SCENARIOS:
        b = set_vs_multiset[mode]
        # removed_before_forward is SUPPOSED to be invisible to everything - that is the
        # residual barrier the design states, measured by the row above. Explaining its
        # 60/60 as a leak would be backwards, so the note is for the other scenarios.
        if mode == "removed_before_forward":
            continue
        if not b.get("not_exercised") and b["removals_no_comparison_can_see"]:
            log(f"  {mode}: {b['removals_no_comparison_can_see']} of "
                f"{b['records_removed']} removed records are invisible to BOTH "
                f"comparisons, because\n    the collector held fewer copies of that "
                f"content than the local log did - it had dropped\n    them in transit "
                f"- so the surviving local copies still account for everything the\n"
                f"    collector holds. That is removed_before_forward leaking in through "
                f"tamper.py's\n    set-membership candidate filter, and it is why recall "
                f"is below 1.0 here rather\n    than any detector failing.")

    if consumed["n_matched"]:
        log("\n--- link A4: what the impact anchor did to this kit ---")
        log(f"  host {consumed['host']!r}, anchor confidence "
            f"{consumed['anchor_confidence']:.4f}, relaxation {consumed['relaxation']} "
            f"(A4 max_drop {consumed['policy']['max_drop']})")
        log(f"  load multiplier {consumed['load_multiplier_before']} -> "
            f"{consumed['load_multiplier_after']} (RAISED: fewer seconds count as busy, "
            f"so fewer losses are excused as load)")
        log(f"  removal called at {a.removal_min_surplus} surplus record(s) -> "
            f"{max(1, -(-a.removal_min_surplus * 1000 // 1000))}"
            if False else
            f"  removal threshold --removal-min-surplus {a.removal_min_surplus}; A4 "
            f"lowers it by the relaxation, and at 1 it is already at its floor")
        for mode in SCENARIOS:
            eff = [r["scenarios"][mode]["detectors"]["content_compare"].get("anchor_effect")
                   for r in runs]
            eff = [e for e in eff if e]
            if not eff:
                continue
            log(f"  {mode}")
            for i, e in enumerate(eff):
                log(f"    seed {runs[i]['seed']}: busy seconds "
                    f"{e['busy_seconds'][0]} -> {e['busy_seconds'][1]}, "
                    f"losses excused as load {e['not_forwarded_under_load'][0]} -> "
                    f"{e['not_forwarded_under_load'][1]}, losses left unexplained "
                    f"{e['not_forwarded_not_under_load'][0]} -> "
                    f"{e['not_forwarded_not_under_load'][1]} "
                    f"(+{e['newly_unexplained_records']}), removal called at "
                    f"{e['removal_min_surplus'][0]} -> {e['removal_min_surplus'][1]} "
                    f"surplus, alert {e['alert'][0]} -> {e['alert'][1]}, removal flags "
                    f"{e['flagged'][0]} -> {e['flagged'][1]}"
                    + ("  [UNCHANGED, as the policy requires]"
                       if e['flagged'][0] == e['flagged'][1] else "  [CHANGED]"))
        log("  the removal count is unchanged by construction: A4 may lower the bar for "
            "treating a loss as removal,\n  and in this detector that bar is the load "
            "threshold, not the surplus-count test.")
    elif consumed["anchor_file"]:
        log(f"\n--- link A4: no anchor applied ({consumed['note']}) ---")

    log("\nNOTE: " + STRUCTURAL_NOTE)
    log(f"\nnext: python3 scripts/02_bundle_results.py --tag {a.tag}")


if __name__ == "__main__":
    main()

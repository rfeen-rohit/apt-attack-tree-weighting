#!/usr/bin/env python3
"""Re-point already-measured anchors at a different consuming dataset's subjects.

Why this exists
---------------
common/bridge.json binds T1190's provenance groups to T1021's SYNTHETIC host
names, so when T1021 runs on the real LANL log no anchor can match and link A2
cannot be exercised on real data at all. The fix is a bridge file whose
to_subjects are real LANL hosts (common/bridge_lanl.json).

Re-running T1190 under that bridge would be the clean way to get anchors with
the new subjects. It is not available here: T1190's chunk scorer is
scikit-learn, and this machine cannot reach the package index, so the only
sklearn measurement of that stage is the one already on disk under the tag
`linear`. Re-running it with the numpy stand-in would replace a measurement with
something the kit itself refuses to call a measurement.

So this script takes the REAL anchors that run emitted and changes exactly one
thing about each: the subject, from the synthetic host the old bridge named to
the real host the new bridge names, plus the declared validity window. It
changes nothing about the detection:

  * the emitting detector's operating point travels unchanged, so the
    confidence is still the posterior computed from a measured TPR and FPR;
  * which groups were flagged, and how many files in each, is unchanged, so the
    mix of true detections and false positives is the real one;
  * the file path of the flagged file is kept in the evidence.

What it therefore does and does not license: the DETECTION is real, the
IDENTIFICATION of that detection's subject with a LANL host is declared, and
every anchor it writes carries a `rebound_from` record naming the old subject,
the new one, the bridge file and the reason, so no reader can mistake one for
the other.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from common import anchors as A        # noqa: E402
from common import bridge as B         # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--in", dest="src", required=True,
                    help="anchors JSONL emitted by a real run of the emitting kit")
    ap.add_argument("--out", required=True)
    ap.add_argument("--bridge", required=True,
                    help="the bridge whose to_subjects the anchors are re-pointed at")
    ap.add_argument("--link", default="A2")
    ap.add_argument("--reason", default="",
                    help="why the emitting kit was not simply re-run; recorded verbatim")
    ap.add_argument("--consumer-prior", type=float, default=None,
                    help="the prior the CONSUMING stage will be run at. The copied "
                         "confidences already have the emitter's prior baked in, so a "
                         "mismatch is recorded as a warning in the report.")
    a = ap.parse_args()

    src = Path(a.src)
    store = A.AnchorStore.load(src, strict=True)
    if not len(store):
        raise SystemExit(f"{src} holds no anchors")
    bl = B.Bridge.load(a.bridge)
    by_from = {}
    for b in bl.bindings:
        if b.link == a.link:
            by_from.setdefault(b.from_subject, b)
    if not by_from:
        raise SystemExit(f"{a.bridge} declares no {a.link} binding")

    out_p = Path(a.out)
    if out_p.exists():
        out_p.unlink()
    out = A.AnchorStore(out_p)

    written, skipped = 0, []
    for anc in store:
        if anc.link != a.link:
            skipped.append((anc.anchor_id, f"link {anc.link}, not {a.link}"))
            continue
        ev = dict(anc.evidence or {})
        # the emitting kit records which provenance group the flagged file came from,
        # both directly and inside the binding it used; prefer the direct field
        grp = ev.get("group") or (ev.get("bridge_binding") or {}).get("from_subject")
        if grp is None:
            skipped.append((anc.anchor_id, "no emitting subject recorded in evidence"))
            continue
        nb = by_from.get(grp)
        if nb is None:
            skipped.append((anc.anchor_id, f"group {grp!r} has no binding in {a.bridge}"))
            continue

        op = ev.get("operating_point")
        if not op:
            skipped.append((anc.anchor_id, "anchor carries no operating point, so its "
                                           "confidence is not a measurement"))
            continue
        # Verify, do not assume: recompute the posterior from the recorded TPR/FPR and
        # prior and refuse the anchor if the carried confidence does not match. Without
        # this the script would faithfully copy a confidence that had been edited by
        # hand, which is exactly the failure it exists to prevent.
        prior_in = ev.get("prior")
        if prior_in is None:
            skipped.append((anc.anchor_id, "anchor records no prior, so its confidence "
                                           "cannot be rechecked"))
            continue
        try:
            _op = A.OperatingPoint(tpr=float(op["tpr"]), fpr=float(op["fpr"]),
                                   n_pos=int(op.get("n_pos") or 0),
                                   n_neg=int(op.get("n_neg") or 0))
            implied = A.confidence_from_operating_point(_op, float(prior_in))
        except Exception as e:
            skipped.append((anc.anchor_id, f"operating point will not recompute: {e}"))
            continue
        if abs(implied - anc.confidence) > 1e-9:
            skipped.append((anc.anchor_id,
                            f"confidence {anc.confidence} is NOT the posterior implied "
                            f"by its own operating point ({implied}); refusing to "
                            f"propagate a confidence that is not a measurement"))
            continue
        floored = bool(_op.is_floored())

        vf = nb.to_valid_from
        ttl = nb.to_ttl_seconds
        if vf is None or ttl is None:
            skipped.append((anc.anchor_id, "binding declares no window"))
            continue

        ev["rebound_from"] = {
            "old_subject_kind": anc.subject_kind, "old_subject": anc.subject,
            "old_valid_from": anc.valid_from, "old_valid_until": anc.valid_until,
            "old_anchor_id": anc.anchor_id,
            "emitting_subject": grp,
            "new_bridge_file": str(Path(a.bridge).resolve()),
            "new_binding_basis": nb.basis,
            "new_binding_note": getattr(nb, "note", None),
            "new_time_basis": getattr(nb, "to_time_basis", None),
            "reason_emitter_not_rerun": a.reason,
            "confidence_is_lower_bound": floored,
            "confidence_caveat": (
                ("the emitter observed NO false positive, so its FPR is floored by the "
                 "rule of three (3/n_neg) and was not measured. This confidence is "
                 "therefore a conservative 95% LOWER BOUND -- read it as 'at least' -- and it moves "
                 "with how long the emitting experiment ran, not with how good the "
                 "detector is.") if floored else
                "the emitter's FPR was measured, not floored."),
            "what_changed": ("the subject and the declared validity window ONLY. The "
                             "operating point, the confidence computed from it, the "
                             "flagged group and the flagged file path are unchanged, "
                             "so the detection is the original measurement."),
            "what_this_does_not_mean": ("the identification of this detection with the "
                                        "named host is a declared assumption, not an "
                                        "observation; see new_binding_basis."),
        }
        ev["bridge_binding"] = {
            "link": nb.link, "from_kit": nb.from_kit,
            "from_subject_kind": nb.from_subject_kind, "from_subject": nb.from_subject,
            "to_kit": nb.to_kit, "to_subject_kind": nb.to_subject_kind,
            "to_subject": nb.to_subject, "basis": nb.basis,
            "to_valid_from": vf, "to_ttl_seconds": ttl,
            "to_time_basis": getattr(nb, "to_time_basis", None),
        }
        ev["bridge_status"] = bl.status

        out.emit(A.Anchor.create(
            link=anc.link,
            subject_kind=nb.to_subject_kind, subject=nb.to_subject,
            emitted_at=float(vf), ttl_seconds=float(ttl),
            confidence=anc.confidence,
            evidence=ev,
            note=(anc.note or "") + " | subject re-bound to the consuming dataset's "
                                    "namespace by tools/rebind_anchors.py",
            valid_from=float(vf),
        ))
        written += 1

    report = {
        "source": str(src.resolve()), "out": str(out_p.resolve()),
        "bridge": str(Path(a.bridge).resolve()), "link": a.link,
        "bridge_status": bl.status,
        "reason_emitter_not_rerun": a.reason,
        "anchors_in": len(store), "anchors_written": written,
        "skipped": skipped,
        "subjects_out": sorted({x.subject for x in A.AnchorStore.load(out_p)}),
        "confidences_out": sorted({round(x.confidence, 6)
                                   for x in A.AnchorStore.load(out_p)}),
        "per_subject": {},
        "priors_in": sorted({(x.evidence or {}).get("prior")
                             for x in A.AnchorStore.load(out_p)}),
        "consumer_prior": a.consumer_prior,
        "prior_mismatch_warning": None,
        "confidence_is_lower_bound_count": sum(
            1 for x in A.AnchorStore.load(out_p)
            if ((x.evidence or {}).get("rebound_from") or {}).get(
                "confidence_is_lower_bound")),
        "honesty": ("Every anchor written here carries evidence.rebound_from naming the "
                    "subject it used to have and the basis of the new binding. The "
                    "detection is the original measurement; the subject identification "
                    "is declared."),
    }
    for x in A.AnchorStore.load(out_p):
        ev = x.evidence or {}
        # same fallback the rebinding itself used; without it an emitter that records
        # no `group` (T1486 keys on sessions) showed up as "<- None"
        g = (ev.get("group")
             or (ev.get("bridge_binding") or {}).get("from_subject")
             or (ev.get("rebound_from") or {}).get("emitting_subject"))
        k = f"{x.subject} <- {g}"
        report["per_subject"][k] = report["per_subject"].get(k, 0) + 1
    if a.consumer_prior is not None:
        mism = [x for x in report["priors_in"] if x is not None
                and abs(x - a.consumer_prior) > 1e-12]
        if mism:
            report["prior_mismatch_warning"] = (
                f"these anchors carry prior(s) {mism} baked into their confidence, but "
                f"the consuming stage is to be run at prior {a.consumer_prior}. The "
                f"confidence will NOT be recomputed at the consumer's prior, so the "
                f"two are on different scales. Re-run the emitter at "
                f"{a.consumer_prior}, or run the consumer at {mism[0]}.")
    rp = out_p.with_suffix(".rebind_report.json")
    rp.write_text(json.dumps(report, indent=2))
    print(json.dumps({k: report[k] for k in
                      ("anchors_in", "anchors_written", "subjects_out",
                       "confidences_out", "per_subject")}, indent=2))
    print(f"wrote {out_p}\nwrote {rp}")
    if skipped:
        print(f"skipped {len(skipped)}: {skipped[:5]}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Checks the chain's own honesty properties. Run after any change to the chain tools.

Each check is a property a reviewer would want to hold, not a unit test of an
implementation detail. Negative checks (that a guard FIRES on bad input) matter as
much as the positive ones: a guard nobody has seen fail is a guard nobody has tested.
"""
import io, json, contextlib, subprocess, sys, tempfile, os
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT)); os.chdir(ROOT)
from common import anchors as A, bridge as B

fails = []
def ck(cond, msg):
    print(("  PASS  " if cond else "  FAIL  ") + msg)
    if not cond: fails.append(msg)

print("1. the shared modules still pass their own selftests")
buf = io.StringIO()
with contextlib.redirect_stdout(buf): A._selftest(); B._selftest()
ck(buf.getvalue().count("passed") >= 2, "anchors.py and bridge.py selftests pass")

print("2. every rebound confidence is the posterior its own operating point implies")
n = 0
for f in ["T1021_anchor/results/anchors_a2_lanlbound.jsonl",
          "T1070_logchain/results/anchors_a4_realbound.jsonl"]:
    for a in A.AnchorStore.load(f, strict=True):
        ev = a.evidence; op = ev["operating_point"]
        o = A.OperatingPoint(tpr=op["tpr"], fpr=op["fpr"],
                             n_pos=op["n_pos"], n_neg=op["n_neg"])
        assert abs(A.confidence_from_operating_point(o, ev["prior"]) - a.confidence) < 1e-9, a.anchor_id
        n += 1
ck(n == 71, f"all {n} anchors recompute exactly (expected 71)")

print("3. rebinding changed ONLY the subject and the declared window")
src = {a.anchor_id: a for a in A.AnchorStore.load("T1190_aggregation/results/anchors_linear.jsonl")}
drift = []
for a in A.AnchorStore.load("T1021_anchor/results/anchors_a2_lanlbound.jsonl"):
    o = src[a.evidence["rebound_from"]["old_anchor_id"]]
    for field, got, want in (("confidence", a.confidence, o.confidence),
                             ("operating_point", a.evidence["operating_point"], o.evidence["operating_point"]),
                             ("group", a.evidence.get("group"), o.evidence.get("group")),
                             ("file_path", a.evidence.get("file_path"), o.evidence.get("file_path")),
                             ("link", a.link, o.link)):
        if got != want: drift.append((field, a.anchor_id))
ck(not drift, f"operating point, confidence, group, flagged file and link all preserved ({len(drift)} drifts)")

print("4. NEGATIVE: rebinding REFUSES an anchor whose confidence was tampered with")
with tempfile.TemporaryDirectory() as d:
    rows = Path("T1070_logchain/results/anchors_a4_realbound.jsonl").read_text().strip().splitlines()
    rec = json.loads(rows[0]); rec["confidence"] = 0.42          # a hand-edited number
    bad = Path(d) / "tampered.jsonl"; bad.write_text(json.dumps(rec) + "\n")
    out = Path(d) / "out.jsonl"
    p = subprocess.run([sys.executable, "-I", "tools/rebind_anchors.py", "--in", str(bad),
                        "--out", str(out), "--bridge", "common/bridge_real.json",
                        "--link", "A4"], capture_output=True, text=True)
    rpt = json.loads((out.with_suffix(".rebind_report.json")).read_text())
    ck(rpt["anchors_written"] == 0 and rpt["skipped"],
       "a tampered confidence is refused, not propagated")
    ck("NOT the posterior" in json.dumps(rpt["skipped"]), "and the reason says why")

print("5. the ablation control: no-bridge must equal no-anchor where it matters")
N = json.load(open("T1070_logchain/results/experiment_abl2_noanchor.json"))
Bz = json.load(open("T1070_logchain/results/experiment_abl2_nobridge.json"))
Az = json.load(open("T1070_logchain/results/experiment_abl2_anchored.json"))
def leaves(o, p=""):
    if isinstance(o, dict):
        for k, v in o.items(): yield from leaves(v, f"{p}.{k}")
    elif isinstance(o, list):
        for i, v in enumerate(o): yield from leaves(v, f"{p}[{i}]")
    else: yield p, o
dn, db, da = dict(leaves(N)), dict(leaves(Bz)), dict(leaves(Az))
det = lambda k: ".detectors." in k or ".summary." in k
ck(not [k for k in set(dn) | set(db) if det(k) and dn.get(k) != db.get(k)],
   "no-bridge vs no-anchor: zero detection/summary fields differ")
ck(Az["summary"] == N["summary"],
   "anchored vs no-anchor: no alert, recall or false-positive figure moves")
moved = [k for k in set(dn) | set(da) if dn.get(k) != da.get(k)
         and any(f in k for f in ("not_forwarded", "busy_seconds", "newly_unexplained"))]
ck(len(moved) > 0,
   f"anchored vs no-anchor: the load accounting DOES move ({len(moved)} fields) - "
   f"so 'changed no alert' is the claim, never 'changed nothing'")

print("6. a reused stage is never dressed up as a fresh measurement")
bad = []
for p_ in list(Path("tools/chain_results").glob("state_*.json")) + \
         list(Path("tools/chain_results").glob("chain_*.json")):
    d = json.loads(p_.read_text()); stages = d if isinstance(d, list) else d.get("stages", [])
    for s in stages:
        if not s.get("reused"): continue
        if s.get("fresh_measurement") is not False: bad.append((p_.name, s["stage"], "fresh"))
        cfg = s.get("reused_config") or {}
        if cfg.get("anchor_confidence") is not None and not s.get("reuse_warning"):
            bad.append((p_.name, s["stage"], "hand-set confidence unflagged"))
ck(not bad, f"every reused stage flagged, and a hand-set confidence always warned ({len(bad)} violations)")

print("7. the chain report states its own completeness and provenance")
d = json.load(open("tools/chain_results/chain_v3_anchored.json"))
ck(d["chain_complete"] is False and d["stages_missing"] == [1, 2, 3],
   "an incomplete chain says so, and names what is missing")
ck(d["every_confidence_is_a_measurement"] is False and d["confidence_chain_broken_at_links"] == ["A4"],
   "the broken confidence provenance at A4 is on the report's face")
ck(d["bridge_file_passed_to_kits"] and d["bridge_file_passed_to_kits"].endswith("bridge_real.json"),
   "the bridge actually handed to the kits is recorded")
s5 = [x for x in d["stages"] if x["stage"] == 5][0]
ck((s5.get("result_summary") or {}).get("source") == "real",
   "the kit's own record of what it read is kept, so real_data can be cross-checked")
a4 = (s5.get("result_summary") or {}).get("anchor_a4_consumed") or {}
ck(a4.get("n_matched") == 1 and bool(a4.get("bridge_bindings_back")),
   "the match is backed by a binding that was actually loaded")

print("8. the bridge's own leak inventory is derived, not asserted")
bl = B.Bridge.load("common/bridge_real.json")
gt = [x for x in bl.bindings if "ground_truth_derived" in (x.basis or "")]
note = bl.raw.get("ground_truth_leak_note", "") if hasattr(bl, "raw") else \
       json.load(open("common/bridge_real.json"))["ground_truth_leak_note"]
ck(f"{len(bl.bindings)} binding(s)" in note and f"of which {len(gt)}" in note,
   f"the note's counts match the file ({len(bl.bindings)} bindings, {len(gt)} gt-derived)")
ck("LINK A4 HAS NO COST ARM" in note, "A4's missing cost arm is stated, not implied")

print("9. the subset metadata is internally possible")
m = json.load(open("T1021_anchor/data/auth_meta_chainwin.json"))  # the subset's own meta; auth_meta.json is whichever window is live
ck(m["window_from_time"] <= m["redteam_first_time"] <= m["window_to_time"],
   f"redteam_first_time {m['redteam_first_time']} lies inside the window "
   f"[{m['window_from_time']}, {m['window_to_time']}]")
ck(sum(1 for k in m if k.startswith("parent_")) >= 20,
   "parent-build fields are prefixed so they cannot be read as this subset's")
ck("LABEL-INFORMED" in m["derived_from"]["why_this_window"],
   "the label-informed window choice leads its own explanation")

print()
print(("ALL CHECKS PASSED" if not fails else f"{len(fails)} CHECK(S) FAILED"))
for f in fails: print("  -", f)
sys.exit(1 if fails else 0)

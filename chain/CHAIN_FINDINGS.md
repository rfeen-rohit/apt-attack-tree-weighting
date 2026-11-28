# Five-stage chain: completed real-data run (`real28b`) and earlier audit history

> **Current status (completed `real28b` chain run — reported in Table III & Section V-E of the paper):**
> All five stages were executed end-to-end on their real datasets in three modes (`anchored`, `no-anchor`, `no-bridge`) using `common/bridge_chain_real.json` and the measured Stage-4 RanSMAP overwrite detector (`05_overwrite_detector.py`, `R_winshare`, $c = 0.46$).
>
> - **Reports:** `tools/chain_results/chain_real28b_{anchored,noanchor,nobridge}.json` — `chain_complete: true`, `every_confidence_is_a_measurement: true`, `confidence_chain_broken_at_links: []`.
> - **A1 → T1190:** Stage 1 observed 0 uses in 1,455 graded live events, so A1 emitted 0 anchors.
> - **A2 → T1021 (on 61.6M LANL logons, 7.8 days, budget 1,000/day):** Stage 2 (`scikit-learn`, fresh run, $c = 0.82$) emitted 70 A2 anchors (50 bound to `C17693`, 20 to 3 non-compromised hosts including 6 false positives on Drupal). On `C17693`, A2 matched 523 logons, added 76 alerts over 7.8 days (`1,023 → 1,033` alerts/day), and lifted red-team logon recall from `3/311` to `40/311` (still `1/10` paths). On the 3 wrong hosts, alerts jumped `1,023 → 4,466` alerts/day with no gain (`3/311`). `no-bridge` matched `no-anchor` identically.
> - **A3 → T1486:** Stage 3 emitted 0 A3 anchors in the chain run (`1/10` paths at 1,000/day in Window 1 alone), and Stage 4's behavioral overwrite detector has no content-confirmation gate to relax.
> - **A4 → T1070 (on real EVTX records, 5 seeds × 4 scenarios):** Stage 4's measured RanSMAP overwrite anchor ($c = 0.46$) matched `fs03vuln.offsec.lan`, raising the load multiplier `3.0 → 3.688`. Alert counts did not change (`10/20` runs alerting), while `20` transit drops across 4/15 attack runs and 2/5 clean runs lost their load excuse (`2–4` drops each). `no-bridge` matched `no-anchor` identically.
> - **Ceiling caveat:** Because the five real datasets share no entity or clock namespace, the `C17693` and `fs03vuln.offsec.lan` bindings and the 19.6 h A2 window in `common/bridge_chain_real.json` are declared from the labels; all anchored gains are upper bounds (ceilings), not measured end-to-end detections.

---

## Phase 1 audit history (pre-`real28b` / pre-overwrite wiring audit)

The findings F1–F8 below record the **earlier** wiring audit (before `common/bridge_chain_real.json`, before `05_overwrite_detector.py` replaced the simulated Stage-4 content gate, and before `real28b` ran Stages 2–5 fresh on real data). They are retained to document why `bridge_chain_real.json`, `rebind_anchors.py`, `verify_chain.py`, and Stage 4's behavioral overwrite detector were built.

Everything below is from those earlier runs, not from `real28b`. Paths are relative to
the repository root.

---

## F1. Every binding named an entity that does not exist in the real datasets

`common/bridge.json` binds each emitting kit's subject to the *consuming kit's
synthetic test fixtures*, not to anything in the real corpora:

| link | bound to | real dataset actually contains | matches? |
|---|---|---|---|
| A2 | `WEB01`, `WEB00`, `WEB02`, `SRV000` | LANL hosts of the form `C####` | **never** |
| A4 | `SRV-APP02` | `fs03vuln.offsec.lan` (EVTX corpus) | **never** |

A2 is inference from the namespaces; **A4 we measured directly.** Running stage 5 on
the real EVTX corpus with the shipped A4 anchor gives, in
`T1070_logchain/results/experiment_s5_anchored.json`:

> `"n_anchors": 1, "n_matched": 0, "relaxation": 0.0,`
> `"note": "no A4 anchor matched host 'fs03vuln.offsec.lan', so the load multiplier was left at 3.0"`

So the anchor loaded, named a host, and matched nothing. This is why every
anchor-consuming result in the repository is either on synthetic data (the `links`,
`chain`, `wired` tags) or on real data with the anchor inert. It was not a sampling
accident; the bindings could not have matched.

## F2. On the real LANL run the anchor machinery was completely inert

`T1021_anchor/results/experiment_lanl_d8_b1000.json`:

> `"anchor_source": "FABRICATED in this kit from meta['entry_host']"`
> `"anchor_a2_consumed": { "mode": "synthesised", "hosts": [], "n_anchors": 0, ... }`

`entry_host` is `null` for every LANL build (it is only set by the synthetic
generator), so **zero** anchors were created. The run's `anchor_setup` still reports a
confidence of 0.8239 derived from T1190's real operating point — a confidence attached
to no subject. Consequently the run emitted **0** A3 anchors
(`anchors_a3_lanl_d8_b1000.jsonl` is empty), so link A3 had nothing to carry either.

## F3. Link A1 carries nothing, for an honest reason

Stage 1 on the real decoy log: 1,455 events, 996 touch, 459 probe, **0 graded uses**,
so `"emitted": 0` and `"note": "no graded use in this log, so there is nothing to
anchor"`. The decoy was found and never used. Nothing is wrong with the detector; there
is simply no evidence to pass. This is consistent with Kondracki et al.'s 272/31,898
malicious-visitor rate — see `RELATED_WORK_COMPARISON.md`.

## F4. A stated basis in `bridge.json` is factually wrong

The A2 bindings declare `to_valid_from: 399837` with the basis *"redteam_first_time
from T1021's own metadata"*. Checked against the published `redteam.txt`: **399837 is
not a red-team event time at all**, and it matches neither window we have built
(d8 `redteam_first_time` = 150885; d26 = 1758226). It appears to come from the
synthetic generator's log. The number is harmless but the stated justification is
false, and a reviewer who checks it will find that out.

## F5. Stage 4's emitter is not evidence on real traces

Stage 4 has two payload models, and they disagree about whether it can emit at all:

| payload model | TPR | FPR | LR+ | can emit an anchor? |
|---|---|---|---|---|
| `synthetic` | 1.0 | 0.0 (floored to 3/687) | 229 | yes, confidence 0.698 (an **upper bound**) |
| `ransmap` (real traces) | **0.0** | 0.0859 | **refused** | **no** |

`common/anchors.py` refuses to build an anchor when LR+ ≤ 1, and under the real RanSMAP
traces it computes LR+ = 1.16e-08: "firing is no more likely when the subject IS
compromised than when it is not". So **the only A4 anchor that can exist comes from
the simulated payload model.** The anchor we exercised in F6 carries
`payload_model: synthetic` in its evidence. On real traces, link A4 has no emitter.

## F6. With the binding fixed, the anchor matches on real data and changes no alert

We wrote `common/bridge_real.json`, re-pointing the bindings at entities the real
corpora actually contain (LANL `C17693` etc. for A2; `fs03vuln.offsec.lan` for A4), and
`tools/rebind_anchors.py`, which moves an already-measured anchor into the consuming
dataset's namespace **without touching its operating point, its confidence, the group
that was flagged, or the file that was flagged** — each rebound anchor carries an
`evidence.rebound_from` record naming what changed and why, and the tool recomputes the
posterior from the recorded TPR/FPR and refuses any anchor whose carried confidence does
not match.

Stage 5 then matched an anchor on real data for the first time in this project:

> `A4 anchor matched host 'fs03vuln.offsec.lan': confidence 0.6982, relaxation 0.3491`
> `(A4 max_drop 0.5), so the load multiplier rises 3.0 -> 4.0473, and the removal`
> `threshold drops 1 -> 1`

Three runs on real EVTX data, identical but for the anchor (tags `abl2_*`; the five
per-seed record files are md5-identical across the three modes, same `seeds: 5`,
`seed_base: 42`, `records: 6000`, `source: real`).

**No alert, recall or false-positive figure moved.** Every cell of `summary` is
identical across the three modes:

| scenario | detector | anchored | no-anchor | no-bridge |
|---|---|---|---|---|
| none | all three | 0/5 | 0/5 | 0/5 |
| clear_whole_log | clearing_rules | 5/5 | 5/5 | 5/5 |
| clear_whole_log | content_compare | 5/5, recall 0.9912 | 5/5, recall 0.9912 | 5/5, recall 0.9912 |
| selective_renumbered | content_compare | 5/5, recall 1.000 | 5/5, recall 1.000 | 5/5, recall 1.000 |
| removed_before_forward | content_compare | 0/5, recall 0.000 | 0/5, recall 0.000 | 0/5, recall 0.000 |

**But the anchor is not inert, and an earlier draft of this document wrongly said it
changed nothing.** Comparing every leaf field rather than the summary, the anchor moved
the load accounting in **2 of 5 seeds** (45 and 46). The relaxation raises the
busy-threshold from 3.0× to 4.047× the median second's rate, so fewer losses qualify as
"the collector was busy":

| seed | scenario | field | no-anchor | anchored |
|---|---|---|---|---|
| 45 | none, selective_renumbered | not_forwarded_under_load | 59 | 56 |
| 45 | none, selective_renumbered | not_forwarded_not_under_load | 0 | 3 |
| 45 | removed_before_forward | not_forwarded_under_load | 47 | 45 |
| 45 | all four | busy_seconds | 5 | 4 |
| 46 | none, selective_renumbered | not_forwarded_under_load | 60 | 56 |
| 46 | none, selective_renumbered | not_forwarded_not_under_load | 0 | 4 |
| 46 | removed_before_forward | not_forwarded_under_load | 48 | 44 |
| 46 | all four | busy_seconds | 5 | 4 |

So the honest statement is: **the anchor moved 2–4 record losses per run out of "excused
as collector load" and into "unexplained" in 2 of 5 seeds, and no alert decision
followed.** It changed the detector's internal accounting without crossing any
threshold. "Changed nothing" is wrong; "changed no alert" is right.

Two further things this confirms:

- **The ablation control is sound.** Across every leaf field, `no-bridge` differs from
  `no-anchor` in exactly 30 places, **all of them bookkeeping** (tag and file names, and
  the record that an anchor file was loaded but no subject was bound). **Zero
  detection-or-summary fields differ.** That is what the control is supposed to show: a
  difference there would have meant an anchor was reaching the detector by some path
  other than the declared binding.
- **The paper's F3 claim is now measured at the alert level.** The manuscript says the
  anchors are optional context and no design depends on them. At link A4 on real data,
  no alert depends on them. State it that way, not as "no effect".

### A caveat the direction of the relaxation deserves

`CONSUMER_POLICY["A4"]["relax"]` reads *"lower the threshold for treating a missing
record as removal"*, and the result file's `relax_target` repeats that wording. The code
does `load_multiplier * (1 + relaxation)`, i.e. it **raises** the multiplier, and the
run's own `load_multiplier_direction` field says `"RAISED: excusing fewer losses as
load"`. Raising is the sensitising direction, so the behaviour is right and the
`relax_target` sentence is the wrong one. A reviewer reading those two lines together in
one JSON object will see the contradiction. Fix the wording, not the code.

## F7. A short real window cannot test link A2, by the detector's own design

We hoped to exercise A2 on a small slice of LANL. Stage 3 refuses, correctly:

> `COLD WINDOW: the anomaly score took only 2 distinct value(s) across 7,150,955`
> `logons... Every logon then scores novel, nothing separates them... Any recall`
> `measured here is arithmetic, not a property of the detector.`

The score is novelty over *earlier days*, so it needs at least three day-buckets of
lead. Any window short enough to finish inside a 180-second shell is too short to be
valid. Measured cost on the honest windows: **1 of 26 passes in 103 s on 7.15M rows**
(~45 min per run), and ~7 h on the full 61.6M-row 8-day window. Stage 4 at its
published settings (5 seeds × 4 concurrency levels × 120 s of live workload) is the same
order. **Those two runs were therefore prepared but not executed here**; everything
needed to run them is in place and the commands are in `CHAIN_RUNBOOK.md`.

---

## F8. The A4 confidence descends from a hand-set number, not a measurement

This is the most damaging finding of the audit pass and it was not visible until the
reused run's own config was read. The only T1486 run that ever emitted an A4 anchor is
tag `links`, and its config is:

| field | value |
|---|---|
| `payload_model` | **synthetic** (not RanSMAP) |
| `seeds` | 1 |
| `concurrency` | `[2]` |
| `duration` | 20.0 s |
| `negative_runs` | 20 |
| `anchor_confidence` | **0.9, hand-set** |
| `emitter_operating_point` | **null** |

So the A4 anchor whose confidence is 0.6982 was emitted by a stage whose *own* input
anchor confidence was the asserted 0.9 that this whole line of work exists to remove.
The chain's confidence provenance is therefore **broken at link A4**: the number is a
posterior computed correctly from an operating point, and that operating point came from
a one-seed, twenty-second, synthetic-payload run that was itself fed an asserted input.

Two consequences:

1. **No "every confidence in the chain is measured" claim can be made** until stage 4 is
   re-run with `--payload-model ransmap --emitter-operating-point`. `run_chain.py` now
   detects this itself: the report carries `every_confidence_is_a_measurement: false` and
   `confidence_chain_broken_at_links: ["A4"]`, and the stage record carries a
   `reuse_warning` naming the hand-set value.
2. **And that re-run will probably fail to emit anything**, because under
   `--payload-model ransmap` the same detector computes LR+ = 1.16e-08 and
   `common/anchors.py` refuses to build an anchor at all (F5). Stage 4 currently has a
   choice between an anchor built on a simulated payload and no anchor at all.

Separately, the A4 operating point has `fpr: 0.0`, floored by the rule of three to
3/687, so `fpr_is_floored: true` and `confidence_is_upper_bound: true`. The 0.6982 is an
**upper bound** — "at most" — and it moves with how long that 20-second run lasted, not
with how good the detector is. `rebind_anchors.py` now carries that caveat on every
rebound anchor.

## What this means for the paper

1. The sentence that the anchors "add context but no design depends on them" is now
   the *measured* finding at link A4, which is stronger than the design argument
   currently in the text.
2. The claim that any stage's confidence is consumed by the next stage **on real
   data** is not yet supported for any link and should not be made. Links A1 and A3
   carry nothing at all; A2's binding could never match; and A4's only emitter is a
   one-seed, twenty-second, synthetic-payload run that was itself fed a hand-set
   confidence of 0.9 (F8), while the real-trace version of that detector is refused as
   non-evidence (F5).
3. `bridge.json`'s A2 time basis (F4) should be corrected or removed.
4. The honest headline available today: *a five-stage chain in which each stage's
   operating point is published on one scale, the hand-off is implemented, typed and
   runnable, and an ablation on real data shows that at the one link we could exercise
   the anchor changes the detector's internal accounting but no alert.* That is a real
   contribution and it is modest. It is also, as F8 shows, still one stage short of
   being able to say every confidence in it was measured.

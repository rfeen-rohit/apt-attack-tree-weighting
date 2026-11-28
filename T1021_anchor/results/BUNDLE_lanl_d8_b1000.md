# T1021 lateral-movement experiment - results (lanl_d8_b1000)

Question: what does routing anchored login paths to rules instead of the budgeted
anomaly score cost in alerts, and what could it buy? (Sect. 7.)

## Data

- source: **lanl** (`../_shared_data/lanl/auth.txt.gz`)
- 61630712 logons, 311 red-team events
- 61390646 successful, 240066 failed. Failed logons are kept: a failed attempt is part of the lateral-movement
  signal and part of the red-team labels.
- `src == dst` rows dropped: **72000244**, of which **0** carried a red-team label and
  are therefore labels this evaluation can never score.
- red-team label file: 749 rows, 311 matched a kept logon, 438 matched nothing in this slice.
- machine: Linux-7.2.3-arch1-3-x86_64-with-glibc2.44, python 3.14.7
- alert budget: 1000 a day

## Anchors

Anchors are typed records from `common/anchors.py`, link **A2**
(stage 2 foothold, T1190, to stage 3 lateral movement, T1021), emitted to
`results/anchors_lanl_d8_b1000.jsonl` and matched by subject, time and confidence.

- emitted at: `150885` — the first red-team event in the log
- validity window: 86400 s
- confidence: 0.8239305502480224
- **The validity window is now enforced at match time (at=logon time). The earlier code applied the anchor to the entire log, including logons before the foothold, which inflated the measured cost.**
- The wrong-origin control is emitted at the same moment with the same TTL, so the two settings differ only in which host is named.

## The assumption the design rests on

§7 says: *"We expect few added alerts, because web servers rarely initiate
interactive logons; the implementation must test that assumption."* This is that
test, and it uses no attack label at all.

- hosts classed as server-like (mostly receive logons, rarely start one): **828**
- logons they initiate: **1026518**, 1.67% of all traffic, **131311.43 a day**

The pooled figure above is not the figure that applies to the anchored host,
so it is split by class. The anchor in §7 is a **WEB** host; the pooled number
is dominated by **SRV**.

| class | hosts | of them server-like | logons initiated | per day | logons received |
|---|---|---|---|---|---|
| other | 13861 | 828 | 61630712 | 7883755.61 | 61630712 |

That per-day figure is the volume the anchor rule diverts from the budget to the
rules. If it is small, the rule is cheap. If it is large, the design has a problem
that no amount of attack data will fix.

## Alerts and detections

Recall is given **over logon events** and **over attack paths**. Hopper reports
per-path recall, so only the path column can be set beside its numbers.

| setting | anchored host in server-like class? | alerts/day | recall (events) | recall (paths) | stealthy caught |
|---|---|---|---|---|---|
| baseline, budget only | n/a | 1023.35 | 3/311 | 1/10 | 0/0 |
| anchored at a **wrong** origin (5 draws) | varies by draw | 1051.44 (sd 62.82) | 0.0096 | 0.1 | - |

This log contains **10** attack path(s) of sizes [10, 3, 12, 8, 2, 11, 1, 1, 2, 261], so the path recall is coarse here; it becomes the
informative figure on LANL, where the red team runs many separate paths.

## Cost as a function of how many hosts are anchored

§7's claim is about a host *class*, not one host, so anchoring exactly one
host is too weak a test. `--n-anchors` sweeps it.

**wrong origin (honest cost)**

| hosts anchored | alerts/day | extra/day | anchored logons | recall (events) | recall (paths) |
|---|---|---|---|---|---|
| 1 | 1023.35 | 0.0 | 0 | 0.0096 | 0.1 |
| 2 | 1023.35 | 0.0 | 0 | 0.0096 | 0.1 |
| 3 | 1023.35 | 0.0 | 0 | 0.0096 | 0.1 |
| 4 | 1023.35 | 0.0 | 0 | 0.0096 | 0.1 |
| 5 | 1023.35 | 0.0 | 0 | 0.0096 | 0.1 |

## Cost at each confidence threshold

The anchors in this run all carry confidence 0.8239305502480224.
Anchors here all carry the same confidence, so the curve is a step at that value: above it the anchor is ignored and the setting collapses to the baseline. The step's position is the point - a consumer choosing a threshold above the emitter's confidence buys and pays nothing.

| min confidence | true origin alerts/day | extra | wrong origin alerts/day | extra |
|---|---|---|---|---|
| 0.0 | - | - | 1023.35 | 0.0 |
| 0.1 | - | - | 1023.35 | 0.0 |
| 0.2 | - | - | 1023.35 | 0.0 |
| 0.3 | - | - | 1023.35 | 0.0 |
| 0.4 | - | - | 1023.35 | 0.0 |
| 0.5 | - | - | 1023.35 | 0.0 |
| 0.6 | - | - | 1023.35 | 0.0 |
| 0.7 | - | - | 1023.35 | 0.0 |
| 0.8 | - | - | 1023.35 | 0.0 |
| 0.9 | - | - | 1023.35 | 0.0 |
| 1.0 | - | - | 1023.35 | 0.0 |

## How to read this, and what it is not

**The 'true origin' row is a ceiling, not a result.** The evaluator hands the
detector the host the attack really started from. Of course it helps. What the row
legitimately shows is the *most* the anchor could buy, and at what alert cost.

- Anchoring on a host that was **not** compromised costs 28.09 extra alerts a day
  and changes nothing about what is caught. That is the honest cost of a wrong
  anchor, and it needs no attack label to measure.

## What would make this a real result

An end-to-end emulated intrusion in which the origin is produced by the **stage-2**
design — a web shell detected on a host — rather than handed over by the evaluator.
Until then this measures the cost honestly and the benefit only as a ceiling. The
paper says exactly this in §12.

## Files

- `results/experiment_lanl_d8_b1000.json` (full, machine readable)
- `results/anchors_lanl_d8_b1000.jsonl` (every anchor emitted, with its window,
  confidence and evidence)
- `results/logons_lanl_d8_b1000.jsonl` (one row per scored logon: time, user,
  src, dst, label, score, rank, alerted, anchored, anchor id and confidence,
  setting. This is what any ROC curve, alternative budget or error analysis
  needs. Settings included: none, wrong_origin_0)

## Limits

- Only the first slice of the LANL log was read; the assumption check is over
  that slice.
- The anomaly scorer is a stand-in for Hopper's, not Hopper. It ranks on unseen
  edges, unseen destinations and server-initiated origins. Hopper's own data is
  private and its causal inference is richer.
- 'The destination then does something' is approximated by the destination
  appearing as the source of a later logon, because no process events are present.
- Attack paths are grouped by a shared host chain with a 86400 s silence cutoff. That is an operational definition, not
  Hopper's; the two are comparable in kind, not identical.
- LANL's red-team labels do not say which paths were stealthy, so that split is
  available only on the synthetic data.

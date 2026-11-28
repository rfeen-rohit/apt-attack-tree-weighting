# Row-by-row comparison with the closest prior pipelines

Status: every prior-work number below was **checked against the cited PDF** in this
pass, which is what `common/published_baselines.json` was waiting for (`verified:
false` on every entry meant the figures had been transcribed from our own prose, one
remove from the source). The quoted strings are the source's own words, so a reviewer
can find them. Our own figures are read from the kits' `operating_point_*.json`, not
retyped.

## How to read the comparability column

A row is only a benchmark if the other work measured the same thing on the same data.
Almost none do, so each row states what it is:

| tier | meaning |
|---|---|
| **1** | our own ablation: same data, same code, one thing changed. The only true benchmark we have. |
| **2** | a published number on **different data**. Orientation only. Putting our number beside it does not rank the two. |
| **3** | an external detector **we ran on our data**. A real comparison, and the strongest kind we can produce without reimplementing someone's model. |

Writing a tier-2 number in the same column as ours and calling the larger one better
is the single easiest way for this paper to be rejected, so the tier is printed in
every row.

---

## T1190 — web-shell detection at the foothold

| source | metric | value | population | tier | comparable? |
|---|---|---|---|---|---|
| **ours** (max-rule @ budget 0.005) | recall at a fixed FPR | **TPR 0.417 at FPR 0.00090** (LR+ 463) | 534 shells / 5,996 benign PHP files, real corpora | 1 | — |
| Kwon 2026 | held-out F1 | **0.9743 ± 0.0019** (N = 5) | "152,000 files across eight server-side languages", source-disjoint splits | 2 | **partly** |
| Wang et al. 2025 | none reported | — | PHP opcode tuples | 2 | **no** — motivation |

**Verified.** Kwon: "improves held-out F1 by +0.0151 (0.9592±0.0056 → 0.9743±0.0019,
p = 0.002)" and "152,000 files across eight server-side languages".

**Why the F1 gap is not a result.** Three reasons, and all three must be stated or the
row is misleading. (1) Different corpora: Kwon's eight languages against our PHP-only
set. (2) Different metric: F1 weights precision and recall together at the model's own
threshold; we report recall at an FPR the operator chooses, because the alert budget is
what a SOC lives inside. Our 0.417 is recall at FPR 0.0009, not an F1, and the two
cannot be subtracted. (3) Our population deliberately includes the **diluted** class —
a few malicious lines inside a large benign file — which is the case Wang et al. state
their method misses and which our design exists to address. Kwon's corpus has no
diluted class, so the easier part of our task is the part that is shared.

Put plainly: Kwon's number is better on an easier and differently-measured problem.
Our contribution at this stage is not accuracy, it is that the detector reports a
calibrated operating point another stage can consume.

---

## T1021 — lateral movement. The strongest comparison in the paper.

| source | metric | value | population | tier | comparable? |
|---|---|---|---|---|---|
| **ours** (budgeted anomaly @ 1000/day) | TPR at measured FPR | **TPR 0.10 at FPR 0.00013** (LR+ 769) | 10 red-team paths / 61,630,401 benign logons, LANL d8 window | 1 | — |
| Ho et al. 2021 (Hopper) | attacks detected, at a per-day budget | **309 / 327 paths** at "**< 9 false positives per day**" | LANL-scale enterprise authentication logs | 2 | **closest in the paper** |
| Ho et al. 2021 | misses | **18 missed, 9 of them stealthy** | same | 2 | yes, qualitatively |

**Verified.** Hopper: "Hopper can detect 309 / 327 attacks while generating < 9 false
positives per day on average, which is an 8× reduction"; "Hopper failed to detect 9
stealthy attacks using a daily budget of".

**Why our recall is far lower, stated plainly.** Hopper reaches 0.945 path recall at 9
alerts/day; we reach 0.10 at a budget of 1000/day. We are not close, and the paper must
not imply otherwise. The reasons we can evidence:

- **Different detector class.** Hopper builds causal login paths and reasons over them;
  our stage-3 detector is a budgeted novelty score over `(user, src, dst)` edges, which
  is the fallback Hopper uses *after* its causal rules, not its main mechanism.
- **Different denominator.** Our 10 positives are red-team *paths* in one 8-day window;
  Hopper's 327 span a far longer period and more scenarios, so neither recall is an
  estimate of the other.
- **Our window is label-poor.** With 10 positives, the 95% Wilson interval on 0.10 runs
  roughly 0.005–0.40, so the point estimate carries almost no information. This is a
  limitation of our evaluation window, not a measured deficit against Hopper.

**What our anchor was supposed to buy, and what we can show.** Hopper's own 9 stealthy
misses "reuse an edge the legitimate user already uses" — precisely the class an A2
foothold anchor should reach, since it names the origin host independently of the edge
statistics. That is the paper's motivating claim for link A2. We cannot yet show it:
see the chain findings — on real data no A2 anchor has ever matched.

---

## T1486 — ransomware impact

| source | metric | value | population | tier | comparable? |
|---|---|---|---|---|---|
| **ours** (session-keyed, payload = RanSMAP) | TPR at measured FPR | **TPR 0.0 at FPR 0.0859 — LR+ refused** | 11 encrypting / 687 benign sessions | 1 | — |
| Hirano & Kobayashi 2025 | dataset + detector on storage **and** memory access | — | RanSMAP | 2 | **data shared, metric not** |
| Casino et al. 2025 | qualitative | high entropy alone cannot separate encrypted from compressed | — | 2 | this is the premise we test |

**Our own detector is not evidence here, and the code says so.** `common/anchors.py`
raises rather than building an anchor when LR+ ≤ 1: firing is no more likely when the
session *is* encrypting than when it is not. We report that refusal rather than hiding
it. Casino et al.'s qualitative claim is the premise, and our measurement is consistent
with it: entropy on write traces alone does not separate these classes.

Hirano & Kobayashi use storage **and memory** access; we use the write traces only, so
their result is not a ceiling we failed to reach — it is a different feature set.

---

## T1070 — log tampering. The one row where we have a tier-3 comparison.

| source | metric | value | population | tier | comparable? |
|---|---|---|---|---|---|
| **ours** (content compare) | recall on selective removal | **1.000** | 60 removed / 29,745 records, real EVTX corpus | 1 | — |
| **ours** (content compare) | recall on whole-log clearing | **0.991 ± 0.001** | same | 1 | — |
| **ours** (content compare) | recall, removal **before** forwarding | **0.000** | same | 1 | the honest failure case |
| **maintained Sigma clearing rules** (event 1102/104), **run by us on our data** | recall on selective removal | **0.000** | identical runs | **3** | **YES — same data, same runs** |
| Fox-IT 2017 | qualitative | `eventlogedit` removes individual records and renumbers the rest | — | 2 | motivation |
| Uetz et al. 2024 | share of SIEM rules evadable | "**almost half**" of **292** rules | 292 public rules | 2 | no |

**Verified.** Uetz: "we first analyze 292 publicly available and widely [used rules]"
and "adversaries can evade almost half of them easily".

**Two caveats that must travel with the 1.000.**

1. **Precision is 1.0 by construction, not as a result.** The experiment's own
   `structural_note` says it: the positive set is defined as "content the collector
   holds in greater multiplicity than the local log", and the ground truth "removed" is
   defined the same way, so a false positive is *not expressible*. Only recall and the
   alert behaviour are derivable. Precision, F1 and AUC are not.
2. **It depends entirely on a forwarded copy.** The `removed_before_forward` row is
   0.000: if the attacker removes records before they are forwarded, the design sees
   nothing. The 1.000 is a statement about record continuity against an off-host copy,
   not about detecting tampering in general.

The tier-3 row is the one a reviewer should weight: on identical runs, the maintained
Sigma rules alert on whole-log clearing and score **0.000** on selective removal, while
record continuity scores **1.000**. That is a real, same-data comparison, and it is the
paper's strongest single result.

---

## T1593 — reconnaissance decoys

| source | metric | value | population | tier | comparable? |
|---|---|---|---|---|---|
| **ours** (live decoy) | graded uses | **0 uses** (996 touch, 459 probe; 1,455 events) | one live deployment | 1 | — |
| Kondracki et al. 2022 | malicious of total addresses | **272 of 31,898** unique IP addresses | CT-log honeypot | 2 | **YES — same unit** |
| Pletinckx et al. 2023 | time to first contact | "**just seconds after**" CT publication | CT-discoverable servers | 2 | yes |

**Verified.** Kondracki: "malicious requests in the form of data exfiltration,
fingerprinting, and vulnerability exploitation, originating from 272 unique IP
addresses", out of "31,898 total unique IP addresses that visited our measurement
nodes". Pletinckx: "CT log leads to incoming network probes, just seconds after".

**Our decoy was found but never used.** Kondracki's 272/31,898 is 0.85% of visitors
doing something malicious; our deployment saw 1,455 events, none of which graded as a
use. These are consistent: a touch rate of that order over our exposure predicts well
under one use, so observing zero is the expected outcome, not a failure of the decoy.
It does mean link A1 carries no evidence, and therefore that our stage-1 detector
contributes nothing measurable to the chain yet. Pletinckx's "seconds" matches our own
first external request arriving 2.9 s after the certificate's SCT.

---

## What this table does not claim

No row ranks our pipeline above prior work. On the two techniques where a published
number is close enough to sit beside ours (T1190, T1021) the prior work is **better**,
and we say so and explain why the comparison is loose anyway. The paper's contribution
is the staged structure and the calibrated hand-off between stages, and the only
honest evidence for that is tier 1 and tier 3: our own ablations, and the external
Sigma rules we ran ourselves on our own data.

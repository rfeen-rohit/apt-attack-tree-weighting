# T1486 stage 4 on real RanSMAP traces: online detector and measured A4 anchor (28 Oct 2026)

Code: `T1486_sessions/scripts/05_overwrite_detector.py` (subcommands extract / evaluate /
freeze / mix / emit). Existing kit scripts are unchanged. Signal: SSD-Insider (Baek et al.,
ICDCS 2018) block-level overwrite-after-read, restricted to writes with entropy >= 0.9375.
Cite SSD-Insider and FlashGuard (Huang et al., CCS 2017); this is their signal measured on
RanSMAP, not a new detector.

Data: `dataset/original`, 1,439 runs (719 ransomware, 720 other incl. AESCrypt, Zip, SDelete,
Office, Firefox, Idle); one LockBit run lacks `ata_read` upstream.

## Rules and held-out results (leave one application out unless stated)

| rule | when it decides | TP | FP | LR+ | confidence @0.01 | status |
|---|---|---|---|---|---|---|
| R_share (whole-run share) | end of run | 717/719 | 0/720 | <= 239 (floored) | <= 0.707 | chosen after seeing 2 runs |
| R_win (overwrite COUNT per 10 s) | online | 558/719 | 330/720 | 1.7 | 0.017 | **pre-registered, FAILED** |
| R_winshare (overwrite SHARE per 10 s) | online | 586/719 | 7/720 | **83.8** | **0.4585** | post hoc, after R_win failed |

LOCO and cross-CPU STRICT give the same picture (R_winshare LR+ 100.3 and 98.1).
R_winshare: median alarm 3 s after the first overwrite; median 1.9 MiB of high-entropy data
written before the alarm. Per application: Conti 120/120, Darkside 120/120, REvil 119/120,
LockBit 117/119, WannaCry 86/120, **Ryuk 24/120**; false alarms Zip 4, Idle 2, AESCrypt 1,
SDelete 0, Office 0, Firefox 0.

Why R_win failed: AESCrypt, Zip and SDelete write so much that incidental overwrites run to
thousands per window; a count does not normalise for volume.

Why Ryuk drops online: RanSMAP ransomware mostly overwrites blocks read MORE than 10 s
earlier (median share with read <= 10 s before: Ryuk 0.129, LockBit 0.021, Conti 0.224,
against 0.97-0.999 for "ever read"). SSD-Insider's 10 s read window fits this data poorly.
Lengthening it is a further post-hoc choice and is NOT made here.

The two R_share misses look like failed detonations, but are still counted as misses:
WannaCry-20230516_11-39-36 wrote 15 high-entropy blocks in 7 s (app median 962,038);
Ryuk-20221013_20-29-51 wrote 1,217 (app median 24,242).

## The A4 anchor

- `results/operating_point_overwrite.json`: R_winshare LOAO, tpr 0.81502, fpr 0.00972 (7/720,
  **measured, not floored**), LR+ 83.83, confidence 0.458515 at prior 0.01. Point estimate,
  not an upper bound. Check: 83.83 x 0.01 / (83.83 x 0.01 + 0.99) = 0.4585.
- `results/anchors_a4_overwrite.jsonl`: 593 anchors = 586 true + 7 false alarms. Each alarm
  uses the threshold of the fold that excluded its own application, so decision and
  confidence are both held out. Subject = the real RanSMAP run; emitted at the alarm time on
  the trace clock.
- `common/bridge_ransmap_a4.json` binds ONE of them (the first Conti trace in sorted order)
  to `fs03vuln.offsec.lan`. **Declared, ground-truth derived, ceiling not finding**: RanSMAP
  and the EVTX corpus share no entity or clock. No cost arm (stage 5 has one analysed host).
- `T1070_logchain/results/anchors_a4_measured.jsonl`: that anchor, rebound by
  `tools/rebind_anchors.py`, which recomputed and accepted the posterior.

This replaces the A4 anchor that descended from the hand-set 0.9 (finding F8). The detection
and its confidence are measured on real traces; the entity binding is still declared.

## Stage 5 with the measured anchor

`T1070_logchain/results/experiment_abl3_measured.json`: same settings as `abl2` (real EVTX,
5 seeds, 6000 records). Anchor matched; relaxation 0.2293; load multiplier 3.0 -> 3.688.
Summary identical to the no-anchor run. As before, no alert changed. Seeds 45 and 46 moved 2-4
losses from "excused as load" to "unexplained".

## Open

1. ~~**`mix` test.**~~ DONE 28 Oct, see below. Thresholds are frozen in `results/overwrite_frozen.json` (R_winshare
   t = 0.5119), written before any mix data existed. This is R_winshare's only untainted test.
   It measures recall under concurrent benign load. Every mix run contains ransomware, so FPR
   still comes from `original`.
2. Limits: out-of-place ransomware evades by construction; RanSMAP has no benign in-place
   encryptor or database workload, which is where SSD-Insider's own false alarms came from;
   one guest per run, no sessions; 6 families and 6 other applications.

## The `mix` test (28 Oct, thresholds frozen before mix existed)

100 runs, each a benign application and Conti or REvil running **concurrently**. Recall only;
every run contains ransomware. `results/overwrite_eval_mix.json`.

| rule | recall | with Firefox / Office | with AESCrypt | with Zip | with SDelete |
|---|---|---|---|---|---|
| R_share | 50/100 | 40/40 | 0/20 | 8/20 | 2/20 |
| R_winshare (feeds A4) | **53/100** [0.43, 0.63] | 40/40 | **2/20** | **4/20** | **7/20** |
| R_win (failed on original: FPR 46%) | 97/100 | 40/40 | 19/20 | 19/20 | 19/20 |

**The share rules do not survive concurrency with the hard negatives.** Alongside
low-entropy applications they keep full recall. Alongside an encryptor, an archiver or a
wiper, the benign tool's own high-entropy writes to fresh blocks dilute the overwrite share
below the threshold: 13/60. The count rule survives concurrency, but it was already shown to
fire on the benign tools alone. No frozen rule here is both specific on `original` and robust
on `mix`.

What this means:
- The A4 operating point (TPR 0.815, LR+ 83.8, confidence 0.4585) is valid for a host where
  ransomware runs alone or beside ordinary applications. It **overstates recall** when an
  encryption, compression or wiping tool runs at the same time. With mix recall 0.53 and the
  original FPR, LR+ would be ~54.5 (confidence ~0.36). The mix composition is the dataset's,
  not a deployment population, so neither number is "the" answer. State both.
- This is the failure the RanSMAP authors describe for their storage-only detector, now
  measured on this signal: a whole-host block statistic is diluted by concurrent writers.
  It is the motivation for per-session / per-process keying in the design, but RanSMAP records
  no process id, so that remedy **cannot be tested here**. Say "motivates", not "validates".
- Not done, on purpose: no rule was retuned on `mix`. Any rule designed after this result needs
  a test set it was not designed on, and RanSMAP has none left (`variants` / `extra` are not
  in this clone).

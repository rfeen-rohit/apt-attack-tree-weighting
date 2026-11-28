# Paper-to-Artifact Traceability Map

This file maps every table, figure, and measured claim in **One Technique per Stage: Weighting the Advanced Persistent Threat Attack Tree for Detection** to its producing script and saved result file in this repository.

## 1. Technique Selection, Literature Search & Attestation (Table I, §III, §VI-A/C)

| Paper Claim | Artifact File(s) | Script |
|---|---|---|
| Stage partition, Alshamrani leaf-to-ATT&CK v18 mapping & observability condition | `selection/TECHNIQUE_SELECTION.md` | Manual adjudication + vendor reports cited in paper |
| ATT&CK v19.2 group counts (13, 47, 63, 19, 50; 54 with T1685; 173/176 groups) and consecutive-pair co-attestation (6, 36, 14, 9 vs. 3.5, 17.1, 6.9, 5.5) | `selection/attestation_v19.2.md` | `selection/attestation.py` |
| Three-step search totals (Step 1: 14, Step 2: 2,746, total 2,760; 1,807 screened after dedup; 561 eligible: 8 for T1593, 36 for T1070, 352 for T1486; 60 full reads, 43 database-origin; 3 core works per technique) | `search/counts.csv`, `search/search_record.csv`, `search/S1_search_log.csv`, `search/screening_records.csv` *(58 Step-1 rows = 14 CS-filtered `S1_*` records reported in the paper + 44 unfiltered `S1n_*` sensitivity-check records, plus 2,746 Step-2 rows)*, `search/fulltext_appraisal.csv`, `search/S5_citation_audit.csv`, `search/SOURCE_APPRAISAL.md`, `search/search_and_appraisal_workbook.xlsx` | — |

## 2. Operating Points, Anchor Confidences & Figure 1 (Table II, Eq. 1)

Run `python3 tools/confidence_intervals.py` from the repository root to reproduce Table II's `LR+` and `c [95% Wilson range]` at $\pi = 0.01$:

| Link | Emitter | Operating Point File | Measured Point & Confidence |
|---|---|---|---|
| **A1** | T1593 decoys | `T1593_decoys/results/live_summary.json`, `operating_point_live1.json` | 0 uses in 1,455 graded events (no operating point; no anchor emitted) |
| **A2** | T1190 web shells | `T1190_aggregation/results/operating_point_linear_fixed.json` | TPR `0.417`, FPR `9.0e-4`, $n_+ = 534$, $\mathrm{LR}^+ = 463$, $c = 0.82\ [0.65, 0.92]$ |
| **A3** | T1021 logons | `T1021_anchor/results/operating_point_pooled.json` | TPR `0.133` (2/15 paths), FPR `1.34e-4`, $\mathrm{LR}^+ = 994$, $c = 0.91\ [0.73, 0.97]$ (per-logon 5/352: $c = 0.52\ [0.31, 0.72]$) |
| **A4** | T1486 overwrites | `T1486_sessions/results/operating_point_overwrite.json` | TPR `0.815` (586/719), FPR `9.7e-3` (7/720), $\mathrm{LR}^+ = 84$, $c = 0.46\ [0.28, 0.64]$ |
| — | T1070 continuity | `T1070_logchain/results/experiment_multiset.json` | 36/36 removed records named (vs. Sigma 1102/104: 0/3 runs alert) |

Anchor schema, consumer policies, refusal at $\mathrm{LR}^+ \le 1$, and rule-of-three zero-FP bound are implemented in `common/anchors.py`.

## 3. Per-Stage Experiments (§V-A through §V-D & Figure 2)

### Stage 1 — T1593 Decoys (§V)
- **Files:** `T1593_decoys/results/live_summary.json`, `T1593_decoys/results/operating_point_live1.json`
- **Scripts:** `T1593_decoys/scripts/{00_make_decoys.py,decoy_server.py,01_record_publication.py,02_grade_events.py}`
- **Verified claims:** 2.9 s from CT precertificate log entry to first external request (declared crawler); 2 of 4 channels published (CT hostname, repo key); 1,455 graded events (996 touch, 459 probe, 0 use) across 156.96 h gross / 128.77 h net (= 128.8 h rounded; 28.19 h corrected outage interval). `live_summary.json` also records the pre-merge 28.22 h administrative outage sensitivity check (1,421 events in 128.74 h net, 34 excluded, still 0 uses).

### Stage 2 — T1190 Web-Shell Detection (§V-A, Fig. 2(a))
- **Files:**
  - Corpus & split manifests: `T1190_aggregation/data/{sources.json,split_summary.json,dilution_report.json}` (11,594 base files + 720 generated dilutions: 360 calib, 360 test; test set = 5,996 benign + 534 malicious = 174 real + 360 diluted). Each CMS repository (`wordpress`, `joomla`, `drupal`) and `shell_johntroony` stays whole in one split; within the umbrella `shell_tennc` repository, each distinct tool-family subdirectory (`Godzilla`, `Behinder`, `antSword`, etc.) is assigned intact as its own source group.
  - Fixed 512 B run: `T1190_aggregation/results/experiment_linear_fixed.json`, `operating_point_linear_fixed.json`, `summary_linear_fixed.csv`, `BUNDLE_linear_fixed.md` (TPR `0.417`, FPR `9.0e-4`, real-shell recall `0.945`)
  - Chunk-size & 15-rule aggregation sweep (Fig. 2(a)): `T1190_aggregation/results/aggregation_family_family5.json`, `CONSOLE_aggregation_family.log`, `CONSOLE_aggregation_family512.log` (chunk sweep 2048 B → 128 B lifts diluted recall `0.073 → 0.326` at `0.005` budget and ROC-AUC `0.711 → 0.929`; mean-or-max rule lags max-chunk by `0.001–0.024` across all 15 cells)
- **Scripts:** `T1190_aggregation/scripts/{01_fetch_corpus.py,02_build_dataset.py,03_make_dilution_set.py,04_run_experiment.py,06_aggregation_family.py}`

### Stage 3 — T1021 Lateral Movement (§V-B)
- **Files:**
  - Window 1 (`120688–796114`, 61.6M logons, 7.8 days, 311 red-team logons, 10 paths): `T1021_anchor/data/auth_meta_d8_full.json`, `T1021_anchor/results/experiment_lanl_d8.json` (budget 9: 0/10 paths, 0/311 logons), `experiment_lanl_d8_b1000.json` (budget 1000: 1/10 paths, 3/311 logons)
  - Window 2 (`1691375–2405584`, 65.1M logons, 8.3 days, 41 red-team logons, 5 paths): `T1021_anchor/results/experiment_lanl_d26_b1000.json` (budget 1000: 1/5 paths, 2/41 logons)
  - Pooled operating point: `T1021_anchor/results/pooled_pooled.json`, `operating_point_pooled.json` (2/15 paths, 126,732,084 benign events, FPR `1.34e-4`, $\mathrm{LR}^+ = 994$, recall 95% CI `0.04–0.38`; server-like host base rate `1.33–1.67%`)
- **Scripts:** `T1021_anchor/scripts/{01_make_auth_data.py,02_run_experiment.py,04_pool_windows.py}`

### Stage 4 — T1486 Ransomware Detection (§V-C, Fig. 2(b))
- **Files:**
  - RanSMAP 4 KB entropy separability (100 single-app runs: 60 ransomware / 40 benign, 19.2M / 7.7M blocks): `T1486_sessions/results/separability.json` (ROC-AUC `0.444`; `0.335` vs. AESCrypt at 7.52 bits, `0.491` vs. Zip at 7.60 bits)
  - Profile-driven simulated sessions: `T1486_sessions/results/experiment_links_ransmap.json`, `operating_point_links_ransmap.json` (0/11 ransomware windows flagged, 8.6% of 687 benign)
  - 457-file block-size sweep (Fig. 2(b)): `T1486_sessions/results/chisquare_corpus_local_media.json` (entropy+$\chi^2$ ROC-AUC `0.886` at 1 KB, `0.937` at 4 KB, `1.000` at 256 KB; entropy alone `0.935` at 4 KB)
  - Behavioral read-then-overwrite detector (`R_winshare`, 1,439 runs across 12 hardware configs + 100 mixed runs): `T1486_sessions/results/overwrite_eval_original.json`, `overwrite_frozen.json`, `overwrite_eval_mix.json`, `operating_point_overwrite.json`, `OVERWRITE_STAGE4_RESULTS.md` (LOAO: 586/719 ransomware, 7/720 false alarms, median 3 s; LOCO: 601/719 at 6/720; STRICT: 588/719 at 6/720; Ryuk 24/120, WannaCry 86/120; count-rule $\mathrm{LR}^+ = 1.7$; mixed runs: 40/40 Office/Firefox, 2/20 AESCrypt, 4/20 Zip, 7/20 SDelete)
- **Scripts:** `T1486_sessions/scripts/{ransmap.py,03_entropy_separability.py,01_run_experiment.py,04_chisquare_corpus.py,05_overwrite_detector.py,06_chain_stage4.py}`

### Stage 5 — T1070 Record Continuity (§V-D)
- **Files:** `T1070_logchain/results/experiment_multiset.json`, `operating_point_multiset.json`, `BUNDLE_real.md`
- **Scripts:** `T1070_logchain/scripts/{evtx_corpus.py,loggen.py,tamper.py,detect.py,01_run_scenarios.py}`
- **Verified claims:** ~3,000 resampled records from 1,080 real Windows Security EVTX records (456 same-ms groups; 25.4% duplicate content, range 24.7–26.2% across 3 seeds); selective deletion with renumbering: Sigma 1102/104 and sequence-gap check alert in 0/3 runs, multiset content comparison alerts in 3/3 and names 36/36 removed records (vs. 20/36 for set comparison); whole-log clearing recall `0.991` (multiset) vs. `0.740` (set).

## 4. End-to-End Five-Stage Chain (§V-E, Table III)

- **Orchestrator & Verification:** `tools/run_chain.py`, `tools/verify_chain.py`, `tools/rebind_anchors.py`, `chain/RUN_REAL_CHAIN.sh`, `common/bridge_chain_real.json`
- **Saved Chain Outputs (`real28b` 3-way ablation):**
  - Unified chain reports: `tools/chain_results/chain_real28b_{anchored,noanchor,nobridge}.json`
  - Stage 2: `T1190_aggregation/results/{experiment,operating_point}_real28b_{anchored,noanchor,nobridge}.json`, `anchors_a2_real28b_*.jsonl`
  - Stage 3: `T1021_anchor/results/experiment_real28b_{anchored,noanchor,nobridge}.json` (`A2 → T1021` on `C17693`: 1,023 → 1,033 alerts/day, 3/311 → 40/311 red-team logons, 1/10 paths; 3 wrong hosts: 1,023 → 4,466 alerts/day, 3/311 logons; `no-bridge` matches `no-anchor`)
  - Stage 4: `T1486_sessions/results/experiment_real28b_{anchored,noanchor,nobridge}.json`, `anchors_a4_real28b_*.jsonl`
  - Stage 5: `T1070_logchain/results/experiment_real28b_{anchored,noanchor,nobridge}.json` (`A4 → T1070` at $c = 0.46$: 10/20 runs alerting unchanged; 0 → 20 transit drops unexcused across 4/15 attack runs and 2/5 clean runs). *Metadata wording note:* in `common/anchors.py` and archived Stage-5 JSONs, the descriptive `relax_target` string mentions "lowering" the load multiplier, whereas the actual code (and `load_multiplier_direction` field + paper text) **raises** the load multiplier (`3.0 → 3.688` at $c = 0.46$) so fewer missing records are excused as load.
- **Detailed Chain Notes:** `chain/CHAIN_RUNBOOK.md`, `chain/CHAIN_FINDINGS.md`, `chain/RELATED_WORK_COMPARISON.md`

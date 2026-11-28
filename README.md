# One Technique per Stage: Weighting the Advanced Persistent Threat Attack Tree for Detection

This repository contains the complete research artifact accompanying the paper **One Technique per Stage: Weighting the Advanced Persistent Threat Attack Tree for Detection**: the technique-selection scripts and decision record, the full literature search log, screening records, full-text appraisals, and audit workbook, all five stage detection kits, the five-stage chain orchestrator and entity-binding bridge, and the saved result files behind every measured number in the paper.

## Selected Techniques

Applying the observability condition to Alshamrani et al.'s five-stage APT attack tree selects one MITRE ATT&CK technique per stage:

| Stage | Technique | Kit Folder |
|---|---|---|
| 1. Reconnaissance | **T1593** — Search Open Websites/Domains | `T1593_decoys/` |
| 2. Establish Foothold | **T1190** — Exploit Public-Facing Application (web shells, T1505.003) | `T1190_aggregation/` |
| 3. Lateral Movement | **T1021** — Remote Services | `T1021_anchor/` |
| 4. Exfiltration/Impediment | **T1486** — Data Encrypted for Impact | `T1486_sessions/` |
| 5. Post-Exfiltration | **T1070** — Indicator Removal | `T1070_logchain/` |

## Repository Layout

| Path | Contents |
|---|---|
| `selection/` | `attestation.py` (counts ATT&CK v19.2 groups and consecutive-stage co-attestation for Table I & Section VI-C), `attestation_v19.2.md`, and `TECHNIQUE_SELECTION.md` (leaf-to-technique mapping & observability decision record) |
| `search/` | Complete literature review record: `search_record.csv` (all 293 search queries/records), `S1_search_log.csv` (database query log with OpenAlex/dblp URLs), `screening_records.csv` (2,804 rows: 2,746 from Step 2 plus 58 from Step 1 — 14 Computer-Science-filtered `S1_*` records reported in the paper `14 + 2,746 = 2,760` and 44 unfiltered sensitivity-check `S1n_*` records), `fulltext_appraisal.csv` (76 full-text appraisals including the 3 core works per technique), `counts.csv` (per-technique PRISMA counts), `S5_citation_audit.csv`, `SOURCE_APPRAISAL.md`, and `search_and_appraisal_workbook.xlsx` (Excel workbook combining the search, screening, appraisal, and citation-audit tables) |
| `T1593_decoys/` | Tokenized decoy generator, HTTP decoy server, publication tracker, event grader, Caddy/systemd templates, and live deployment aggregate (`results/live_summary.json`) |
| `T1190_aggregation/` | Corpus fetcher/indexer, dilution generator, chunk-level linear scorer, 15-rule aggregation family & chunk-size sweep, split manifests (`data/sources.json`, `split_summary.json`, `dilution_report.json`), and saved results |
| `T1021_anchor/` | LANL authentication window builder, Hopper-style novelty & anchor-routing detector, window pooler, and saved results for Windows 1 & 2 (`lanl_d8`, `lanl_d8_b1000`, `lanl_d26_b1000`, `pooled`) |
| `T1486_sessions/` | RanSMAP entropy separability analyzer, file-corpus block-size sweep (`04_chisquare_corpus.py`), profile-driven session simulator (`01_run_experiment.py`), behavioral read-then-overwrite detector (`05_overwrite_detector.py`), Stage-4 chain wrapper (`06_chain_stage4.py`), and saved results |
| `T1070_logchain/` | EVTX parser, resampled Windows Security log generator (`loggen.py`), `eventlogedit`-style selective deletion & renumbering simulator (`tamper.py`), multiset vs. set content-hash continuity detector (`detect.py`), Sigma 1102/104 baseline runner (`01_run_scenarios.py`), and saved results |
| `common/` | Shared typed anchor schema and Bayes/likelihood-ratio confidence calculation (`anchors.py`, Eq. 1), entity-binding bridge (`bridge.py`), declared bridge specs (`bridge.json`, `bridge_real.json`, `bridge_chain_real.json`, `bridge_lanl.json`, `bridge_ransmap_a4.json`), and `published_baselines.json` |
| `tools/` | `confidence_intervals.py` (reproduces Table II confidences and 95% Wilson brackets), `run_chain.py` (5-stage chain orchestrator), `verify_chain.py` (post-run honesty checks), `rebind_anchors.py` (cross-namespace anchor rebinding with provenance reports), and saved chain outputs (`tools/chain_results/chain_real28b_*.json`) |
| `chain/` | `RUN_REAL_CHAIN.sh`, `CHAIN_RUNBOOK.md`, `CHAIN_FINDINGS.md`, and `RELATED_WORK_COMPARISON.md` |
| `collect_results.py` | Aggregates per-kit results into unified summaries |
| `fetch_data.sh`, `get_lanl.sh` | Helper scripts to download public datasets locally into `_shared_data/` |
| `DATA.md` | Dataset sources, licenses, acquisition instructions, and what is intentionally withheld |
| `RESULTS.md` | Paper-to-artifact traceability map linking every table, figure, and measured claim in the paper to its exact file |

## Quick Start

### 1. Environment

Python 3.10+ is recommended. No GPU is required.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Verify Table II Confidences & Core Library Offline (No Dataset Downloads Needed)

From the repository root:

```bash
python3 tools/confidence_intervals.py
python3 common/anchors.py
python3 common/bridge.py
python3 T1486_sessions/scripts/04_chisquare_corpus.py --self-test
```

### 3. Smoke-Test Each Kit on Synthetic Inputs

Use a fresh `--tag` (e.g., `check`) so shipped result files under `*/results/` are not overwritten:

```bash
(cd T1593_decoys && python3 scripts/00_make_decoys.py --domain example.com && python3 scripts/selftest.py)
(cd T1190_aggregation && python3 scripts/selftest.py)
(cd T1070_logchain && python3 scripts/01_run_scenarios.py --seeds 2 --tag check)
(cd T1021_anchor && python3 scripts/01_make_auth_data.py --synthetic && python3 scripts/02_run_experiment.py --tag check)
(cd T1486_sessions && python3 scripts/01_run_experiment.py --payload-model synthetic --seeds 1 --negative-runs 3 --tag check)
```

### 4. Acquiring Public Datasets

No third-party dataset is redistributed in this repository. See [DATA.md](DATA.md) for terms and provenance, then fetch public inputs locally into `_shared_data/`:

```bash
./fetch_data.sh evtx       # T1070 (~50 MB)
./fetch_data.sh ransmap    # T1486 (~4.5 GB)
./fetch_data.sh webshells  # T1190 (~700 MB; contains real web shells — read warning first)
./fetch_data.sh lanl       # T1021 (prints instructions for LANL Cyber1 download)
```

### 5. Reproducing the Paper's Results

See [RESULTS.md](RESULTS.md) for the exact claim-by-claim map and commands. Key runs:

- **Table I (ATT&CK v19.2 attestation) & Section VI-C:** `python3 selection/attestation.py /path/to/enterprise-attack-v19.2.json`
- **Table II (operating points & confidence brackets):** `python3 tools/confidence_intervals.py`
- **Section V-A / Fig. 2(a) (T1190):** `04_run_experiment.py --seeds 5 --tag linear_fixed` and `06_aggregation_family.py --seeds 5 --tag family5 --no-jsonl`
- **Section V-B (T1021):** `01_make_auth_data.py` + `02_run_experiment.py` on Windows 1 & 2 (`lanl_d8`, `lanl_d8_b1000`, `lanl_d26_b1000`), then `04_pool_windows.py --tags lanl_d8_b1000 lanl_d26_b1000 --out-tag pooled`
- **Section V-C / Fig. 2(b) (T1486):** `ransmap.py --build`, `03_entropy_separability.py`, `04_chisquare_corpus.py`, and `05_overwrite_detector.py`
- **Section V-D (T1070):** `01_run_scenarios.py --source real --records 3000 --remove 12 --seeds 3 --tag multiset`
- **Section V-E / Table III (Five-Stage Chain):** `cd chain && bash RUN_REAL_CHAIN.sh` (see `chain/CHAIN_RUNBOOK.md`)

## What Is Intentionally Withheld

1. **Raw third-party datasets** (`_shared_data/`, LANL logs, RanSMAP traces, CMS/web-shell repos, EVTX archives) — obtain from their publishers via `DATA.md` / `fetch_data.sh`.
2. **Live T1593 decoy secrets and raw traffic logs** (`decoys*.json`, `publish_me_config.yml`, `logs/events.jsonl`, real domain in `Caddyfile`) — withheld so live decoys are not burned and requester network prefixes are not republished; aggregate figures are in `T1593_decoys/results/live_summary.json`.
3. **RanSMAP derived entropy profiles** (`T1486_sessions/data/entropy_profiles.json`, `mix_histograms.json.gz`) — omitted to respect RanSMAP's CC BY-ND 4.0 license; rebuild locally with `python3 scripts/ransmap.py --build`.
4. **Private 457-file corpus** (T1486 block-size sweep) — only the result (`T1486_sessions/results/chisquare_corpus_local_media.json`) is released, as stated in the paper; `04_chisquare_corpus.py --corpus govdocs1` supports public GovDocs1 evaluation.
5. **Multi-gigabyte intermediate dumps** (`scores_*.jsonl`, `logons_*.jsonl`, `records_*.jsonl`, `auth*.jsonl`) — regenerated locally by the scripts.

## License

- **Code & scripts:** MIT License (see [LICENSE](LICENSE)).
- **Result files, search records, and selection summaries** (`*/results/`, `tools/chain_results/`, `search/`, `selection/attestation_v19.2.md`): Creative Commons Attribution 4.0 International (CC BY 4.0).
- **Third-party datasets:** Remain under their respective upstream licenses.

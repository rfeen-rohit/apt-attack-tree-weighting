# Running the five-stage chain

Everything here runs from the repository root. Nothing in this runbook needs the network.

## Completed real-data chain status (`real28b`)

All five stages ran fresh on real data in three modes (`anchored`, `no-anchor`, `no-bridge`) using `common/bridge_chain_real.json` and `bash chain/RUN_REAL_CHAIN.sh`, producing `tools/chain_results/chain_real28b_{anchored,noanchor,nobridge}.json` (`chain_complete: true`, `every_confidence_is_a_measurement: true`, `confidence_chain_broken_at_links: []`):

| stage | kit | real data | state (`real28b`) | observed runtime (per mode) |
|---|---|---|---|---|
| 1 | T1593 | live decoy log (1,455 events) | **run.** 0 uses → 0 A1 anchors | 0.1 s |
| 2 | T1190 | real PHP/CMS corpus (`scikit-learn`) | **run fresh.** 70 A2 anchors ($c = 0.82$) | ~8.2 min |
| 3 | T1021 | LANL Window 1 (61.6M logons, budget 1,000/day) | **run fresh.** `3/311 → 40/311` on `C17693` | ~67 min (anchored), ~8 min (baseline/no-bridge) |
| 4 | T1486 | RanSMAP traces (`06_chain_stage4.py`, `R_winshare`) | **run fresh.** 1 rebound A4 anchor ($c = 0.46$) | 2.2 s (from extracted RanSMAP features) |
| 5 | T1070 | real EVTX corpus (5 seeds × 4 scenarios) | **run fresh.** 10/20 alerts unchanged; 20 drops unexcused | 6–7 s |

The instructions below explain how to re-run the chain locally (including `--reuse 2=linear` if `scikit-learn` is unavailable on a given machine, and how to inspect the provenance flags on any earlier partial/reused run).

## Prerequisite for stage 2: scikit-learn

Stage 2's chunk scorer is scikit-learn. It is not installed and the package index is
unreachable from here, so stage 2 is consumed via `--reuse 2=linear`, which takes the
existing real sklearn run over the real corpus. On a machine with network:

```bash
pip install scikit-learn
```

Then stage 2 can be run fresh and `--reuse 2=linear` dropped. Do **not** run it with
`--scorer numpy`: the kit labels those numbers as not a measurement, and reusing a real
measurement is better than producing an approximation.

## The data

The LANL d8 window has been rebuilt and verified byte-for-byte against the original
build (61,630,712 rows, 155,748,683 input lines read, `status: complete`). Files in
`T1021_anchor/data/`:

| file | what |
|---|---|
| `auth_d8_full.jsonl` (8.1 GB) | the full 8-day window, 323 red-team events. **Use this one.** |
| `auth_meta_d8_full.json` | its metadata |
| `auth_chainwin.jsonl` (939 MB) | a 19.6-hour subset, 261 red-team rows, kept only because it loads in 18 s |
| `auth_meta_chainwin.json` | its metadata, recording that it is a subset and why |
| `auth.jsonl`, `auth_meta.json` | currently **the subset**, copied into place |

**Before the real stage-3 run, restore the full window:**

```bash
cd T1021_anchor/data
cp auth_d8_full.jsonl auth.jsonl
cp auth_meta_d8_full.json auth_meta.json
```

The subset is valid data but **not a valid stage-3 experiment**: stage 3's novelty score
needs at least three day-buckets of lead and the subset has one, so the kit refuses it
as a COLD WINDOW (F7). Do not pass `--allow-cold-window` and report the result.

## Run the chain

The orchestrator threads each stage's measured operating point and emitted anchors into
the next, and writes one report per mode to `tools/chain_results/`.

```bash
# from the repository root

# the anchored chain, every link live, on real data
python3 tools/run_chain.py --mode anchored --tag real \
  --reuse 2=linear \
  --reuse-reason "scikit-learn unavailable on the build machine" \
  --bridge common/bridge_real.json \
  --timeout 36000
```

`--bridge common/bridge_real.json` is essential. With the shipped `common/bridge.json`
no anchor can match on real data at any link (F1), so the run would reproduce the
inert-anchor results already in the repository.

The orchestrator resolves that path to an absolute one before handing it to each kit,
because every kit runs with its own directory as the working directory and a relative
path resolves against the wrong folder. An independent audit found that an earlier
version of `run_chain.py` accepted `--bridge` but **never forwarded it**, so the report
named one bridge file while every kit silently loaded `common/bridge.json`. If you are
reading an older chain report, check its `bridge_file_passed_to_kits` field: if it is
absent, that report's bridge claim cannot be trusted.

### Feeding a stage a rebound anchor

A reused upstream stage emits anchors in its *own* namespace, which will not match the
real corpus. Point the consumer at the rebound file instead:

```bash
python3 tools/run_chain.py --mode anchored --tag real --stages 5 \
  --bridge common/bridge_real.json --reuse 4=links \
  --anchor-override 5=T1070_logchain/results/anchors_a4_realbound.jsonl
```

The override is recorded in that stage's `link_notes`, and the rebound file's
`.rebind_report.json` carries the provenance.

### The ablation

```bash
python3 tools/run_chain.py --ablation --tag real \
  --reuse 2=linear --bridge common/bridge_real.json --timeout 36000
```

This runs three modes in turn and is three times the cost:

- `anchored` — every link live
- `no-anchor` — no stage receives an anchor file. The unanchored baseline.
- `no-bridge` — anchors are passed but nothing is bound, so none can match. **Must
  reproduce `no-anchor` exactly.** If it does not, an anchor is reaching a detector by
  some path that does not go through the declared binding, which is a defect, not a
  result.

### Running one stage at a time

The orchestrator keeps state per tag, so a long chain can be advanced in pieces and
each stage still gets the real upstream hand-off:

```bash
python3 tools/run_chain.py --mode anchored --tag real --stages 3 \
  --reuse 2=linear --bridge common/bridge_real.json --timeout 36000
python3 tools/run_chain.py --mode anchored --tag real --stages 4 \
  --reuse 2=linear --bridge common/bridge_real.json --timeout 36000
```

State lives in `tools/chain_results/state_real_anchored.json`. Deleting it starts over.

### Cutting stage 3's cost honestly

Stage 3's cost is rows × passes, and it prints the pass count before it starts. The
22 sweep passes dominate and cannot be switched off. `--seeds 1` reduces the
wrong-origin draws. Do **not** shrink the window below three days.

## Reproducing the ablation that did complete

Stage 5 on real EVTX data, three ways, about 13 s each:

```bash
cd T1070_logchain
python3 scripts/01_run_scenarios.py --tag abl_anchored --source real --prior 0.01 \
  --anchor-file results/anchors_a4_realbound.jsonl
python3 scripts/01_run_scenarios.py --tag abl_noanchor --source real --prior 0.01
python3 scripts/01_run_scenarios.py --tag abl_nobridge --source real --prior 0.01 \
  --anchor-file results/anchors_a4_realbound.jsonl --no-bridge
```

Expected: the anchor matches (`relaxation 0.3491`, multiplier `3.0 -> 4.0473`) and no
detection outcome changes in any scenario; `no-bridge` equals `no-anchor` exactly.

## Rebinding an anchor to a new dataset

If a stage is re-run and its anchors need moving into a consuming dataset's namespace:

```bash
python3 tools/rebind_anchors.py \
  --in  T1190_aggregation/results/anchors_linear.jsonl \
  --out T1021_anchor/results/anchors_a2_lanlbound.jsonl \
  --bridge common/bridge_real.json --link A2 \
  --reason "why the emitting kit was not simply re-run"
```

It refuses any anchor that carries no operating point, so a confidence can never be
invented, and it writes a `.rebind_report.json` beside its output. Prefer re-running
the emitting kit under the new bridge whenever that is possible; rebinding exists only
for the case where the emitter cannot be re-run.

## Reading a chain report honestly

`tools/chain_results/chain_<tag>.json` now states its own completeness and provenance on
its face. Check these four fields before quoting anything from it:

| field | meaning |
|---|---|
| `chain_complete` | false if any stage failed, timed out, or was never run |
| `stages_failed` / `stages_missing` | which ones |
| `every_confidence_is_a_measurement` | **false** if any emitting stage was a reused run whose own anchor confidence was hand-set |
| `confidence_chain_broken_at_links` | which links those are (`[]` in `chain_real28b_*.json`; `["A4"]` in earlier runs that reused the synthetic stage-4 fixture — see F8). |

A stage that was reused rather than run carries `fresh_measurement: false`, a
`reused_config` block copied from that run's own config, and `real_data` derived from it
rather than assumed. A reused run whose config contains a non-null `anchor_confidence`
also carries a `reuse_warning`, because an anchor descending from it is asserted, not
measured.

## If a run has to be abandoned

Both slow kits save on SIGTERM. Stage 3 writes `results/PROGRESS_<tag>.json` and `.md`
with whatever settings had completed, and `scripts/status.py` reads them live. A
partial stage 3 has no resume: a re-run starts at pass 1.

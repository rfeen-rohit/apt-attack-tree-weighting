# T1070 experiment 1: does the forwarded copy catch selective log clearing?

This is the first test of the paper's T1070 design (§9). It answers the question the
feasibility note ends on:

> Does comparing local records against a forwarded copy **by content** detect selective
> clearing that the maintained clearing rules miss?

Why it matters. Windows records an event when a whole log is cleared, and the Sigma rules on
the paper's second track catch that. Removing *individual* records leaves no such event.
Fox-IT found that `eventlogedit`, a record-removal tool from a leaked state toolkit, also
**renumbers the records that follow**, so the local log shows no gap either. The design's
answer is to compare against a copy forwarded before the attacker could reach it, matching
records by their content rather than by their sequence numbers.

## Where it runs

**Your laptop.** No server, no GPU. The default synthetic mode is standard library
only; one run of 3,000 events takes a couple of seconds. `--source real` additionally
needs the EVTX corpus and `python-evtx` (see **Real records** below).

Nothing here touches your real system logs. The experiment generates its own log, forwards
it to its own file, and tampers with its own copy.

## Run it

```bash
cd T1070_logchain
python3 scripts/01_run_scenarios.py --seeds 5
python3 scripts/02_bundle_results.py
```

Or against real Windows Security records:

```bash
python3 scripts/evtx_corpus.py --summary          # what the corpus holds
python3 scripts/01_run_scenarios.py --source real --records 6000 --seeds 5 --tag real
python3 scripts/02_bundle_results.py --tag real
```

A bigger, slower run:

```bash
python3 scripts/01_run_scenarios.py --seeds 5 --records 20000 --remove 25 --keep-work
python3 scripts/02_bundle_results.py
```

`--keep-work` writes one run's three files to `work/` so you can open them and see what the
local log, the forwarded copy and the load record actually look like.

## Real records

`--source real` builds the test log out of real Windows Security events instead of
inventing them. `scripts/evtx_corpus.py` reads them from
`_shared_data/EVTX-to-MITRE-Attack/` (mdecrevoisier's corpus, CC0) — **Security
channel only**, 17 named sample files, 1,080 records pooled — and normalises them into
the same record shape the kit already uses. `../fetch_data.sh evtx` fetches the corpus
and `python-evtx`; where PyPI is unreachable it vendors a copy of the parser into
`_shared_data/python-evtx/`, which `evtx_corpus.py` falls back to.

Three things change in real mode, and nothing else does:

- **The duplicates are real.** About a quarter of the corpus's records are identical in
  content to another record written in the same millisecond. `loggen.build_log()` draws
  *same-millisecond groups* uniformly and emits each on one synthetic timestamp, so
  those duplicates survive re-timestamping at the corpus's own rate. `--collision-rate`
  is not used and not needed; the rate is measured and reported instead of requested.
- **`clear_whole_log` uses the real 1102**, from
  `T1070.001-Clear Windows event logs/ID104-1102-Event log cleared.evtx`
  (Microsoft-Windows-Eventlog, EventRecordID 109054), rather than the dict `tamper.py`
  builds by hand.
- **The results record where the records came from.** The source, the 17 file names,
  the per-file counts and the observed collision rate are written into
  `results/experiment_<tag>.json` and into `results/operating_point_<tag>.json`, so a
  rate measured on real records is not indistinguishable from one measured on invented
  ones.

The forwarder, the drops, the tampering and the three detectors are the same code in
both modes. `--source synthetic` remains the default, so every earlier result
reproduces unchanged.

## What it simulates

`scripts/loggen.py` produces a host's Security log at a steady rate, with one burst of heavy
activity in the middle. As each record is written it is forwarded to a collector, which stores
it in a hash chain. **While the burst is running the collector drops a fraction of what it is
sent**, because that is the condition WinSeal's authors name when they say a missing record is
ambiguous and leave the decision to administrators.

`scripts/tamper.py` then applies one of four things:

| Scenario | What happens |
|---|---|
| `none` | nothing removed; some records were dropped in transit |
| `clear_whole_log` | the local log is cleared and event 1102 is written |
| `selective_renumbered` | individual records are removed and the rest renumbered, so no gap shows |
| `removed_before_forward` | records are removed that the collector never received |

`scripts/detect.py` runs three detectors on the result:

| Detector | What it is |
|---|---|
| `clearing_rules` | the second track: look for a log-cleared event (Sigma `d99b79d2` / `100ef69e`) |
| `gap_check` | are the local sequence numbers contiguous? |
| `content_compare` | the design: every record the collector holds must still be present locally, matched by content |

## Inputs and outputs

**Input:** none in synthetic mode — everything is generated. In `--source real` mode,
the `.evtx` files under `_shared_data/EVTX-to-MITRE-Attack/`. The knobs are `--source`,
`--records`, `--remove`, `--drop-prob`, `--collision-rate` (synthetic only) and
`--seeds`.

**Output:**

- `results/experiment.json` — every run, every scenario, every detector
- `results/BUNDLE.md` — the report to send back
- `work/` — one run's raw logs, if you passed `--keep-work`

## What a correct result looks like

The table should come out like this. If yours does, the pipeline is working:

| scenario | clearing_rules | gap_check | content_compare |
|---|---|---|---|
| `none` | no alert | no alert | **no alert, 0 false positives** |
| `clear_whole_log` | **alerts** | no alert | alerts, recovers ~99% of records |
| `selective_renumbered` | no alert | **no alert** | **alerts, recovers 100%** |
| `removed_before_forward` | no alert | no alert | **no alert** |

Four things to check:

1. **`none` must give zero false positives.** If it does not, ordinary collector drops are
   being mistaken for removals, and the detector is not usable.
2. **`gap_check` must fail on `selective_renumbered`.** That is the whole point: renumbering
   defeats anything keyed on sequence numbers. If the gap check catches it, the renumbering
   is not being applied.
3. **`content_compare` must catch `selective_renumbered`.** This is the design's claim.
4. **Everything must miss `removed_before_forward`.** The design says so in its feasibility
   note. A detector that "catches" this one is cheating.

The recovery figure for `clear_whole_log` is bounded by how much had been forwarded before the
clear, so it lands just under 100% rather than at it. That is correct, not a bug.

## Sending results back

`results/BUNDLE.md` and `results/experiment.json`. Both are small. Leave them in the folder and
tell me the run is done.

## Limits, which the report repeats

- In synthetic mode the records are invented. In real mode the *records* are real but the
  *log* is not: it is assembled by sampling same-millisecond groups out of 17 capture files
  onto a synthetic timeline, so the ordering and the arrival rate are the kit's, not a
  host's. Each record keeps its own `Computer` value, so the "local log" mixes several lab
  hosts rather than being one machine's — collapsing them onto one hostname would have
  merged distinct machines into one identity space and manufactured collisions, so the
  collision rate measured here is a lower bound.
- Forwarding, drops and renumbering are modelled from what the sources describe in both
  modes, not captured from a real host.
- The renumbering imitates the behaviour Fox-IT documented for `eventlogedit`. It is not that
  tool, and no real tool is used.
- Nothing here measures Windows Event Forwarding latency, which §9's feasibility note names as
  the real barrier on Windows. That needs the lab.

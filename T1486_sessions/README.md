# T1486 experiment 1: does per-session keying survive concurrent benign work?

This is the first test of the paper's T1486 design (§8). It answers the question its
feasibility note ends on:

> Does per-session aggregation keep Arányi et al.'s sensitivity while benign sessions run
> at the same time?

Why it matters. RanSMAP's authors report that their earlier storage-only detector **failed
when Office applications and web browsers ran alongside the ransomware**. That is the stated
limitation the design takes up: it counts file-server operations in one-second windows as
Arányi et al. do, but keys them on the **client session** (source host and account) instead of
on the server, so one client's benign work cannot blur another's.

## Where it runs

**Your laptop.** No server, no GPU. Python 3.9+ and the standard library (numpy is used
if present, only to go faster). One download: RanSMAP, for the payload model below.

## Payload models

The operations are generated. The **bytes** each write contains come from one of two
models, chosen with `--payload-model`, and the operation stream is identical either way
— same times, same sizes, same renames, same session keys — so the content stage of the
detector is the only thing that varies.

| | where the bytes come from |
|---|---|
| `synthetic` | the kit's original invented payloads: `zlib.compress()` of eleven repeated English words for the benign archive, `rng.randbytes()` for the ransomware. Kept only as the comparison baseline. |
| `ransmap` (default) | every write's entropy is drawn from a distribution measured on **RanSMAP**'s real storage-access traces, and bytes are synthesised to hit it. |

`synthetic` is not a credible content model and its numbers should not be reported on
their own: dictionary-compressed English and `randbytes` sit at opposite ends of the
entropy scale, so the content test separates them almost perfectly and the result
measures the generator. `ransmap` exists to replace that with measured data.

Build the profiles once before using the default:

```bash
./fetch_data.sh ransmap                       # from , ~2.2 GB
python3 scripts/ransmap.py --build            # writes data/entropy_profiles.json
python3 scripts/03_entropy_separability.py    # the standalone real-data result
```

`scripts/ransmap.py` prefers `dataset/original/` for its labels — one application per
run, so the run name is what was writing — and falls back to a two-component Otsu split
of the mix runs when that is absent. **The fallback is an approximation, not ground
truth**, it is tagged `label_source=mix_otsu` everywhere it appears, and it is badly
wrong in a flattering direction: it puts benign entropy at 0.32 against ransomware at
0.98 where the ground truth is 0.87 against 0.75, which would reverse the finding below.

One thing the data cannot fix: RanSMAP records entropy per block and nothing about the
byte histogram, so the **entropy** half of the content test is driven by real data and
the **chi-square** half is not. `data/entropy_profiles.json` records the implied
entropy/chi-square curve so the limit is visible rather than taken on trust.

**No real ransomware is involved.** The "malicious" session is a simulator: it writes
high-entropy random bytes to new paths in its own generated workload, and never touches
anything on your disk. There is no key handling, no ransom note, no deletion, no network use.
Read `scripts/workload.py` and check for yourself — it builds a list of operations in memory.

## Run it

Run it **twice**, once for each way of combining the content evidence in a window. The second
run is the fair version of the baseline, and you need both to report an honest result.

```bash
cd T1486_sessions
python3 scripts/01_run_experiment.py --seeds 5 --content-agg mean --tag mean_agg
python3 scripts/01_run_experiment.py --seeds 5 --content-agg max  --tag maxagg
python3 scripts/02_bundle_results.py
```

About 8 minutes for both at the default settings. Quicker check: add `--duration 60 --seeds 2`.

Two more things worth running once the basic result is in:

```bash
# the evasive case: the ransomware slows down and encrypts only part of each file
python3 scripts/01_run_experiment.py --seeds 5 --intermittent --content-agg max --tag intermittent

# anchor A3, which lets a session stage 3 already suspects alert on behaviour alone.
# All three settings run by default: none, true (the ceiling) and wrong (a benign
# session anchored instead, which is what the relaxation actually costs).
python3 scripts/01_run_experiment.py --seeds 5 --anchor-mode none true wrong --content-agg max --tag anchored
python3 scripts/02_bundle_results.py --tags mean_agg maxagg intermittent anchored
```

## What is being compared

Both detectors see **exactly the same operations**. Only the key changes.

| | Keyed by | What it can say |
|---|---|---|
| baseline | the server — every client's activity in one stream | "something on this share is encrypting" |
| the design | the client session — source host and account | "**WKS-199\svc_backup** is encrypting" |

The detector itself follows the design's three stages:

1. **Data processing** — operations counted in one-second windows (Arányi et al.).
2. **Threat detection** — a window is flagged on the repeated read / write / rename loop
   (ERW-Radar), and the flag is confirmed only if a sample of what was written classifies as
   **encrypted rather than compressed** (Casino et al., chi-square against uniform, because
   compressed data is high-entropy too). Anchor A3, when given, removes the need for that
   confirmation.
3. **Scene recovery** — the session, the onset time and the files, which is what anchor A4
   carries to stage 5.

The benign sessions are document editing, bulk copying, and **archive compression** — the
last is the look-alike that defeats a plain entropy threshold.

## Inputs and outputs

**Input:** the operations are generated; the BYTES of each write come from real
measured data by default (see "Payload models" above), which needs
`data/entropy_profiles.json`. The knobs are `--payload-model`, `--seeds`,
`--negative-runs`, `--duration`, `--concurrency`, `--intermittent`, `--content-agg`,
`--anchor-mode`, `--anchor-ttl`, `--anchor-confidence` and `--anchor-min-confidence`.

**Output:**

- `data/entropy_profiles.json` — the fitted entropy distributions and their provenance
- `results/separability.json` — how far entropy alone gets you on real data
- `results/experiment_<tag>.json` — every run, the summary and the confidence sweep
- `results/windows_<tag>.jsonl` — one row per (run, key, one-second window), which is
  what makes an ROC curve, a threshold sweep or an alerts-per-hour figure possible later
- `results/anchors_<tag>.jsonl` — the A3 anchor records the runs were given
- `results/BUNDLE.md` — the report to send back

## What a correct result looks like

With `--content-agg mean`:

| benign sessions | server-keyed | session-keyed |
|---|---|---|
| 0 | detects | detects |
| 2, 4, 8 | **fails** | **detects** |

With `--content-agg max`, expect the baseline to **recover** and match the design on raw
detection. That is not a broken run — it is the point. The mean version hides the encryption
because benign writes drag the window's average entropy down; the max version lets a single
encrypted burst survive the mixing.

So the honest finding is likely to be: **per-session keying is about naming the session, not
about detecting at all.** That still matters, because the design has to emit anchor A4 — the
encrypting host, the account and the onset time — and a stream that mixes every client cannot
supply it. Scene recovery needs the same thing.

Three checks that the run is sound:

1. **False alarms should be 0** with no anchor, or close to it. Runs without ransomware are
   included precisely to measure this, and `--negative-runs` sets how many. They are not
   guaranteed to be 0: bulk copying renames every file it copies and a split archive renames
   every volume, so benign sessions do reach the behavioural flag and the chi-square test is
   what has to reject them. With anchor mode `wrong` they should NOT be 0 - that run exists
   to measure what the relaxation costs when stage 3 suspected the wrong session.
2. **At 0 benign sessions the two keyings must agree**, because there is only one session.
   If they differ, something is wrong with the aggregation.
3. **Detection latency should be tens of seconds**, not hundreds. Longer means the behaviour
   flag is too strict.

## Sending results back

`results/BUNDLE.md` and every `results/experiment_*.json`. Leave them in the folder and tell
me the run is done.

## Limits, which the report repeats

- Operations are generated, not captured from a real file server.
- One malicious session per run, one benign mix.
- RanSMAP now supplies the payload entropy, but it does not contain concurrent client
  sessions — which is exactly the condition under test — so the operations are still
  generated. RanSMAP is block level and single host: no filenames, no renames, no
  sessions and no process id.
- RanSMAP's labels are RUN-level. OS background writes occur in every run and are not
  separable from the application's own; the `Idle` runs measure how much that is.
- The chi-square and entropy thresholds are taken from what Casino et al. describe, not tuned
  on a held-out corpus. `results/separability.json` measures what the entropy half of that
  pair is actually worth on real data: **ROC-AUC 0.444** at block level over 19.2 M
  ransomware and 7.7 M benign writes, i.e. no better than chance, because the benign
  applications that overlap the ransomware are the ones with a legitimate reason to emit
  high-entropy bytes — compression (Zip, mean 0.950) and user-driven encryption (AESCrypt,
  0.940) both sit **above** pooled ransomware (0.749).

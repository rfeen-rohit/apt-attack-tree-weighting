# T1190 experiment 1: does mean-or-max aggregation earn its keep?

This is the first test of the paper's T1190 design (§6). It answers one question:

> At the same false-positive rate, does alerting when **either** a file's mean chunk score
> **or** its maximum chunk score crosses a threshold catch web shells that are diluted inside
> large benign files, compared with scoring by the **maximum alone** or by the **mean alone**?

Why this question. Wang et al. (2025) average a file's window scores and report that a few
malicious lines inside a large legitimate file are diluted, so the file is classed as benign.
Kwon (2026) scores a file by its highest-scoring chunk, and states plainly that "the
maximum-score aggregation strategy used in this study may not generalize to all deployment
scenarios". Neither reports how the two compare at file level. The paper's design uses both
with two thresholds; this experiment is the test the paper promises.

**One chunk scorer is trained per seed and held fixed. Only the aggregation rule changes.**
That is what makes the comparison about aggregation and nothing else.

## What you need

- Python 3.9+ and `pip install numpy scipy scikit-learn`
- `git`
- ~700 MB of free disk, on a **local** disk (not a network or cloud-synced folder; thousands of
  small files are slow there)
- Your own laptop. **No VPS or server is needed** — everything runs offline after step 1.
- No GPU. The scorer here is a linear model on hashed character n-grams and runs on CPU.
  The GPU matters for experiment 2, which repeats this with Kwon's transformer and BPE
  tokeniser to check the answer holds with a stronger scorer.

## Safety, before you run step 1

Step 1 clones public web-shell collections. These are **real web shells**.

- Keep this folder out of any web server's document root, and off any machine running one.
- Nothing here executes the files; they are only read as text.
- Your antivirus will probably quarantine some of them. If files vanish between steps 1 and 2,
  that is why. Either add an exclusion for `data/raw/` or run this inside a VM.
- Do not commit `data/` to a public repository.

## Run it

Either the whole thing:

```bash
cd T1190_aggregation
./run_all.sh
```

or step by step, which is what I recommend the first time:

```bash
# 0. what can this machine do
python3 scripts/00_check_env.py

# 0b. optional but worth 2 minutes: prove the pipeline works on synthetic data first
python3 scripts/selftest.py
python3 scripts/02_build_dataset.py --sample-cap 400
python3 scripts/03_make_dilution_set.py --per-ratio 40 --min-host-bytes 4000
python3 scripts/04_run_experiment.py --seeds 2 --tag selftest
python3 scripts/05_bundle_results.py --tag selftest
rm -rf data results          # clear the synthetic run before the real one

# 1. clone the corpora (add --with-reference to also get Kwon's code and tokeniser)
python3 scripts/01_fetch_corpus.py --with-reference

# 2. index, de-duplicate, split by source repository
python3 scripts/02_build_dataset.py

# 3. build the dilution test set
python3 scripts/03_make_dilution_set.py

# 4. time one seed first, then run five
python3 scripts/04_run_experiment.py --seeds 1 --tag timing
python3 scripts/04_run_experiment.py --seeds 5 --tag linear

# 5. write the report
python3 scripts/05_bundle_results.py --tag linear
```

If step 4 is too slow, lower the work rather than the rigour:
`--max-train-chunks 60000`, `--features 17`, or `--max-chunks 512`.
Do **not** lower `--seeds` below 3; the whole point is a variance estimate.

## What each step does

| Step | Script | Output |
|---|---|---|
| 1 | `01_fetch_corpus.py` | `data/raw/<source_id>/` — one git repository per source, `data/sources.json` |
| 2 | `02_build_dataset.py` | `data/index.jsonl`, `data/split_summary.json` — exact and near-duplicate removal, a split **by provenance group**, then removal of anything in calib/test that repeats a training file |
| 3 | `03_make_dilution_set.py` | `data/dilution.jsonl` — benign host files with shell code injected at 2%, 0.5% and 0.1% of file size |
| 4 | `04_run_experiment.py` | `results/experiment_linear.json`, `results/summary_linear.csv` |
| 5 | `05_bundle_results.py` | `results/BUNDLE_linear.md` — the one file to send back |

## The input data, and where it comes from

You fetch nothing by hand. Step 1 clones five public GitHub repositories into `data/raw/`:

| Source | What it is | Size | Files we use |
|---|---|---|---|
| `WordPress/WordPress` | CMS source code (benign) | 212 MB | ~1,900 PHP |
| `joomla/joomla-cms` | CMS source code (benign) | ~250 MB | several thousand PHP |
| `drupal/drupal` | CMS source code (benign) | ~200 MB | several thousand PHP |
| `tennc/webshell` | web-shell collection, an aggregate of ~20 sub-collections | 262 MB | ~380 PHP + ~470 JSP/ASP |
| `JohnTroony/php-webshells` | web-shell collection, independent of tennc | 7 MB | ~120 PHP |

These are the same public sources Kwon 2026 uses (its refs [34] and [35]).

**Nothing is downloaded from anywhere else, and there is no dataset to request or buy.**

### How the split avoids leakage

Public web-shell collections repackage each other, so a naive split would put copies of
training shells into the test set and inflate every number. Two safeguards:

1. **Whole provenance groups go to one split.** A group is a repository, or — for `tennc`,
   which is a collection of collections — one of its sub-directories. Training shells come
   from `tennc/php`, `tennc/jsp`, `tennc/asp`, `tennc/aspx`; calibration from
   `tennc/138shell` and `tennc/fuzzdb-webshell`; test from `tennc/net-friend`,
   `tennc/caidao-shell`, `tennc/Behinder`, `tennc/Godzilla` and all of `JohnTroony`. Benign
   code is split by repository: WordPress trains, Joomla calibrates, Drupal tests. Any group
   the plan does not name is assigned by a hash of its name and **reported**, never dropped
   silently.
2. **Cross-split de-duplication.** Every calibration and test file that is an exact or near
   duplicate of a training file is removed. `data/split_summary.json` records how many.

`Cyc1e183/PHP-Webshell-Dataset` (Kwon's ref [36]) is deliberately **left out**: it ships as a
Git-LFS zip and it is an aggregation of 17 collections including both of ours, so it would
mostly duplicate the training data. If you want it anyway: `git lfs install && git lfs pull`
in that repo, unzip into `data/raw/shell_cyc1e183/`, and the cross-split de-duplication in
step 2 will handle the overlap.

Thresholds are chosen on calibration and applied unchanged to test, so nothing is tuned on the
test set. Change the assignment with `--split-json my_split.json` if a clone fails.

## Reading the result

`BUNDLE_*.md` reports, for three false-positive budgets and mean ± sd over seeds:

- **FPR** on benign test files — the cost;
- **recall on diluted files** — the thing the design claims to fix;
- **recall on plain web shells** — a check that nothing was broken;
- **mean_or_max minus max on diluted recall**, per seed, with a paired t-test.

Three outcomes, all publishable:

1. mean_or_max clearly beats max at the same FPR → the design's rule is justified.
2. No difference → say so. The finding becomes "the max arm does the work; keeping the mean arm
   costs nothing and adds nothing", which is a real result and matches Kwon's conclusion that
   changes of this kind move the operating point rather than improving separability.
3. mean_or_max is worse → the design should drop the mean arm. Better to learn this from our own
   experiment than from a reviewer.

A synthetic dry run of this pipeline already reproduces the premise: mean-only recall on
diluted files was near zero while max-only was about 47%. That is Wang et al.'s dilution
failure, and it says the **max arm** is what fixes it. Whether the **mean arm** adds anything on
real data is the open part.

## Sending results back

Everything needed is in two small files:

- `results/BUNDLE_linear.md`
- `results/summary_linear.csv`

Leave them where they are, inside this folder in the project directory, and say the run is
done — I can read them directly. If you would rather paste, paste `BUNDLE_linear.md`; it is
designed to be complete on its own. If a step fails, send the last 30 lines of its output and
`data/split_summary.json`.

## Honest limitations of this experiment

- The dilution cases are constructed, not observed. No public corpus contains them. The paper
  says so, and the report records exactly how they were made.
- The chunk scorer is a linear model on character n-grams, not Kwon's transformer. It fixes the
  aggregation comparison but its absolute numbers are not comparable with published figures.
- Three benign and three malicious sources is a narrow base for a source-disjoint split.
- Only PHP hosts are diluted.

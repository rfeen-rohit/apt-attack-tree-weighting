#!/usr/bin/env bash
# The whole experiment, start to finish. Run from this folder.
set -euo pipefail
cd "$(dirname "$0")"

echo "### 0. environment"
python3 scripts/00_check_env.py

echo; echo "### 1. fetch corpora (network; several hundred MB)"
python3 scripts/01_fetch_corpus.py

echo; echo "### 2. index, de-duplicate, split by source"
python3 scripts/02_build_dataset.py

echo; echo "### 3. build the dilution test set"
python3 scripts/03_make_dilution_set.py

echo; echo "### 4. run the experiment (5 seeds)"
python3 scripts/04_run_experiment.py --seeds 5 --tag linear

echo; echo "### 5. bundle the results"
python3 scripts/05_bundle_results.py --tag linear

echo; echo "Done. Send back results/BUNDLE_linear.md"

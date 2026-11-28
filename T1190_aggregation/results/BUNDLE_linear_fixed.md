# T1190 aggregation experiment - results (linear_fixed)

Question: at the same false-positive rate, does alerting on **mean OR max** chunk score
catch diluted web shells that **max only** (Kwon 2026) or **mean only** (Wang et al. 2025) miss?

One chunk scorer per seed, held fixed; only the file-level aggregation rule changes.
Thresholds are chosen on the calibration split and applied unchanged to test.

## Setup

- machine: Linux-7.2.3-arch1-3-x86_64-with-glibc2.44, python 3.14.7
- scorer: hashed char 3-5-grams, 2^18 features, logistic regression
- chunks: 512 bytes, stride 256, max 2048 per file
- seeds: 5 (base 42), 85% of train files sampled per seed
- train: 2112 files from ['benign_wordpress', 'shell_tennc']
- calib: 3672 files from ['benign_joomla', 'dilution_calib', 'shell_tennc']
- test: 6530 files from ['benign_drupal', 'dilution_test', 'shell_johntroony', 'shell_tennc']
- diluted files: calib 360, test 360
- runtime per seed: 96-100 s

## Test-split results (mean ± sd over seeds, %)

| FP budget | rule | FPR | recall: diluted | recall: plain shell | F1 |
|---|---|---|---|---|---|
| 0.02 | mean | 1.56 ± 0.31 | 4.28 ± 0.25 | 98.62 ± 0.31 | 45.94 ± 1.04 |
| 0.02 | max | 0.70 ± 0.06 | 22.94 ± 0.70 | 97.47 ± 0.31 | 60.92 ± 0.26 |
| 0.02 | mean_or_max | 0.84 ± 0.28 | 22.89 ± 0.72 | 97.93 ± 0.51 | 60.39 ± 1.16 |
| 0.01 | mean | 0.87 ± 0.27 | 3.89 ± 0.00 | 98.16 ± 0.26 | 47.97 ± 0.94 |
| 0.01 | max | 0.39 ± 0.05 | 19.89 ± 0.58 | 97.01 ± 0.26 | 60.28 ± 0.32 |
| 0.01 | mean_or_max | 0.42 ± 0.05 | 19.89 ± 0.58 | 97.70 ± 0.00 | 60.34 ± 0.33 |
| 0.005 | mean | 0.49 ± 0.09 | 3.44 ± 0.15 | 97.93 ± 0.31 | 48.98 ± 0.38 |
| 0.005 | max | 0.09 ± 0.03 | 16.22 ± 0.54 | 94.48 ± 0.87 | 58.46 ± 0.54 |
| 0.005 | mean_or_max | 0.14 ± 0.03 | 16.22 ± 0.54 | 97.59 ± 0.26 | 59.24 ± 0.32 |

## Diluted recall, mean_or_max minus max (percentage points)

| FP budget | gain | sd | per-seed | paired t-test |
|---|---|---|---|---|
| 0.02 | -0.06 | 0.12 | +0.00, -0.28, +0.00, +0.00, +0.00 | t=-1.00, p=0.3739 |
| 0.01 | +0.00 | 0.00 | +0.00, +0.00, +0.00, +0.00, +0.00 | no variation across seeds |
| 0.005 | +0.00 | 0.00 | +0.00, +0.00, +0.00, +0.00, +0.00 | no variation across seeds |

## Diluted recall by achieved injected fraction (first seed, largest budget)

| achieved injected fraction | n | mean | max | mean_or_max |
|---|---|---|---|---|
| [0.05, 1] | 11 | 9.1 | 100.0 | 100.0 |
| [0.01, 0.05) | 150 | 0.0 | 32.7 | 32.7 |
| [0.002, 0.01) | 178 | 0.6 | 6.2 | 6.2 |
| [0, 0.002) | 8 | 0.0 | 12.5 | 12.5 |

## Ranking quality, threshold-free (mean ± sd over seeds)

| positives | file score | ROC AUC | average precision |
|---|---|---|---|
| all_positives | mean_score | 0.7242 ± 0.0060 | 0.4514 ± 0.0034 |
| all_positives | max_score | 0.8894 ± 0.0021 | 0.6566 ± 0.0043 |
| plain_positives | mean_score | 0.9992 ± 0.0002 | 0.9886 ± 0.0005 |
| plain_positives | max_score | 0.9967 ± 0.0005 | 0.9795 ± 0.0006 |
| diluted_positives | mean_score | 0.5922 ± 0.0095 | 0.0990 ± 0.0032 |
| diluted_positives | max_score | 0.8464 ± 0.0034 | 0.4161 ± 0.0064 |

## Chosen thresholds (per seed, largest budget)

| seed | t_mean (mean rule) | t_max (max rule) | mean_or_max (t_mean, t_max) |
|---|---|---|---|
| 42 | 0.4455 | 0.9043 | (0.8026, 0.9043) |
| 43 | 0.4390 | 0.9057 | (0.5381, 0.9111) |
| 44 | 0.4511 | 0.9026 | (0.8071, 0.9026) |
| 45 | 0.4204 | 0.9057 | (0.7816, 0.9057) |
| 46 | 0.4219 | 0.9054 | (0.7611, 0.9054) |

## Dilution set construction
```json
{
  "calib": {
    "made": {
      "0.02": 120,
      "0.005": 120,
      "0.001": 120
    },
    "skipped_host_too_small": {
      "0.02": 0,
      "0.005": 0,
      "0.001": 0
    },
    "hosts_available": 516,
    "shells_available": 80
  },
  "test": {
    "made": {
      "0.02": 120,
      "0.005": 120,
      "0.001": 120
    },
    "skipped_host_too_small": {
      "0.02": 0,
      "0.005": 0,
      "0.001": 0
    },
    "hosts_available": 855,
    "shells_available": 174
  }
}
```

## Files to keep

- `results/experiment_linear_fixed.json` (full, machine readable)
- `results/summary_linear_fixed.csv`
- `results/scores_linear_fixed.jsonl` (per-file scores, one row per file per seed; needed for any later ROC/PR curve or other FPR budget)
- `data/split_summary.json`, `data/dilution_report.json`
- this file

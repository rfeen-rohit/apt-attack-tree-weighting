# COMPLETE - the whole log was consumed, all 18 pass(es) finished (real28b_nobridge)

T1021 anchor experiment, tag `real28b_nobridge` - **this file is a mid-run snapshot, not a result.**

- stage: **experiment**
- elapsed 8m07s, estimated remaining 0s
- log: 61,630,712 rows loaded from `auth.jsonl` (8,092,057,441 of 8,092,057,441 bytes, 100.0%)
- passes finished: 18/18 (105.56% of the work)

## the window these numbers are for

- **t = 120688 .. 796114** (7.8174 day(s) of the 58-day corpus), source: 01 --from-time/--to-time, recorded in auth_meta.json
- rows kept: **61,630,712**
- actual span of the rows loaded: t = 120688 .. 796114 (7 day(s))
- red-team logons inside it: **311**

> Every figure in this file is a figure for that window.

## config

- `activity_window` = `3600`
- `anchor_confidence` = `None`
- `anchor_file` = `T1190_aggregation/results/anchors_a2_real28b_nobridge.jsonl`
- `anchor_ttl` = `86400`
- `budget` = `1000`
- `emitter_operating_point` = `T1190_aggregation/results/operating_point_real28b_nobridge.json`
- `n_anchors` = `1`
- `path_gap` = `86400`
- `prior` = `0.01`
- `route_at` = `0.5`
- `seed_base` = `42`
- `seeds` = `5`
- `tag` = `real28b_nobridge`

## the assumption: how often a server-like host starts a logon

No attack label is used for this. It is computed over the whole loaded log (61,630,712 logons, 7.817430555555555 day(s)).

- server-like hosts: **828** of 13861 hosts seen
- logons they initiate: **1,026,518** of 61,630,712 (**0.01666**, **131311.43/day**)
  - `other`: 13861 hosts, 828 server-like, initiate 61,630,712 (7883755.61/day), receive 61,630,712

## baseline (budget only), so far

- days finished: **7** (day 7 still open, contributes nothing)
- alerts over finished days: **7,000** = **1000.0/day** at the budget
- red-team events seen: **311**, caught **0** (recall 0.0)
- red-team paths seen: **10**, caught **0** (recall 0.0)

> alerts and recall cover the 7 day(s) that have FINISHED in the rows read so far; day 7 is still open and contributes nothing yet. These are not estimates - they are the final figures restricted to finished days.

## settings that have finished

| setting | alerts/day | event recall | path recall | anchored logons |
|---|---|---|---|---|
| `none` | 1023.35 | 0.0096 | 0.1 | 0 |
| `wrong_origin_0` | 1023.35 | 0.0096 | 0.1 | 0 |
| `wrong_origin_1` | 1023.35 | 0.0096 | 0.1 | 0 |
| `wrong_origin_2` | 1023.35 | 0.0096 | 0.1 | 0 |
| `wrong_origin_3` | 1023.35 | 0.0096 | 0.1 | 0 |
| `wrong_origin_4` | 1023.35 | 0.0096 | 0.1 | 0 |
| `wrong_origin_n1` | 1023.35 | 0.0096 | 0.1 | 0 |

11 confidence-sweep pass(es) have also finished; they are in the JSON beside this file, not here, to keep this readable.

---
written 2026-10-28 10:31:02 by 02_run_experiment.py (pid 244142); `scripts/status.py` prints the same thing live.

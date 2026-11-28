# T1486 ransomware experiment - results

Question: does keying the file-server stream by **client session** keep the detector
working while benign sessions run at the same time? (Sect. 8.)

RanSMAP's authors report that their storage-only detector failed when Office
applications and browsers ran alongside the ransomware. The design answers that by
aggregating per client session instead of per server. The baseline here is the
per-server version, on exactly the same operations.

## Setup

- machine: Linux-6.8.0-136-generic-x86_64-with-glibc2.35, python 3.10.12
- 1 seeds, 20 s of activity per run
- concurrency levels: [2] benign sessions
- 20 runs with no ransomware per level, which is what the false-alarm rate is measured on
- ransomware running normally
- anchor A3 modes: none, true, wrong, loaded (confidence 0.9, ttl 600s, trusted from 0.5)
- benign sessions are document editing, bulk copying and archive compression;
  the malicious one is a simulator writing high-entropy bytes, never real malware

## links

**Payload model: `synthetic`.** INVENTED payloads (zlib of eleven repeated English words for the benign archive, `rng.randbytes` for the ransomware). The content test separates these far too easily, so the content-stage numbers below measure the generator, not the detector. Kept only as the comparison baseline.

Per run, over the runs at each level: did the run alert at all. These are RUN-LEVEL rates with Wilson 95% intervals and their denominators, not the window-level TPR and FPR in the next table. `true` is a ceiling, not a result: the evaluator hands the detector the answer. `wrong` anchors a benign session instead, and is the honest cost measurement.

| benign sessions | anchor | keying | run-level detection rate | run-level false alarms | names the session |
|---|---|---|---|---|---|
| 2 | none | server | 0.0% [0.0, 79.3] (0/1) | 0.0% [0.0, 16.1] (0/20) | no |
| 2 | none | session | 100.0% [20.7, 100.0] (1/1) | 0.0% [0.0, 16.1] (0/20) | yes |
| 2 | true | server | 0.0% [0.0, 79.3] (0/1) | 0.0% [0.0, 16.1] (0/20) | no |
| 2 | true | session | 100.0% [20.7, 100.0] (1/1) | 0.0% [0.0, 16.1] (0/20) | yes |
| 2 | wrong | server | 0.0% [0.0, 79.3] (0/1) | 0.0% [0.0, 16.1] (0/20) | no |
| 2 | wrong | session | 100.0% [20.7, 100.0] (1/1) | 0.0% [0.0, 16.1] (0/20) | yes |
| 2 | loaded | server | 0.0% [0.0, 79.3] (0/1) | 0.0% [0.0, 16.1] (0/20) | no |
| 2 | loaded | session | 100.0% [20.7, 100.0] (1/1) | 0.0% [0.0, 16.1] (0/20) | yes |

Per one-second window, session-keyed, with Wilson 95% intervals. These are the rates to quote: the per-run figures above are booleans over a handful of runs.

| benign sessions | anchor | window TPR | window FPR | precision | alerts/hour |
|---|---|---|---|---|---|
| 2 | none | 100.0% [74.1, 100.0] (11/11) | 0.0% [0.0, 0.6] (0/687) | 100.0% [74.1, 100.0] (11/11) | 94.3 [52.8, 167.5] |
| 2 | true | 100.0% [74.1, 100.0] (11/11) | 0.0% [0.0, 0.6] (0/687) | 100.0% [74.1, 100.0] (11/11) | 94.3 [52.8, 167.5] |
| 2 | wrong | 100.0% [74.1, 100.0] (11/11) | 0.0% [0.0, 0.6] (0/687) | 100.0% [74.1, 100.0] (11/11) | 94.3 [52.8, 167.5] |
| 2 | loaded | 100.0% [74.1, 100.0] (11/11) | 0.0% [0.0, 0.6] (0/687) | 100.0% [74.1, 100.0] (11/11) | 94.3 [52.8, 167.5] |

Session-keyed detection latency from the onset of the malicious session, anchor `none`: 2 benign -> 0.44s (sd 0.0)
Session-keyed detection latency from the onset of the malicious session, anchor `true`: 2 benign -> 0.44s (sd 0.0)
Session-keyed detection latency from the onset of the malicious session, anchor `wrong`: 2 benign -> 0.44s (sd 0.0)
Session-keyed detection latency from the onset of the malicious session, anchor `loaded`: 2 benign -> 0.44s (sd 0.0)

Anchors were supplied for server-keyed runs and could not apply: the baseline's key is the constant `SERVER`, not a session, so an anchored baseline run is identical to an unanchored one. Recorded as `anchors_inapplicable_on_server`.

The cost of anchoring against the confidence it is trusted at, at 2 benign sessions:

| anchor | min confidence | run detection | run false alarms | window TPR | window FPR |
|---|---|---|---|---|---|
| none | 0.0 | 100.0% | 0.0% | 100.0% | 0.0% |
| none | 0.1 | 100.0% | 0.0% | 100.0% | 0.0% |
| none | 0.2 | 100.0% | 0.0% | 100.0% | 0.0% |
| none | 0.3 | 100.0% | 0.0% | 100.0% | 0.0% |
| none | 0.4 | 100.0% | 0.0% | 100.0% | 0.0% |
| none | 0.5 | 100.0% | 0.0% | 100.0% | 0.0% |
| none | 0.6 | 100.0% | 0.0% | 100.0% | 0.0% |
| none | 0.7 | 100.0% | 0.0% | 100.0% | 0.0% |
| none | 0.8 | 100.0% | 0.0% | 100.0% | 0.0% |
| none | 0.9 | 100.0% | 0.0% | 100.0% | 0.0% |
| none | 1.0 | 100.0% | 0.0% | 100.0% | 0.0% |
| true | 0.0 | 100.0% | 0.0% | 100.0% | 0.0% |
| true | 0.1 | 100.0% | 0.0% | 100.0% | 0.0% |
| true | 0.2 | 100.0% | 0.0% | 100.0% | 0.0% |
| true | 0.3 | 100.0% | 0.0% | 100.0% | 0.0% |
| true | 0.4 | 100.0% | 0.0% | 100.0% | 0.0% |
| true | 0.5 | 100.0% | 0.0% | 100.0% | 0.0% |
| true | 0.6 | 100.0% | 0.0% | 100.0% | 0.0% |
| true | 0.7 | 100.0% | 0.0% | 100.0% | 0.0% |
| true | 0.8 | 100.0% | 0.0% | 100.0% | 0.0% |
| true | 0.9 | 100.0% | 0.0% | 100.0% | 0.0% |
| true | 1.0 | 100.0% | 0.0% | 100.0% | 0.0% |
| wrong | 0.0 | 100.0% | 0.0% | 100.0% | 0.0% |
| wrong | 0.1 | 100.0% | 0.0% | 100.0% | 0.0% |
| wrong | 0.2 | 100.0% | 0.0% | 100.0% | 0.0% |
| wrong | 0.3 | 100.0% | 0.0% | 100.0% | 0.0% |
| wrong | 0.4 | 100.0% | 0.0% | 100.0% | 0.0% |
| wrong | 0.5 | 100.0% | 0.0% | 100.0% | 0.0% |
| wrong | 0.6 | 100.0% | 0.0% | 100.0% | 0.0% |
| wrong | 0.7 | 100.0% | 0.0% | 100.0% | 0.0% |
| wrong | 0.8 | 100.0% | 0.0% | 100.0% | 0.0% |
| wrong | 0.9 | 100.0% | 0.0% | 100.0% | 0.0% |
| wrong | 1.0 | 100.0% | 0.0% | 100.0% | 0.0% |
| loaded | 0.0 | 100.0% | 0.0% | 100.0% | 0.0% |
| loaded | 0.1 | 100.0% | 0.0% | 100.0% | 0.0% |
| loaded | 0.2 | 100.0% | 0.0% | 100.0% | 0.0% |
| loaded | 0.3 | 100.0% | 0.0% | 100.0% | 0.0% |
| loaded | 0.4 | 100.0% | 0.0% | 100.0% | 0.0% |
| loaded | 0.5 | 100.0% | 0.0% | 100.0% | 0.0% |
| loaded | 0.6 | 100.0% | 0.0% | 100.0% | 0.0% |
| loaded | 0.7 | 100.0% | 0.0% | 100.0% | 0.0% |
| loaded | 0.8 | 100.0% | 0.0% | 100.0% | 0.0% |
| loaded | 0.9 | 100.0% | 0.0% | 100.0% | 0.0% |
| loaded | 1.0 | 100.0% | 0.0% | 100.0% | 0.0% |

## Reading it

- Run both aggregations to get the full picture: `--content-agg mean --tag mean_agg` and `--content-agg max --tag maxagg`.

## Limits

- The operations are generated, not captured from a real file server. Timing,
  sizes and mixes are modelled on what the sources describe.
- The 'ransomware' is a simulator: it writes random bytes to new paths inside its
  own sandbox. No real ransomware, no key handling, no destruction of anything.
- Only one malicious session per run, and one benign mix.
- RanSAP and RanSMAP are real public datasets of storage access patterns and would
  be the next step, but neither contains concurrent client sessions, which is the
  condition being tested here.

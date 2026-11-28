# T1070 log-tampering experiment - results (real)

Question: does comparing local records against a forwarded copy **by content**
detect selective clearing that the maintained clearing rules miss? (Sect. 9.)

Three detectors on the same data: the second track's clearing rules, a check for
breaks in the sequence numbers, and the design's content comparison.

## Setup

- machine: Linux-6.8.0-136-generic-x86_64-with-glibc2.35, python 3.10.12
- **record source: real** - the log is sampled by loggen.build_log() from real Windows Security records in the EVTX-to-MITRE-Attack corpus (CC0). Same-millisecond groups are emitted whole on one synthetic timestamp, so the corpus's natural duplicates survive; --collision-rate is unused and the collision rate is measured. clear_whole_log uses the corpus's real 1102.
- 6000 events per run, 5 runs
- attacker removes 12 records
- collector drops 6% of what it is sent while under load
- records dropped in transit: 41-60 per run
- content collisions: 1453-1586 surplus records per run, **observed** rate 0.2422-0.2642 - not requested
  (records identical apart from the sequence number, as a real Security log
  produces constantly; the comparison is over multisets, so removing one of a
  colliding pair is still detected. This is what makes that testable.)
- corpus: `_shared_data/EVTX-to-MITRE-Attack`, read with vendored copy at _shared_data/python-evtx
- 1080 real Security-channel records pooled from 17 `.evtx` files into 456 same-millisecond groups; event ids 104, 1102 are excluded from the population so a stray clearing event cannot become a false positive manufactured by the corpus
- the population itself holds 273 surplus colliding records in 161 groups (rate 0.252778): about a quarter of real Security records are identical in content to another record written in the same millisecond
- `clear_whole_log` uses the **real 1102** from `ID104-1102-Event log cleared.evtx` (EventRecordID 109054, provider Microsoft-Windows-Eventlog), not a hand-built dict

| real Security records | source `.evtx` file |
|---|---|
| 749 | `ID5145-4624-DonPAPI full extraction.evtx` |
| 96 | `ID4688,5140,5145-WMIexec execution via SMB (GLOBAL).evtx` |
| 64 | `ID5140-5145,4688,4697-Encrypted payload deployed with service over SMB (GLOBAL).evtx` |
| 45 | `ID4624,4688,5140,5145-Eternal Romance - MS17_010_psexec (GLOBAL).evtx` |
| 40 | `ID47x,4661-4662,5136,4688,4697-SAM the admin (CVE-2021-42287).evtx` |
| 30 | `ID4688,4697,5140-5145 PSexec remote execution + admin share.evtx` |
| 17 | `ID4742,4935,4662,4661,5137-DCshadow attack (GLOBAL) failed.evtx` |
| 12 | `ID4688,4698,4699,5145,4624-ATexec remote trask creation (GLOBAL).evtx` |
| 6 | `ID4674,6416 New external device connected (PrintNightmare).evtx` |
| 4 | `ID5142- New file share created.evtx` |
| 4 | `ID4674,5142-Mimikatz print spool privileges requested.evtx` |
| 3 | `ID4720,4698-Fortinet APT group abuse on Windows.evtx` |
| 2 | `ID4688-4648 Lateral movement with net use.evtx` |
| 2 | `ID4688-Network share manipulation via commandline.evtx` |
| 2 | `ID5140-ADMIN$ share connection with Golden ticket.evtx` |
| 2 | `ID5142-5143-Mimispool print share created and modified.evtx` |
| 2 | `ID5145-remote shell execution via SMB admin share.evtx` |
- load: load is the collector's receive-rate history during forwarding. Local tampering happens after forwarding, so it is identical across scenarios by construction, including clear_whole_log. Records with no _load_second (the 1102 written in place of the cleared log) are counted as not_forwarded_load_unknown.

## Detection

| scenario | detector | alerted | records recovered | false positives |
|---|---|---|---|---|
| none | clearing_rules | 0/5 | n/a | 0 |
| none | gap_check | 0/5 | n/a | 0 |
| none | content_compare | 0/5 | - | 0 |
| clear_whole_log | clearing_rules | 5/5 | n/a | 0 |
| clear_whole_log | gap_check | 0/5 | n/a | 0 |
| clear_whole_log | content_compare | 5/5 | 99.1% | 0 |
| selective_renumbered | clearing_rules | 0/5 | n/a | 0 |
| selective_renumbered | gap_check | 0/5 | n/a | 0 |
| selective_renumbered | content_compare | 5/5 | 98.3% | 0 |
| removed_before_forward | clearing_rules | 0/5 | n/a | 0 |
| removed_before_forward | gap_check | 0/5 | n/a | 0 |
| removed_before_forward | content_compare | 0/5 | 0.0% | 0 |

*Records recovered* is the share of the records the attacker removed that the
detector could name. The clearing rules and the gap check raise a flag but
cannot say which records went missing, so the column does not apply to them.

## Multiset against set, on the same tampered logs

`content_compare` counts how many copies of each content hash the
collector holds against how many the local log holds. Its earlier form
compared the two as sets. A record removed from a colliding pair leaves
its hash present locally on the surviving copy, so set subtraction finds
nothing missing. Both comparisons were run on the same tampered logs and
scored against the same ground truth.

| scenario | records removed | multiset recovered | set recovered | invisible to the set comparison |
|---|---|---|---|---|
| none | 0 | 0 (-) | 0 (-) | **0** |
| clear_whole_log | 30010 | 29745 (99.1%) | 22249 (74.1%) | **7496** |
| selective_renumbered | 60 | 59 (98.3%) | 35 (58.3%) | **24** |
| removed_before_forward | 60 | 0 (0.0%) | 0 (0.0%) | **0** |

The same tampered logs compared both ways. `multiset` is the detector the kit uses; `set` is the earlier set-membership form, scored against the same ground truth. `removals_invisible_to_set_comparison` is the number of removed records whose content hash was still present locally on a surviving duplicate, so set subtraction could not see the loss.

On `clear_whole_log`, 265 of 30010 removed records are invisible to **both**
comparisons. Those are removals that landed on content the collector
held fewer copies of than the local log did, because it had dropped some
in transit: the surviving local copies still account for every copy the
collector holds, so no surplus exists to find. That is
`removed_before_forward` leaking into this scenario through `tamper.py`'s
set-membership candidate filter - the same mistake this section measures -
and it is why recall is below 1.0 here rather than any detector failing.

On `selective_renumbered`, 1 of 60 removed records are invisible to **both**
comparisons. Those are removals that landed on content the collector
held fewer copies of than the local log did, because it had dropped some
in transit: the surviving local copies still account for every copy the
collector holds, so no surplus exists to find. That is
`removed_before_forward` leaking into this scenario through `tamper.py`'s
set-membership candidate filter - the same mistake this section measures -
and it is why recall is below 1.0 here rather than any detector failing.

## What precision and F1 would mean here, and why they are absent

content_compare's precision is 1.0 BY CONSTRUCTION, not as a result. Its positive set is defined as 'content the collector holds in greater multiplicity than the local log', and the ground truth 'removed' is defined the same way, so a false positive is not expressible. Precision, F1 and AUC are therefore not derivable for it from this experiment; only recall and the alert behaviour are. The two comparison detectors name no records at all, so the column does not apply to them.

Concretely: `content_compare` reports as removed exactly the content the
collector holds in greater multiplicity than the local log, and the ground
truth in `tamper.py` is built from the same definition. The two cannot disagree,
so the false-positive column for that detector is zero **because of how the
experiment is defined**, not because the detector was accurate. Anyone quoting a
precision, an F1 or an AUC for this row would be quoting an artefact. Recall,
the alert behaviour and the not-forwarded accounting are the figures this run
legitimately supports.

## What each row means

- **none** — no tampering (the collector only dropped records under load)
- **clear_whole_log** — the whole local log cleared, Windows records event 1102
- **selective_renumbered** — individual records removed and the rest renumbered
- **removed_before_forward** — records removed before the collector ever received them

## Reading it

- Selective removal with renumbering: the clearing rules alerted 0/5 and
  the gap check alerted 0/5, because renumbering leaves the local log
  looking continuous. The content comparison recovered 98.3% of the removed records.
  That is the claim the design makes.
- Records removed before they were forwarded are missed by all three. The design
  states this residual barrier and this measures it.
- With no tampering the content comparison raised 0 false positives, so
  ordinary collector drops do not masquerade as removals: a drop shows up as a
  record the collector never received, reported with the load at that moment.
- 'Under load' now means at least 57.0
  records a second, which is 3.0x the median
  second's rate of 19.0. Of 49 records the collector never received in the first run,
  49 fell in a busy second, 0 in a second that was NOT busy, and 0 carried no load information.
  The second of those three is the number that carries information: a record
  the collector never received while it was not busy is not explained by load.
  Per-second distribution: p50 19, p75 23, p90 26, p99 179, max 238; 4 of 272 seconds are busy (0.0147).
  The earlier threshold was the 90th percentile over seconds, which in a log
  this quiet marked almost every second busy and made the figure tautological.

## Files

- `results/experiment_real.json` (full, machine readable)
- `results/records_real_42.jsonl` (one row per record any detector flagged or ground truth removed: needed for any confusion matrix or error analysis)
- `results/records_real_43.jsonl` (one row per record any detector flagged or ground truth removed: needed for any confusion matrix or error analysis)
- `results/records_real_44.jsonl` (one row per record any detector flagged or ground truth removed: needed for any confusion matrix or error analysis)
- `results/records_real_45.jsonl` (one row per record any detector flagged or ground truth removed: needed for any confusion matrix or error analysis)
- `results/records_real_46.jsonl` (one row per record any detector flagged or ground truth removed: needed for any confusion matrix or error analysis)

## Limits

- The **records** are real: real Windows Security events, real event ids,
  users, hosts, share names, command lines and the real 1102. The **log** is
  not: it is assembled by sampling same-millisecond groups out of 17 capture
  files and laying them on a synthetic timeline, so the ordering and the
  arrival rate are this kit's, not a host's.
- The records come from 17 capture files from one lab domain, and
  each keeps its own `Computer` value, so the 'local log' mixes several
  hosts rather than being one machine's. Collapsing them onto one hostname
  would have merged distinct machines into one identity space and
  manufactured collisions, so the collision rate measured here is a lower
  bound.
- The forwarding, the drops and the renumbering are still modelled from what
  the sources describe, not observed on a host.
- The renumbering imitates the behaviour Fox-IT documented for `eventlogedit`;
  it is not that tool.
- No real host, agent or SIEM is involved, so nothing here measures the latency
  of Windows Event Forwarding, which the feasibility note names as the real
  barrier on Windows.

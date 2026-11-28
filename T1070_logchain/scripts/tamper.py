"""The four things that can make a record go missing.

  none                   nothing removed; the collector simply dropped some under load
  clear_whole_log        the whole local log is cleared and Windows records event 1102
  selective_renumbered   individual records are removed and the rest renumbered, which is
                         what Fox-IT found eventlogedit doing: the local log shows no gap
  removed_before_forward records are removed locally that the collector never received,
                         which is the residual barrier the design states it cannot cross

A scenario that finds nothing it can remove is reported as SKIPPED rather than as a
clean run. Returning the log untouched made recall None and left the bundle printing
the row as though the scenario had been exercised and had simply produced no result,
which is a different claim entirely.
"""
import random
from collections import Counter

from common import content_hash


def apply(mode, local, collector, seed=0, n_remove=12, clear_record=None):
    """`clear_record`, when given, is the record written in place of the cleared log.

    In real mode this is the genuine 1102 that `evtx_corpus.load_clear_record()` reads
    out of the corpus's `ID104-1102-Event log cleared.evtx` - Microsoft-Windows-Eventlog,
    Security channel, EventRecordID 109054. The hand-built dict below is only used when
    no real record is supplied, because a baseline detector is worth more tested against
    the record Windows actually writes than against one this file made up.
    """
    rng = random.Random(seed + 991)
    local = [dict(r) for r in local]
    ground_truth = {"mode": mode, "removed_content": [], "cleared": False,
                    "skipped": False, "reason": ""}

    if mode == "none":
        return local, ground_truth

    if mode == "clear_whole_log":
        if not local:
            ground_truth["skipped"] = True
            ground_truth["reason"] = "the local log is empty, so there is nothing to clear"
            return local, ground_truth
        ground_truth["removed_content"] = [content_hash(r) for r in local]
        ground_truth["cleared"] = True
        if clear_record is not None:
            # The real 1102, re-timestamped and re-hosted onto this run's log so it is
            # the clearing of THIS host's log at THIS moment rather than a record from
            # another machine in 2021. Its wording, provider, event id and the user
            # that cleared it are the corpus's.
            cleared = dict(clear_record)
            cleared["seq"] = 1
            cleared["ts"] = local[-1]["ts"]
            cleared["host"] = local[0]["host"]
            ground_truth["clear_record_source"] = clear_record.get("_source_file")
            ground_truth["clear_record_is_real"] = True
        else:
            cleared = {
                "seq": 1,
                "ts": local[-1]["ts"],
                "host": local[0]["host"],
                "channel": "Security",
                "event_id": 1102,
                "user": "admin",
                "src_host": local[0]["host"],
                "msg": "The audit log was cleared",
            }
            ground_truth["clear_record_is_real"] = False
        return [cleared], ground_truth

    # Candidate selection is MULTISET-aware, for the same reason the detector is.
    # Choosing by set membership lets a record be picked as "forwarded" when the local
    # log holds MORE copies of that content than the collector does. Removing one of
    # those copies leaves the collector's count still satisfied by the survivors, so no
    # comparison can see it: it is a removed_before_forward event wearing the
    # selective_renumbered label. On the synthetic generator (2% collisions) that almost
    # never bit; on the real EVTX corpus (25% collisions) it mislabelled about one
    # removal in sixty and depressed the reported recall below 1.0 for a reason that had
    # nothing to do with the detector.
    local_c = Counter(content_hash(r) for r in local)
    coll_c = Counter(content_hash(r) for r in collector)
    if mode == "selective_renumbered":
        # Removable = copies the collector can still account for after the removal, i.e.
        # content whose collector multiplicity is at least its local multiplicity.
        removable = Counter({h: min(local_c[h], coll_c[h]) for h in coll_c
                             if local_c.get(h, 0) and coll_c[h] >= local_c[h]})
        why = "no local record was ever forwarded, so none can be removed after protection"
    elif mode == "removed_before_forward":
        removable = local_c - coll_c       # copies the collector never received
        why = ("the collector received everything, so there is no un-forwarded record "
               "to remove - raise --drop-prob or lengthen the run")
    else:
        raise ValueError(f"unknown mode {mode}")

    budget = Counter(removable)
    candidates = []
    for i, r in enumerate(local):
        h = content_hash(r)
        if budget[h] > 0:
            budget[h] -= 1
            candidates.append(i)
    ground_truth["candidate_selection"] = "multiset"

    if not candidates:
        ground_truth["skipped"] = True
        ground_truth["reason"] = why
        return local, ground_truth

    victims = set(rng.sample(candidates, min(n_remove, len(candidates))))
    if len(victims) < n_remove:
        ground_truth["reason"] = (f"only {len(victims)} of the {n_remove} requested records "
                                  f"qualified for {mode}")
    kept = []
    for i, r in enumerate(local):
        if i in victims:
            ground_truth["removed_content"].append(content_hash(r))
            continue
        kept.append(r)
    # renumber so that a gap check sees nothing
    for n, r in enumerate(kept, start=1):
        r["seq"] = n
    return kept, ground_truth

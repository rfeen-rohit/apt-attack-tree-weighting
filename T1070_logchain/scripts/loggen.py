"""Build a host's event log and forward it to a hash-chained collector.

Two modes, one forwarder.

  generate()   invents the log: six event ids, seven usernames, five hostnames, a
               timestamp every 1/rate seconds, and duplicates emitted on request at
               `collision_rate`. A harness, not a Windows log.
  build_log()  samples the log from REAL Windows Security records (`evtx_corpus.py`,
               the EVTX-to-MITRE-Attack samples), preserving the corpus's field
               distributions and its natural same-millisecond duplicates. See that
               function for why the duplicates survive re-timestamping and why
               `collision_rate` is not needed there.

Both hand their records to the same forwarder, so the two are comparable.

This is the design's data-processing stage (Sect. 9): every host forwards its
records as they are written, and the collector stores them in a hash chain, so
that a record is protected before an attacker on the host can reach it.

The forwarder drops records under load, because that is the condition WinSeal's
authors say makes a missing record ambiguous.

A fraction of records are emitted as genuine duplicates of the record before them
- same timestamp, host, event id, user, source host and message, differing only in
sequence number. Real Windows Security logs produce these constantly: a single
logon writes 4624, 4672 and 4776 inside the same millisecond, and 5156 fires in
bursts from one connection. Without them the generated log has no two records with
the same content, which would quietly make a content comparison look exact when the
thing being tested is precisely how it behaves when content repeats.
"""
import datetime, hashlib, random
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import canonical, content_hash, write_jsonl

EVENTS = [
    (4624, "An account was successfully logged on"),
    (4634, "An account was logged off"),
    (4688, "A new process has been created"),
    (4672, "Special privileges assigned to new logon"),
    (5156, "The Windows Filtering Platform has permitted a connection"),
    (4776, "The computer attempted to validate the credentials for an account"),
]
USERS = ["alice", "bob", "carol", "dave", "svc_backup", "svc_sql", "admin"]
HOSTS = ["WKS-014", "WKS-027", "SRV-FILE01", "SRV-APP02", "SRV-DC01"]


def generate(n_records, host="SRV-APP02", seed=0, base_rate=8,
             burst_start=0.55, burst_len=0.15, burst_multiplier=12,
             drop_prob_under_load=0.06, collision_rate=0.02):
    """Return (local_records, collector_records, load_by_second, gen_stats).

    A burst of activity in the middle of the run raises the event rate; while the
    rate is high the collector drops a fraction of what it is sent.

    `collision_rate` is the chance that a record repeats the content of the one
    before it, carrying only a new sequence number. Each copy is forwarded or
    dropped independently, so one half of a colliding pair can go missing while the
    other stays - the case a set-based comparison cannot see.
    """
    rng = random.Random(seed)
    t0 = datetime.datetime(2026, 9, 20, 9, 0, 0, tzinfo=datetime.timezone.utc)

    local, collector, load = [], [], {}
    chain = hashlib.sha256(b"genesis").hexdigest()
    second = 0.0
    n_collisions_emitted = 0
    for i in range(n_records):
        frac = i / max(1, n_records - 1)
        in_burst = burst_start <= frac < burst_start + burst_len
        rate = base_rate * (burst_multiplier if in_burst else 1)

        if local and collision_rate > 0 and rng.random() < collision_rate:
            # A duplicate of the previous record: identical content, next sequence
            # number, and the same second, so the timestamp does not advance either.
            rec = dict(local[-1])
            rec["seq"] = i + 1
            n_collisions_emitted += 1
        else:
            second += 1.0 / rate
            eid, msg = rng.choice(EVENTS)
            ts = (t0 + datetime.timedelta(seconds=second)).isoformat(timespec="milliseconds")
            rec = {
                "seq": i + 1,
                "ts": ts,
                "host": host,
                "channel": "Security",
                "event_id": eid,
                "user": rng.choice(USERS),
                "src_host": rng.choice(HOSTS),
                "msg": msg,
            }
            rec["_load_second"] = int(second)

        sec_key = rec["_load_second"]
        local.append(rec)
        load[sec_key] = load.get(sec_key, 0) + 1
        # forward: dropped only while the collector is under load
        if in_burst and rng.random() < drop_prob_under_load:
            continue
        chain = hashlib.sha256(chain.encode() + canonical(rec)).hexdigest()
        collector.append(dict(rec, chain=chain))

    # Count the collisions that are actually present, rather than trusting the draw:
    # two independently generated records can coincide as well.
    counts = {}
    for r in local:
        h = content_hash(r)
        counts[h] = counts.get(h, 0) + 1
    gen_stats = {
        "collision_rate_requested": collision_rate,
        "duplicates_emitted": n_collisions_emitted,
        "colliding_content_groups": sum(1 for c in counts.values() if c > 1),
        "surplus_colliding_records": sum(c - 1 for c in counts.values() if c > 1),
        "distinct_content_hashes": len(counts),
        "records": len(local),
    }
    return local, collector, load, gen_stats


def write(work: Path, local, collector, load):
    work.mkdir(parents=True, exist_ok=True)
    write_jsonl(work / "local.log", local)
    write_jsonl(work / "collector.log", collector)
    write_jsonl(work / "collector_load.jsonl",
                [{"second": s, "records": n} for s, n in sorted(load.items())])


# ===========================================================================
#  REAL MODE: build the test log out of real Windows Security records
# ===========================================================================
# Everything above invents the log. Everything below samples it from the real
# records `evtx_corpus.py` reads out of the EVTX-to-MITRE-Attack samples. The
# forwarding is the SAME code path either way - records forwarded as written,
# dropped only while the collector is under load - because that is the part of the
# model being tested and changing it would make the two modes incomparable.

def _same_instant_groups(population):
    """Deferred import so the synthetic path keeps its 'standard library only' claim."""
    import evtx_corpus
    return evtx_corpus.same_instant_groups(population)


def build_log(population, n_records, rng, groups=None, host=None, base_rate=8,
              burst_start=0.55, burst_len=0.15, burst_multiplier=12,
              drop_prob_under_load=0.06, t0=None):
    """Return (local_records, collector_records, load_by_second, gen_stats).

    Sampling. The population is first split into *same-instant groups*: maximal runs
    of records that one real file wrote inside one millisecond. Groups are then drawn
    UNIFORMLY and emitted whole.

    Uniformly, not weighted by size, and the difference matters. Drawing a group with
    probability proportional to its size - the obvious choice, and the wrong one - makes
    a record's chance of being emitted proportional to the size of the group it happens
    to sit in, so records from six-record bursts crowd out singletons and the event-id
    and user distributions drift away from the corpus's. Under uniform draws every
    record's expected count per draw is 1/len(groups), identical for all of them, so each
    record appears at exactly its frequency in the population. It also means the
    collision rate this function reports is the corpus's own rate rather than one
    inflated by over-sampling the bursts, which are precisely the records that
    duplicate.

    Re-timestamping, and why it does not flatten the duplicates. A group is emitted on
    ONE synthetic timestamp, because that is what it had: a single operation writing
    four records inside a millisecond is four records at the same instant, and this
    kit's record shape renders a timestamp to the millisecond exactly as a forwarding
    pipeline does. Giving each record a unique timestamp would have been easier and
    would have silently made every record distinct - destroying the one condition the
    multiset comparison exists for. So the natural duplicates survive at the rate the
    corpus actually has them, `--collision-rate` is not used, and the observed rate is
    measured and returned rather than requested.

    Each record of a group is forwarded or dropped INDEPENDENTLY, so one half of a
    colliding pair can go missing while the other stays. That is the case a set-based
    comparison cannot see.

    `host=None` keeps each record's real `Computer` value. Rewriting them all to one
    hostname would have merged records from six different machines into one identity
    space and manufactured collisions; keeping them real makes the measured collision
    rate a lower bound instead.

    The log is emitted in whole groups, so its length is `n_records` rounded up to the
    next group boundary - at most a few records over. Trimming mid-group would have cut
    exactly the duplicate pairs this function exists to preserve.
    """
    if not population:
        raise ValueError("the real-record population is empty; nothing can be sampled")
    if n_records < 1:
        raise ValueError(f"n_records must be at least 1, got {n_records}")
    if groups is None:
        groups = _same_instant_groups(population)
    if not groups:
        raise ValueError("the population produced no same-instant groups")

    t0 = t0 or datetime.datetime(2026, 9, 20, 9, 0, 0, tzinfo=datetime.timezone.utc)

    local, collector, load = [], [], {}
    chain = hashlib.sha256(b"genesis").hexdigest()
    second = 0.0
    groups_emitted = 0
    multi_record_groups = 0
    duplicates_preserved = 0      # records identical to another in the same group
    files_used = {}

    while len(local) < n_records:
        frac = len(local) / n_records
        in_burst = burst_start <= frac < burst_start + burst_len
        rate = base_rate * (burst_multiplier if in_burst else 1)
        second += 1.0 / rate
        ts = (t0 + datetime.timedelta(seconds=second)).isoformat(timespec="milliseconds")
        load_second = int(second)

        group = groups[rng.randrange(len(groups))]
        groups_emitted += 1
        if len(group) > 1:
            multi_record_groups += 1

        emitted = []
        for src in group:
            rec = {
                "seq": len(local) + 1,
                "ts": ts,
                "host": host or src["host"],
                "channel": src["channel"],
                "event_id": src["event_id"],
                "user": src["user"],
                "src_host": src["src_host"],
                "msg": src["msg"],
                # provenance, excluded from the content hash by the leading underscore
                "_load_second": load_second,
                "_source_file": src.get("_source_file"),
                "_record_id": src.get("_record_id"),
            }
            files_used[rec["_source_file"]] = files_used.get(rec["_source_file"], 0) + 1
            local.append(rec)
            emitted.append(rec)
            load[load_second] = load.get(load_second, 0) + 1
            # forward: dropped only while the collector is under load, independently
            # per record, so a colliding pair can be split
            if in_burst and rng.random() < drop_prob_under_load:
                continue
            chain = hashlib.sha256(chain.encode() + canonical(rec)).hexdigest()
            collector.append(dict(rec, chain=chain))

        if len(emitted) > 1:
            seen = {}
            for r in emitted:
                h = content_hash(r)
                seen[h] = seen.get(h, 0) + 1
            duplicates_preserved += sum(c - 1 for c in seen.values() if c > 1)

    counts = {}
    for r in local:
        h = content_hash(r)
        counts[h] = counts.get(h, 0) + 1
    surplus = sum(c - 1 for c in counts.values() if c > 1)
    gen_stats = {
        "source": "real",
        # kept for shape-compatibility with generate(): in real mode no collision rate
        # is requested, it is observed, so the requested figure is null on purpose
        "collision_rate_requested": None,
        "duplicates_emitted": duplicates_preserved,
        "colliding_content_groups": sum(1 for c in counts.values() if c > 1),
        "surplus_colliding_records": surplus,
        "distinct_content_hashes": len(counts),
        "records": len(local),
        "records_requested": n_records,
        "observed_collision_rate": round(surplus / len(local), 6) if local else None,
        "population_records": len(population),
        "population_same_instant_groups": len(groups),
        "groups_emitted": groups_emitted,
        "multi_record_groups_emitted": multi_record_groups,
        "records_by_source_file": dict(sorted(files_used.items())),
        "hosts_present": sorted({r["host"] for r in local}),
        "host_override": host,
    }
    return local, collector, load, gen_stats

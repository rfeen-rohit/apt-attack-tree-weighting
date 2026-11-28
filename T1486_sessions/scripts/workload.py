"""Generate file-server operations for several client sessions running at once.

This is the condition the design is built for and no public dataset provides:
RanSMAP's authors report that their storage-only detector failed when Office
applications and browsers ran alongside the ransomware, and the design answers
that by keying the stream on the client session rather than on the server.

Nothing here is malware. The "encrypting" session is a simulator: it reads files
from a sandbox directory this script created, writes AES-like high-entropy bytes
to NEW files, and renames those. It never leaves the sandbox, never deletes an
original, and has no ransom note, no key handling and no network use.

Payload models
--------------
The operations are generated; the BYTES they write can come from either of two
models, chosen with `payload_model` (and `--payload-model` on
01_run_experiment.py). Both produce the SAME operation stream for a given seed -
same times, same sizes, same renames, same session keys - and differ only in the
content of the writes, so the content stage of the detector is the only thing
being varied.

  `synthetic`  the kit's original generator, kept so the two can be compared.
               Benign "archive" writes are zlib.compress() of a loop over eleven
               English words and the ransomware writes rng.randbytes(). Both are
               caricatures: dictionary-compressed English is far more
               compressible than real compressed output and randbytes is closer
               to uniform than any real cipher stream, so the content test
               separates them almost perfectly and the result measures this
               generator rather than the detector.

  `ransmap`    the default. Every write's entropy is drawn from an empirical
               distribution measured on RanSMAP's real storage-access traces -
               Office for the document session, Zip for the archive session,
               pooled benign for the bulk copy, and the pooled ransomware
               families for the encrypting session - and bytes are synthesised to
               hit that entropy. See scripts/ransmap.py, which also records the
               one thing this cannot fix: RanSMAP stores no byte histograms, so
               the chi-square half of the content test is still a property of the
               synthesis and not measured data.

What `ransmap` deliberately does NOT change: the declared size of every write,
including the archive session's compressed volume lengths, which still come from
the original generator. Those sizes drive the rename cadence and therefore the
behavioural stage, and holding them fixed is what makes the two models a
controlled comparison. The compression RATIO is therefore still invented; only
the entropy of the bytes is real.
"""
import os, random, zlib
from dataclasses import dataclass, field

OPS = ("create", "read", "write", "rename", "delete")

PAYLOAD_MODELS = ("synthetic", "ransmap")
DEFAULT_PAYLOAD_MODEL = "ransmap"


@dataclass
class Op:
    t: float                 # seconds since the run started
    session: str             # client host + account: the key the design aggregates on
    op: str
    path: str
    bytes_written: int = 0
    content: bytes = b""     # only kept for writes, so the content test has something to sample
    label: str = "benign"    # ground truth, never shown to the detector


def _text_blob(rng, n):
    words = [b"invoice", b"quarter", b"summary", b"client", b"report", b"budget",
             b"meeting", b"draft", b"final", b"revision", b"appendix"]
    out = bytearray()
    while len(out) < n:
        out += rng.choice(words) + b" "
    return bytes(out[:n])


# --------------------------------------------------------------------------- #
# the two payload models
# --------------------------------------------------------------------------- #
class SyntheticPayloads:
    """The kit's original invented payloads, unchanged, and the rng draws with them.

    Kept verbatim so a `synthetic` run reproduces the kit's earlier numbers
    exactly: the session functions below consume the rng in the same order they
    always did.
    """

    name = "synthetic"

    def blob(self, kind, rng, size):
        if kind == "ransomware":
            return rng.randbytes(size)          # stands in for ciphertext
        return _text_blob(rng, size)            # office and bulk_copy: plain text

    def archive_blob(self, rng, raw_size):
        """Compressed bytes and their length - the archive look-alike."""
        comp = zlib.compress(_text_blob(rng, raw_size), 9)
        return comp, len(comp)

    def describe(self):
        return {"payload_model": self.name,
                "note": ("invented payloads: zlib.compress() of eleven repeated English "
                         "words for the benign archive, rng.randbytes() for the "
                         "ransomware. Kept for comparison; not a credible content model.")}


class RanSMAPPayloadAdapter:
    """`ransmap` payloads, on an operation stream identical to the synthetic one.

    The entropy of every write comes from ransmap.RanSMAPPayloads, which draws it
    from a distribution measured on real RanSMAP blocks.

    Two things are done deliberately so that `synthetic` and `ransmap` differ in
    the written BYTES and in nothing else:

    1. The declared size of every write is unchanged, including the archive
       session's compressed volume lengths, which are still computed by
       compressing the synthetic text. Those lengths drive the volume cadence and
       therefore the renames, so holding them fixed keeps the behavioural stage
       identical. The compression RATIO is consequently still invented; only the
       entropy of the bytes is real.

    2. The run's rng is consumed EXACTLY as the synthetic model would consume it -
       the text blob and the randbytes call are still made, and discarded. Without
       this the two models draw a different number of values from the run's rng,
       every later `rng.uniform` timing draw shifts, and the two runs stop being
       comparable at all: different window counts, different renames, different
       behavioural flags. Paying for a discarded blob is worth a controlled
       comparison, and costs no more than the synthetic model already cost.

    The content itself is drawn from a SEPARATE rng, reseeded per run from the run
    seed, so it is reproducible without perturbing the operation stream.

    Content is one 4 KB block per write - RanSMAP's own unit, and exactly what
    detect.py samples (`content[:SAMPLE_BYTES]`) - while `bytes_written` still
    carries the full declared size. The detector's view is therefore unchanged in
    everything except the bytes it was always going to look at.
    """

    name = "ransmap"
    CONTENT_SEED = 0x5A51A9          # fixed and documented, so content repeats

    def __init__(self, inner, content_seed=None):
        self.inner = inner
        self.content_seed = (self.CONTENT_SEED if content_seed is None
                             else int(content_seed))
        self.prng = random.Random(self.content_seed)

    def reseed(self, seed):
        """Per-run content stream, independent of how many runs preceded it."""
        self.prng = random.Random((int(seed) * 2654435761) ^ self.content_seed)

    def blob(self, kind, rng, size):
        # consume the run rng exactly as SyntheticPayloads.blob would, and discard
        if kind == "ransomware":
            rng.randbytes(size)
        else:
            _text_blob(rng, size)
        return self.inner.blob(kind, self.prng, size)

    def archive_blob(self, rng, raw_size):
        # the same draws as SyntheticPayloads.archive_blob, so the volume cadence
        # and therefore the rename behaviour are identical; only the bytes change
        declared = len(zlib.compress(_text_blob(rng, raw_size), 9))
        return self.inner.blob("archive", self.prng, declared), declared

    def describe(self):
        d = dict(self.inner.describe())
        d["content_seed"] = self.content_seed
        d["stream_equivalence"] = (
            "the run rng is consumed exactly as the synthetic model consumes it, so "
            "both payload models produce the same operation stream for a given seed "
            "and differ only in the bytes written")
        return d


def make_payloads(payload_model=DEFAULT_PAYLOAD_MODEL, **kw):
    """A payload model by name. `ransmap` needs data/entropy_profiles.json."""
    if payload_model == "synthetic":
        return SyntheticPayloads()
    if payload_model == "ransmap":
        import ransmap                      # imported lazily: synthetic needs no data
        return RanSMAPPayloadAdapter(ransmap.payloads(**kw))
    raise ValueError(f"unknown payload model {payload_model!r}; "
                     f"choose from {PAYLOAD_MODELS}")


# --------------------------------------------------------------------------- #
# the sessions
# --------------------------------------------------------------------------- #
def office_session(rng, sid, t0, duration, files, payload=None):
    """Someone editing documents: reads, small writes, occasional saves.

    A save is not a single write. Word and Excel write the new copy to a temporary
    name and then rename it over the original, so ordinary editing produces renames
    as well, at the rate the user saves. Leaving them out made the renames in a
    window a proxy for "is this the ransomware", which is not a detector.
    """
    payload = payload or SyntheticPayloads()
    ops, t = [], t0
    while t < t0 + duration:
        f = rng.choice(files)
        ops.append(Op(t, sid, "read", f))
        t += rng.uniform(0.2, 1.5)
        if rng.random() < 0.35:
            size = rng.randint(2_000, 40_000)
            data = payload.blob("office", rng, size)
            tmp = f + ".tmp"
            ops.append(Op(t, sid, "create", tmp))
            ops.append(Op(t, sid, "write", tmp, size, data))
            ops.append(Op(t, sid, "rename", tmp))   # temp file over the original
            t += rng.uniform(0.3, 2.0)
    return ops


def bulk_copy_session(rng, sid, t0, duration, files, payload=None):
    """Copying a tree: many reads and creates, fast, but the content stays as it was.

    A copy lands on a partial name and is renamed into place once it is complete,
    which is what robocopy and Explorer do, so this session renames once per file
    copied. It is therefore the hardest benign case for the behavioural stage: read,
    write, rename, repeated as fast as the ransomware does it. What separates it is
    the content, which is still whatever was already on disk, so the chi-square test
    is what has to reject it. Under `ransmap` its entropy comes from the POOLED
    benign profile, because a copy reproduces the existing mixture of file types
    rather than any one application's output.
    """
    payload = payload or SyntheticPayloads()
    ops, t = [], t0
    while t < t0 + duration:
        f = rng.choice(files)
        size = rng.randint(20_000, 200_000)
        data = payload.blob("bulk_copy", rng, size)
        part = f + ".copy.part"
        ops.append(Op(t, sid, "read", f))
        ops.append(Op(t, sid, "create", part))
        ops.append(Op(t, sid, "write", part, size, data))
        ops.append(Op(t, sid, "rename", part))      # .part -> .copy, once complete
        t += rng.uniform(0.05, 0.3)
    return ops


# A split archive closes a volume every so many bytes of compressed output. At the
# rate this session writes, that is a rename every few seconds, which is what lets
# its windows reach the behavioural flag at all.
ARCHIVE_VOLUME_BYTES = 512_000


def archive_session(rng, sid, t0, duration, files, payload=None):
    """Making a zip: reads everything, writes COMPRESSED bytes.

    This is the look-alike that defeats entropy thresholds, and the case Casino
    et al. separate from encryption.

    An archiver writes to a temporary name and renames the file into place once it
    is complete, and a split archive does that for every volume. That is the reason
    this session has to rename: without a rename it never reaches the behavioural
    flag, its compressed writes never reach the chi-square test, and the one
    comparison the design exists to make is never performed.

    Under `ransmap` the entropy of these writes comes from RanSMAP's Zip runs -
    real 7-Zip output measured at the block device - while the compressed LENGTH
    is still the synthetic one, so the volume cadence above is unchanged.
    """
    payload = payload or SyntheticPayloads()
    ops, t = [], t0
    vol, vol_bytes = 1, 0
    while t < t0 + duration:
        f = rng.choice(files)
        raw_size = rng.randint(50_000, 300_000)
        comp, comp_len = payload.archive_blob(rng, raw_size)
        tmp = f"backup.z{vol:02d}.tmp"
        ops.append(Op(t, sid, "read", f))
        ops.append(Op(t, sid, "write", tmp, comp_len, comp))
        vol_bytes += comp_len
        if vol_bytes >= ARCHIVE_VOLUME_BYTES:
            ops.append(Op(t, sid, "rename", tmp))   # volume closed: .tmp -> .zNN
            vol, vol_bytes = vol + 1, 0
        t += rng.uniform(0.05, 0.4)
    if vol_bytes:
        ops.append(Op(t, sid, "rename", f"backup.z{vol:02d}.tmp"))  # the finished archive
    return ops


def encrypting_session(rng, sid, t0, duration, files, intermittent=False,
                       rate=(0.05, 0.25), payload=None):
    """The simulated ransomware: read, write high-entropy bytes, rename.

    It is the repeated read -> encrypted-write -> rename loop ERW-Radar keys on.
    `intermittent` slows it down and encrypts only part of each file, which is the
    evasion ERW-Radar reports and Ineza et al. characterise.

    Under `ransmap` the entropy of each write is drawn from the pooled RanSMAP
    ransomware families (Conti, Darkside, LockBit, REvil, Ryuk, WannaCry) instead
    of being rng.randbytes(), which is the single biggest reason the earlier
    content numbers were too good.
    """
    payload = payload or SyntheticPayloads()
    ops, t = [], t0
    while t < t0 + duration:
        f = rng.choice(files)
        size = rng.randint(30_000, 250_000)
        if intermittent:
            size = int(size * rng.uniform(0.1, 0.3))
        data = payload.blob("ransomware", rng, size)
        ops.append(Op(t, sid, "read", f, label="malicious"))
        ops.append(Op(t, sid, "write", f + ".locked", size, data, label="malicious"))
        ops.append(Op(t, sid, "rename", f + ".locked", label="malicious"))
        lo, hi = rate
        t += rng.uniform(lo, hi) * (4.0 if intermittent else 1.0)
    return ops


SESSION_KINDS = {
    "office": office_session,
    "bulk_copy": bulk_copy_session,
    "archive": archive_session,
}


def build(seed=0, duration=120.0, n_benign=4, ransomware=True, intermittent=False,
          payload_model=DEFAULT_PAYLOAD_MODEL, payloads=None):
    """Return (ops sorted by time, ground truth per session).

    Truth is `{session: {"kind": ..., "start": <seconds since the run began>}}`. The
    onset is part of it because detection latency has to be measured from the moment
    the session started: the malicious one begins at a random offset, so a latency
    measured from the start of the run mostly measures the generator.

    `payload_model` picks where the written BYTES come from; see the module
    docstring. `payloads` lets a caller pass a model it already built, which
    matters for `ransmap` because the block pool is expensive to construct and is
    meant to be shared across every run in an experiment.
    """
    if payloads is None:
        payloads = make_payloads(payload_model)
    if hasattr(payloads, "reseed"):
        payloads.reseed(seed)       # content reproducible per run, stream untouched
    rng = random.Random(seed)
    files = [f"/share/dept/file{i:03d}.docx" for i in range(200)]
    ops, truth = [], {}
    kinds = list(SESSION_KINDS)
    for i in range(n_benign):
        kind = kinds[i % len(kinds)]
        sid = f"WKS-{100+i}\\user{i}"
        start = rng.uniform(0, duration * 0.3)
        ops += SESSION_KINDS[kind](rng, sid, start, duration - start, files,
                                  payload=payloads)
        truth[sid] = {"kind": kind, "start": start}
    if ransomware:
        sid = "WKS-199\\svc_backup"
        start = rng.uniform(duration * 0.2, duration * 0.5)
        ops += encrypting_session(rng, sid, start, duration - start, files,
                                  intermittent=intermittent, payload=payloads)
        truth[sid] = {"kind": "ransomware_intermittent" if intermittent else "ransomware",
                      "start": start}
    ops.sort(key=lambda o: o.t)
    return ops, truth

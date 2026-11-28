"""Build the dilution test set: a few malicious lines inside a large benign file.

This is the case Wang et al. (2025) report their detector misses, and no public
corpus contains it, so it has to be constructed. Host files come from the benign
sources of a split; the injected code comes from the malicious sources of the
SAME split, so nothing from training is reused.

Each diluted file is labelled malicious. The injected fraction is recorded so
that recall can be reported per dilution level.
"""
import argparse, random, re, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import DATA, relpath, resolve, log, read_jsonl, read_text, save_json, sha256_bytes, write_jsonl

PHP_OPEN = re.compile(r"<\?php|<\?=|<\?", re.I)
PHP_CLOSE = re.compile(r"\?>")


def shell_body(text: str) -> str:
    """Strip PHP tags so the snippet can be placed inside a fresh php block."""
    t = PHP_OPEN.sub("", text)
    t = PHP_CLOSE.sub("", t)
    return t.strip()


def pick_snippet(body: str, want_bytes: int, rng) -> str:
    """Take a contiguous run of lines from the shell, about want_bytes long."""
    lines = [l for l in body.splitlines() if l.strip()]
    if not lines:
        return ""
    # grow a window from a random start until it is long enough
    start = rng.randrange(len(lines))
    out, total = [], 0
    i = start
    while total < want_bytes and len(out) < len(lines):
        out.append(lines[i])
        total += len(lines[i]) + 1
        i = (i + 1) % len(lines)
    return "\n".join(out)


def inject(host_text: str, snippet: str, rng) -> str:
    lines = host_text.splitlines(keepends=True)
    if len(lines) < 4:
        return host_text + "\n<?php " + snippet + " ?>\n"
    at = rng.randrange(1, len(lines))  # never before line 1
    block = "<?php\n" + snippet + "\n?>\n"
    return "".join(lines[:at]) + block + "".join(lines[at:])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--splits", nargs="*", default=["calib", "test"])
    ap.add_argument("--ratios", nargs="*", type=float, default=[0.02, 0.005, 0.001],
                    help="injected bytes as a fraction of the host file's size")
    ap.add_argument("--per-ratio", type=int, default=120,
                    help="diluted files to build per split per ratio")
    ap.add_argument("--min-host-bytes", type=int, default=8000,
                    help="hosts must be large enough for dilution to be real")
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args()

    index = read_jsonl(DATA / "index.jsonl")
    out_root = DATA / "dilution"
    rows, report = [], {}

    for split in a.splits:
        hosts = [r for r in index if r["split"] == split and r["label"] == 0
                 and r["size"] >= a.min_host_bytes and r["lang"] == "php"]
        shells = [r for r in index if r["split"] == split and r["label"] == 1]
        if not hosts or not shells:
            log(f"  {split}: skipped (hosts={len(hosts)} shells={len(shells)})")
            continue
        bodies = []
        for s in shells:
            b = shell_body(read_text(s["path"]))
            if len(b) > 60:
                bodies.append((s, b))
        if not bodies:
            log(f"  {split}: skipped (no usable shell bodies)")
            continue

        made, skipped = {}, {}
        for ratio in a.ratios:
            rng = random.Random(f"{a.seed}:{split}:{ratio}")
            n = 0
            n_skipped = 0
            for k in range(a.per_ratio):
                host = hosts[rng.randrange(len(hosts))]
                s_row, body = bodies[rng.randrange(len(bodies))]
                want = max(60, int(host["size"] * ratio))
                # The 60-byte floor can exceed half of a small host, and a payload
                # that is half the file is not a dilution; drop those hosts rather
                # than emit a file whose label would misdescribe it.
                if want > 0.5 * host["size"]:
                    n_skipped += 1
                    continue
                snippet = pick_snippet(body, want, rng)
                if not snippet:
                    continue
                host_text = read_text(host["path"])
                diluted = inject(host_text, snippet, rng)
                rel = f"{split}/r{ratio}/{k:04d}_{Path(host['path']).stem}.php"
                dest = out_root / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(diluted, encoding="utf-8", errors="replace")
                b = dest.read_bytes()
                injected_bytes = len(snippet.encode())
                host_size = host["size"]
                # The 60-byte floor in `want` can overshoot a small requested ratio, so
                # `inject_ratio` is only what was asked for; `achieved_ratio` is what the
                # host really carries, and is the field recall should be binned on.
                rows.append(dict(path=relpath(dest), source_id=f"dilution_{split}", label=1,
                                 lang="php", size=len(b), sha256=sha256_bytes(b),
                                 split=split, kind="diluted", inject_ratio=ratio,
                                 injected_bytes=injected_bytes,
                                 achieved_ratio=(injected_bytes / host_size) if host_size else None,
                                 host_path=host["path"], host_source=host["source_id"],
                                 host_size=host_size,
                                 shell_path=s_row["path"], shell_source=s_row["source_id"]))
                n += 1
            made[str(ratio)] = n
            skipped[str(ratio)] = n_skipped
            log(f"  {split}: ratio {ratio:<7} -> {n} files"
                + (f"  ({n_skipped} hosts skipped: payload would exceed half the file)"
                   if n_skipped else ""))
        report[split] = dict(made=made, skipped_host_too_small=skipped,
                             hosts_available=len(hosts), shells_available=len(bodies))

    if not rows:
        sys.exit("no diluted files were built - check that calib/test have both classes")
    write_jsonl(DATA / "dilution.jsonl", rows)
    save_json(DATA / "dilution_report.json", report)
    log("\nnext: python3 scripts/04_run_experiment.py --seeds 5")


if __name__ == "__main__":
    main()

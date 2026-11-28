"""Clone the public corpora into data/raw/<source_id>/.

Every source is a separate git repository, which is what makes the later split
source-disjoint (Kwon 2026). Nothing here is executed; the files are only read.

SAFETY: the malicious sources contain real web shells. Keep this folder out of
any web server's document root, do not run the files, and expect antivirus to
quarantine some of them (see README).
"""
import argparse, json, shutil, subprocess, sys
from datetime import datetime, timezone
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import DATA, log, save_json

SOURCES = [
    # source_id,            label,      git url,                                              note
    ("benign_wordpress",    "benign",   "https://github.com/WordPress/WordPress.git",         "CMS core, Kwon ref [34]"),
    ("benign_joomla",       "benign",   "https://github.com/joomla/joomla-cms.git",           "CMS core, Kwon ref [34]"),
    ("benign_drupal",       "benign",   "https://github.com/drupal/drupal.git",               "CMS core, Kwon ref [34]"),
    ("shell_tennc",         "malicious","https://github.com/tennc/webshell.git",              "web shell collection, Kwon ref [35]"),
    ("shell_johntroony",    "malicious","https://github.com/JohnTroony/php-webshells.git",    "web shell collection, independent of tennc"),
]
# Deliberately NOT included by default:
#   Cyc1e183/PHP-Webshell-Dataset (Kwon ref [36]) ships its 2,917 samples as a Git-LFS zip,
#   and it is an aggregation of 17 collections *including* tennc and JohnTroony. Adding it
#   would put copies of training shells into the test split. If you want it anyway, fetch it
#   by hand (git lfs install && git lfs pull), unzip into data/raw/shell_cyc1e183/, and rely on
#   the cross-split de-duplication in step 2. See README.
OPTIONAL = [
    ("ref_kwon", "reference", "https://github.com/juhumkwon/webshell-inputconstruction.git",
     "Kwon 2026 code, trained BPE tokeniser, seeds and collection script - read only, not part of the corpus"),
]


def clone(source_id, url, dest: Path, depth=1):
    """Clone into dest; return (ok, commit, cloned_at).

    The checked-out revision is read before .git is deleted, because once the
    repository metadata is gone the corpus revision is unrecoverable and the run
    cannot be tied to a state of the upstream collection.
    """
    if dest.exists() and any(dest.iterdir()):
        log(f"  skip {source_id} (already present)")
        return True, None, None
    dest.mkdir(parents=True, exist_ok=True)
    cmd = ["git", "clone", "--depth", str(depth), "--quiet", url, str(dest)]
    log(f"  cloning {source_id} <- {url}")
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        log(f"  FAILED {source_id}: {r.stderr.strip()[:300]}")
        shutil.rmtree(dest, ignore_errors=True)
        return False, None, None
    h = subprocess.run(["git", "-C", str(dest), "rev-parse", "HEAD"],
                       capture_output=True, text=True)
    commit = h.stdout.strip() if h.returncode == 0 else None
    if commit is None:
        log(f"  WARNING {source_id}: could not read HEAD ({h.stderr.strip()[:200]})")
    cloned_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    shutil.rmtree(dest / ".git", ignore_errors=True)
    return True, commit, cloned_at


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--with-reference", action="store_true",
                    help="also clone Kwon's repository (code and tokeniser, not corpus data)")
    ap.add_argument("--only", nargs="*", help="clone only these source ids")
    a = ap.parse_args()

    raw = DATA / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    todo = SOURCES + (OPTIONAL if a.with_reference else [])
    if a.only:
        todo = [s for s in todo if s[0] in a.only]

    # A source already on disk is skipped, so carry over any revision recorded
    # for it by an earlier run rather than overwriting it with null.
    known = {}
    old = DATA / "sources.json"
    if old.exists():
        try:
            known = {m["source_id"]: m for m in json.loads(old.read_text())}
        except (ValueError, KeyError, TypeError):
            log("  note: existing data/sources.json is unreadable, starting a fresh manifest")

    manifest = []
    for source_id, label, url, note in todo:
        ok, commit, cloned_at = clone(source_id, url, raw / source_id)
        prev = known.get(source_id, {})
        manifest.append(dict(source_id=source_id, label=label, url=url, note=note, cloned=ok,
                             commit=commit if commit is not None else prev.get("commit"),
                             cloned_at=cloned_at if cloned_at is not None else prev.get("cloned_at")))
    save_json(DATA / "sources.json", manifest)

    bad = [m["source_id"] for m in manifest if not m["cloned"]]
    if bad:
        log(f"\n{len(bad)} source(s) failed: {', '.join(bad)}")
        log("Re-run this script to retry only those, e.g.:")
        log(f"  python3 scripts/01_fetch_corpus.py --only {' '.join(bad)}")
    log("\nnext: python3 scripts/02_build_dataset.py")


if __name__ == "__main__":
    main()

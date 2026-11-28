#!/usr/bin/env bash
# Download LANL auth.txt.gz when the full 7.2 GB is impractical.
#
#   ./get_lanl.sh prefix <URL> [MB]   first N MB only (default 1200) - RECOMMENDED
#   ./get_lanl.sh resume <URL>        full file, resumable across sessions
#   ./get_lanl.sh check               how much is here and how many days it covers
#
# <URL> is the time-signed link the LANL download form gives you. Copy it from
# the browser (right-click the auth.txt.gz link -> Copy link address) and paste
# it in quotes. The link expires, so if it 403s, get a fresh one and re-run -
# `resume` picks up exactly where it stopped.
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="$HERE/_shared_data/lanl"; mkdir -p "$OUT"
F="$OUT/auth.txt.gz"

case "${1:-check}" in

prefix)
  URL="${2:?paste the signed URL in quotes}"; MB="${3:-1200}"
  echo "Fetching the first ${MB} MB of auth.txt.gz."
  echo "gzip is a stream, so a prefix decompresses cleanly up to the cut point."
  echo "~1200 MB is roughly the first 6-9 days of the 58 - ample for the base rate."
  curl -L --fail -C - -r "0-$((MB*1024*1024-1))" -o "$F" "$URL" \
    && echo "done: $(du -h "$F" | cut -f1)" \
    || echo "FAILED - if the server refused the range, use: ./get_lanl.sh resume \"<URL>\""
  ;;

resume)
  URL="${2:?paste the signed URL in quotes}"
  echo "Resumable full download. Ctrl-C any time; re-run with a FRESH url to continue."
  curl -L --fail -C - --retry 999 --retry-delay 10 --retry-all-errors \
       --speed-limit 1024 --speed-time 120 -o "$F" "$URL"
  ;;

check)
  [ -f "$F" ] || { echo "nothing downloaded yet at $F"; exit 0; }
  echo "file: $(du -h "$F" | cut -f1)  (full file is 7.2 GB)"
  python3 - "$F" <<'PY'
import gzip, sys
p = sys.argv[1]
n = 0; last = 0
try:
    with gzip.open(p, "rt", errors="replace") as f:
        for line in f:
            if not line.endswith("\n"): break
            n += 1
            i = line.find(",")
            if i > 0 and line[:i].isdigit(): last = int(line[:i])
except EOFError:
    pass          # expected: the stream is cut short
except Exception as e:
    print("  read stopped:", type(e).__name__)
print(f"  usable complete rows : {n:,}")
print(f"  last timestamp       : {last:,} s  = day {last/86400:.1f} of 58")
print("  -> the base rate only needs the first few days; this is enough" if last > 4*86400
      else "  -> fetch more MB if you want several days")
PY
  ;;

*) sed -n '2,12p' "$0" ;;
esac

#!/usr/bin/env bash
# Downloads the real datasets for the five implementation kits.
#
#   ./fetch_data.sh webshells   ~700 MB   T1190
#   ./fetch_data.sh evtx         ~50 MB   T1070
#   ./fetch_data.sh ransmap     ~4.5 GB   T1486
#   ./fetch_data.sh lanl                  T1021  (prints manual instructions)
#   ./fetch_data.sh all
#
# Safe to re-run: anything already downloaded is skipped.

set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA="$HERE/_shared_data"
mkdir -p "$DATA"

say()  { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
ok()   { printf '    \033[32mOK\033[0m  %s\n' "$*"; }
warn() { printf '    \033[33m!!\033[0m  %s\n' "$*"; }

need_space() {   # need_space <GB> <label>
  local need=$1 label=$2
  local avail
  avail=$(df -BG --output=avail "$DATA" | tail -1 | tr -dc '0-9')
  if [ "${avail:-0}" -lt "$need" ]; then
    warn "$label needs about ${need} GB, only ${avail} GB free here. Stopping."
    return 1
  fi
  return 0
}

# ------------------------------------------------------------------ web shells
fetch_webshells() {
  say "T1190 web-shell corpus (~700 MB)"
  echo "    IMPORTANT: this downloads real web shells. Add this folder to your"
  echo "    antivirus exclusions FIRST, or files will be quarantined silently:"
  echo "      $HERE/T1190_aggregation/data/raw"
  echo
  read -r -p "    Antivirus exclusion added? [y/N] " a
  [ "$a" = y ] || { warn "skipped"; return; }
  need_space 2 "web shells" || return
  ( cd "$HERE/T1190_aggregation" && python3 scripts/01_fetch_corpus.py ) \
    && ok "web-shell corpus ready" \
    || warn "01_fetch_corpus.py reported a problem"
}

# ------------------------------------------------------------------ EVTX
fetch_evtx() {
  say "T1070 real Windows event logs (~50 MB)"
  local d="$DATA/EVTX-to-MITRE-Attack"
  if [ -d "$d/.git" ]; then ok "already present at $d"; return; fi
  need_space 1 "EVTX" || return
  git clone --depth 1 https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack.git "$d" \
    && ok "EVTX samples at $d" \
    || { warn "clone failed"; return; }
  echo "    the files this project uses:"
  find "$d/TA0008-Lateral Movement/T1021.002-SMB Windows Admin Shares" -name '*.evtx' 2>/dev/null | sed 's|.*/|      |'
  find "$d/TA0005-Defense Evasion/T1070.001-Clear Windows event logs" -name '*.evtx' 2>/dev/null | sed 's|.*/|      |'
  fetch_pyevtx
}

# python-evtx, the pure-Python .evtx parser T1070's evtx_corpus.py needs.
# Tried from pip first. Where PyPI is unreachable - a proxied or offline machine - a
# copy is cloned into _shared_data/ instead, which evtx_corpus.py falls back to. The
# package is pure Python with one dependency, `hexdump`, used only by a debug helper,
# so a small stand-in for that one function is written beside it rather than patching
# the parser and making it diverge from upstream.
fetch_pyevtx() {
  if python3 -c 'import Evtx.Evtx' 2>/dev/null; then ok "python-evtx importable"; return; fi
  local v="$DATA/python-evtx"
  if [ -f "$v/Evtx/Evtx.py" ]; then ok "python-evtx vendored at $v"; return; fi
  say "python-evtx (needed to read .evtx)"
  if pip install --break-system-packages python-evtx >/dev/null 2>&1 \
     && python3 -c 'import Evtx.Evtx' 2>/dev/null; then
    ok "python-evtx installed from pip"; return
  fi
  warn "pip could not reach PyPI; cloning a copy into $v instead"
  local t; t="$(mktemp -d)"
  git clone --depth 1 https://github.com/williballenthin/python-evtx.git "$t" >/dev/null 2>&1 \
    || { warn "clone failed too - T1070 --source real will not run"; rm -rf "$t"; return 1; }
  mkdir -p "$v"
  cp -r "$t/Evtx" "$v/"
  cp "$t/LICENSE.TXT" "$v/" 2>/dev/null
  rm -rf "$t"
  cat > "$v/hexdump.py" <<'EOF'
"""Minimal stand-in for the `hexdump` PyPI package.

python-evtx lists hexdump as a dependency but imports it in exactly one place -
Evtx/Nodes.py, inside a debug helper that renders a node's raw bytes. Where PyPI is
unreachable, this supplies the one function that helper calls rather than patching the
vendored parser. Nothing in the T1070 read path touches it.
"""


def hexdump(data, result="print"):
    lines = []
    for off in range(0, len(data), 16):
        chunk = bytes(data[off:off + 16])
        hexpart = " ".join(f"{b:02X}" for b in chunk)
        asciipart = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{off:08X}: {hexpart:<47}  {asciipart}")
    out = "\n".join(lines)
    if result == "return":
        return out
    print(out)
    return None
EOF
  ( cd "$v" && python3 -c 'import sys; sys.path.insert(0, "."); import Evtx.Evtx' ) \
    && ok "python-evtx vendored at $v" \
    || warn "the vendored copy will not import"
}

# ------------------------------------------------------------------ RanSMAP
fetch_ransmap() {
  say "T1486 RanSMAP, write traces only (~2.2 GB of data, ~4.5 GB on disk)"
  echo "    The full repository is 150-200 GB. This takes only ata_write.csv"
  echo "    from the 100 'mix' runs - ransomware running alongside Office,"
  echo "    Firefox, Zip, AESCrypt and SDelete."
  local d="$DATA/RanSMAP"
  if [ -d "$d/.git" ]; then
    ok "already present at $d ($(find "$d" -name 'ata_write.csv' | wc -l) files)"
    return
  fi
  need_space 6 "RanSMAP" || return
  git clone --filter=blob:none --no-checkout --depth 1 \
      https://github.com/manabu-hirano/RanSMAP.git "$d" || { warn "clone failed"; return; }
  ( cd "$d" \
    && git sparse-checkout set --no-cone 'dataset/mix/**/ata_write.csv' \
    && git checkout ) || { warn "sparse checkout failed"; return; }
  ok "$(find "$d" -name 'ata_write.csv' | wc -l) write traces at $d"
  echo "    licence: CC BY-ND 4.0 - cite it, do NOT redistribute a processed copy"
  echo "    NOTE: the entropy column is 0-1, not 0-8. detect.py uses ent_min=7.5,"
  echo "          which becomes 0.9375 against this data."
}

# ------------------------------------------------------------------ RanSMAP zips
fetch_ransmap_zip() {
  say "T1486 RanSMAP - the 22 runs that ship zipped instead of as plain CSV"
  echo "    22 of the 100 mix runs store ata_write as a .zip. The first pattern"
  echo "    only matched .csv, so those runs were skipped. This adds them."
  local d="$DATA/RanSMAP"
  [ -d "$d/.git" ] || { warn "run ./fetch_data.sh ransmap first"; return; }
  need_space 3 "RanSMAP zips" || return
  rm -f "$d/.git/index.lock" "$d/.git/info/sparse-checkout.lock"
  ( cd "$d" \
    && git sparse-checkout set --no-cone 'dataset/mix/**/ata_write.csv' 'dataset/mix/**/ata_write.zip' \
    && git checkout ) || { warn "checkout failed - is github reachable from this shell?"; return; }
  echo "    unpacking..."
  find "$d" -name 'ata_write.zip' | while read -r z; do
    ( cd "$(dirname "$z")" && unzip -o -j -q "$z" '*ata_write.csv' 2>/dev/null \
      || unzip -o -q "$z" >/dev/null 2>&1 )
  done
  # the archives expand to a nested mix/... tree; lift any stray csv into place
  find "$d/dataset/mix" -name 'ata_write.csv' -path '*/mix/*/mix/*' 2>/dev/null | while read -r f; do
    run="$(echo "$f" | sed 's|.*/mix/\([^/]*\)/\([^/]*\)/\([^/]*\)/\([^/]*\)/ata_write.csv|\4|')"
    tgt="$(find "$d/dataset/mix" -maxdepth 4 -type d -name "$run" | head -1)"
    [ -n "$tgt" ] && [ ! -f "$tgt/ata_write.csv" ] && mv "$f" "$tgt/ata_write.csv"
  done
  ok "$(find "$d" -name 'ata_write.csv' | wc -l) of 100 write traces present"
}

# ------------------------------------------------------------------ LANL
fetch_lanl() {
  say "T1021 LANL authentication data (~11 GB) - MANUAL STEP"
  cat <<'TXT'
    This one cannot be scripted: the site asks for your email address and
    what you intend to use it for. Do it yourself, it carries your affiliation.

      1. Open   https://csr.lanl.gov/data/cyber1/
      2. Fill the form. Suggested wording for the purpose:
           "Undergraduate research on lateral-movement detection;
            measuring how often server-class hosts initiate logons."
      3. Download ONLY these two files:
           auth.txt.gz     (the big one, ~11 GB)
           redteam.txt.gz  (tiny, the attack labels)
      4. Put both in:
TXT
  echo "           $DATA/lanl/"
  cat <<'TXT'
      5. Do NOT gunzip auth.txt.gz. The scripts stream it compressed.
         Uncompressed it is about 70 GB for no benefit.

    Start this download early - it runs for an hour or two in the background
    while you do the other three.
TXT
  mkdir -p "$DATA/lanl"
  if [ -f "$DATA/lanl/auth.txt.gz" ]; then
    ok "auth.txt.gz is already here ($(du -h "$DATA/lanl/auth.txt.gz" | cut -f1))"
  fi
}

# ------------------------------------------------------------------ status
status() {
  say "What you have so far"
  [ -d "$HERE/T1190_aggregation/data/raw" ] \
    && ok "web shells   $(du -sh "$HERE/T1190_aggregation/data/raw" 2>/dev/null | cut -f1)" \
    || warn "web shells   not downloaded"
  [ -d "$DATA/EVTX-to-MITRE-Attack" ] \
    && ok "EVTX         $(find "$DATA/EVTX-to-MITRE-Attack" -name '*.evtx' | wc -l) files" \
    || warn "EVTX         not downloaded"
  [ -d "$DATA/RanSMAP" ] \
    && ok "RanSMAP      $(find "$DATA/RanSMAP" -name 'ata_write.csv' | wc -l) write traces" \
    || warn "RanSMAP      not downloaded"
  [ -f "$DATA/lanl/auth.txt.gz" ] \
    && ok "LANL         $(du -h "$DATA/lanl/auth.txt.gz" | cut -f1)" \
    || warn "LANL         not downloaded (manual - run: ./fetch_data.sh lanl)"
  echo
  df -h "$DATA" | tail -1 | awk '{print "    disk free here: "$4}'
}

case "${1:-status}" in
  webshells) fetch_webshells ;;
  evtx)      fetch_evtx ;;
  ransmap)   fetch_ransmap ;;
  ransmap-zip) fetch_ransmap_zip ;;
  lanl)      fetch_lanl ;;
  all)       fetch_webshells; fetch_evtx; fetch_ransmap; fetch_ransmap_zip; fetch_lanl; status ;;
  status)    status ;;
  *)         sed -n '2,12p' "$0" ;;
esac

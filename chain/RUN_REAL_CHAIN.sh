#!/usr/bin/env bash
# Five-stage chain on real data, anchored vs no-anchor (and the no-bridge control).
# Run in your own terminal; it takes hours (stage 3 reads 61.6M LANL logons per mode).
#
#   cd chain
#   bash RUN_REAL_CHAIN.sh            # anchored + no-anchor + no-bridge
#   bash RUN_REAL_CHAIN.sh quick      # anchored + no-anchor only (saves one stage-3 pass)
#
# Keep the machine plugged in and prevent sleep. If interrupted, re-run the same
# command: finished modes are skipped. A log goes to chain/chain_real_<date>.log.
set -euo pipefail
cd "$(dirname "$0")/.."
LOG="chain/chain_real_$(date +%Y%m%d_%H%M).log"
exec > >(tee -a "$LOG") 2>&1
echo "== started $(date)"

# 0. refuse to start on a nearly full disk
FREE_GB=$(df -Pk . | awk 'NR==2{print int($4/1048576)}')
if [ "$FREE_GB" -lt 15 ]; then
  echo "only ${FREE_GB} GB free; free at least 15 GB first"; exit 1
fi
echo "disk: ${FREE_GB} GB free"

# 1. stage 3 must read the FULL 8-day window, not the 19.6-hour subset (COLD WINDOW, F7)
D=T1021_anchor/data
if [ ! -f "$D/auth_d8_full.jsonl" ]; then echo "missing $D/auth_d8_full.jsonl"; exit 1; fi
ln -sf auth_d8_full.jsonl "$D/auth.jsonl"          # symlink: no second 8 GB copy
cp "$D/auth_meta_d8_full.json" "$D/auth_meta.json"
echo "stage-3 window: $(python3 -c "import json;m=json.load(open('$D/auth_meta.json'));print(m.get('n_rows') or m.get('rows'), 'rows')")"

# 2. stage 2: fresh if scikit-learn is installed, else reuse the recorded real run
if python3 -c "import sklearn" 2>/dev/null; then
  S2=(); echo "stage 2: scikit-learn found, running fresh"
  A3OVR=()
else
  S2=(--reuse 2=linear --reuse-reason "scikit-learn not installed on the run machine")
  A3OVR=(--anchor-override 3=T1021_anchor/results/anchors_a2_lanlbound.jsonl)
  echo "stage 2: reused (pip install scikit-learn to run it fresh)"
fi
COMMON=(--tag real28b --bridge common/bridge_chain_real.json --timeout 86400 "${S2[@]}")

MODES=(anchored no-anchor no-bridge)
[ "${1:-}" = "quick" ] && MODES=(anchored no-anchor)
for M in "${MODES[@]}"; do
  if [ -f "tools/chain_results/chain_real28b_${M}.json" ] && \
     python3 -c "import json,sys;sys.exit(0 if json.load(open('tools/chain_results/chain_real28b_${M}.json')).get('chain_complete') else 1)"; then
    echo "== $M already complete, skipping"; continue
  fi
  echo "== mode $M  $(date)"
  EXTRA=()
  [ "$M" != "no-anchor" ] && EXTRA=("${A3OVR[@]}")
  python3 tools/run_chain.py --mode "$M" "${COMMON[@]}" "${EXTRA[@]}"
done

echo "== disk after the run: $(df -Ph . | awk 'NR==2{print $4}') free"
echo "== honesty checks  $(date)"
python3 tools/verify_chain.py || true
echo "== finished $(date); results are in tools/chain_results/chain_real28b_*.json"

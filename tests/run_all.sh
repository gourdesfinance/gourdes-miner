#!/usr/bin/env bash
# Reruns every S14 check for the miner client, in order, and prints the RESULT lines:
#   1. tests/regress.py  — one or more regression tests per S9 finding + held controls + gas measurement
#                          (4 parallel jobs max; CPU solver stand-in, ~2 s on \$GOURDES_TEST_GPU for M-5)
#   2. e2e/e2e.py        — end-to-end T1-T7 on the real GPU solver (only the GPU in \$GOURDES_TEST_GPU)
# Local anvil in the pinned foundry image on loopback; anvil's public dev keys; no egress.
# Usage: tests/run_all.sh            (about 10-15 minutes)
# Exit 0 only if every RESULT line is PASS. Full logs: tests/results/run_all_*.txt
set -u
cd "$(dirname "$0")/.."
PY=.venv/bin/python
mkdir -p tests/results && chmod 700 tests/results
stamp=$(date +%Y%m%d-%H%M%S)
rc=0
timeout 2400 "$PY" tests/regress.py -j 4 > "tests/results/run_all_${stamp}_regress.txt" 2>&1 || rc=1
sed -n '/==== REGRESSION SUMMARY/,$p' "tests/results/run_all_${stamp}_regress.txt"
timeout 1200 "$PY" e2e/e2e.py > "tests/results/run_all_${stamp}_e2e.txt" 2>&1 || rc=1
sed -n '/==== SUMMARY/,$p' "tests/results/run_all_${stamp}_e2e.txt"
grep '^# GPU work' "tests/results/run_all_${stamp}_e2e.txt"
echo "run_all: $([ $rc = 0 ] && echo ALL PASS || echo FAILURES) (logs tests/results/run_all_${stamp}_*.txt)"
exit $rc

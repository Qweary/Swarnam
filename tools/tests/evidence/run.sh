#!/usr/bin/env bash
# Evidence-ledger writer tests (s4a). Synthetic fixtures only; no network.
# Prints one final line:  EVIDENCE-TESTS: <passed> passed, <failed> failed, <total> total
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
python3 -I "$HERE/test_evidence.py"
rc=$?
echo "rc=$rc"
exit "$rc"

#!/usr/bin/env bash
# Evidence-ledger writer tests (s4a). Synthetic fixtures only; no network.
# Prints:  EVIDENCE-TESTS: <passed> passed, <failed> failed, <total> total
# then a pinned-total line, then rc. The run FAILS if the total differs from
# EXPECTED_TOTAL, so a crash or a dropped check cannot shrink the count silently.
# Adding or removing a check: update EXPECTED_TOTAL here and EXPECTED_CHECKS in test_evidence.py.
EXPECTED_TOTAL=164
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
OUT="$(mktemp)"
python3 -I "$HERE/test_evidence.py" | tee "$OUT"
rc=${PIPESTATUS[0]}
actual="$(sed -n 's/^EVIDENCE-TESTS: [0-9]* passed, [0-9]* failed, \([0-9]*\) total$/\1/p' "$OUT" | tail -n 1)"
rm -f "$OUT"
if [ "$actual" = "$EXPECTED_TOTAL" ]; then
    echo "EVIDENCE-PINNED-TOTAL: expected=$EXPECTED_TOTAL actual=$actual OK"
else
    echo "EVIDENCE-PINNED-TOTAL: expected=$EXPECTED_TOTAL actual=${actual:-none} MISMATCH"
    [ "$rc" -eq 0 ] && rc=1
fi
echo "rc=$rc"
exit "$rc"

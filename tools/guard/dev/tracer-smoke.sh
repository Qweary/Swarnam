#!/usr/bin/env bash
# tracer-smoke: author's rootless smoke of the C6 tracer (sw-tracer.py) and
# the PROTOCOL 4b join in sw-verify. Not the T6 root arms
# (tools/tests/guard/root/t6-tracer.sh carries those, NOT EXECUTED here).
#
# The arms live in dev/tracer-smoke.py, which prints one line per arm:
#   ARM <name> want=<v> got=<v>
# This script is the comparator: exact string equality of want and got, and
# the arm total must equal PINNED_ARMS, so an arm that silently stops being
# printed fails the run as surely as one that mismatches.
#   TRACER_SMOKE_PERTURB=<arm>  corrupts one expectation (watch a mismatch)
#   TRACER_SMOKE_SKIP=<arm>     drops one arm (watch the pin fail)
#   TRACER_SMOKE_TRACER=<file>  a mutated copy of sw-tracer.py (outsider mutants)
# Needs: python3; for the two program.compiles/broken arms, bpftrace and an
# unprivileged user+mount namespace (the BTF compile check).
# Last line: TRACER-SMOKE verdict=PASS|FAIL arms=<n> mismatches=<n>
# Exit status: 0 PASS, 1 FAIL, 3 the arms could not run.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
PINNED_ARMS=56        # s4e3 detection-review F1 F4 F8: +7; s4e4 D-MUT-A T21: +1

out=$(python3 -I "$HERE/tracer-smoke.py" 2>&1)
prc=$?
ARMS=0
BAD=0
while IFS= read -r line; do
  case "$line" in
    "ARM "*)
      ARMS=$((ARMS + 1))
      name=${line#ARM }; name=${name%% *}
      want=${line#* want=}; want=${want%% got=*}
      got=${line##* got=}
      if [ "$want" = "$got" ]; then
        echo "$line ok"
      else
        echo "$line MISMATCH"
        BAD=$((BAD + 1))
      fi
      ;;
    *) [ -n "$line" ] && echo "# $line" ;;
  esac
done <<< "$out"
if [ "$prc" -ne 0 ]; then
  echo "TRACER-SMOKE verdict=FAIL arms=$ARMS mismatches=$BAD reason=arms_exit:$prc"
  exit 3
fi
V=PASS
if [ "$BAD" -ne 0 ]; then V=FAIL; fi
if [ "$ARMS" -ne "$PINNED_ARMS" ]; then
  V=FAIL
  echo "TRACER-SMOKE verdict=FAIL arms=$ARMS mismatches=$BAD reason=arm_total:$ARMS!=$PINNED_ARMS"
  exit 1
fi
echo "TRACER-SMOKE verdict=$V arms=$ARMS mismatches=$BAD"
[ "$V" = PASS ]

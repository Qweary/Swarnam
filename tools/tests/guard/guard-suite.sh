#!/usr/bin/env bash
# Guard test suite runner (Swarnam s4e2 slice 1). Runs every arm group and
# prints ONE final verdict line:
#   GUARD-SUITE verdict=PASS|FAIL pass=<n> fail=<n> skip=<n> unpaired=<n> unexpected_pass=<n>
#
# Rules (from the s4e2 brief and S4E-DESIGN.md r3 section 7):
#   - every control has a PASS arm and a FAIL arm (mutated input);
#   - a FAIL arm that does not produce the failing verdict is reported
#     "FAIL ARM UNEXPECTEDLY PASSED" and counted in fail and unexpected_pass;
#   - a skipped arm is a skip, never a pass;
#   - a control where only one polarity actually ran is UNPAIRED and counts
#     as a failure (it was shown only one verdict);
#   - exit status is non-zero on any fail; verdict PASS also needs pass>0.
#   --strict additionally makes any skip a FAIL (use once every unit exists).
#
#   usage: tools/tests/guard/guard-suite.sh [--strict] [group...]
#   groups: gen sink ns verify runner mcp transport install  (default: all)
#
# No sudo. Arms needing real root are in tools/tests/guard/root/ and are run
# by the operator; this runner never calls them.
HERE=$(cd "$(dirname "$0")" && pwd)
STRICT=0
if [ "${1:-}" = --strict ]; then STRICT=1; shift; fi
GROUPS_RUN=${*:-gen sink ns verify runner mcp transport install}

GS_TALLY=$(mktemp "${TMPDIR:-/tmp}/guard-tally-XXXXXXXX") || exit 3
export GS_TALLY
trap 'rm -f "$GS_TALLY"' EXIT

for gname in $GROUPS_RUN; do
  s="$HERE/$gname/run.sh"
  if [ ! -x "$s" ]; then
    printf 'SKIP\t%s\t%s\tpass\tgroup script missing\n' "$gname" "$gname" >>"$GS_TALLY"
    printf 'SKIP\t%s\t%s\tfail\tgroup script missing\n' "$gname" "$gname" >>"$GS_TALLY"
    echo "## $gname: SKIP (no $s)"; continue
  fi
  before=$(wc -l <"$GS_TALLY")
  "$s"; grc=$?
  after=$(wc -l <"$GS_TALLY")
  # A group that crashed, or that ran no arm at all, is itself a failure:
  # its silence would otherwise read as nothing failing. Since lib.sh makes a
  # group exit non-zero on its own failed arms, a non-zero exit is counted
  # here only when no FAIL arm of the group explains it (no double count).
  gfail=$(tail -n +"$((before + 1))" "$GS_TALLY" | awk -F'\t' '$1=="FAIL"' | wc -l)
  if { [ "$grc" != 0 ] && [ "$gfail" = 0 ]; } || [ "$after" = "$before" ]; then
    printf 'FAIL\t%s\tGROUP-%s\tpass\tgroup exited rc=%s with %s arm(s)\n' \
      "$gname" "$gname" "$grc" "$((after-before))" >>"$GS_TALLY"
    echo "  GROUP-$gname ***group script rc=$grc arms=$((after-before))***"
  fi
done

pass=$(awk -F'\t' '$1=="PASS"' "$GS_TALLY" | wc -l)
fail=$(awk -F'\t' '$1=="FAIL"' "$GS_TALLY" | wc -l)
skip=$(awk -F'\t' '$1=="SKIP"' "$GS_TALLY" | wc -l)
unexp=$(awk -F'\t' '$1=="FAIL" && $5 ~ /^UNEXPECTED-PASS/' "$GS_TALLY" | wc -l)

# Pairing: for each control, did a pass-polarity arm and a fail-polarity arm
# each actually RUN (PASS or FAIL, not SKIP)? Controls with no run arm at all
# are only skipped; controls with exactly one run polarity are unpaired.
unpaired_list=$(awk -F'\t' '
  $1!="SKIP" && $3 !~ /^GROUP-/ { ran[$3 FS $4]=1; ctl[$3]=1 }
  END { for (c in ctl) if (!((c FS "pass") in ran) || !((c FS "fail") in ran)) print c }' "$GS_TALLY" | sort)
unpaired=$(printf '%s' "$unpaired_list" | grep -c . || true)

echo
if [ -n "$unpaired_list" ]; then
  echo "## UNPAIRED controls (only one verdict was shown):"; printf '  %s\n' $unpaired_list
fi
if [ "$fail" -gt 0 ]; then
  echo "## FAILED arms:"; awk -F'\t' '$1=="FAIL" {printf "  [%s] %s %s: %s\n", $2, $3, $4, $5}' "$GS_TALLY"
fi
if [ "$skip" -gt 0 ]; then
  echo "## SKIPPED arms by group:"; awk -F'\t' '$1=="SKIP" {n[$2]++} END {for (g in n) printf "  %s=%d\n", g, n[g]}' "$GS_TALLY" | sort
fi

total_fail=$((fail + unpaired))
v=PASS
[ "$total_fail" -gt 0 ] && v=FAIL
[ "$pass" -eq 0 ] && v=FAIL
[ "$STRICT" = 1 ] && [ "$skip" -gt 0 ] && v=FAIL
echo "GUARD-SUITE verdict=$v pass=$pass fail=$total_fail skip=$skip unpaired=$unpaired unexpected_pass=$unexp"
[ "$v" = PASS ]

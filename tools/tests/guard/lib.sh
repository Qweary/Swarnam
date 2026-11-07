# shellcheck shell=bash
# Shared arm accounting for the guard test suite (tools/tests/guard/).
#
# Written FROM THE DESIGN (S4E-DESIGN.md r3 section 7, the addendum test arms
# and the review-assigned arms), never from the code under test.
#
# Every control has a PASS arm (clean input, the control must accept or
# report the clean verdict) and a FAIL arm (mutated input, the control must
# refuse or report the failing verdict). A FAIL arm whose control did NOT
# produce the failing verdict is reported as "FAIL ARM UNEXPECTEDLY PASSED"
# and counted as a failure: a test that cannot fail is not evidence.
#
# A skipped arm is counted as a skip, never as a pass. A control for which
# only one polarity actually ran is reported UNPAIRED by the top-level runner
# and counted as a failure.
#
# Results are appended to $GS_TALLY (one line per arm) so the runner can
# aggregate every arm group into one verdict line.

# The suite creates log, state and spool fixtures that model an INSTALLED
# stack, and sw-verify grades the write permissions of EVERY record-bearing
# path it read, plus the directory holding each one (`record_perms`, GEIGER
# GF-2, widened in r7 from the r6 check that covered the log directory only).
# On a host whose login umask is 002 every fixture directory would be born
# group-writable, i.e. a fixture that is itself a defect. Fix the mode the
# fixtures are born with here; arms that need a loose mode set it explicitly.
umask 022

: "${GS_TALLY:=${TMPDIR:-/tmp}/guard-tally-$$}"
export GS_TALLY
GS_GROUP=${GS_GROUP:-adhoc}
# Where this group's arms start in the tally. Exported, so the re-exec'd
# inner half of a group (harness_reexec) counts the arms its outer half
# wrote too; the composite runner sets nothing here, each group takes its own.
: "${GS_TALLY_START:=$(wc -l <"$GS_TALLY" 2>/dev/null || echo 0)}"
export GS_TALLY_START
GS_LIB_PID=$$

# THE GROUP'S EXIT STATUS IS ITS ARMS' VERDICT, not whatever the script
# typed. Every group ends `exit 0`, so a group run on its own used to exit 0
# with `***PASS ARM FAILED***` lines above it: only the composite, reading the
# tally, saw the failure. `exit` is shadowed here so the top-level process of
# a group (never a subshell: BASHPID must be the shell that sourced this) prints
# one GROUP line and exits non-zero on any failed arm, or on no arm at all.
# A non-zero status the script asked for is kept; it is never turned into 0.
_gs_finish() { # <requested rc>; sets GS_RC, prints the GROUP line
  local rc=$1 p f s v
  p=$(tail -n +"$((GS_TALLY_START + 1))" "$GS_TALLY" 2>/dev/null | awk -F'\t' '$1=="PASS"' | wc -l)
  f=$(tail -n +"$((GS_TALLY_START + 1))" "$GS_TALLY" 2>/dev/null | awk -F'\t' '$1=="FAIL"' | wc -l)
  s=$(tail -n +"$((GS_TALLY_START + 1))" "$GS_TALLY" 2>/dev/null | awk -F'\t' '$1=="SKIP"' | wc -l)
  if [ "$f" -gt 0 ]; then v=FAIL; [ "$rc" = 0 ] && rc=1
  elif [ "$p" -eq 0 ] && [ "$s" -eq 0 ]; then v=FAIL; [ "$rc" = 0 ] && rc=1
  elif [ "$p" -eq 0 ]; then v=SKIP
  else v=PASS; fi
  [ "$rc" != 0 ] && [ "$v" = PASS ] && v=FAIL
  echo "GROUP $(basename "$(dirname "$0")") verdict=$v pass=$p fail=$f skip=$s rc=$rc"
  GS_RC=$rc
}
exit() {
  local rc=$?
  [ $# -gt 0 ] && rc=$1
  if [ "${BASHPID:-$$}" = "$GS_LIB_PID" ] && [ -z "${GS_FINISHED:-}" ]; then
    GS_FINISHED=1; _gs_finish "$rc"; rc=$GS_RC
  fi
  builtin exit "$rc"
}

_gs_line() { printf '%s\t%s\t%s\t%s\t%s\n' "$1" "$GS_GROUP" "$2" "$3" "$4" >>"$GS_TALLY"; }

# arm <control-id> <pass|fail> <description> <ok> [observed-detail]
#   ok=1: the arm saw the verdict its polarity expects.
#   ok=0: it did not. For a fail arm this means the control accepted mutated
#         input (or did not produce the failing verdict).
arm() {
  local ctl=$1 pol=$2 desc=$3 ok=$4 det=${5:-}
  printf '  %-8s %-4s %-64s ' "$ctl" "$pol" "${desc:0:64}"
  if [ "$ok" = 1 ]; then
    echo "ok   ${det:0:90}"
    _gs_line PASS "$ctl" "$pol" "$desc"
  elif [ "$pol" = fail ]; then
    echo "***FAIL ARM UNEXPECTEDLY PASSED*** ${det:0:90}"
    _gs_line FAIL "$ctl" "$pol" "UNEXPECTED-PASS: $desc"
  else
    echo "***PASS ARM FAILED*** ${det:0:90}"
    _gs_line FAIL "$ctl" "$pol" "$desc"
  fi
}

# skip <control-id> <pass|fail> <description> <reason>
skip() {
  printf '  %-8s %-4s %-64s SKIP %s\n' "$1" "$2" "${3:0:64}" "${4:0:90}"
  _gs_line SKIP "$1" "$2" "$3 [$4]"
}

# group <name> <title>: sets the group label for the following arms.
group() { GS_GROUP=$1; echo; echo "## $1: $2"; }

# ---- verdict-line helpers (format-agnostic: key=value tokens) -----------

# last_line <file> <prefix>: the last line of <file> starting with <prefix>.
last_line() { grep -a "^$2" "$1" 2>/dev/null | tail -n 1; }

# count_lines <file> <prefix>: how many lines start with <prefix> (renders).
count_lines() { grep -a -c "^$2" "$1" 2>/dev/null || true; }

# tok <line> <key>: value of key=value in a verdict line, or the literal
# string __absent__ when the token is not present (so absence never reads 0).
tok() {
  local v
  v=$(printf '%s\n' "$1" | tr ' ' '\n' | sed -n "s/^$2=//p" | head -n 1)
  if printf '%s\n' "$1" | tr ' ' '\n' | grep -q "^$2="; then printf '%s' "$v"
  else printf '__absent__'; fi
}

# is_pos_int <v>: 1 if v is an integer > 0.
is_pos_int() { case "$1" in ''|*[!0-9]*) echo 0;; *) [ "$1" -gt 0 ] && echo 1 || echo 0;; esac; }

# need_tool <tool-path-or-command>: 0 if present.
have() { [ -e "$1" ] || command -v "$1" >/dev/null 2>&1; }

# sha of a file (format-free).
sha() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }

# z <n>: 1 if n is exactly 0 (renders absence as not-zero); yes <n>: 1 if n is 1.
z() { [ "$1" = 0 ] && echo 1 || echo 0; }

# cnt <pattern> <file>: matching line count, exactly one number, 0 if the file
# is absent. (`grep -c ... || echo 0` prints "0" twice on a zero count.)
cnt() { local n; n=$(grep -a -c -- "$1" "$2" 2>/dev/null); printf '%s' "${n:-0}"; }

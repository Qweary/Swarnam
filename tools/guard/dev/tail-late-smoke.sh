#!/usr/bin/env bash
# tail-late-smoke: the live-store tail grace in sw-verify (_late_keys), both
# verdicts. Rootless; fixtures come from sw-verify's own --selftest-emit
# builder (written through the real sink Chain), never from a live file.
#
# The race being cured: a writer persists rseq_high BEFORE it sends the frame,
# so a verify of a running stack can read an anchor whose record lands a
# moment later. The cure gives keys short of an anchor ONE bounded re-read
# window, only on the command line and only when that anchor is fresh. A real
# cut must still FAIL tail=missing, with or without the window.
#
#   late        record cut, then re-appended (same bytes) inside the window:
#               tail=ok tail_late=1
#   selftest_path  the same, graded as selftest() grades: tail=missing
#   offline     the same, every anchor aged past LIVE_FRESH_S: tail=missing,
#               no wait
#   never       record cut and never returned (command line): tail=missing,
#               and the window opened and closed (bounded)
#   never_offline  the same with aged anchors: tail=missing, no window
#   selftest    the self-test's own tail-cut FAIL arms still hold
#
# One line per arm:  ARM <name> want=<v> got=<v> ok|MISMATCH
# Last line: TAIL-LATE-SMOKE verdict=PASS|FAIL arms=<n> mismatches=<n>
set -u
umask 022
HERE=$(cd "$(dirname "$0")" && pwd)
SRC=$(cd "$HERE/.." && pwd)
V="$SRC/sw-verify.py"
ARMS=0; BAD=0
arm() { ARMS=$((ARMS+1))
  if [ "$2" = "$3" ]; then echo "ARM $1 want=$2 got=$3 ok"; else echo "ARM $1 want=$2 got=$3 MISMATCH"; BAD=$((BAD+1)); fi; }
tok() { grep -o " $2=[^ ]*" <<<" $1" | tail -1 | cut -d= -f2; }
W=$(mktemp -d "${TMPDIR:-/tmp}/sw-tail-late.XXXXXX"); trap 'rm -rf "$W"' EXIT
GRACE=$(python3 -I -B -c 'import importlib.machinery as M, sys; m=M.SourceFileLoader("v", sys.argv[1]).load_module(); print(m.LIVE_GRACE_S)' "$V")
echo "  LIVE_GRACE_S=$GRACE"

fixture() { # NAME: a fresh clean fixture directory
  python3 -I "$V" --selftest-emit "$W/$1" >/dev/null && echo "$W/$1/clean"; }
grade() { # FX: verify the fixture as the command line does; prints "<ms> <verdict line>"
  local t0 o; t0=$(date +%s%N)
  o=$(timeout 30 python3 -I "$V" --log-dir "$1/log" --state-dir "$1/state" --spool "$1/spool" 2>&1 | tail -1)
  echo "$(( ($(date +%s%N) - t0) / 1000000 )) $o"; }
cut_last() { # FX HOLD: remove the chain's last line into HOLD
  local c="$1/log/chain.jsonl"
  tail -n 1 "$c" > "$2"
  python3 -I -c 'import sys; p=sys.argv[1]; b=open(p,"rb").read().rstrip(b"\n").split(b"\n"); open(p,"wb").write(b"\n".join(b[:-1])+b"\n")' "$c"; }
land_after() { # FX HOLD SECONDS: append HOLD's bytes back after a delay (background)
  ( sleep "$3"; cat "$2" >> "$1/log/chain.jsonl" ) & }

# In-process grading for the timing-sensitive arms: the command line runs
# the full self-test (about 2 s) before it grades, so a record landed "0.4 s
# later" would land before the first read. grade() is called exactly as
# main() calls it (live_grace_s set) or as selftest() does (unset), and the
# record lands from a timer thread inside the window.
INPROC='import importlib.machinery as M, json, os, sys, threading, time
m = M.SourceFileLoader("v", sys.argv[1]).load_module()
fx, hold, delay, live = sys.argv[2], sys.argv[3], float(sys.argv[4]), sys.argv[5] == "live"
def land():
    time.sleep(delay)
    with open(os.path.join(fx, "log", "chain.jsonl"), "ab") as f:
        f.write(open(hold, "rb").read())
if delay >= 0:
    threading.Thread(target=land, daemon=True).start()
a = {"log_dir": os.path.join(fx, "log"), "state_dir": [os.path.join(fx, "state")],
     "spool_dir": [os.path.join(fx, "spool")], "ev_dir": None, "facts": None, "skew_s": 300}
if live:
    a["live_grace_s"] = m.LIVE_GRACE_S
t0 = time.monotonic()
verdict, v, pres, deg, fails = m.grade(a)
print("ms=%d verdict=%s tail=%s tail_late=%s lost=%s" % ((time.monotonic() - t0) * 1000, verdict, v["tail"], v["tail_late"], v["lost"]))'
inproc() { python3 -I -B -c "$INPROC" "$V" "$@" 2>&1 | tail -1; }

echo "== clean (command line): nothing short, no window opened; T0 is the self-test + grade cost"
F=$(fixture clean); r=$(grade "$F"); T0=${r%% *}; o=${r#* }
echo "  T0=${T0}ms $(cut -c1-120 <<<"$o")"
arm clean.tail_ok_none_late "ok 0 0" "$(tok "$o" tail) $(tok "$o" tail_late) $(tok "$o" lost)"

echo "== late (live grade): the record lands inside the window (the race, cured)"
F=$(fixture late); cut_last "$F" "$W/late.hold"
o=$(inproc "$F" "$W/late.hold" 0.4 live); echo "  $o"
arm late.tail_ok_one_late "ok 1 0" "$(tok "$o" tail) $(tok "$o" tail_late) $(tok "$o" lost)"
arm late.record_really_landed 1 "$(grep -cxF -f "$W/late.hold" "$F/log/chain.jsonl")"

echo "== late, but graded the way selftest() grades (no live_grace_s): never graced"
F=$(fixture late-st); cut_last "$F" "$W/latest.hold"
o=$(inproc "$F" "$W/latest.hold" 0.4 offline); echo "  $o"
arm selftest_path.no_grace_tail_missing "FAIL missing 0" "$(tok "$o" verdict) $(tok "$o" tail) $(tok "$o" tail_late)"

echo "== late, live grade, but every anchor aged past LIVE_FRESH_S: no grace"
F=$(fixture offline); cut_last "$F" "$W/off.hold"
find "$F/state" "$F/log" -name '*.state*' -exec touch -d '1 hour ago' {} +
arm offline.anchors_aged 0 "$(find "$F/state" "$F/log" -name '*.state*' -newermt '-1 minute' | wc -l)"
o=$(inproc "$F" "$W/off.hold" 0.4 live); echo "  $o"
arm offline.no_grace_tail_missing "FAIL missing 0" "$(tok "$o" verdict) $(tok "$o" tail) $(tok "$o" tail_late)"
arm offline.no_wait 1 "$(python3 -I -c 'import sys; print(int(int(sys.argv[1]) < 300))' "$(tok "$o" ms)" 2>/dev/null)"

echo "== never (command line): a real cut, never returns; the window is bounded"
F=$(fixture never); cut_last "$F" "$W/never.hold"
r=$(grade "$F"); ms=${r%% *}; o=${r#* }
echo "  ${ms}ms (T0=${T0}ms) $(cut -c1-120 <<<"$o")"
arm never.tail_missing_fails "FAIL missing 0" "$(tok "$o" verdict) $(tok "$o" tail) $(tok "$o" tail_late)"
# the command line DID open the window (elapsed beyond T0 by at least half the
# grace) and closed it (by grace + 3 s; the self-test cost varies with load):
# an unbounded re-read hits the 30 s timeout and prints nothing
arm never.window_opened_and_bounded 1 "$(python3 -I -c 'import sys; d, g = int(sys.argv[1]) - int(sys.argv[2]), float(sys.argv[3]) * 1000; print(int(0.5 * g <= d <= g + 3000))' "$ms" "$T0" "$GRACE" 2>/dev/null)"

echo "== never, aged anchors (command line): offline, no window at all"
F=$(fixture never-off); cut_last "$F" "$W/neveroff.hold"
find "$F/state" "$F/log" -name '*.state*' -exec touch -d '1 hour ago' {} +
r=$(grade "$F"); ms=${r%% *}; o=${r#* }
echo "  ${ms}ms (T0=${T0}ms) $(cut -c1-120 <<<"$o")"
arm never_offline.tail_missing_fails "FAIL missing 0" "$(tok "$o" verdict) $(tok "$o" tail) $(tok "$o" tail_late)"
arm never_offline.no_window 1 "$(python3 -I -c 'import sys; print(int(int(sys.argv[1]) - int(sys.argv[2]) < 500 * float(sys.argv[3])))' "$ms" "$T0" "$GRACE" 2>/dev/null)"

echo "== selftest: its tail-cut FAIL arms still hold (in-process, never graced)"
o=$(python3 -I "$V" --selftest 2>&1 | tail -1); echo "  $o"
arm selftest.pass PASS "$(tok "$o" verdict)"

vv=FAIL; [ "$BAD" = 0 ] && vv=PASS
echo "TAIL-LATE-SMOKE verdict=$vv arms=$ARMS mismatches=$BAD"
exit $(( BAD > 100 ? 100 : BAD ))

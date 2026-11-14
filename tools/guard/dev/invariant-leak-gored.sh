#!/usr/bin/env bash
# invariant-leak-gored: shows the leak check of dev/invariant-mutate.py going
# red. The gate is run twice on the ONE checker mutant that spins for good
# (the DIFF loop's `n += 1` deleted), against the whole-program cases only:
#   control  the shipped gate                      -> must read leaked=0
#   planted  a copy with the teardown removed:     -> must read leaked>=1,
#            the process-group kill in run_group      verdict=FAIL, rc 1
#            and the per-case reap in sh_case
#   foreign  the shipped gate, with a process      -> must read leaked>=1 on a
#            this script started OUTSIDE it that      FOREIGN line naming that
#            has a path of the run in its arguments   pid, and the process must
#                                                     still be ALIVE afterwards
# The gate never kills a process it did not start; it still counts it.
# (--only and --drop-case make BOTH runs FAIL whatever else they read, so the
# number that decides here is leaked=, not the verdict word.)
# The plant must have LANDED: each anchor occurs exactly once, the copy's
# sha256 differs from the shipped gate's and is the file that was run, and the
# LEAKED line must name this run's copy of that mutant (the spin happened and
# was found by the check, not by the kill). Both runs must have killed the
# mutant on a timeout, or the comparison is not like for like.
# Both gates are copies in a scratch tree (the gate finds the checker beside
# itself), so the source tree is never written. About four minutes.
# This script kills by pid only: the gates (SIGTERM, which they handle by
# reaping their own children), its foreign process, and at exit whatever
# still carries its own fresh scratch directory in its arguments.
#   INVARIANT-LEAK-GORED verdict=PASS|FAIL control_leaked=<n> planted_leaked=<n> landed=<0|1> foreign_reported=<n> foreign_survived=<0|1> left_running=<n>
# Exit status 0 only with verdict=PASS.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d)
# leftpids: every live process with this script's fresh scratch directory in
# its arguments (this shell and its ancestors excluded), one pid per line
leftpids() { python3 -I - "$W" <<'PY'
import os, sys
w = sys.argv[1].encode() + b"/"
skip, pid = set(), os.getpid()
while pid > 1:
    skip.add(pid)
    try:
        pid = int(open("/proc/%d/stat" % pid).read().rsplit(")", 1)[1].split()[1])
    except Exception:
        break
for d in os.listdir("/proc"):
    if d.isdigit() and int(d) not in skip:
        try:
            if w in open("/proc/%s/cmdline" % d, "rb").read():
                print(d)
        except OSError:
            pass
PY
}
left() { leftpids | wc -l; }
GP=(); FP=
# On the way out, however that is: the gates are asked to stop (they reap
# their own), then whatever still names this scratch directory is killed BY
# PID, so a FAIL with left_running>0 does not leave the machine busy.
trap 'for g in "${GP[@]}"; do kill -TERM "$g" 2>/dev/null; done; [ -n "$FP" ] && kill -KILL "$FP" 2>/dev/null; wait 2>/dev/null; for q in $(leftpids); do kill -KILL "$q" 2>/dev/null; done; rm -rf "$W"' EXIT
for t in c p f; do
  mkdir -p "$W/$t/g/dev"
  cp "$HERE"/../*.py "$W/$t/g/"
  cp "$HERE/dns-invariant.py" "$HERE/invariant-mutate.py" "$W/$t/g/dev/"
done
python3 -I - "$W/p/g/dev/invariant-mutate.py" <<'PY' || { echo "INVARIANT-LEAK-GORED verdict=FAIL reason=anchor_not_found"; exit 1; }
import sys
old = "            os.killpg(p.pid, signal.SIGKILL)     # alive or a zombie, never reaped yet: the group is its own\n"
new = "            p.kill()                             # PLANT: the child alone, as subprocess.run did\n"
s = open(sys.argv[1]).read()
assert s.count(old) == 1, "plant anchor count %d" % s.count(old)
s = s.replace(old, new)
old = "    finally:\n        reap_case(w, CTX[\"token\"])               # KeyError, not a silent no-op, if the run set no token\n"
assert s.count(old) == 1, "plant anchor 2 count %d" % s.count(old)
open(sys.argv[1], "w").write(s.replace(old, "    finally:\n        pass                                 # PLANT: no per-case reap\n"))
PY
S0=$(sha256sum < "$HERE/invariant-mutate.py" | cut -c1-64)
SC=$(sha256sum < "$W/c/g/dev/invariant-mutate.py" | cut -c1-64)
SP=$(sha256sum < "$W/p/g/dev/invariant-mutate.py" | cut -c1-64)
SPIN=$(python3 -I "$HERE/invariant-mutate.py" --list | awk '$2=="del" && $3 ~ /^diff:/ && /  n \+= 1  ->  <deleted>$/ {print $1}')
if [ "$(wc -w <<<"$SPIN")" != 1 ]; then echo "INVARIANT-LEAK-GORED verdict=FAIL reason=spin_mutant_not_unique:$(wc -w <<<"$SPIN")"; exit 1; fi
# not started by any gate: only its argument looks like a mutant of run f
python3 -I -c 'import time; time.sleep(100000)' "$W/f/out/m/not-started-by-the-gate" &
FP=$!
for t in c p f; do
  python3 -I "$W/$t/g/dev/invariant-mutate.py" --only "$SPIN" --drop-case '^(json|pair|live)\.' --out "$W/$t/out" > "$W/$t.out" 2>&1 &
  GP+=($!)
done
wait "${GP[@]}"
GP=()
tok() { grep '^INVARIANT-MUTATE ' "$W/$1.out" | tail -1 | tr ' ' '\n' | sed -n "s/^$2=//p" | head -1; }
CL=$(tok c leaked); PL=$(tok p leaked); PV=$(tok p verdict); PR=$(tok p rc)
TO=$(cat "$W/c/out/invariant-mutate.log" "$W/p/out/invariant-mutate.log" 2>/dev/null | grep -c "^MUT $SPIN KILLED .*(timeout)$")
NAMED=$(grep -c "^LEAKED pid=[0-9]* .*$W/p/out/m/$SPIN/dev/dns-invariant.py" "$W/p.out")
LANDED=0
[ "$SC" = "$S0" ] && [ "$SP" != "$S0" ] && [ "$TO" = 2 ] && [ "$NAMED" -ge 1 ] && LANDED=1
FL=$(tok f leaked)
FR=$(grep -c "^FOREIGN pid=$FP " "$W/f.out")     # by pid: the gate prints 200 bytes of the arguments
FS=0; kill -0 "$FP" 2>/dev/null && [ "$(cut -d' ' -f3 "/proc/$FP/stat" 2>/dev/null)" != Z ] && FS=1
kill -KILL "$FP" 2>/dev/null; wait "$FP" 2>/dev/null; FP=
LEFT=$(left)
sed 's/^/  control: /' "$W/c.out" | grep "LEAKED\|INVARIANT-MUTATE"
sed 's/^/  planted: /' "$W/p.out" | grep "LEAKED\|INVARIANT-MUTATE"
sed 's/^/  foreign: /' "$W/f.out" | grep "LEAKED\|FOREIGN\|STALE\|INVARIANT-MUTATE"
echo "  shipped_sha256=${S0:0:16} control_sha256=${SC:0:16} planted_sha256=${SP:0:16} spin=$SPIN timeout_kills=$TO/2 leaked_line_names_mutant=$NAMED"
V=FAIL
[ "$CL" = 0 ] && [ -n "$PL" ] && [ "$PL" -ge 1 ] && [ "$PV" = FAIL ] && [ "$PR" = 1 ] && [ "$LANDED" = 1 ] && [ "$LEFT" = 0 ] \
  && [ "$FR" = 1 ] && [ "$FL" = 1 ] && [ "$FS" = 1 ] && V=PASS
echo "INVARIANT-LEAK-GORED verdict=$V control_leaked=${CL:-absent} planted_leaked=${PL:-absent} landed=$LANDED foreign_reported=$FR foreign_survived=$FS left_running=$LEFT"
[ "$V" = PASS ]

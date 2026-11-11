#!/usr/bin/env bash
# T5: verify arms (S4E-DESIGN.md r3 R13, R14, 5.9; Detection FIB-R3-3,
# FIB-A-1, FIB-A-2, FIB-A-6; Pentest P4-7 as amended by Shielding AF2;
# addendum A1 S9 test-build arms via host facts; S5 cross-uid walk;
# PROTOCOL 9a runner-record rows: input_unrecorded, forged on a refused
# request, runner_write_state, open, derived mcp_ambiguous).
# Written from the design and tools/guard/PROTOCOL.md sections 5, 9, 10, 11.
#
# Fixtures are built from scratch at run time: a chain is written by the
# real sink from the stub writer (sink/stub.py), then ev, spool and facts
# inputs are written here from the PROTOCOL schemas. Every FAIL arm mutates
# one input of an otherwise clean set, and counts only if the clean set did
# not FAIL (anchoring).
HERE=$(cd "$(dirname "$0")" && pwd); GS_ROOT=$(cd "$HERE/.." && pwd)
. "$GS_ROOT/lib.sh"; . "$GS_ROOT/bind.sh"; . "$GS_ROOT/harness.sh"
ALL="R14 R14-COUNTS RECPERM FIBR3-3 FIBA1 FIBA2 R11-SPOOL R13 MCPAMB INPUTREC LOSTROW FORGEDREF RWSTATE OPENREQ P4-7 AF2-MAP S9-FACTS AF1-FACTS RCAPS S5 SEVERITY"
skip_all() { local c; for c in $ALL; do skip "$c" pass "verify arm" "$1"; skip "$c" fail "verify arm" "$1"; done; exit 0; }
if [ -z "${GS_IN_NS:-}" ]; then
  GS_GROUP=T5
  bind_have "$SW_VERIFY" || { echo; echo "## T5: verify"; skip_all "BIND: $SW_VERIFY absent"; }
fi
harness_reexec "$0" "$@" || exit 3
group T5 "verify (R13, R14, FIB-R3-3, FIB-A-1/2, P4-7+AF2, S9 facts, S5)"
T=$(mktemp -d "${TMPDIR:-/tmp}/gsver-XXXXXXXX"); chmod 755 "$T"
cleanup() { [ -n "${SPID:-}" ] && kill "$SPID" 2>/dev/null; rm -rf "$T"; rmdir "$CG"/* 2>/dev/null; }
trap cleanup EXIT

# ---- R14: the self-test proves all three verdicts, in order ------------
python3 "$SW_VERIFY" --selftest >"$T/st.out" 2>&1; rc=$?
V=$(tail -n 1 "$T/st.out")
ok=0; [ "$rc" = 0 ] && [ "$(tok "$V" verdict)" = PASS ] && [ "$(tok "$V" selftest)" = ok ] && [ "$(tok "$V" arms)" = 3 ] && ok=1
arm R14 pass "self-test: PASS, DEGRADED, FAIL fixtures in order (arms=3)" $ok "rc=$rc $V"
# PROTOCOL 12 hook: emit the three arm fixtures, grade them unchanged (PASS),
# then corrupt one byte of the CLEAN fixture's chain: the self-test must stop
# with selftest=clean and grade nothing.
python3 "$SW_VERIFY" --selftest-emit "$T/stfx" >"$T/emit.out" 2>&1
if [ -s "$T/stfx/clean/log/chain.jsonl" ]; then
  python3 "$SW_VERIFY" --selftest --selftest-fixtures "$T/stfx" >"$T/st2.out" 2>&1; rc=$?
  V=$(tail -n 1 "$T/st2.out")
  ok=0; [ "$rc" = 0 ] && [ "$(tok "$V" selftest)" = ok ] && ok=1
  arm R14 pass "emitted fixtures graded via --selftest-fixtures: selftest=ok" $ok "rc=$rc $V"
  python3 - "$T/stfx/clean/log/chain.jsonl" <<'PY'
import sys
p=sys.argv[1]; b=bytearray(open(p,'rb').read()); i=b.index(b'"rseq":')+7
b[i]=ord('9') if b[i]!=ord('9') else ord('8'); open(p,'wb').write(bytes(b))
PY
  python3 "$SW_VERIFY" --selftest --selftest-fixtures "$T/stfx" >"$T/st3.out" 2>&1; rc=$?
  V=$(tail -n 1 "$T/st3.out"); nl=$(grep -c . "$T/st3.out")
  ok=0; [ "$rc" = 1 ] && [ "$(tok "$V" selftest)" = clean ] && [ "$(tok "$V" verdict)" = FAIL ] && ok=1
  arm R14 fail "clean fixture corrupted: stops with verdict=FAIL selftest=clean" $ok "rc=$rc lines=$nl $V"
  python3 "$SW_VERIFY" --log-dir "$T/stfx/clean/log" --state-dir "$T/stfx/clean/state" --selftest-fixtures "$T/stfx" >"$T/st4.out" 2>&1; rc=$?
  V=$(tail -n 1 "$T/st4.out")
  arm R14 fail "same corruption during a real grading: nothing graded, selftest=clean" "$([ "$rc" = 1 ] && [ "$(tok "$V" selftest)" = clean ] && [ "$(tok "$V" chain)" = __absent__ ] && echo 1 || echo 0)" "rc=$rc $V"
else
  skip R14 fail "clean fixture corrupted" "--selftest-emit wrote no clean fixture: $(tail -n 1 "$T/emit.out" | head -c 60)"
fi

# ---- R14-COUNTS: an EXTERNAL witness for the self-test's own coverage ------
# The self-test pins its coverage counts internally. A count-neutral severity
# change made behind a disabled pin is the one mutant that survives that, so
# the witness cannot live in the same file it is watching: this arm requires
# the counts to be ON THE LINE and to be self-consistent, from outside.
#
# Keyed on the SHAPE, never on the numbers: each named count must be present
# and read <n>/<n> with n > 0 (actual over expected, equal). A row added
# tomorrow moves every number and this arm does not notice, which is the
# point; a count that goes missing, reads short, or reads zero does not pass.
SELFTEST_COUNTS="rows fail_rows fail_variants degraded_rows value_arms"
# counts_bad <line> <names...>: prints the number of problems, then detail.
counts_bad() {
  local l=$1; shift
  local n=0 det="" k v
  for k in "$@"; do
    v=$(tok "$l" "$k")
    case $v in
      __absent__) n=$((n+1)); det="$det $k:absent";;
      */*) local a=${v%%/*} b=${v##*/}
           case "$a$b" in ''|*[!0-9]*) n=$((n+1)); det="$det $k:not-numeric($v)";;
             *) if [ "$a" != "$b" ]; then n=$((n+1)); det="$det $k:short($v)"
                elif [ "$a" -le 0 ]; then n=$((n+1)); det="$det $k:zero($v)"; fi;;
           esac;;
      *) n=$((n+1)); det="$det $k:not-a-ratio($v)";;
    esac
  done
  printf '%s %s' "$n" "${det# }"
}
STL=$(grep -a '^SW-VERIFY-SELFTEST ' "$T/st.out" | tail -n 1)
r=$(counts_bad "$STL" $SELFTEST_COUNTS); cb=${r%% *}
arm R14-COUNTS pass "self-test line carries every coverage count, each <n>/<n> with n>0" "$(z "$cb")" "problems=$cb ${r#* } [$STL]"
CBASE=$(z "$cb")
# The witness must be able to report each way a count can go wrong, or it is
# an assertion that cannot fail. These three are the captured line rewritten,
# so they test THIS checker against text verify really produced.
carm() { if [ "$CBASE" = 1 ]; then arm "$@"; else skip "$1" "$2" "$3" "the real self-test line did not satisfy the witness; a mutation FAIL is unanchored"; fi; }
one=$(printf '%s' "$SELFTEST_COUNTS" | cut -d' ' -f1)
# The three rewrites below were checked by replicating this checker against
# the captured line (real 0, each single rewrite exactly 1, two rewrites 2,
# an equal-but-zero count 1), not by reading the arithmetic.
# short: actual below expected, the shape a disabled pin would hide
r=$(counts_bad "$(printf '%s\n' "$STL" | sed "s#\\($one=\\)[0-9]\\{1,\\}/#\\10/#")" $SELFTEST_COUNTS)
carm R14-COUNTS fail "a count reading short (actual below expected): reported" "$([ "${r%% *}" = 1 ] && echo 1 || echo 0)" "problems=${r%% *} ${r#* }"
# absent: the count dropped from the line altogether
r=$(counts_bad "$(printf '%s\n' "$STL" | sed "s# $one=[0-9]*/[0-9]*##")" $SELFTEST_COUNTS)
carm R14-COUNTS fail "a count dropped from the line: reported as absent" "$([ "${r%% *}" = 1 ] && echo 1 || echo 0)" "problems=${r%% *} ${r#* }"
# a bare number: a count rendered with no comparand behind it
r=$(counts_bad "$(printf '%s\n' "$STL" | sed "s#\\($one=\\)[0-9]\\{1,\\}/\\([0-9]\\{1,\\}\\)#\\1\\2#")" $SELFTEST_COUNTS)
carm R14-COUNTS fail "a count rendered without its comparand: reported" "$([ "${r%% *}" = 1 ] && echo 1 || echo 0)" "problems=${r%% *} ${r#* }"

# ---- fixture chain: the real sink, the stub writer ----------------------
CG=$(harness_cgroup); [ -n "$CG" ] || skip_all "no delegated cgroup scope for the fixture sink"
CGREL=${CG#/sys/fs/cgroup}; mkdir -p "$CG/runner" "$CG/tracer"
cp "$GS_ROOT/sink/stub.py" "$T/stub.py"; chmod 644 "$T/stub.py"; STUB=$T/stub.py
mkchain() {  # mkchain <dir> <with-tracer 0|1>: log/, state/; clean run of one command
  local d=$1; mkdir -p "$d/log" "$d/state" "$d/f" "$d/s"; chmod 755 "$d" "$d/f" "$d/s"
  # Load-bearing for BOTH directories: `record_perms` (GF-2, widened in r7)
  # grades the state directory's anchors and their holding directory exactly
  # as it grades the chain and the log directory. At umask 002 these would be
  # born group-writable and every arm below would FAIL on the fixture's own
  # permissions rather than on what it is testing.
  chmod 700 "$d/log" "$d/state"        # the installed mode: no group or other write (record_perms)
  cat >"$d/conf.json" <<EOF
{"necromancer_id": "gs-necro1", "machine_label": "gs-laptop1", "swarm": "swarnam",
 "launch_session": "gs-session1", "feed_argv": "digest", "hb_s": 30, "reserve_bytes": 0,
 "writers": [{"name": "runner", "uid": $GS_UID_RUN, "cgroup": "$CGREL/runner"},
             {"name": "tracer", "uid": 0, "cgroup": "$CGREL/tracer"}]}
EOF
  python3 "$SW_SINKD" --config "$d/conf.json" --log-dir "$d/log" --socket "$d/s/sock" --socket-mode 0666 --max-seconds 60 >"$d/sink.out" 2>&1 &
  SPID=$!
  local i; for i in $(seq 1 50); do [ -S "$d/s/sock" ] && break; sleep 0.1; done
  local E; E=$(python3 "$STUB" state "$d/state/runner.state" runner 4)
  local CMD; CMD=$(python3 -c 'import base64;print(base64.b64encode(b"nmap -sT -p 445 192.0.2.20").decode())')
  python3 "$STUB" frame runner_start "$E" 1 >"$d/f/1"
  python3 "$STUB" frame start "$E" 2 "cmd=\"$CMD\"" >"$d/f/2"
  python3 "$STUB" frame output_mark "$E" 3 >"$d/f/3"
  python3 "$STUB" frame end "$E" 4 >"$d/f/4"
  chmod 644 "$d"/f/*
  local p; p=$(cg_spawn runner env OUTF="$d/w.out" bash -c 'exec >"$OUTF" 2>&1; exec "$@"' _ \
    setpriv --reuid "$GS_UID_RUN" --regid "$GS_UID_RUN" --clear-groups python3 "$STUB" send "$d/s/sock" "$d/f/1" "$d/f/2" "$d/f/3" "$d/f/4")
  for i in $(seq 1 100); do [ -d "/proc/$p" ] || break; sleep 0.05; done
  if [ "$2" = 1 ]; then
    local ET; ET=$(python3 "$STUB" state "$d/state/tracer.state" tracer 1)
    python3 "$STUB" frame tracer_start "$ET" 1 'method="EBPF"' >"$d/f/t1"; chmod 644 "$d/f/t1"
    p=$(cg_spawn tracer env OUTF="$d/wt.out" bash -c 'exec >"$OUTF" 2>&1; exec "$@"' _ python3 "$STUB" send "$d/s/sock" "$d/f/t1")
    for i in $(seq 1 100); do [ -d "/proc/$p" ] || break; sleep 0.05; done
  fi
  kill "$SPID" 2>/dev/null; wait "$SPID" 2>/dev/null; SPID=
  grep -c '^STUB ack dup=0' "$d/w.out"
}
n=$(mkchain "$T/c" 0)
[ "$n" = 4 ] || skip_all "fixture chain did not build (acks=$n): $(head -c 80 "$T/c/w.out")"

v() {  # v <tag> [extra verify args]: run verify on the clean chain plus extras
  local tag=$1; shift
  python3 "$SW_VERIFY" --log-dir "$T/c/log" --state-dir "$T/c/state" "$@" >"$T/$tag.out" 2>&1
  echo $? >"$T/$tag.rc"
}
V() { last_line "$T/$1.out" "$VERIFY_PREFIX"; }
R() { cat "$T/$1.rc"; }
v clean
BASE=0; [ "$(R clean)" != 1 ] && BASE=1
farm() { if [ "$BASE" = 1 ]; then arm "$@"; else skip "$1" "$2" "$3" "clean fixture FAILs ($(tok "$(V clean)" failed_by)); unanchored"; fi; }

# ---- FIB-R3-3: the line renders every grade-table row -------------------
# argv_lost is the r3 5.9 row; the addendum (A4.3, FIB-A-8) adds argv_truncated
# and argv_unread and does not retire it. Kept: an absent row is reported, and
# whether A4 superseded it is an open design question, not decided here.
WANT="rules invariant cross_uid_paths chain records lost pending spool_backlog bodies_dropped exec argv_lost
detached_exec exec_internet_flows dup_suppressed unwrapped forged unbacked tail tracer audit
internet_routable_targets incomplete wall_step altered_dup refused remote out_of_subtree events_dropped
argv_truncated exec_unresolved recorder_dropped coverage_gap_s mcp_ambiguous flowlog dnslog
cited_body_dropped degraded_by failed_by selftest verdict"
missing() { local l=$1 k m=""; for k in $WANT; do [ "$(tok "$l" "$k")" = __absent__ ] && m="$m $k"; done; printf '%s' "${m# }"; }
m=$(missing "$(V clean)")
arm FIBR3-3 pass "verdict line carries every design row token" "$([ -z "$m" ] && echo 1 || echo 0)" "missing=${m:-none}"
m2=$(missing "$(V clean | sed 's/ altered_dup=[^ ]*//')")
arm FIBR3-3 fail "same line with altered_dup dropped: checker reports it" "$([ "$m2" = altered_dup ] || [ -n "$m2" ] && echo 1 || echo 0)" "missing=$m2"
arm FIBR3-3 pass "clean fixture: not FAIL (rc 0 or 2)" "$BASE" "rc=$(R clean) failed_by=$(tok "$(V clean)" failed_by)"

# ---- FIB-A-1: absent recorders render n/a, never 0 ----------------------
bad=""; for k in exec exec_internet_flows events_dropped argv_truncated exec_unresolved coverage_gap_s detached_exec; do
  [ "$(tok "$(V clean)" "$k")" = n/a ] || bad="$bad $k=$(tok "$(V clean)" "$k")"; done
pres="$(tok "$(V clean)" tracer)/$(tok "$(V clean)" flowlog)/$(tok "$(V clean)" dnslog)"
arm FIBA1 pass "no tracer/flowlog/dnslog: their counts n/a, presence ABSENT" "$([ -z "$bad" ] && [ "$pres" = ABSENT/ABSENT/ABSENT ] && echo 1 || echo 0)" "not_na:${bad:- none} presence=$pres"
o=$(V clean | sed -n 's/.* out_of_subtree=\([^ ]*\).*/\1/p')
arm FIBA1 pass "no invariant facts: out_of_subtree=n/a (N-A-4)" "$([ "$o" = n/a ] && echo 1 || echo 0)" "out_of_subtree=$o"
n=$(mkchain "$T/c2" 1)
python3 "$SW_VERIFY" --log-dir "$T/c2/log" --state-dir "$T/c2/state" >"$T/tr.out" 2>&1
e=$(tok "$(last_line "$T/tr.out" "$VERIFY_PREFIX")" exec); t=$(tok "$(last_line "$T/tr.out" "$VERIFY_PREFIX")" tracer)
farm FIBA1 fail "tracer present: exec renders a count, not n/a" "$([ "$e" != n/a ] && [ "$e" != __absent__ ] && [ "$t" != ABSENT ] && echo 1 || echo 0)" "exec=$e tracer=$t"

# ---- FIB-A-2: DEGRADED-by-design names its cause ------------------------
db=$(tok "$(V clean)" degraded_by)
ok=0; [ "$(R clean)" = 2 ] && case ",$db," in *,tracer_absent,*) case ",$db," in *,flowlog_absent,*) case ",$db," in *,dnslog_absent,*) ok=1;; esac;; esac;; esac
arm FIBA2 pass "slice-1 DEGRADED: degraded_by names tracer/flowlog/dnslog_absent" $ok "rc=$(R clean) degraded_by=$db"

# ---- R11 (verify side): spool backlog stands out in degraded_by ---------
mkdir -p "$T/spool"
EP=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["epoch"])' "$T/c/state/runner.state")
python3 "$STUB" state "$T/c/state/runner.state" runner "$EP" 5 >/dev/null
python3 "$STUB" frame end "$EP" 5 --req-id gs-req-2 >"$T/spool/runner-$EP-$(printf '%020d' 5).frame"
v spool --spool "$T/spool"
db2=$(tok "$(V spool)" degraded_by); sb=$(tok "$(V spool)" spool_backlog)
farm FIBA2 fail "spooled record: degraded_by gains spool_backlog (not hidden)" "$([ "$(R spool)" = 2 ] && [ "$(is_pos_int "$sb")" = 1 ] && case ",$db2," in *,spool_backlog,*) echo 1;; *) echo 0;; esac)" "spool_backlog=$sb degraded_by=$db2"
arm R11-SPOOL pass "spooled-only record counts present: lost=0" "$([ "$(tok "$(V spool)" lost)" = 0 ] && echo 1 || echo 0)" "lost=$(tok "$(V spool)" lost)"
rm -f "$T/spool"/*
v lost --spool "$T/spool"
farm R11-SPOOL fail "state file above chain, nothing spooled: lost>0 or tail FAIL" "$([ "$(R lost)" = 1 ] && echo 1 || echo 0)" "rc=$(R lost) lost=$(tok "$(V lost)" lost) tail=$(tok "$(V lost)" tail)"
python3 "$STUB" state "$T/c/state/runner.state" runner "$EP" 4 >/dev/null

# ---- R13: cross-check join (PROTOCOL 9) ---------------------------------
mkev() {  # mkev <dir> <rc> <target> <req_id|-> <stdout-text>
  mkdir -p "$1/out"; printf '%s' "$5" >"$1/out/b1.stdout"
  python3 - "$1" "$2" "$3" "$4" "$T/c/log/chain.jsonl" <<'PY'
import hashlib, json, sys
d, rc, tgt, rid, chain = sys.argv[1:6]
ts = None
for ln in open(chain):
    o = json.loads(ln)
    if o["proj"].get("kind") == "start":
        ts = o["proj"]["ts"]
rec = {"kind": "action", "ts_start": ts, "run_id": "gs-run-1", "target": {"addr": tgt},
       "rc": int(rc), "out": {"path": "out/b1.stdout",
       "sha256": hashlib.sha256(open(d + "/out/b1.stdout", "rb").read()).hexdigest()}}
if rid != "-":
    rec["req_id"] = rid
open(d + "/EVIDENCE-LOG.jsonl", "w").write(json.dumps(rec) + "\n")
PY
}
mkev "$T/ev0" 0 192.0.2.20 gs-req-1 $'gs\n'; v ev0 --ev-dir "$T/ev0"
ok=0; [ "$(R ev0)" != 1 ] && [ "$(tok "$(V ev0)" forged)" = 0 ] && [ "$(tok "$(V ev0)" unbacked)" = 0 ] && ok=1
arm R13 pass "matching ev record: forged=0 unbacked=0, not FAIL" $ok "rc=$(R ev0) forged=$(tok "$(V ev0)" forged) unbacked=$(tok "$(V ev0)" unbacked) failed_by=$(tok "$(V ev0)" failed_by)"
EVBASE=$ok
earm() { if [ "$EVBASE" = 1 ]; then arm "$@"; else skip "$1" "$2" "$3" "matching ev did not PASS; unanchored"; fi; }
mkev "$T/ev1" 1 192.0.2.20 gs-req-1 $'gs\n'; v ev1 --ev-dir "$T/ev1"
earm R13 fail "altered rc: forged, FAIL" "$([ "$(R ev1)" = 1 ] && [ "$(is_pos_int "$(tok "$(V ev1)" forged)")" = 1 ] && echo 1 || echo 0)" "rc=$(R ev1) forged=$(tok "$(V ev1)" forged)"
mkev "$T/ev2" 0 192.0.2.90 gs-req-1 $'gs\n'; v ev2 --ev-dir "$T/ev2"
earm R13 fail "swapped target: forged, FAIL" "$([ "$(R ev2)" = 1 ] && [ "$(is_pos_int "$(tok "$(V ev2)" forged)")" = 1 ] && echo 1 || echo 0)" "rc=$(R ev2) forged=$(tok "$(V ev2)" forged)"
mkev "$T/ev3" 0 192.0.2.20 gs-req-1 $'gx\n'; v ev3 --ev-dir "$T/ev3"
earm R13 fail "altered stdout file: forged, FAIL" "$([ "$(R ev3)" = 1 ] && [ "$(is_pos_int "$(tok "$(V ev3)" forged)")" = 1 ] && echo 1 || echo 0)" "rc=$(R ev3) forged=$(tok "$(V ev3)" forged)"
mkev "$T/ev4" 0 192.0.2.20 - $'gs\n'; v ev4 --ev-dir "$T/ev4"
earm R13 fail "missing req_id: unbacked, FAIL" "$([ "$(R ev4)" = 1 ] && [ "$(is_pos_int "$(tok "$(V ev4)" unbacked)")" = 1 ] && echo 1 || echo 0)" "rc=$(R ev4) unbacked=$(tok "$(V ev4)" unbacked)"
mkev "$T/ev5" 0 192.0.2.20 gs-req-404 $'gs\n'; v ev5 --ev-dir "$T/ev5"
earm R13 fail "req_id with no START: unbacked, FAIL" "$([ "$(R ev5)" = 1 ] && [ "$(is_pos_int "$(tok "$(V ev5)" unbacked)")" = 1 ] && echo 1 || echo 0)" "rc=$(R ev5) unbacked=$(tok "$(V ev5)" unbacked)"

# ---- runner-record grading (PROTOCOL 9a) on chains built for each arm ----
# mkchainf <dir> <spec>: the real sink writes a chain from runner frames, one
# per spec line ("<kind> [stub frame args]"), rseq 1..n in order; the runner
# state file is set to n so the tail anchor is exact. Prints the ack count.
mkchainf() {
  local d=$1 spec=$2 n=0 ln i k; mkdir -p "$d/log" "$d/state" "$d/f" "$d/s"; chmod 755 "$d" "$d/f" "$d/s"
  chmod 700 "$d/log" "$d/state"        # the installed mode, both record-bearing (record_perms)
  cp "$T/c/conf.json" "$d/conf.json"
  python3 "$SW_SINKD" --config "$d/conf.json" --log-dir "$d/log" --socket "$d/s/sock" --socket-mode 0666 --max-seconds 60 >"$d/sink.out" 2>&1 &
  SPID=$!
  for i in $(seq 1 50); do [ -S "$d/s/sock" ] && break; sleep 0.1; done
  local E; E=$(python3 "$STUB" state "$d/state/runner.state" runner 1)
  local files=() hi=0 q
  while IFS= read -r ln; do
    [ -n "$ln" ] || continue
    n=$((n+1)); eval "set -- $ln"
    k=$1; shift
    # "<rseq>:<kind> ..." pins that record's rseq, so a spec can leave a HOLE
    # in the writer's sequence (a record that exists nowhere: the `lost` row).
    q=$n; case $k in [0-9]*:*) q=${k%%:*}; k=${k#*:};; esac
    [ "$q" -gt "$hi" ] && hi=$q
    python3 "$STUB" frame "$k" "$E" "$q" "$@" >"$d/f/$n"; files+=("$d/f/$n")
  done <<<"$spec"
  chmod 644 "$d"/f/*
  python3 "$STUB" state "$d/state/runner.state" runner "$E" "$hi" >/dev/null
  local p; p=$(cg_spawn runner env OUTF="$d/w.out" bash -c 'exec >"$OUTF" 2>&1; exec "$@"' _ \
    setpriv --reuid "$GS_UID_RUN" --regid "$GS_UID_RUN" --clear-groups python3 "$STUB" send "$d/s/sock" "${files[@]}")
  for i in $(seq 1 100); do [ -d "/proc/$p" ] || break; sleep 0.05; done
  kill "$SPID" 2>/dev/null; wait "$SPID" 2>/dev/null; SPID=
  grep -c '^STUB ack dup=0' "$d/w.out"
}
# vc <tag> <spec> [extra verify args]: build the chain, grade it; $T/<tag>.out/.rc
vc() {
  local tag=$1 spec=$2; shift 2
  local want got; want=$(printf '%s\n' "$spec" | grep -c .)
  got=$(mkchainf "$T/ch-$tag" "$spec")
  python3 "$SW_VERIFY" --log-dir "$T/ch-$tag/log" --state-dir "$T/ch-$tag/state" "$@" >"$T/$tag.out" 2>&1
  echo $? >"$T/$tag.rc"
  [ "$got" = "$want" ] || echo "BUILD acks=$got want=$want" >>"$T/$tag.out"
}
built() { ! grep -q '^BUILD ' "$T/$1.out"; }
inlist() { case ",$1," in *",$2,"*) echo 1;; *) echo 0;; esac; }   # inlist <csv> <item>
IN1B=$(printf 'gs-in-1\n' | sha256sum | cut -d' ' -f1)
IN2B=$(printf 'gs-in-1\ngs-in-1\n' | sha256sum | cut -d' ' -f1)
# varm <ctl> <pol> <desc> <tag> <ok> [detail]: an arm only when its chain built whole
varm() { if built "$4"; then arm "$1" "$2" "$3" "$5" "rc=$(R "$4") ${6:-}"; else skip "$1" "$2" "$3" "fixture chain did not build: $(grep '^BUILD' "$T/$4.out")"; fi; }

# MCPAMB (Detection FIX-11): mcp_ambiguous is DERIVED from overlapping `call`
# windows on channel mcp: a number with no tracer present, never n/a.
CEND="stdin_bytes=8 stdin_digest='\"$IN1B\"'"
vc mseq "runner_start
call --req-id gs-c1
end --req-id gs-c1 $CEND
call --req-id gs-c2
end --req-id gs-c2 $CEND"
m=$(tok "$(V mseq)" mcp_ambiguous)
varm MCPAMB pass "two sequential calls: mcp_ambiguous=0 (a number, no tracer)" mseq "$([ "$m" = 0 ] && [ "$(R mseq)" != 1 ] && echo 1 || echo 0)" "mcp_ambiguous=$m failed_by=$(tok "$(V mseq)" failed_by)"
vc movl "runner_start
call --req-id gs-c1
call --req-id gs-c2
end --req-id gs-c1 $CEND
end --req-id gs-c2 $CEND"
m=$(tok "$(V movl)" mcp_ambiguous)
varm MCPAMB fail "two overlapping calls: mcp_ambiguous>0" movl "$(is_pos_int "$m")" "mcp_ambiguous=$m"
vc mopen "runner_start
call --req-id gs-c1
call --req-id gs-c2
end --req-id gs-c2 $CEND"
m=$(tok "$(V mopen)" mcp_ambiguous)
varm MCPAMB fail "a call with no END stays open: the next call overlaps it (>0)" mopen "$(is_pos_int "$m")" "mcp_ambiguous=$m"
vc mrst "runner_start
call --req-id gs-c1
runner_start
call --req-id gs-c2
end --req-id gs-c2 $CEND"
m=$(tok "$(V mrst)" mcp_ambiguous)
varm MCPAMB pass "an open call closes at the next runner_start: no overlap (0)" mrst "$([ "$m" = 0 ] && echo 1 || echo 0)" "mcp_ambiguous=$m"

# INPUTREC (Pentest B1, R4-1; Shielding F2): delivered inputs must add up to END.
vc iok "runner_start
start --req-id gs-i1
input --req-id gs-i1
end --req-id gs-i1 $CEND"
IBASE=0; [ "$(R iok)" != 1 ] && [ "$(tok "$(V iok)" input_unrecorded)" = 0 ] && IBASE=1
varm INPUTREC pass "start, input idx 0 inline, END sums match: input_unrecorded=0" iok "$IBASE" "input_unrecorded=$(tok "$(V iok)" input_unrecorded) failed_by=$(tok "$(V iok)" failed_by)"
iarm() { if [ "$IBASE" = 1 ]; then varm "$@"; else skip "$1" "$2" "$3" "clean input chain did not grade clean; unanchored"; fi; }
ifail() { [ "$(R "$1")" = 1 ] && [ "$(is_pos_int "$(tok "$(V "$1")" input_unrecorded)")" = 1 ] && [ "$(inlist "$(tok "$(V "$1")" failed_by)" input_unrecorded)" = 1 ] && echo 1 || echo 0; }
vc imiss "runner_start
start --req-id gs-i1
end --req-id gs-i1 $CEND"
iarm INPUTREC fail "END says 8 bytes delivered, no input record: input_unrecorded, FAIL" imiss "$(ifail imiss)" "input_unrecorded=$(tok "$(V imiss)" input_unrecorded)"
vc igap "runner_start
start --req-id gs-i1
input --req-id gs-i1
input --req-id gs-i1 idx=2
end --req-id gs-i1 stdin_bytes=16 stdin_digest='\"$IN2B\"'"
iarm INPUTREC fail "input idx 0 then 2 (gap at 1, nothing burned): input_unrecorded, FAIL" igap "$(ifail igap)" "input_unrecorded=$(tok "$(V igap)" input_unrecorded)"
vc iburn "runner_start
start --req-id gs-i1
input --req-id gs-i1
refused --req-id gs-i1 why='\"held_unwritable:idx=1\"'
input --req-id gs-i1 idx=2
end --req-id gs-i1 stdin_bytes=16 stdin_digest='\"$IN2B\"'"
iarm INPUTREC pass "same gap with idx 1 burned by a refused record: input_unrecorded=0" iburn "$([ "$(tok "$(V iburn)" input_unrecorded)" = 0 ] && echo 1 || echo 0)" "input_unrecorded=$(tok "$(V iburn)" input_unrecorded) failed_by=$(tok "$(V iburn)" failed_by)"
vc inoin "runner_start
start --req-id gs-i1
input --req-id gs-i1 input_inline=null
end --req-id gs-i1 $CEND"
iarm INPUTREC fail "under-cap input without its inline bytes: input_unrecorded, FAIL" inoin "$(ifail inoin)" "input_unrecorded=$(tok "$(V inoin)" input_unrecorded)"

# LOSTROW: a hole in the writer's sequence with nothing spooled. rseq 3 exists
# nowhere: not in the chain, not in the spool, and the writer's own anchor is
# above it. This is the row the whole record-completeness claim rests on, and
# it is the one a single word moved from FAIL to DEGRADED (Geiger G7), so the
# SEVERITY pin below needs a fixture that actually fires it.
vc lostrow "1:runner_start
2:start --req-id gs-l1
4:end --req-id gs-l1"
l=$(tok "$(V lostrow)" lost)
varm LOSTROW fail "rseq 3 written nowhere, nothing spooled: lost>0, FAIL" lostrow "$([ "$(is_pos_int "$l")" = 1 ] && [ "$(R lostrow)" = 1 ] && [ "$(inlist "$(tok "$(V lostrow)" failed_by)" lost)" = 1 ] && echo 1 || echo 0)" "lost=$l failed_by=$(tok "$(V lostrow)" failed_by)"
vc lostok "1:runner_start
2:start --req-id gs-l1
3:end --req-id gs-l1"
l=$(tok "$(V lostok)" lost)
varm LOSTROW pass "the same chain with no hole: lost=0, not FAIL" lostok "$([ "$l" = 0 ] && [ "$(R lostok)" != 1 ] && echo 1 || echo 0)" "lost=$l failed_by=$(tok "$(V lostok)" failed_by)"

# FORGEDREF (Detection F-R4-1): a claim on a request that never ran is forged.
FCMD=$(python3 -c 'import base64;print(base64.b64encode(b"nmap -sT -p 445 192.0.2.20").decode())')
evref() {  # evref <tag>: ev ledger citing gs-f1 by req_id, ts and target only; grade with it
  mkdir -p "$T/ev-$1"
  python3 - "$T/ch-$1/log/chain.jsonl" "$T/ev-$1/EVIDENCE-LOG.jsonl" <<'EVPY'
import json, sys
ts = None
for ln in open(sys.argv[1]):
    o = json.loads(ln)
    if o["proj"].get("kind") == "start":
        ts = o["proj"]["ts"]
open(sys.argv[2], "w").write(json.dumps({"kind": "action", "req_id": "gs-f1", "ts_start": ts,
                                          "target": {"addr": "192.0.2.20"}}) + "\n")
EVPY
  python3 "$SW_VERIFY" --log-dir "$T/ch-$1/log" --state-dir "$T/ch-$1/state" --ev-dir "$T/ev-$1" >"$T/$1.out" 2>&1
  echo $? >"$T/$1.rc"
}
vc fran "runner_start
start --req-id gs-f1 cmd='\"$FCMD\"'
end --req-id gs-f1"; built fran && evref fran
FBASE2=0; built fran && [ "$(R fran)" != 1 ] && [ "$(tok "$(V fran)" forged)" = 0 ] && FBASE2=1
arm FORGEDREF pass "claim on a request that ran (END cause exit rc 0): forged=0, not FAIL" "$FBASE2" "rc=$(R fran) forged=$(tok "$(V fran)" forged) failed_by=$(tok "$(V fran)" failed_by)"
farm3() { if [ "$FBASE2" = 1 ]; then arm "$@"; else skip "$1" "$2" "$3" "claim on a run request did not grade clean; unanchored"; fi; }
vc fref "runner_start
start --req-id gs-f1 cmd='\"$FCMD\"'
refused --req-id gs-f1
end --req-id gs-f1"; evref fref
farm3 FORGEDREF fail "same claim, request refused as a whole (no idx): forged, FAIL" "$([ "$(R fref)" = 1 ] && [ "$(is_pos_int "$(tok "$(V fref)" forged)")" = 1 ] && echo 1 || echo 0)" "rc=$(R fref) forged=$(tok "$(V fref)" forged)"
vc fnull "runner_start
start --req-id gs-f1 cmd='\"$FCMD\"'
end --req-id gs-f1 rc=null signal='\"refused-unwritable\"'"; evref fnull
farm3 FORGEDREF fail "same claim, END cause exit with rc null (never started): forged, FAIL" "$([ "$(R fnull)" = 1 ] && [ "$(is_pos_int "$(tok "$(V fnull)" forged)")" = 1 ] && echo 1 || echo 0)" "rc=$(R fnull) forged=$(tok "$(V fnull)" forged)"

# RWSTATE (Detection FIX-7, F-R4-2, F-R4-4 A4): EVERY runner heartbeat is graded.
vc hok "runner_start
heartbeat
runner_start
heartbeat"
w=$(tok "$(V hok)" runner_write_state)
varm RWSTATE pass "heartbeats ok, all counters 0: runner_write_state=ok" hok "$([ "$w" = ok ] && echo 1 || echo 0)" "runner_write_state=$w degraded_by=$(tok "$(V hok)" degraded_by)"
vc hrst "runner_start
heartbeat write_state='\"degraded\"' held=1
runner_start
heartbeat"
w=$(tok "$(V hrst)" runner_write_state)
varm RWSTATE fail "degraded heartbeat (held=1), restart, then an ok heartbeat: still degraded" hrst "$([ "$w" = degraded ] && [ "$(R hrst)" != 0 ] && [ "$(inlist "$(tok "$(V hrst)" degraded_by)" runner_write_state)" = 1 ] && echo 1 || echo 0)" "runner_write_state=$w degraded_by=$(tok "$(V hrst)" degraded_by)"
vc hws "runner_start
heartbeat write_state='\"degraded\"'"
w=$(tok "$(V hws)" runner_write_state)
varm RWSTATE fail "write_state=degraded with every counter 0: degraded" hws "$([ "$w" = degraded ] && echo 1 || echo 0)" "runner_write_state=$w"

# OPENREQ (Detection FIX-8, Shielding F4): a START with no END is graded.
vc ook "runner_start
start --req-id gs-o1
end --req-id gs-o1"
o=$(tok "$(V ook)" open)
varm OPENREQ pass "START with its END: open=0" ook "$([ "$o" = 0 ] && echo 1 || echo 0)" "open=$o"
vc oopen "runner_start
start --req-id gs-o1"
o=$(tok "$(V oopen)" open)
varm OPENREQ fail "START, no END, no later runner_start: open>0, DEGRADED (not FAIL)" oopen "$([ "$(is_pos_int "$o")" = 1 ] && [ "$(R oopen)" = 2 ] && [ "$(inlist "$(tok "$(V oopen)" degraded_by)" open)" = 1 ] && echo 1 || echo 0)" "open=$o degraded_by=$(tok "$(V oopen)" degraded_by)"
vc oinc "runner_start
start --req-id gs-o1
runner_start"
o=$(tok "$(V oinc)" open); ic=$(tok "$(V oinc)" incomplete); ic0=$(tok "$(V ook)" incomplete)
varm OPENREQ fail "same START, a later runner_start exists: incomplete rises, open=0" oinc "$([ "$o" = 0 ] && [ "$ic" -gt "$ic0" ] 2>/dev/null && echo 1 || echo 0)" "open=$o incomplete=$ic0->$ic"

# ---- host facts (PROTOCOL 10): maps, probe, walk ------------------------
facts() {  # facts <file> <python dict literal overrides>
  python3 - "$1" "$2" <<'PY'
import json, sys
f = {
 "maps": {"uid_map": "         0       1001          1\n         1       2000       1000\n",
          "gid_map": "         0       1001          1\n         1       2000       1000\n",
          "exec_uid": 1001, "exec_gid": 1001, "subrange": [2000, 1000]},
 "probe": {"holder_ns": {"user": "u1", "mnt": "m1", "net": "n1", "pid": "p1"},
           "child_ns": {"user": "u1", "mnt": "m1", "net": "n1", "pid": "p1"},
           "child_cap_eff": "%x" % ((1 << 12) | (1 << 13) | (1 << 10) | 1 | (1 << 1) | (1 << 3) | (1 << 5) | (1 << 6) | (1 << 7)),
           "child_log_path_present": False, "runner_cap_eff": "0"},   # PROTOCOL 4b (f): the fenced runner holds nothing
}
exec(sys.argv[2])
json.dump(f, open(sys.argv[1], "w"))
PY
}
fv() { facts "$T/$1.json" "$2"; v "$1" --facts "$T/$1.json"; }
fail_by() { case ",$(tok "$(V "$1")" failed_by)," in *",$2,"*) echo 1;; *) echo 0;; esac; }
fv f0 'pass'
FBASE=0; [ "$(R f0)" != 1 ] && FBASE=1
arm S9-FACTS pass "clean facts (AF2 two-line map, equal ns ids, exec and runner caps): not FAIL" "$FBASE" "rc=$(R f0) failed_by=$(tok "$(V f0)" failed_by)"
farm2() { if [ "$FBASE" = 1 ]; then arm "$@"; else skip "$1" "$2" "$3" "clean facts FAIL; unanchored"; fi; }
fv f1 'f["maps"]["subrange"]=None'
farm2 P4-7 fail "no subrange declared, two-line map: FAIL (P4-7)" "$([ "$(R f1)" = 1 ] && echo 1 || echo 0)" "rc=$(R f1) failed_by=$(tok "$(V f1)" failed_by)"
fv f1b 'f["maps"]["uid_map"]="         0       1001          1\n"; f["maps"]["gid_map"]=f["maps"]["uid_map"]; f["maps"]["subrange"]=None'
arm P4-7 pass "no subrange, single-line map: not FAIL" "$([ "$(R f1b)" != 1 ] && echo 1 || echo 0)" "rc=$(R f1b) failed_by=$(tok "$(V f1b)" failed_by)"
fv f2 'f["maps"]["uid_map"]+="         2       5000         10\n"'
farm2 AF2-MAP fail "subrange declared, an extra third map line: FAIL" "$([ "$(R f2)" = 1 ] && echo 1 || echo 0)" "rc=$(R f2) failed_by=$(tok "$(V f2)" failed_by)"
fv f2b 'f["maps"]["uid_map"]="         0          0          1\n         1       2000       1000\n"'
farm2 AF2-MAP fail "line 1 maps a uid other than swexec to 0: FAIL" "$([ "$(R f2b)" = 1 ] && echo 1 || echo 0)" "rc=$(R f2b)"
arm AF2-MAP pass "declared subrange, exactly 0 swexec 1 + 1 start count: accepted" "$FBASE"
fv f3 'f["probe"]["child_log_path_present"]=True'
farm2 S9-FACTS fail "test build skipping the mount join (log path present): ns_join FAIL" "$([ "$(R f3)" = 1 ] && echo 1 || echo 0)" "rc=$(R f3) ns_join=$(tok "$(V f3)" ns_join) failed_by=$(tok "$(V f3)" failed_by)"
fv f3b 'f["probe"]["child_ns"]["mnt"]="m2"'
farm2 S9-FACTS fail "child mount ns differs from holder's: ns_join FAIL" "$([ "$(R f3b)" = 1 ] && echo 1 || echo 0)" "rc=$(R f3b) ns_join=$(tok "$(V f3b)" ns_join)"
fv f4 'f["probe"]["child_cap_eff"]="%x" % (int(f["probe"]["child_cap_eff"],16) | (1<<21))'
farm2 AF1-FACTS fail "build skipping the grandchild drop (SYS_ADMIN in CapEff): exec_caps FAIL" "$([ "$(R f4)" = 1 ] && echo 1 || echo 0)" "rc=$(R f4) exec_caps=$(tok "$(V f4)" exec_caps)"
fv f4b 'f["probe"]["child_cap_eff"]="%x" % (int(f["probe"]["child_cap_eff"],16) & ~(1<<13))'
farm2 AF1-FACTS fail "NET_RAW missing from exec CapEff: exec_caps FAIL" "$([ "$(R f4b)" = 1 ] && echo 1 || echo 0)" "rc=$(R f4b) exec_caps=$(tok "$(V f4b)" exec_caps)"
arm AF1-FACTS pass "exec caps NET_ADMIN+NET_RAW, no SYS_ADMIN: accepted" "$FBASE"
fv f5 'f["probe"]["runner_cap_eff"]="%x" % ((1<<6)|(1<<7)|(1<<21))'
farm2 RCAPS fail "runner holding SYS_ADMIN: runner_caps FAIL" "$([ "$(R f5)" = 1 ] && echo 1 || echo 0)" "rc=$(R f5) runner_caps=$(tok "$(V f5)" runner_caps)"
fv f5b 'f["probe"]["runner_cap_eff"]="%x" % ((1<<6)|(1<<7))'
farm2 RCAPS fail "unfenced runner still holding SETUID+SETGID (R-TR-1's precondition): runner_caps FAIL" "$([ "$(R f5b)" = 1 ] && echo 1 || echo 0)" "rc=$(R f5b) runner_caps=$(tok "$(V f5b)" runner_caps)"
arm RCAPS pass "fenced runner holds no capability (PROTOCOL 4b f): accepted" "$FBASE"

# ---- RECPERM: the OWNERSHIP limb of record_perms, directory and file apart --
# `record_perms` (GF-2, widened r7) refuses a record path owned by an agent
# uid, for files AND for the directory holding them, because a directory's
# owner may unlink anything in it whatever the mode says. Those two limbs are
# indistinguishable in a single-uid fixture, which is why the r7 mutant that
# dropped the directory limb could not be killed in sw-verify's own self-test:
# there the fixture's files and directories have one owner, so the file limb
# fires either way.
#
# They ARE separable here. This harness maps a subordinate uid range, so it
# holds CAP_CHOWN over its own mapped uids and can give a record directory one
# owner and the records inside it another. The isolating arm therefore has NO
# agent-owned file in it at all, and its own witness arm states that, so the
# directory limb is the only thing that can account for the verdict.
python3 "$SW_VERIFY" --selftest-emit "$T/rpfx" >"$T/rpemit.out" 2>&1
RP=$T/rpfx/clean
if [ -s "$RP/log/chain.jsonl" ]; then
  python3 - "$RP/facts.json" "$GS_UID_AGENT" <<'PY'
import json, sys
f = json.load(open(sys.argv[1])); u = int(sys.argv[2])
f.setdefault("walk", {})["agent_uid"] = u          # the owner limb reads this
f["walk"]["agent_gids"] = [u]
if "invariant" in f:
    f["invariant"]["agent_uids"] = [[u, u]]
json.dump(f, open(sys.argv[1], "w"))
PY
  rpg() {  # grade the fixture; $T/<tag>.out/.rc
    python3 "$SW_VERIFY" --log-dir "$RP/log" --state-dir "$RP/state" --spool "$RP/spool" \
      --ev-dir "$RP/ev" --facts "$RP/facts.json" >"$T/$1.out" 2>&1; echo $? >"$T/$1.rc"
  }
  RPDIRS="$RP/log $RP/state $RP/spool"
  # agent_owned_files <dirs...>: how many FILES in them an agent uid owns.
  agent_owned_files() {
    local d n=0 f
    for d in "$@"; do for f in "$d"/*; do [ -f "$f" ] || continue
      [ "$(stat -c %u "$f")" = "$GS_UID_AGENT" ] && n=$((n+1)); done; done
    printf '%s' "$n"
  }
  # Control: every record path owned by a NON-agent uid (the runner account).
  chown "$GS_UID_RUN":"$GS_UID_RUN" $RPDIRS 2>/dev/null
  for d in $RPDIRS; do chown "$GS_UID_RUN":"$GS_UID_RUN" "$d"/* 2>/dev/null; done
  rpg rp0
  ok=0; [ "$(tok "$(V rp0)" record_perms)" = ok ] && [ "$(R rp0)" != 1 ] && ok=1
  arm RECPERM pass "every record path owned by a non-agent uid: record_perms=ok" $ok "rc=$(R rp0) record_perms=$(tok "$(V rp0)" record_perms) failed_by=$(tok "$(V rp0)" failed_by)"
  RPBASE=$ok
  rparm() { if [ "$RPBASE" = 1 ]; then arm "$@"; else skip "$1" "$2" "$3" "the non-agent-owned control did not read ok; unanchored"; fi; }
  # The isolating arm: DIRECTORIES owned by the agent uid, every FILE still
  # owned by the runner account. Modes are untouched, so neither write limb
  # can fire and no file is agent-owned.
  chown "$GS_UID_AGENT":"$GS_UID_AGENT" $RPDIRS
  rpg rp1
  AOF=$(agent_owned_files $RPDIRS)
  rparm RECPERM fail "record DIRECTORIES agent-owned, no file agent-owned: agent_owned, FAIL" "$([ "$(tok "$(V rp1)" record_perms)" = agent_owned ] && [ "$(R rp1)" = 1 ] && [ "$(inlist "$(tok "$(V rp1)" failed_by)" record_perms)" = 1 ] && echo 1 || echo 0)" "rc=$(R rp1) record_perms=$(tok "$(V rp1)" record_perms) failed_by=$(tok "$(V rp1)" failed_by)"
  # The witness that makes the arm above about DIRECTORIES: not one file in
  # the graded set is agent-owned, and the directories are.
  ok=0; [ "$AOF" = 0 ] && [ "$(stat -c %u "$RP/log")" = "$GS_UID_AGENT" ] \
    && [ "$(stat -c %u "$RP/log/chain.jsonl")" = "$GS_UID_RUN" ] && ok=1
  rparm RECPERM fail "witness: 0 agent-owned files, directories agent-owned (the file limb cannot explain it)" $ok "agent_owned_files=$AOF dir_uid=$(stat -c %u "$RP/log") chain_uid=$(stat -c %u "$RP/log/chain.jsonl") agent_uid=$GS_UID_AGENT"
  # Restoring the directories alone clears the row: the directories were the cause.
  chown "$GS_UID_RUN":"$GS_UID_RUN" $RPDIRS
  rpg rp2
  rparm RECPERM pass "the same fixture with only the directory owner put back: record_perms=ok" "$([ "$(tok "$(V rp2)" record_perms)" = ok ] && echo 1 || echo 0)" "record_perms=$(tok "$(V rp2)" record_perms)"
  # The other limb, shown live in the same run: FILES agent-owned, directories not.
  for d in $RPDIRS; do chown "$GS_UID_AGENT":"$GS_UID_AGENT" "$d"/* 2>/dev/null; done
  rpg rp3
  rparm RECPERM fail "records agent-owned, directories not: agent_owned, FAIL (the file limb)" "$([ "$(tok "$(V rp3)" record_perms)" = agent_owned ] && [ "$(R rp3)" = 1 ] && echo 1 || echo 0)" "rc=$(R rp3) record_perms=$(tok "$(V rp3)" record_perms) agent_owned_files=$(agent_owned_files $RPDIRS)"
else
  skip RECPERM pass "ownership limb of record_perms" "--selftest-emit wrote no clean fixture: $(tail -n 1 "$T/rpemit.out" | head -c 70)"
  skip RECPERM fail "ownership limb of record_perms" "--selftest-emit wrote no clean fixture"
fi

# ---- S5: cross-uid path walk --------------------------------------------
W=$T/walk; mkdir -p "$W/exec" "$W/agent"; chmod 755 "$W"
chown "$GS_UID_EXEC:$GS_UID_EXEC" "$W/exec"; chmod 700 "$W/exec"
chown "$GS_UID_AGENT:$GS_UID_AGENT" "$W/agent"; chmod 700 "$W/agent"
setpriv --reuid "$GS_UID_EXEC" --regid "$GS_UID_EXEC" --clear-groups sh -c "echo x >'$W/exec/f'; chmod 600 '$W/exec/f'"
wf='f["walk"]={"roots":["'"$W"'"],"agent_uid":'"$GS_UID_AGENT"',"agent_gids":['"$GS_UID_AGENT"'],"exec_uid":'"$GS_UID_EXEC"',"exec_gids":['"$GS_UID_EXEC"'],"max_entries":10000}'
fv w0 "$wf"
c=$(tok "$(V w0)" cross_uid_paths)
arm S5 pass "separate 0700 homes: cross_uid_paths=0" "$([ "$c" = 0 ] && echo 1 || echo 0)" "cross_uid_paths=$c"
mkdir -p "$W/shared"; chmod 1777 "$W/shared"
setpriv --reuid "$GS_UID_AGENT" --regid "$GS_UID_AGENT" --clear-groups sh -c "mkfifo '$W/shared/p'; chmod 666 '$W/shared/p'; printf '#!/bin/sh\n' >'$W/shared/s.sh'; chmod 777 '$W/shared/s.sh'"
fv w1 "$wf"
c=$(tok "$(V w1)" cross_uid_paths)
farm2 S5 fail "agent-writable dir with a planted FIFO and script: found (>=1), FAIL" "$([ "$(R w1)" = 1 ] && [ "$(is_pos_int "$c")" = 1 ] && echo 1 || echo 0)" "cross_uid_paths=$c rc=$(R w1)"
# ---- SEVERITY (GF-4): every row this group fires is pinned to its GRADE ----
# A row that stops firing is caught by its own arm above. What nothing caught
# until now is a row whose SEVERITY moves: reclassifying `lost` from FAIL to
# DEGRADED left the whole suite and the self-test green (Geiger G7), because
# every arm asserted the row's VALUE and none asserted the verdict class it
# produces. This control pins (row -> class) for each fixture already built
# above, judged only from what verify printed: its rc, and whether the row is
# named in failed_by or degraded_by.
#
#   FAIL      row fired, rc=1, row in failed_by
#   DEGRADED  row fired, rc=2, row in degraded_by and NOT in failed_by
#   INFO      row fired, named in neither list
#
# "fired" means a positive count, or a status other than ok, so a fixture that
# has stopped exercising its row is a mismatch too and cannot pass silently.
# The classes come from the design and PROTOCOL (section 9a names the FAIL and
# DEGRADED rows; section 13 the verdict line), never from sw-verify's own table.
SEVTAB="lostrow:lost:FAIL
lost:tail:FAIL
imiss:input_unrecorded:FAIL
igap:input_unrecorded:FAIL
inoin:input_unrecorded:FAIL
ev1:forged:FAIL
ev2:forged:FAIL
ev3:forged:FAIL
fref:forged:FAIL
fnull:forged:FAIL
ev4:unbacked:FAIL
ev5:unbacked:FAIL
w1:cross_uid_paths:FAIL
f1:uidmap:FAIL
f2:uidmap:FAIL
f2b:uidmap:FAIL
f3:ns_join:FAIL
f3b:ns_join:FAIL
f4:exec_caps:FAIL
f4b:exec_caps:FAIL
f5:runner_caps:FAIL
spool:spool_backlog:DEGRADED
hrst:runner_write_state:DEGRADED
hws:runner_write_state:DEGRADED
oopen:open:DEGRADED
oinc:incomplete:DEGRADED
movl:mcp_ambiguous:INFO
mopen:mcp_ambiguous:INFO"
# sev_check <table>: prints "<mismatches> <detail>" over the rows whose fixture
# actually ran. A fixture that produced no verdict line is reported, never skipped.
sev_check() {
  local n=0 det="" row tag want line fb db val fired
  while IFS=: read -r tag row want; do
    [ -n "$tag" ] || continue
    [ -f "$T/$tag.rc" ] || { n=$((n+1)); det="$det $tag:no-fixture"; continue; }
    line=$(V "$tag"); [ -n "$line" ] || { n=$((n+1)); det="$det $tag:no-verdict"; continue; }
    val=$(tok "$line" "$row"); fb=$(tok "$line" failed_by); db=$(tok "$line" degraded_by)
    fired=0
    case $val in
      __absent__|n/a) fired=0;;
      ''|*[!0-9]*) [ "$val" != ok ] && fired=1;;          # a status row: not ok means fired
      *) [ "$val" -gt 0 ] && fired=1;;                    # a count row
    esac
    [ "$fired" = 1 ] || { n=$((n+1)); det="$det $tag/$row:not-fired($val)"; continue; }
    case $want in
      FAIL)     [ "$(R "$tag")" = 1 ] && [ "$(inlist "$fb" "$row")" = 1 ] || { n=$((n+1)); det="$det $tag/$row:want-FAIL-got(rc=$(R "$tag") failed_by=$fb)"; };;
      DEGRADED) [ "$(R "$tag")" = 2 ] && [ "$(inlist "$db" "$row")" = 1 ] && [ "$(inlist "$fb" "$row")" = 0 ] || { n=$((n+1)); det="$det $tag/$row:want-DEGRADED-got(rc=$(R "$tag") degraded_by=$db failed_by=$fb)"; };;
      INFO)     [ "$(inlist "$fb" "$row")" = 0 ] && [ "$(inlist "$db" "$row")" = 0 ] || { n=$((n+1)); det="$det $tag/$row:want-INFO-got(failed_by=$fb degraded_by=$db)"; };;
      *) n=$((n+1)); det="$det $tag/$row:bad-expectation";;
    esac
  done <<EOSEV
$1
EOSEV
  printf '%s %s' "$n" "${det# }"
}
SEVN=$(printf '%s\n' "$SEVTAB" | grep -c .)
if [ -z "$(V clean)" ]; then
  # sw-verify graded nothing at all (its own self-test refused, which R14
  # reports). Pinning severities against no verdict would add noise pointing
  # away from the real signal.
  skip SEVERITY pass "row severities pinned ($SEVN pins)" "sw-verify produced no verdict line; see R14"
  skip SEVERITY fail "the pin reports a moved grade" "sw-verify produced no verdict line; see R14"
else
r=$(sev_check "$SEVTAB"); mm=${r%% *}
arm SEVERITY pass "every row fired above grades at its pinned severity ($SEVN pins)" "$(z "$mm")" "mismatches=$mm ${r#* }"
# The pin must be able to report a moved grade, or it is an assertion that
# cannot fail. `lost` is pinned DEGRADED here, which is Geiger's G7 reclassified
# by one word; the checker must count exactly that row as a mismatch.
r2=$(sev_check "$(printf '%s\n' "$SEVTAB" | sed 's/^lostrow:lost:FAIL$/lostrow:lost:DEGRADED/')")
mm2=${r2%% *}
arm SEVERITY fail "lost pinned DEGRADED instead of FAIL: the pin reports a mismatch" "$([ "$mm2" = $((mm + 1)) ] && echo 1 || echo 0)" "mismatches=$mm2 (clean run $mm) ${r2#* }"
fi

exit 0

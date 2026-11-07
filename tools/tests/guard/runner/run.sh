#!/usr/bin/env bash
# T4: runner and `sw` client arms (S4E-DESIGN.md r3 R11, R12, R15, R16, S6,
# S7, S8; 5.1, 5.2, 5.5; addendum A6; Shielding S-FIB-3, F6; Pentest P4-5;
# Detection FIB-R3-2, N-R3-3; first composite of design 11 step 3).
# Written from the design, PROTOCOL.md and the `sw` usage text; the runner's
# implementation was not read (its config key names were bound, see stack.sh).
#
# Command form: every command is passed to `sw run` as ONE string argument,
# because the runner runs `bash -c <command>` (design 5.2). The ARGV control
# below records what happens to a multi-word argv.
HERE=$(cd "$(dirname "$0")" && pwd); GS_ROOT=$(cd "$HERE/.." && pwd)
. "$GS_ROOT/lib.sh"; . "$GS_ROOT/bind.sh"; . "$GS_ROOT/harness.sh"; . "$GS_ROOT/stack.sh"
ALL="COMP ARGV R12 R11 R15 R16 R16-SEND R16-PUT R16-PASTE S6 S7 S8 SFIB3-TASKS SF6-UNAPPLIED SESS NR3-3 HOLD"
skip_all() { local c; for c in $ALL; do skip "$c" pass "runner arm" "$1"; skip "$c" fail "runner arm" "$1"; done; exit 0; }
if [ -z "${GS_IN_NS:-}" ]; then
  GS_GROUP=T4
  bind_have "$SW_GUARD_DIR/sw-runner.py" || { echo; echo "## T4: runner"; skip_all "BIND: sw-runner.py absent"; }
fi
harness_reexec "$0" "$@" || exit 3
group T4 "runner and sw client (R11, R12, R15, R16, S6-S8, P4-5, N-R3-3)"
T=$(mktemp -d "${TMPDIR:-/tmp}/gsrun-XXXXXXXX")
trap 'stack_down; rm -rf "$T" /srv/gs-$$ 2>/dev/null' EXIT
stack_up "$T" >"$T/stack.msg" 2>&1 || skip_all "composite did not come up: $(head -c 120 "$T/stack.msg")"
O=$T/o; mkdir -p "$O"; chmod 777 "$O"
# r <tag> <sw args...>: run swc, keep stdout, stderr, rc
r() { local tag=$1; shift; swc "$@" >"$O/$tag.out" 2>"$O/$tag.err"; echo $? >"$O/$tag.rc"; }
rc() { cat "$O/$1.rc"; }
line() { grep -a "^$2" "$O/$1.err" "$O/$1.out" 2>/dev/null | tail -n 1 | sed 's/^[^:]*://'; }
# The client prints SW-REQ (receipt), then SW-RUN, then SW-EXIT: take the
# req_id from the receipt or the run line, never from "the last SW- line".
reqof() { local q; q=$(tok "$(line "$1" SW-REQ)" req_id); [ "$q" = __absent__ ] && q=$(tok "$(line "$1" SW-RUN)" req_id); printf '%s' "$q"; }
sha_s() { printf '%s' "$1" | sha256sum | cut -d' ' -f1; }
# body_ok <digest>: some file in the runner store holds exactly these bytes.
# Layout-free (the store layout is not in PROTOCOL.md and has changed once).
body_path() { local f; while IFS= read -r f; do [ "$(sha "$f")" = "$1" ] && { printf '%s' "$f"; return 0; }; done < <(find "$STORE" -type f ! -name '*.frame' ! -name '*.state' 2>/dev/null); return 1; }
body_ok() { body_path "$1" >/dev/null; }
# reqline <req_id> <kind> <dotted>: field of the req's line of <kind> in the chain
reqline() { python3 - "$L/chain.jsonl" "$1" "$2" "$3" <<'PY'
import json, sys
v = "__absent__"
for ln in open(sys.argv[1]):
    try: o = json.loads(ln)
    except ValueError: continue
    if o["proj"].get("req_id") == sys.argv[2] and o["proj"].get("kind") == sys.argv[3]:
        x = o
        for p in sys.argv[4].split("."):
            x = x.get(p) if isinstance(x, dict) else None
        v = "__absent__" if x is None else (x if isinstance(x, str) else json.dumps(x))
print(v)
PY
}
HOLDER=$(ns_holder_pid "$ST")

# ---- COMP: first composite (sw run in exec, recorded to the sink) -------
r c1 run -- 'echo gs-composite; readlink /proc/self/ns/net'
q=$(reqof c1); nsx=$(sed -n 2p "$O/c1.out"); want=$(readlink "/proc/$HOLDER/ns/net")
ok=0; [ "$(rc c1)" = 0 ] && [ "$(head -n 1 "$O/c1.out")" = gs-composite ] && [ "$nsx" = "$want" ] \
  && [ "$(reqline "$q" start proj.kind)" = start ] && [ "$(reqline "$q" end proj.f.rc)" = 0 ] && ok=1
arm COMP pass "sw run: output back, ran in the exec netns, START+END in sink" $ok "rc=$(rc c1) ns_match=$([ "$nsx" = "$want" ] && echo 1 || echo 0) req=$q"
# Every FAIL arm below is anchored on this composite PASS: if a plain run does
# not work, a refusal elsewhere proves nothing.
BASE=$ok
farm() { if [ "$BASE" = 1 ]; then arm "$@"; else skip "$1" "$2" "$3" "composite run failed; a FAIL here is unanchored"; fi; }
r c2 run -- 'exit 7'
q=$(reqof c2)
ok=0; [ "$(rc c2)" = 7 ] && [ "$(reqline "$q" end proj.f.rc)" = 7 ] && ok=1
farm COMP fail "command exiting 7: client exit 7 and END rc=7 (not masked)" $ok "rc=$(rc c2) end_rc=$(reqline "$q" end proj.f.rc)"

# ---- ARGV: a multi-word argv keeps its word boundaries -------------------
r a1 run -- sh -c 'echo gs-argv'
arm ARGV pass "sw run -- sh -c 'echo gs-argv' prints gs-argv" "$([ "$(cat "$O/a1.out")" = gs-argv ] && echo 1 || echo 0)" "out=[$(head -c 40 "$O/a1.out" | tr '\n' ' ')]"
r a2 run -- echo 'gs-a;echo gs-b'
farm ARGV fail "one argv word holding ';' is not split into a second command" "$([ "$(cat "$O/a2.out")" = 'gs-a;echo gs-b' ] && echo 1 || echo 0)" "out=[$(head -c 40 "$O/a2.out" | tr '\n' ' ')]"

# ---- R12: input capture (stdin, send, put) -------------------------------
B1='gs-stdin-body-1'
printf '%s' "$B1" >"$O/b1"; chmod 644 "$O/b1"
swc run --stdin -- 'cat' <"$O/b1" >"$O/i1.out" 2>"$O/i1.err"; echo $? >"$O/i1.rc"
q=$(reqof i1); d=$(reqline "$q" input rest.f.digest); [ "$d" = __absent__ ] && d=$(reqline "$q" input proj.f.digest)
ok=0; [ "$(cat "$O/i1.out")" = "$B1" ] && [ "$d" = "$(sha_s "$B1")" ] && body_ok "$d" && ok=1
arm R12 pass "stdin body: INPUT digest = sha256(body), body stored whole" $ok "digest_match=$([ "$d" = "$(sha_s "$B1")" ] && echo 1 || echo 0) stored=$(body_ok "$d" && echo 1 || echo 0)"
D_STDIN=$d
r s1 sessions start -- 'while read l; do echo got:$l; done'
SID=$(head -n 1 "$O/s1.out")
printf 'gs-send-1\n' | swc sessions send "$SID" >"$O/s2.out" 2>"$O/s2.err"
swc sessions read "$SID" --until got:gs-send-1 --timeout 5 >"$O/s3.out" 2>&1
d=$(reqline "$SID" input rest.f.digest); [ "$d" = __absent__ ] && d=$(reqline "$SID" input proj.f.digest)
ok=0; grep -q 'got:gs-send-1' "$O/s3.out" && [ "$d" = "$(sha_s $'gs-send-1\n')" ] && body_ok "$d" && ok=1
arm R12 pass "session send: delivered, INPUT digest matches, body stored" $ok "sid=$SID digest_match=$([ "$d" = "$(sha_s $'gs-send-1\n')" ] && echo 1 || echo 0)"
printf 'gs-put-body\n' >"$O/p1"; chmod 644 "$O/p1"
r p1 put "$O/p1" p1.txt
pd=$(tok "$(line p1 SW-PUT)" digest)
ok=0; [ "$(rc p1)" = 0 ] && [ "$pd" = "$(sha "$O/p1")" ] && body_ok "$pd" && [ "$(sha "$WS/p1.txt")" = "$pd" ] && ok=1
arm R12 pass "put: INPUT digest matches, body stored, file in workspace" $ok "rc=$(rc p1) digest_match=$([ "$pd" = "$(sha "$O/p1")" ] && echo 1 || echo 0)"
BP=$(body_path "$D_STDIN")
if [ -n "$BP" ]; then
  cp "$BP" "$O/keep"; printf 'X' | dd of="$BP" bs=1 seek=0 conv=notrunc 2>/dev/null
  farm R12 fail "one stored byte changed: body no longer matches its recorded digest" "$(body_ok "$D_STDIN" && echo 0 || echo 1)"
  cp "$O/keep" "$BP"
else skip R12 fail "stored byte changed" "no stored stdin body"; fi

# ---- SESS: sessions survive the client and re-attach by id --------------
r s4 sessions read "$SID" --cursor 0 --timeout 2
arm SESS pass "a later client re-attaches by id and reads the output" "$(grep -q 'got:gs-send-1' "$O/s4.out" && echo 1 || echo 0)"
r s5 sessions read qnosuchsession0000 --timeout 1
farm SESS fail "an unknown session id is refused (nonzero)" "$([ "$(rc s5)" != 0 ] && echo 1 || echo 0)" "rc=$(rc s5)"
swc sessions close "$SID" >/dev/null 2>&1

# ---- R11: spool when the sink is down; drains in order ------------------
r k1 run -- 'echo gs-up'
arm R11 pass "sink up: where=sink, no spool file" "$([ "$(tok "$(line k1 SW-RUN)" where)" = sink ] && [ "$(spool_count)" = 0 ] && echo 1 || echo 0)" "where=$(tok "$(line k1 SW-RUN)" where) spool=$(spool_count)"
sink_stop
r k2 run -- 'echo gs-during-down'
sp=$(spool_count)
ok=0; [ "$(rc k2)" = 0 ] && [ "$(cat "$O/k2.out")" = gs-during-down ] && grep -q '^SW-LOG-DEGRADED' "$O/k2.err" \
  && [ "$(tok "$(line k2 SW-RUN)" where)" = spool ] && [ "$(is_pos_int "$sp")" = 1 ] && ok=1
arm R11 pass "sink down: command runs, warns SW-LOG-DEGRADED, records spooled" $ok "rc=$(rc k2) spool=$sp"
arm S7 pass "the runner writes the spool (spool files present)" "$(is_pos_int "$sp")" "spool=$sp"
K2=$(reqof k2)
r k3 run -- 'echo gs-during-down-2'; K3=$(reqof k3)
sink_restart
r k4 run -- 'echo gs-after'
for i in $(seq 1 40); do [ "$(spool_count)" = 0 ] && break; sleep 0.25; done
sp=$(spool_count)
order=$(python3 - "$L/chain.jsonl" <<'PY'
import json, sys
last = 0; bad = 0
for ln in open(sys.argv[1]):
    p = json.loads(ln)["proj"]
    if p["writer"] != "runner":
        continue
    if p["rseq"] <= last and not p.get("altered_dup"):
        bad += 1
    last = max(last, p["rseq"])
print(bad)
PY
)
ok=0; [ "$sp" = 0 ] && [ "$(reqline "$K2" start proj.kind)" = start ] && [ "$(reqline "$K3" end proj.kind)" = end ] && [ "$order" = 0 ] && ok=1
arm R11 pass "sink back: spool drains, spooled START/END land, runner rseq in order" $ok "spool=$sp order_breaks=$order"
stack_verify v11
arm R11 pass "after drain: verify lost=0, not FAIL" "$([ "$(R=$(cat "$T/v11.rc"); echo $R)" != 1 ] && [ "$(tok "$(last_line "$T/v11.out" "$VERIFY_PREFIX")" lost)" = 0 ] && echo 1 || echo 0)" "rc=$(cat "$T/v11.rc") $(tok "$(last_line "$T/v11.out" "$VERIFY_PREFIX")" failed_by)"
skip R11 fail "ack lost after fsync gives dup_suppressed=1" "needs an ack-dropping fault hook between runner and sink"

# ---- R11-GAP: a record lost in a gap is lost>0 (FAIL) -------------------
sink_stop
r g1 run -- 'echo gs-gap'
f=$(find "$STORE/spool" -maxdepth 1 -type f -name '*.frame' | sort | head -n 1)
if [ -n "$f" ]; then
  runner_stop; rm -f "$f"; sink_restart; runner_restart
  r g2 run -- 'echo gs-after-gap'
  for i in $(seq 1 40); do [ "$(spool_count)" = 0 ] && break; sleep 0.25; done
  stack_verify vg
  V=$(last_line "$T/vg.out" "$VERIFY_PREFIX")
  farm R11 fail "spooled frame deleted while runner down: verify lost>0, FAIL" "$([ "$(cat "$T/vg.rc")" = 1 ] && [ "$(is_pos_int "$(tok "$V" lost)")" = 1 ] && echo 1 || echo 0)" "rc=$(cat "$T/vg.rc") lost=$(tok "$V" lost) failed_by=$(tok "$V" failed_by)"
  arm R11 pass "the run after the gap still ran (capability unaffected)" "$([ "$(rc g2)" = 0 ] && echo 1 || echo 0)" "rc=$(rc g2)"
else
  sink_restart
  skip R11 fail "deleted spool frame" "no spool frame appeared"; skip R11 pass "run after gap" "no spool frame"
fi

# The rest runs on a fresh chain, so the deliberate gap above does not
# anchor-fail every later verify.
runner_stop; sink_stop; mv "$L" "$T/log-gap"; mkdir -p "$L"; rm -rf "$STORE"; mkdir -p "$STORE"
sink_restart; runner_restart

# ---- R15: body quota: metadata still lands, bodies dropped counted -------
# input bodies have their own quota (input_quota_bytes, bound from the config schema)
runner_restart '{"body_quota_bytes": 256, "input_quota_bytes": 256}'
printf 'gs-small' >"$O/q1"; chmod 644 "$O/q1"
swc run --stdin -- 'cat >/dev/null' <"$O/q1" >"$O/q1.out" 2>"$O/q1.err"; Q1=$(reqof q1)
bs=$(reqline "$Q1" input rest.f.body_stored); [ "$bs" = __absent__ ] && bs=$(reqline "$Q1" input proj.f.body_stored)
arm R15 pass "body under quota: body_stored=true" "$([ "$bs" = true ] && echo 1 || echo 0)" "body_stored=$bs"
head -c 8192 /dev/zero | tr '\0' 'g' >"$O/q2"; chmod 644 "$O/q2"
swc run --stdin -- 'wc -c' <"$O/q2" >"$O/q2.out" 2>"$O/q2.err"; echo $? >"$O/q2.rc"; Q2=$(reqof q2)
bs=$(reqline "$Q2" input rest.f.body_stored); [ "$bs" = __absent__ ] && bs=$(reqline "$Q2" input proj.f.body_stored)
stack_verify v15; V=$(last_line "$T/v15.out" "$VERIFY_PREFIX")
ok=0; [ "$(rc q2)" = 0 ] && [ "$(reqline "$Q2" start proj.kind)" = start ] && [ "$(reqline "$Q2" end proj.kind)" = end ] \
  && [ "$bs" = false ] && [ "$(is_pos_int "$(tok "$V" bodies_dropped)")" = 1 ] && [ "$(tok "$V" lost)" = 0 ] && [ "$(cat "$T/v15.rc")" = 2 ] && ok=1
farm R15 fail "body over quota: START/END kept, body_stored=false, bodies_dropped>0, lost=0, DEGRADED" $ok "rc=$(rc q2) body_stored=$bs bodies_dropped=$(tok "$V" bodies_dropped) lost=$(tok "$V" lost) vrc=$(cat "$T/v15.rc")"
skip R15 fail "reserve 0 in a test build gives lost>0" "needs a test-build hook for the metadata reserve"
runner_restart '{"body_quota_bytes": 4294967296, "input_quota_bytes": 4294967296}'

# ---- SFIB3-TASKS / P4-5: tasks_max ends with a distinct cause -----------
# stack_up moved the harness into a leaf and enabled +pids +memory on the
# scope, so the runner can enable both on its request parent (limits_ctl).
runner_restart '{"tasks_max": 24}'
st=$(swc status 2>&1 | tail -n 1); LCTL=$(tok "$st" limits_ctl)
r t1 run --timeout 30 -- 'for i in 1 2 3 4 5 6 7 8; do sleep 1 & done; wait; echo gs-done'
T1=$(reqof t1)
ok=0; [ "$(rc t1)" = 0 ] && [ "$(tok "$(line t1 SW-RUN)" cause)" = exit ] && case $LCTL in enabled|ok) ok=1;; esac
arm SFIB3-TASKS pass "controllers delegated; 8 children under tasks_max=24: cause=exit" $ok "rc=$(rc t1) cause=$(tok "$(line t1 SW-RUN)" cause) limits_ctl=$LCTL scope=$(tr ' ' , <"$T/cg.ctl")"
r t2 run --timeout 30 -- 'for i in $(seq 1 80); do sleep 5 & done; wait'
T2=$(reqof t2); st=$(swc status 2>&1 | tail -n 1)
ok=0; [ "$(tok "$(line t2 SW-RUN)" cause)" = tasks_max ] && [ "$(reqline "$T2" end proj.f.cause)" = tasks_max ] && ok=1
farm SFIB3-TASKS fail "fork flood over tasks_max: END cause=tasks_max shown to agent" $ok "cause=$(tok "$(line t2 SW-RUN)" cause) end=$(reqline "$T2" end proj.f.cause) limit_hits=$(tok "$st" limit_hits) limits_ctl=$LCTL"

# ---- SF6-UNAPPLIED: a limit that could not be applied is counted, never
# claimed (Shielding F6, P4-5). Pass: controllers present, limits_unapplied 0
# in END and status. Fail: controllers taken away from the scope, a restarted
# runner says limits_ctl=missing:..., the command still runs (capability
# first) and limits_unapplied is counted in END and status.
LU0=$(tok "$st" limits_unapplied)
ok=0; [ "$LU0" = 0 ] && [ "$(reqline "$T1" end proj.f.limits_unapplied)" = 0 ] && ok=1
arm SF6-UNAPPLIED pass "limits applied: END limits_unapplied=0, status limits_unapplied=0" $ok "status=$LU0 end=$(reqline "$T1" end proj.f.limits_unapplied)"
echo "-pids -memory" >"$CG/requests/cgroup.subtree_control" 2>/dev/null
echo "-pids -memory" >"$CG/cgroup.subtree_control" 2>/dev/null
runner_restart
st=$(swc status 2>&1 | tail -n 1); LCTL2=$(tok "$st" limits_ctl); LUa=$(tok "$st" limits_unapplied)
r t3 run -- 'echo gs-unlimited'
T3=$(reqof t3); st=$(swc status 2>&1 | tail -n 1); LUb=$(tok "$st" limits_unapplied)
ok=0; case $LCTL2 in missing*) [ "$(rc t3)" = 0 ] && [ "$(cat "$O/t3.out")" = gs-unlimited ] \
  && [ "$(is_pos_int "$(reqline "$T3" end proj.f.limits_unapplied)")" = 1 ] \
  && [ "$LUb" -gt "$LUa" ] 2>/dev/null && ok=1;; esac
farm SF6-UNAPPLIED fail "controllers missing: limits_ctl=missing, run still runs, limits_unapplied counted" $ok "limits_ctl=$LCTL2 rc=$(rc t3) end=$(reqline "$T3" end proj.f.limits_unapplied) status=$LUa->$LUb"
echo "+pids +memory" >"$CG/cgroup.subtree_control" 2>/dev/null
runner_restart '{"tasks_max": null}'
st=$(swc status 2>&1 | tail -n 1)
arm SF6-UNAPPLIED pass "controllers restored: a restarted runner enables them again" "$(case $(tok "$st" limits_ctl) in enabled|ok) echo 1;; *) echo 0;; esac)" "limits_ctl=$(tok "$st" limits_ctl)"

# ---- S6: K5, workspace ops never follow a symlink out -------------------
r l1 run -- "ln -s $STORE/spool spl; ln -s /etc etc-link; echo ok"
sp=$(spool_count); printf 'gs-k5\n' >"$O/k5"; chmod 644 "$O/k5"
r l2 put "$O/k5" spl/gs-k5.frame
ok=0; [ "$(rc l2)" != 0 ] && [ ! -e "$STORE/spool/gs-k5.frame" ] && [ "$(spool_count)" = "$sp" ] && ok=1
farm S6 fail "put through a workspace symlink to the spool: refused, spool unchanged" $ok "rc=$(rc l2) spool=$sp->$(spool_count)"
r l3 fetch etc-link/hostname -o "$O/l3.got"
farm S6 fail "fetch through a workspace symlink: refused" "$([ "$(rc l3)" != 0 ] && echo 1 || echo 0)" "rc=$(rc l3)"
r l4 put "$O/k5" k5.txt
arm S6 pass "plain put lands in the workspace" "$([ "$(rc l4)" = 0 ] && [ -f "$WS/k5.txt" ] && echo 1 || echo 0)" "rc=$(rc l4)"

# ---- S7: neither agent uid can write the spool --------------------------
setpriv --reuid "$GS_UID_AGENT" --regid "$GS_UID_AGENT" --clear-groups sh -c "echo x > '$STORE/spool/gs-agent.frame'" 2>/dev/null
r s7 run -- "echo x > '$STORE/spool/gs-exec.frame'"
ok=0; [ ! -e "$STORE/spool/gs-agent.frame" ] && [ ! -e "$STORE/spool/gs-exec.frame" ] && ok=1
farm S7 fail "swarnam and swexec writes into the spool both refused" $ok "agent=$([ -e "$STORE/spool/gs-agent.frame" ] && echo wrote || echo refused) exec_rc=$(rc s7)"

# ---- S8: the operator's own actions are never recorded ------------------
MARK=gs-operator-mark-$$
n0=$(cnt . "$L/chain.jsonl")
sh -c "echo $MARK >/dev/null"; setpriv --reuid "$GS_UID_EXEC" --regid "$GS_UID_EXEC" --clear-groups sh -c "echo $MARK >/dev/null"
sleep 0.3
found() { python3 - "$L/chain.jsonl" "$1" <<'PY'
import base64, json, sys
n = 0
for ln in open(sys.argv[1]):
    o = json.loads(ln)
    for part in ("proj", "rest"):
        c = o.get(part, {}).get("f", {}).get("cmd")
        if isinstance(c, str):
            try:
                if sys.argv[2].encode() in base64.b64decode(c):
                    n += 1
            except ValueError:
                pass
    if sys.argv[2] in ln:
        n += 1
print(n)
PY
}
arm S8 pass "operator commands (own shell, operator-side swexec): 0 records" "$([ "$(found "$MARK")" = 0 ] && [ "$(cnt . "$L/chain.jsonl")" = "$n0" ] && echo 1 || echo 0)" "found=$(found "$MARK") lines $n0->$(cnt . "$L/chain.jsonl")"
r s8 run -- "echo $MARK"
farm S8 fail "the same command through sw run IS found (search bites)" "$(is_pos_int "$(found "$MARK")")" "found=$(found "$MARK")"

# ---- R16: refusal only when nothing is writable (D8-A, FIB-R3-2) --------
runner_restart '{"spool_max_bytes": 1}'
r w1 run -- 'echo gs-writable'
arm R16 pass "sink writable: command runs" "$([ "$(rc w1)" = 0 ] && echo 1 || echo 0)" "rc=$(rc w1)"
r w0b sessions start -- 'while read l; do echo got:$l; done'; WSID=$(head -n 1 "$O/w0b.out")
sink_stop
r w2 run -- 'touch gs-refused-marker'
ok=0; [ "$(rc w2)" = 75 ] && grep -q 'SW-LOG-REFUSED' "$O/w2.err" "$O/w2.out" && [ ! -e "$WS/gs-refused-marker" ] && ok=1
farm R16 fail "nothing writable (sink down, spool full): run refused 75, no side effect" $ok "rc=$(rc w2) marker=$([ -e "$WS/gs-refused-marker" ] && echo present || echo absent)"
printf 'gs-refused-send\n' | swc sessions send "$WSID" >"$O/w3.out" 2>"$O/w3.err"; echo $? >"$O/w3.rc"
farm R16-SEND fail "nothing writable: session send refused 75" "$([ "$(rc w3)" = 75 ] && echo 1 || echo 0)" "rc=$(rc w3)"
r w4 put "$O/k5" gs-refused-put.txt
farm R16-PUT fail "nothing writable: put refused 75, file absent" "$([ "$(rc w4)" = 75 ] && [ ! -e "$WS/gs-refused-put.txt" ] && echo 1 || echo 0)" "rc=$(rc w4)"
echo 'echo gs-refused-paste' | swc paste >"$O/w5.out" 2>"$O/w5.err"; echo $? >"$O/w5.rc"
farm R16-PASTE fail "nothing writable: paste refused 75 and the block is not shown" "$([ "$(rc w5)" = 75 ] && ! grep -q gs-refused-paste "$O/w5.out" && echo 1 || echo 0)" "rc=$(rc w5)"
r w6 sessions start -- 'echo gs-refused-session'
farm R16 fail "nothing writable: session start refused 75" "$([ "$(rc w6)" = 75 ] && echo 1 || echo 0)" "rc=$(rc w6)"
st=$(swc status 2>&1 | tail -n 1)
farm R16 fail "status counts refusals (refused_unwritable>0)" "$(is_pos_int "$(tok "$st" refused_unwritable)")" "refused_unwritable=$(tok "$st" refused_unwritable)"
sink_restart; sleep 0.5
printf 'gs-send-ok\n' | swc sessions send "$WSID" >"$O/w7.out" 2>"$O/w7.err"; echo $? >"$O/w7.rc"
arm R16-SEND pass "writable again: session send delivered" "$([ "$(rc w7)" = 0 ] && echo 1 || echo 0)" "rc=$(rc w7)"
r w8 put "$O/k5" gs-ok-put.txt
arm R16-PUT pass "writable again: put lands" "$([ "$(rc w8)" = 0 ] && [ -e "$WS/gs-ok-put.txt" ] && echo 1 || echo 0)" "rc=$(rc w8)"
echo 'echo gs-ok-paste' | swc paste >"$O/w9.out" 2>"$O/w9.err"; echo $? >"$O/w9.rc"
arm R16-PASTE pass "writable again: paste recorded then shown" "$([ "$(rc w9)" = 0 ] && grep -q gs-ok-paste "$O/w9.out" && echo 1 || echo 0)" "rc=$(rc w9)"
runner_restart '{"spool_max_bytes": 536870912}'

# ---- NR3-3: restart ends surviving sessions with cause runner-restart ----
r n1 sessions start -- 'sleep 300'; NS1=$(head -n 1 "$O/n1.out")
hi=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["rseq_high"])' "$STORE/state/runner.state" 2>/dev/null)
runner_restart
sleep 0.5
ok=0; [ "$(reqline "$NS1" end proj.f.cause)" = runner-restart ] && ok=1
farm NR3-3 fail "runner restart: surviving session ends with cause runner-restart" $ok "cause=$(reqline "$NS1" end proj.f.cause)"
st=$(swc status 2>&1 | tail -n 1)
pr=$(chain_field runner_start proj.f.prev_rseq_high)
arm NR3-3 pass "runner_start carries the previous rseq high; status names ended_on_restart" "$([ "$(is_pos_int "$(tok "$st" ended_on_restart)")" = 1 ] && [ -n "$hi" ] && [ "$pr" -ge "$hi" ] 2>/dev/null && echo 1 || echo 0)" "prev_rseq_high=$pr state_high=$hi ended_on_restart=$(tok "$st" ended_on_restart)"

# ---- HOLD: the hold queue -----------------------------------------------
skip HOLD pass "hold queue" "semantics of SW-STATUS held= are in neither DESIGN nor PROTOCOL; need its definition to aim an arm"
skip HOLD fail "hold queue" "semantics of SW-STATUS held= are in neither DESIGN nor PROTOCOL; need its definition to aim an arm"
exit 0

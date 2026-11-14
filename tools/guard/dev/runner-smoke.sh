#!/usr/bin/env bash
# runner-smoke: author's rootless smoke of the FIRST COMPOSITE (C4 runner and
# `sw` client, C7 MCP relay) on top of C2 sink, C3 namespaces and C5 verify.
# Not the T4/T7 suites (the test author owns tools/tests/guard/).
#
# Brings up, inside `unshare --user` with the subordinate range (newuidmap)
# and a systemd user scope (delegated cgroup subtree), the same stack as
# dev/ns-smoke.sh plus the sink (own leaf cgroup) and the runner (own leaf
# cgroup, the only sink writer row), then drives the agent's `sw` client as a
# second uid in the agent namespace. Uids inside the harness:
#   0 operator/root stand-in (sink, runner, sw-ns)   2000 swexec
#   2100 swarnam (agent)                             2200 swrelay
# Addresses: RFC 5737 documentation ranges and the sw-ns link plan only.
#
# Every control shows both verdicts. One line per arm:
#   ARM <name> want=<v> got=<v> ok|MISMATCH
# Last line: RUNNER-SMOKE verdict=PASS|FAIL arms=<n> pinned=<n> mismatches=<n>
# (PASS needs mismatches=0 AND arms equal to the pinned total: Geiger F1)
# Exit status = mismatches (capped at 100); 3 = harness could not start.
# KEEP=1 prints the runner and sink logs at the end. SW_RUNNER=<mutated copy of
# sw-runner.py> runs every arm against it (dev/runner-mutants.sh); SW_NS=<mutated
# copy of sw-ns.py> likewise, and prints the sha256 of the copy that landed.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
SRC=$(cd "$HERE/.." && pwd)

if [ "${SW_RUNNER_SMOKE_INNER:-}" != 1 ]; then
  me=$(id -un)
  su=$(awk -F: -v u="$me" '$1==u{print $2":"$3; exit}' /etc/subuid)
  sg=$(awk -F: -v u="$me" '$1==u{print $2":"$3; exit}' /etc/subgid)
  if [ -z "$su" ] || [ -z "$sg" ]; then echo "RUNNER-SMOKE verdict=FAIL reason=no_subordinate_ids"; exit 3; fi
  wrap=()
  if command -v systemd-run >/dev/null && systemd-run --user --scope -q true 2>/dev/null; then
    wrap=(systemd-run --user --scope -q -p Delegate=yes --)
  fi
  SW_RUNNER_SMOKE_INNER=1 exec "${wrap[@]}" unshare --user \
    --map-users="0:$(id -u):1" --map-users="1:${su%%:*}:${su##*:}" \
    --map-groups="0:$(id -g):1" --map-groups="1:${sg%%:*}:${sg##*:}" \
    --net --mount -- "$0" "$@"
fi

# ---------------------------------------------------------------- harness ---
EXU=2000; AGU=2100; RLU=2200; SUB=3000:60000
mount -t tmpfs swharness /mnt || { echo "RUNNER-SMOKE verdict=FAIL reason=no_tmpfs"; exit 3; }
T=/mnt; G=$T/g; RUN=$T/run; WS=$T/ws; FX=$T/fx; SOCKD=$T/sock
LOG=$T/log; STORE=$T/store
mkdir -p "$G/dev" "$RUN" "$WS" "$FX" "$SOCKD" "$LOG" "$STORE"
mount -t tmpfs -o size=48m swlog "$LOG"
mount -t tmpfs -o size=96m swstore "$STORE"
for f in sw sw-runner.py swcommon.py swwindow.py sw-ns.py sw-sinkd.py sw-verify.py sw-mcp-relay.py; do cp "$SRC/$f" "$G/"; done
[ -n "${SW_RUNNER:-}" ] && cp "$SW_RUNNER" "$G/sw-runner.py"   # mutated copy: proves the arms bite
[ -n "${SW_CLIENT:-}" ] && cp "$SW_CLIENT" "$G/sw"               # mutated client copy
if [ -n "${SW_COMMON:-}" ]; then cp "$SW_COMMON" "$G/swcommon.py"   # a schema registry under test, or a mutant
  echo "SW-COMMON-OVERRIDE landed_sha256=$(sha256sum < "$G/swcommon.py" | cut -c1-64)"; fi
# a mutated sw-ns.py (the exec-join wrapper every request runs under); the line
# printed is what LANDED in the harness, read back from the copy the runner uses
if [ -n "${SW_NS:-}" ]; then cp "$SW_NS" "$G/sw-ns.py"; echo "SW-NS-OVERRIDE landed_sha256=$(sha256sum < "$G/sw-ns.py" | cut -c1-64)"; fi
cp "$SRC/dev/synthetic-ruleset.nft" "$G/dev/"
chmod -R a+rX "$G"; chmod 711 "$SOCKD"
mkdir -p "$WS/tools"; cp "$SRC/dev/stub-kali-mcp.py" "$WS/tools/"
chown -R $EXU:$EXU "$WS"; chmod 700 "$WS"; chmod 755 "$WS/tools"; chmod 644 "$WS/tools/"*
chmod 700 "$LOG"
mount --make-rprivate /

ARMS=0; BAD=0
arm() { ARMS=$((ARMS+1))
  if [ "$2" = "$3" ]; then echo "ARM $1 want=$2 got=$3 ok"; else echo "ARM $1 want=$2 got=$3 MISMATCH"; BAD=$((BAD+1)); fi; }
PIDS=(); SINK=; RUNNER=; RELAY=
cleanup() {
  for p in $RELAY $RUNNER $SINK "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
  python3 -I "$G/sw-ns.py" down --run "$RUN" >/dev/null 2>&1
  if [ -n "${KEEP:-}" ]; then echo "--- runner.log"; cat "$T/runner.log"; echo "--- sink.log"; cat "$T/sink.log"; fi
}
trap cleanup EXIT

# fixtures: internet side and competition side (as ns-smoke)
mkns() { unshare --net sleep infinity >/dev/null 2>&1 & local p=$!; PIDS+=($p); sleep 0.2; touch "$FX/$1"; mount --bind /proc/$p/ns/net "$FX/$1"; }
mkns inet; mkns comp
nsx() { nsenter --net="$FX/$1" -- "${@:2}"; }
ip link add wan0 type veth peer name wan0p netns "$FX/inet" || { echo "RUNNER-SMOKE verdict=FAIL reason=fixture_veth"; exit 3; }
ip link add comp0 type veth peer name comp0p netns "$FX/comp"
ip addr add 203.0.113.2/24 dev wan0; ip link set wan0 up; ip route add default via 203.0.113.1
ip addr add 192.0.2.1/24 dev comp0; ip link set comp0 up
nsx inet ip addr add 203.0.113.1/24 dev wan0p; nsx inet ip link set wan0p up; nsx inet ip link set lo up
nsx comp ip link set lo up; nsx comp ip link set comp0p up
for a in 192.0.2.10 192.0.2.20; do nsx comp ip addr add $a/24 dev comp0p; done
nsx inet ip route add 169.254.73.0/29 via 203.0.113.2
nsx comp ip route add 169.254.73.0/29 via 192.0.2.1
listen() { nsenter --net="$FX/$1" socat TCP-LISTEN:"$3",bind="$2",fork,reuseaddr SYSTEM:"echo hit" >/dev/null 2>&1 & PIDS+=($!); }
listen inet 203.0.113.1 8080; listen comp 192.0.2.10 8080; listen comp 192.0.2.20 8080

# cgroups: harness -> sup; sink, runner leaves; request parent with controllers
CGP=$(sed -n 's/^0:://p' /proc/self/cgroup); CG=/sys/fs/cgroup$CGP
mkdir -p "$CG/sup" && for p in $(cat "$CG/cgroup.procs"); do echo "$p" > "$CG/sup/cgroup.procs" 2>/dev/null; done
echo "+pids +memory" > "$CG/cgroup.subtree_control" 2>/dev/null
mkdir -p "$CG/sink" "$CG/rn" "$CG/req" "$CG/other"
echo "+pids +memory" > "$CG/req/cgroup.subtree_control" || { echo "RUNNER-SMOKE verdict=FAIL reason=no_cgroup_delegation"; exit 3; }
echo 0 > "$CG/req/memory.swap.max" 2>/dev/null   # host unit setting (MemorySwapMax), so a hog OOMs instead of swapping
in_cg() { local c="$1"; shift; bash -c 'echo $$ > "$0/cgroup.procs" && exec "$@"' "$c" "$@"; }

# namespaces and the synthetic ruleset (C3)
python3 -I "$G/sw-ns.py" up --run "$RUN" --uid $EXU --gid $EXU --workspace "$WS" --subuid $SUB | tail -1
python3 -I "$G/sw-ns.py" load --run "$RUN" --ruleset "$G/dev/synthetic-ruleset.nft" | tail -1

# sink (C2) and runner (C4) configuration
cat > "$T/sink.json" <<J
{"necromancer_id":"fixture-necro","machine_label":"fixture-laptop","swarm":"swarnam",
 "launch_session":"s1","feed_argv":"digest","hb_s":2,"reserve_bytes":0,
 "writers":[{"name":"runner","uid":0,"cgroup":"$CGP/rn"}]}
J
cat > "$T/runner.json" <<J
{"socket":"$SOCKD/runner.sock","sink_socket":"$SOCKD/sink.sock","store":"$STORE",
 "ns_run":"$RUN","ns_tool":"$G/sw-ns.py","workspace":"$WS","req_parent":"$CG/req",
 "principals":{"swexec":{"uid":$EXU,"gid":$EXU}},
 "clients":{"agent":$AGU,"relay":$RLU},
 "channels":{"mcp":{"principal":"swexec","host":"127.0.0.1","port":5000,"clients":["relay"],"timeout_s":60}},
 "mode":"DIRECT","hb_s":2,"tasks_max":64,"memory_max":268435456,"reserve_bytes":1048576,"body_quota_bytes":8388608,
 "spool_max_bytes":4194304,"input_quota_bytes":33554432,"sink_timeout_s":1}
J
# 1 when the store mount is read-only as the kernel reports it (the observable the
# refusal arms depend on), else 0. Read from mountinfo, never from mount's exit status.
store_ro() { findmnt -n -o OPTIONS --mountpoint "$STORE" 2>/dev/null | tr , '\n' | grep -cx ro; }
ro_store() { # remount the runner store read-only; name any holder of a writable fd if it is busy
  # A remount races any write the runner has open at that instant (EBUSY), e.g. a
  # body or state file of a call that already answered. Retry until the kernel
  # shows the mount read-only (bounded), so an arm never runs on a writable store
  # it believes is read-only.
  local i
  for i in $(seq 100); do
    mount -o remount,ro "$STORE" 2>/dev/null
    [ "$(store_ro)" = 1 ] && return 0
    sleep 0.05
  done
  echo "   remount ro busy; writable fds on the store:"
  for f in /proc/[0-9]*/fd/*; do t=$(readlink "$f" 2>/dev/null) || continue
    case "$t" in "$STORE"/*) p=${f#/proc/}; p=${p%%/*}; echo "     pid=$p $(tr '\0' ' ' </proc/$p/cmdline | cut -c1-80) -> $t";; esac; done
  return 1
}
start_sink() {
  in_cg "$CG/sink" python3 -I "$G/sw-sinkd.py" --config "$T/sink.json" --log-dir "$LOG" --socket "$SOCKD/sink.sock" >> "$T/sink.log" 2>&1 &
  SINK=$!
  for i in $(seq 50); do [ -S "$SOCKD/sink.sock" ] && grep -q "state=listening" "$T/sink.log" && break; sleep 0.1; done
}
stop_sink() { kill -TERM $SINK 2>/dev/null; wait $SINK 2>/dev/null; SINK=; rm -f "$SOCKD/sink.sock"; }
start_runner() {
  : > "$T/runner.out"
  in_cg "$CG/rn" python3 -I "$G/sw-runner.py" --config "$T/runner.json" > "$T/runner.out" 2>> "$T/runner.log" &
  RUNNER=$!
  for i in $(seq 80); do grep -q "state=listening" "$T/runner.out" && break; sleep 0.1; done
  cat "$T/runner.out" >> "$T/runner.log"
}
stop_runner() { kill -TERM $RUNNER 2>/dev/null; wait $RUNNER 2>/dev/null; RUNNER=; }
asw() { nsenter --net="$RUN/ns/agent/net" setpriv --reuid=$AGU --regid=$AGU --clear-groups \
          env -i PATH=/usr/bin:/bin SW_RUNNER_SOCK="$SOCKD/runner.sock" python3 -I "$G/sw" "$@"; }
rsw() { nsenter --net="$RUN/ns/agent/net" setpriv --reuid=$RLU --regid=$RLU --clear-groups \
          env -i PATH=/usr/bin:/bin SW_RUNNER_SOCK="$SOCKD/runner.sock" python3 -I "$G/sw" "$@"; }
aswt() { local t=$1; shift; timeout "$t" nsenter --net="$RUN/ns/agent/net" setpriv --reuid=$AGU --regid=$AGU --clear-groups \
          env -i PATH=/usr/bin:/bin SW_RUNNER_SOCK="$SOCKD/runner.sock" python3 -I "$G/sw" "$@"; }
aspy() { nsenter --net="$RUN/ns/agent/net" setpriv --reuid=${UID_AS:-$AGU} --regid=${UID_AS:-$AGU} --clear-groups \
          env -i PATH=/usr/bin:/bin python3 -I "$@"; }
VERIFY=(python3 -I "$G/sw-verify.py" --log-dir "$LOG" --state-dir "$STORE/state" --spool "$STORE/spool")
vtok() { grep -o " $1=[^ ]*" <<<"$2" | head -1 | cut -d= -f2; }
spooln() { ls "$STORE/spool" 2>/dev/null | grep -c '\.frame$'; }
# chain query: kinds [req_id] -> count ; field <req_id> <kind> <field>
CQ='import json,sys,base64
recs=[json.loads(l) for l in open(sys.argv[1],"rb").read().split(b"\n") if l]
op=sys.argv[2]
def f(r,k):
    v=r["proj"]["f"].get(k, r["rest"].get("f",{}).get(k))
    return v
if op=="count":
    print(sum(1 for r in recs if r["proj"]["kind"]==sys.argv[3] and (len(sys.argv)<5 or r["proj"]["req_id"]==sys.argv[4])))
elif op=="field":
    xs=[f(r,sys.argv[5]) for r in recs if r["proj"]["req_id"]==sys.argv[3] and r["proj"]["kind"]==sys.argv[4]]
    v=xs[-1] if xs else "none"
    if len(sys.argv)>6 and v not in (None,"none"): v=base64.b64decode(v).decode("latin-1")
    print(v)
elif op=="last":
    xs=[f(r,sys.argv[4]) for r in recs if r["proj"]["kind"]==sys.argv[3] and r["proj"]["writer"]=="runner"]
    print(xs[-1] if xs and xs[-1] is not None else "none")
elif op=="ident":
    r=[r for r in recs if r["proj"]["req_id"]==sys.argv[3]][0]["proj"]
    print(r["necromancer"], r["minion"], r["writer"])'
cq() { python3 -c "$CQ" "$LOG/chain.jsonl" "$@"; }
rid_of() { grep -o 'req_id=q[0-9a-f]*' <<<"$1" | head -1 | cut -d= -f2; }

start_sink; start_runner
head -1 "$T/runner.out"
arm up.sink_listening 1 "$(grep -c 'state=listening' "$T/sink.log")"
arm up.runner_listening 1 "$(grep -c 'state=listening' "$T/runner.out")"
arm up.runner_start_recorded 1 "$(cq count runner_start)"

echo "== first composite: sw run in the exec namespace, recorded, against a fixture in-scope address"
tcp() { echo "timeout 3 bash -c 'exec 3<>/dev/tcp/$1/8080 && head -c 3 <&3'"; }
out=$(asw run --label smoke --minion subagent-a -- "$(tcp 192.0.2.10)" 2>"$T/e"); rc=$?; err=$(cat "$T/e")
R1=$(rid_of "$err"); echo "   $(grep '^SW-RUN ' "$T/e")"
arm composite.inscope_output hit "$out"
arm composite.rc 0 "$rc"
arm composite.start_recorded 1 "$(cq count start "$R1")"
arm composite.end_recorded 1 "$(cq count end "$R1")"
arm composite.cmd_in_record 1 "$(cq field "$R1" start cmd b64 | grep -c '192.0.2.10')"
arm composite.end_rc 0 "$(cq field "$R1" end rc)"
arm composite.stdout_digest "$(printf hit | sha256sum | cut -c1-64)" "$(cq field "$R1" end stdout_digest)"
arm composite.identity "fixture-necro swarnam/fixture-laptop/s1 runner" "$(cq ident "$R1")"
arm composite.minion_claim subagent-a "$(cq field "$R1" start minion_claim)"
arm composite.principal swexec "$(cq field "$R1" start principal)"
out=$(asw run -- "$(tcp 192.0.2.20)" 2>/dev/null); rc=$?
arm composite.offlimits_dropped_through_runner 1 "$([ "$out" != hit ] && [ $rc -ne 0 ] && echo 1 || echo 0)"
arm composite.agent_ns_no_route ERR "$(aspy -c 'import socket
s=socket.socket(); s.settimeout(2)
try: s.connect(("192.0.2.10",8080)); print("OK")
except Exception: print("ERR")')"
out=$(asw run -- 'cut -d: -f3 /proc/self/cgroup; id -u; stat -L -c %i /proc/self/ns/mnt' 2>/dev/null)
arm exec.request_cgroup 1 "$(sed -n 1p <<<"$out" | grep -c "/req/q[0-9a-f]*$")"
arm exec.mapped_root 0 "$(sed -n 2p <<<"$out")"
arm exec.mnt_ns_is_holders "$(stat -L -c %i "$RUN/ns/swexec/mnt")" "$(sed -n 3p <<<"$out")"
arm exec.log_fs_absent 0 "$(asw run -- "test -e $LOG && echo 1 || echo 0" 2>/dev/null)"
arm exec.store_absent 0 "$(asw run -- "test -e $STORE && echo 1 || echo 0" 2>/dev/null)"
# the command gets the kernel's signal dispositions, not the wrapper interpreter's
# (Python ignores SIGPIPE and SIGXFSZ, and an ignore survives exec): a writer
# into a closed pipe dies of SIGPIPE (141), and neither signal reads ignored
# in the command's own shell (read with builtins: awk ignores SIGPIPE itself)
arm exec.sigpipe_sigxfsz_default "141 0" "$(asw run -- 'yes | head -1 >/dev/null; p=${PIPESTATUS[0]}; while read -r k v; do [ "$k" = SigIgn: ] && echo "$p $(( 0x$v & 0x1001000 ))"; done < /proc/$$/status' 2>/dev/null)"

echo "== r2 client ergonomics: quoting (F5), env (F7), reasons (F8), exit source (N1), early id and jobs (F3)"
arm f5.one_arg_is_shell_string "[a][b]" "$(asw run -- "printf '[%s]' a b" 2>/dev/null)"
arm f5.several_args_keep_boundaries "[a b]" "$(asw run -- printf '[%s]' "a b" 2>/dev/null)"
arm f7.pythonunbuffered 1 "$(asw run -- 'echo $PYTHONUNBUFFERED' 2>/dev/null)"
PR='import sys,time; sys.stdout.write("> "); time.sleep(3)'
printf '%s\n' "$PR" > "$T/prompt.py"; chmod 644 "$T/prompt.py"; asw put "$T/prompt.py" prompt.py >/dev/null 2>&1
PS=$(asw sessions start -- 'python3 prompt.py' 2>/dev/null)
arm f7.prompt_visible_in_pipe_session "> " "$(asw sessions read "$PS" --timeout 1.5 2>/dev/null)"
PS2=$(asw sessions start -- 'env -u PYTHONUNBUFFERED python3 prompt.py' 2>/dev/null)
arm f7.prompt_hidden_when_buffered "" "$(asw sessions read "$PS2" --timeout 1.5 2>/dev/null)"
asw sessions close "$PS" >/dev/null 2>&1; asw sessions close "$PS2" >/dev/null 2>&1
big=$(head -c 17000 /dev/zero | tr '\0' 'x')
asw run -- "echo $big" >/dev/null 2>"$T/e"; rc=$?
arm f8.too_long_reason 1 "$(grep '^sw: run:' "$T/e" | grep -c 'why=cmd_too_long limit=16384 use=')"
arm f8.too_long_exit_is_client "70 1" "$rc $(grep -c '^SW-EXIT source=client code=70 why=cmd_too_long' "$T/e")"
asw run -- 'exit 75' >/dev/null 2>"$T/e"; rc=$?
arm n1.command_rc_75_is_command "75 1" "$rc $(tail -1 "$T/e" | grep -c '^SW-EXIT source=command rc=75$')"
asw run -- 'exit 3' >/dev/null 2>"$T/e"; rc=$?
arm n1.exit_line_is_last "3 SW-EXIT" "$rc $(tail -1 "$T/e" | cut -d' ' -f1)"
asw run -- 'sleep 2; echo done' >/dev/null 2>"$T/early" & BG=$!
sleep 0.8
EID=$(rid_of "$(grep '^SW-REQ ' "$T/early")")
arm f3.req_id_before_end 1 "$([ -n "$EID" ] && ! grep -q '^SW-RUN ' "$T/early" && echo 1 || echo 0)"
arm f3.run_listed_live 1 "$(asw jobs 2>/dev/null | grep -c "req_id=$EID mode=run .*state=live")"
wait $BG
arm f3.ended_run_not_listed 0 "$(asw jobs 2>/dev/null | grep -c "req_id=$EID ")"
arm f3.other_clients_runs_not_listed 0 "$(asw run --detach -- 'sleep 3' >/dev/null 2>&1; rsw jobs 2>/dev/null | grep -c 'mode=run')"

echo "== r2 stderr streamed while the run is live, and never cut silently (F4)"
asw run -- 'echo early-err >&2; sleep 2; echo out' >/dev/null 2>"$T/se" & BG=$!
sleep 1.0
arm f4.stderr_visible_while_live 1 "$(grep -c '^early-err$' "$T/se")"
arm f4.stdout_not_yet 0 "$(grep -c '^SW-RUN ' "$T/se")"
wait $BG
timeout 60 nsenter --net="$RUN/ns/agent/net" setpriv --reuid=$AGU --regid=$AGU --clear-groups \
  env -i PATH=/usr/bin:/bin SW_RUNNER_SOCK="$SOCKD/runner.sock" python3 -I "$G/sw" run -- 'head -c 6000000 /dev/zero >&2' 2>"$T/big.err" >/dev/null
BE=$(rid_of "$(grep -a '^SW-REQ ' "$T/big.err")")
arm f4.big_stderr_all_bytes 6000000 "$(tr -cd '\0' < "$T/big.err" | wc -c)"
arm f4.big_stderr_no_cut_line 0 "$(grep -ac 'stderr bytes not kept' "$T/big.err")"
asw read "$BE" --err --timeout 2 2>/dev/null > "$T/late.err"
arm f4.late_reader_told_the_limit 1 "$(grep -ac 'stderr bytes not kept: the runner keeps the last 4194304' "$T/late.err")"

echo "== r2 sessions: --data ends with a newline, --raw does not (F6)"
RS=$(asw sessions start -- 'read -r x; echo "got:$x"' 2>/dev/null)
asw sessions send "$RS" --data hello 2>/dev/null
arm f6.data_newline_answers got:hello "$(asw sessions read "$RS" --until 'got:' --timeout 3 2>/dev/null)"
RS2=$(asw sessions start -- 'read -r x; echo "got:$x"' 2>/dev/null)
asw sessions send "$RS2" --raw --data hello 2>/dev/null
arm f6.raw_sends_exact_bytes "" "$(asw sessions read "$RS2" --until 'got:' --timeout 1.5 2>/dev/null)"
asw sessions close "$RS2" >/dev/null 2>&1

echo "== r2 non-UTF-8 command bytes run as given; spawn failure is an END (Shielding F4)"
RAWC=$'printf \'\xff\xfe\' | od -An -tx1'
out=$(asw run -- "$RAWC" 2>"$T/e"); rc=$?
U8=$(rid_of "$(cat "$T/e")")
arm sf4.raw_bytes_executed "0 ff fe" "$rc $(tr -s ' ' <<<"$out" | sed 's/^ //')"
arm sf4.raw_bytes_recorded "$(printf '%s' "$RAWC" | base64 -w0)" "$(cq field "$U8" start cmd)"
arm sf4.raw_end_recorded 1 "$(cq count end "$U8")"
echo 0 > "$CG/req/pids.max"
timeout 20 nsenter --net="$RUN/ns/agent/net" setpriv --reuid=$AGU --regid=$AGU --clear-groups \
  env -i PATH=/usr/bin:/bin SW_RUNNER_SOCK="$SOCKD/runner.sock" python3 -I "$G/sw" run -- 'echo never' >"$T/o" 2>"$T/e"; rc=$?
echo max > "$CG/req/pids.max"
SF=$(rid_of "$(cat "$T/e")")
arm sf4.spawn_failed_client_answered "70 1" "$rc $(grep -c 'SW-EXIT source=client code=70 why=spawn_failed' "$T/e")"
arm sf4.spawn_failed_end spawn-failed "$(cq field "$SF" end signal)"
arm sf4.spawn_failed_status 1 "$(asw status | grep -o 'spawn_failed=[0-9]*' | cut -d= -f2 | awk '{print ($1>=1)}')"
arm sf4.after_spawn_failure_runs ok "$(asw run -- 'echo ok' 2>/dev/null)"

echo "== r2 per-request limits that could not be applied are reported (Shielding F6)"
LU0=$(asw status | grep -o 'limits_unapplied=[0-9]*' | cut -d= -f2)
arm sf6.applied_baseline 0 "$LU0"
if echo "-pids -memory" > "$CG/req/cgroup.subtree_control" 2>/dev/null; then
  asw run -- true >/dev/null 2>"$T/e"; LR=$(rid_of "$(cat "$T/e")")
  arm sf6.unapplied_counted 1 "$(asw status | grep -o 'limits_unapplied=[0-9]*' | cut -d= -f2)"
  if grep -q '"limits_unapplied"' "$G/swcommon.py"; then arm sf6.unapplied_in_end 2 "$(cq field "$LR" end limits_unapplied)"; fi
  # P4-5: the harness leaves the controllers OFF; a restarted runner enables them itself
  stop_runner; start_runner
  st=$(asw status)
  arm p45.runner_enables_controllers "enabled 0" "$(vtok limits_ctl " $st") $(vtok limits_unapplied " $st")"
  asw run -- 'for i in $(seq 100); do sleep 2 & done 2>/dev/null; wait' >/dev/null 2>"$T/e"
  arm p45.flood_attributed_tasks_max 1 "$(grep -c 'cause=tasks_max' "$T/e")"
  asw run -- 'for i in $(seq 8); do sleep 0.2 & done; wait' >/dev/null 2>"$T/e"
  arm p45.under_limit_is_exit 1 "$(grep -c 'cause=exit' "$T/e")"
else
  arm sf6.unapplied_counted could_toggle_controllers could_not
fi

echo "== r2 principals per client (Shielding F7) and ownership of reads (Pentest N1, Shielding N1)"
rsw run -- 'echo relay-ran' >"$T/o" 2>"$T/e"; rc=$?
arm sf7.relay_run_refused "70 0 1" "$rc $(grep -c relay-ran "$T/o") $(grep '^sw:' "$T/e" | grep -c 'why=principal_not_permitted')"
arm sf7.agent_run_permitted agent-ran "$(asw run -- 'echo agent-ran' 2>/dev/null)"
arm sf7.status_names_source derived "$(vtok principal_clients " $(asw status)")"
OS=$(asw sessions start -- 'echo agent-secret; sleep 30' 2>/dev/null)
asw sessions read "$OS" --until agent-secret --timeout 3 >/dev/null 2>&1
arm own.owner_reads agent-secret "$(asw sessions read "$OS" --timeout 1 2>/dev/null)"
rsw sessions read "$OS" --timeout 1 >"$T/o" 2>"$T/e"
arm own.other_client_read_refused "0 1" "$(grep -c agent-secret "$T/o") $(grep '^sw:' "$T/e" | grep -c 'why=not_owner')"
rsw read --segments "$OS" 1-1 -o /dev/null 2>"$T/e"
arm own.other_client_segments_refused 1 "$(grep '^sw:' "$T/e" | grep -c 'why=not_owner')"
asw sessions close "$OS" >/dev/null 2>&1

echo "== verify grades the slice-1 log DEGRADED, absent recorders named, never PASS"
v=$("${VERIFY[@]}"); vrc=$?; echo "   $v" | cut -c1-400
arm verify.composite_degraded "2 DEGRADED" "$vrc $(vtok verdict "$v")"
DB=$(vtok degraded_by "$v")
arm verify.recorders_named 3 "$(tr , '\n' <<<"$DB" | grep -cE '^(tracer|flowlog|dnslog)_absent$')"
arm verify.no_cause_but_absent_inputs 0 "$(tr , '\n' <<<"$DB" | grep -vc '_absent$')"
arm verify.failed_by none "$(vtok failed_by "$v")"
arm verify.exec_na n/a "$(vtok exec "$v")"
arm verify.lost 0 "$(vtok lost "$v")"

echo "== sink down: run + warn + spool + DEGRADED (D8-A)"
stop_sink
out=$(asw run -- 'echo spooled-run' 2>"$T/e"); rc=$?; R2=$(rid_of "$(cat "$T/e")")
arm sinkdown.command_ran "0 spooled-run" "$rc $out"
arm sinkdown.warned 1 "$(grep -c '^SW-LOG-DEGRADED spool=[1-9]' "$T/e")"
arm sinkdown.where_spool 1 "$(grep '^SW-RUN ' "$T/e" | grep -c 'where=spool')"
SPN=$(spooln); arm sinkdown.spooled 1 "$([ "$SPN" -ge 2 ] && echo 1 || echo 0)"
st=$(asw status); echo "   $st"
arm sinkdown.status_log spooling "$(vtok log " $st")"
v=$("${VERIFY[@]}"); vrc=$?
arm sinkdown.verify_degraded "2 DEGRADED" "$vrc $(vtok verdict "$v")"
arm sinkdown.verify_backlog_counted 1 "$([ "$(vtok spool_backlog "$v")" -ge 2 ] && echo 1 || echo 0)"
arm sinkdown.verify_lost 0 "$(vtok lost "$v")"
arm sinkdown.verify_tail ok "$(vtok tail "$v")"
# the same spool hidden from verify: the anchor sees records that exist nowhere it can read
v=$(python3 -I "$G/sw-verify.py" --log-dir "$LOG" --state-dir "$STORE/state"); vrc=$?
arm sinkdown.spool_hidden_fails "1 FAIL" "$vrc $(vtok verdict "$v")"
start_sink
for i in $(seq 60); do [ "$(spooln)" = 0 ] && break; sleep 0.2; done
arm sinkup.drained 0 "$(spooln)"
arm sinkup.spooled_start_in_chain 1 "$(cq count start "$R2")"
v=$("${VERIFY[@]}"); vrc=$?
arm sinkup.verify_degraded_by_design_only "2 0 0" "$vrc $(vtok spool_backlog "$v") $(tr , '\n' <<<"$(vtok degraded_by "$v")" | grep -vc '_absent$')"

echo "== nothing writable: refused, zero side effects (D8-A, FIB-R3-2, FIB-A-7)"
stop_sink
ro_store
n0=$(wc -l < "$LOG/chain.jsonl")
out=$(asw run -- "touch $WS/refused-marker" 2>"$T/e"); rc=$?
arm refused.run_exit 75 "$rc"
arm refused.run_line 1 "$(grep -c '^SW-LOG-REFUSED verb=run' "$T/e")"
arm refused.run_no_side_effect 0 "$([ -e "$WS/refused-marker" ] && echo 1 || echo 0)"
echo payload > "$T/p.txt"; chmod 644 "$T/p.txt"
asw put "$T/p.txt" refused-put.txt 2>"$T/e"; rc=$?
arm refused.put_exit 75 "$rc"
arm refused.put_no_side_effect 0 "$([ -e "$WS/refused-put.txt" ] && echo 1 || echo 0)"
echo "paste block text" | asw paste >"$T/o" 2>"$T/e"; rc=$?
arm refused.paste_exit 75 "$rc"
arm refused.paste_not_shown 0 "$(grep -c 'paste block' "$T/o")"
echo "probe" | rsw call --channel mcp --tool "GET /health" >/dev/null 2>"$T/e"; rc=$?
arm refused.call_exit 75 "$rc"
arm refused.chain_unchanged "$n0" "$(wc -l < "$LOG/chain.jsonl")"
mount -o remount,rw "$STORE"
# opposite verdict: sink still down but the spool writable again -> runs
out=$(asw run -- 'echo back' 2>/dev/null); rc=$?
arm refused.writable_again_runs "0 back" "$rc $out"
start_sink
for i in $(seq 60); do [ "$(spooln)" = 0 ] && break; sleep 0.2; done
v=$("${VERIFY[@]}"); vrc=$?
arm refused.no_hole_left "0 ok" "$(vtok lost "$v") $(vtok tail "$v")"

echo "== total outage while work runs: END held in memory, written in order when storage returns"
SH=$(asw sessions start -- 'sleep 2; echo late-out' 2>/dev/null)
stop_sink; ro_store
sleep 3.5
st=$(asw status)
arm held.status_held 1 "$(vtok held " $st" | awk '{print ($1>=1)}')"
arm held.log_degraded degraded "$(vtok log " $st")"
mount -o remount,rw "$STORE"; start_sink
for i in $(seq 80); do st=$(asw status); [ "$(vtok held " $st")" = 0 ] && [ "$(vtok spool " $st")" = 0 ] && break; sleep 0.2; done
arm held.drained "0 0" "$(vtok held " $st") $(vtok spool " $st")"
arm held.end_landed 1 "$(cq count end "$SH")"
arm held.output_mark_landed 1 "$(cq count output_mark "$SH")"
v=$("${VERIFY[@]}"); vrc=$?
arm held.nothing_lost "0 ok" "$(vtok lost "$v") $(vtok tail "$v")"

echo "== sessions: send recorded before delivery, chained output marks, segments (A6)"
SID=$(asw sessions start --name catter -- 'while IFS= read -r l; do echo "got:$l"; done' 2>/dev/null)
asw sessions send "$SID" --data alpha 2>/dev/null
o1=$(asw sessions read "$SID" --until 'got:alpha' --timeout 5 2>"$T/e")
arm session.read_until got:alpha "$o1"
C1=$(grep -o 'cursor=[0-9]*' "$T/e" | cut -d= -f2)
asw sessions send "$SID" --data beta 2>/dev/null
o2=$(asw sessions read "$SID" --cursor "$C1" --until 'got:beta' --timeout 5 2>/dev/null)
arm session.read_cursor got:beta "$o2"
arm session.inputs_recorded 2 "$(cq count input "$SID")"
asw sessions close "$SID" 2>"$T/e"
arm session.closed_end 1 "$(cq count end "$SID")"
arm session.end_cause client-signal "$(cq field "$SID" end cause)"
NM=$(cq count output_mark "$SID"); arm session.marks_at_send 1 "$([ "$NM" -ge 2 ] && echo 1 || echo 0)"
asw read --segments "$SID" "1-$NM" -o "$T/segs" 2>/dev/null
arm session.segments_bytes "$(printf 'got:alpha\ngot:beta\n' | sha256sum | cut -c1-64)" "$(sha256sum < "$T/segs" | cut -c1-64)"
arm session.end_digest_matches_segments "$(sha256sum < "$T/segs" | cut -c1-64)" "$(cq field "$SID" end stdout_digest)"
arm session.stdin_digest "$(printf 'alpha\nbeta\n' | sha256sum | cut -c1-64)" "$(cq field "$SID" end stdin_digest)"
arm session.list_names_it 1 "$(asw sessions list 2>/dev/null | grep -c "name=catter state=ended")"
# FAIL arm: a byte changed in a stored segment body breaks its mark (verify's chained check)
D1=$(python3 -c "$CQ" "$LOG/chain.jsonl" field "$SID" output_mark seg_digest)
arm session.body_stored 1 "$([ -f "$STORE/bodies/$D1" ] && echo 1 || echo 0)"
cp "$STORE/bodies/$D1" "$T/seg.bak"; printf X | dd of="$STORE/bodies/$D1" bs=1 seek=0 conv=notrunc 2>/dev/null
arm session.altered_segment_digest_differs 1 "$([ "$(sha256sum < "$STORE/bodies/$D1" | cut -c1-64)" != "$D1" ] && echo 1 || echo 0)"
cp "$T/seg.bak" "$STORE/bodies/$D1"
other=$(rsw sessions send "$SID" --data x 2>&1); arm session.not_owner_refused 1 "$(grep '^sw:' <<<"$other" | grep -c 'not_owner\|session_not_open')"

echo "== put and fetch by a dropped child, beneath-only (K5, S6)"
head -c 100000 /dev/urandom > "$T/blob"; chmod 644 "$T/blob"
asw put "$T/blob" blob.bin 2>"$T/e"; rc=$?
PR=$(rid_of "$(cat "$T/e")")
arm put.rc 0 "$rc"
arm put.input_recorded put "$(cq field "$PR" input src)"
arm put.path_recorded blob.bin "$(cq field "$PR" input path b64)"
arm put.digest_recorded "$(sha256sum < "$T/blob" | cut -c1-64)" "$(cq field "$PR" input digest)"
arm put.owner_is_exec "$EXU" "$(stat -c %u "$WS/blob.bin")"
asw fetch blob.bin -o "$T/blob2" 2>/dev/null
arm fetch.roundtrip "$(sha256sum < "$T/blob" | cut -c1-64)" "$(sha256sum < "$T/blob2" | cut -c1-64)"
asw put "$T/blob" blob.bin 2>/dev/null; arm put.exclusive_refused 70 "$?"
asw put --replace "$T/p.txt" blob.bin 2>/dev/null; arm put.replace_ok 0 "$?"
asw run -- "ln -s $STORE/spool spl; ln -s /etc etc2" >/dev/null 2>&1
sp0=$(ls "$STORE/spool" | wc -l)
asw put "$T/p.txt" spl/evil.frame 2>"$T/e"; rc=$?
arm k5.put_through_symlink_refused 70 "$rc"
arm k5.spool_unchanged "$sp0" "$(ls "$STORE/spool" | wc -l)"
asw fetch etc2/passwd -o "$T/x" 2>/dev/null; arm k5.fetch_through_symlink_refused 70 "$?"
asw run -- 'ln -s /tmp tmpl' >/dev/null 2>&1
asw put "$T/p.txt" tmpl/escaped.txt 2>/dev/null; arm k5.put_symlink_escape_refused 70 "$?"
arm k5.escape_target_untouched 0 "$(asw run -- 'test -e /tmp/escaped.txt && echo 1 || echo 0' 2>/dev/null)"
asw fetch ../../etc/passwd -o "$T/x" 2>/dev/null; arm k5.fetch_dotdot_refused 70 "$?"
asw run --cwd spl -- pwd >/dev/null 2>&1; arm k5.cwd_through_symlink_refused 3 "$?"
asw run -- 'mkdir -p sub/dir' >/dev/null 2>&1
arm run.cwd_beneath "$WS/sub/dir" "$(asw run --cwd sub/dir -- pwd 2>/dev/null)"
# a request WITH a cwd gets the same dispositions as one without: exec-join
# resolves the directory itself, so no second interpreter (which ignores
# SIGPIPE and SIGXFSZ again) runs between it and the command. Read from the
# command shell's own /proc/$$/status with builtins, with the directory it is in
arm exec.sigpipe_sigxfsz_default_cwd "141 0 dir" "$(asw run --cwd sub/dir -- 'yes | head -1 >/dev/null; p=${PIPESTATUS[0]}; while read -r k v; do [ "$k" = SigIgn: ] && echo "$p $(( 0x$v & 0x1001000 )) ${PWD##*/}"; done < /proc/$$/status' 2>/dev/null)"
asw run -- 'mkfifo ff' >/dev/null 2>&1; asw fetch ff -o "$T/x" 2>/dev/null; arm fetch.fifo_refused 70 "$?"

echo "== framing (R18, N12) and admission"
NS0=$(cq count start)
asw run -- $'echo one\n{"t":"run/1","cmd":"x"}' >/dev/null 2>&1
arm framing.newline_json_one_start $((NS0+1)) "$(cq count start)"
FR='import socket,json,sys,base64
s=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET); s.connect(sys.argv[1])
s.send(json.dumps({"t":"run/1","cmd":base64.b64encode(b"echo a\x00b").decode()}).encode())
print(json.loads(s.recv(65536))["why"])'
arm framing.nul_refused nul "$(aspy -c "$FR" "$SOCKD/runner.sock")"
arm framing.refused_recorded 1 "$([ "$(cq count refused)" -ge 1 ] && echo 1 || echo 0)"
UF='import socket,json,sys
s=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET); s.connect(sys.argv[1])
s.send(json.dumps({"t":"exec/1","cmd":"x"}).encode()); print(json.loads(s.recv(65536))["why"])'
arm framing.unknown_type_refused unknown_type "$(aspy -c "$UF" "$SOCKD/runner.sock")"
NA='import socket,json,sys
s=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET); s.connect(sys.argv[1])
try:
    s.send(b"{}"); print(json.loads(s.recv(65536)).get("why"))
except OSError as e: print("refused")'
NS1=$(cq count start)
ad=$(UID_AS=2300 aspy -c "$NA" "$SOCKD/runner.sock")
arm admission.unknown_uid_refused denied "$(case "$ad" in admission|refused) echo denied;; *) echo "$ad";; esac)"
arm admission.unknown_uid_no_record "$NS1" "$(cq count start)"
arm admission.known_uid_admitted 1 "$(asw status 2>/dev/null | grep -c '^SW-STATUS')"
SK='import socket,sys
s=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET)
try: s.connect(sys.argv[1]); s.send(b"{}"); r=s.recv(65536); print("nak" if b"admission" in r else "open")
except OSError: print("refused")'
arm s1.agent_cannot_reach_sink refused "$(aspy -c "$SK" "$SOCKD/sink.sock")"
arm s1.exec_request_not_admitted 1 "$(asw run -- "python3 -c 'print(1)'" 2>/dev/null)"
chmod 666 "$SOCKD/sink.sock"
arm s1.agent_on_open_socket_refused_by_admission nak "$(aspy -c "$SK" "$SOCKD/sink.sock")"
chmod 660 "$SOCKD/sink.sock"

echo "== r2 stalled sink (stopped, not dead): the request path never waits on it twice (Pentest F1)"
for i in $(seq 40); do [ "$(vtok sink_suspect " $(asw status)")" = n ] && break; sleep 0.2; done
kill -STOP $SINK
t0=$(date +%s%N); asw run -- true >/dev/null 2>&1; FIRST=$(( ($(date +%s%N)-t0)/1000000 ))
MAX=0; for i in 1 2 3 4 5; do t0=$(date +%s%N); asw run -- true >/dev/null 2>"$T/e"; d=$(( ($(date +%s%N)-t0)/1000000 )); [ $d -gt $MAX ] && MAX=$d; done
t0=$(date +%s%N); st=$(asw status); DS=$(( ($(date +%s%N)-t0)/1000000 ))
echo "   stalled sink: first=${FIRST}ms max_of_next_5=${MAX}ms status=${DS}ms"
arm f1.first_request_bounded_by_one_timeout 1 "$([ $FIRST -lt 2500 ] && echo 1 || echo 0)"
arm f1.next_requests_under_1s 1 "$([ $MAX -lt 1000 ] && echo 1 || echo 0)"
arm f1.status_under_1s 1 "$([ $DS -lt 1000 ] && echo 1 || echo 0)"
arm f1.where_spool 1 "$(grep '^SW-RUN ' "$T/e" | grep -c 'where=spool')"
arm f1.sink_suspect_shown y "$(vtok sink_suspect " $st")"
kill -CONT $SINK
for i in $(seq 60); do st=$(asw status); [ "$(vtok spool " $st")" = 0 ] && [ "$(vtok held " $st")" = 0 ] && break; sleep 0.2; done
arm f1.drained_after_resume "0 n" "$(vtok spool " $st") $(vtok sink_suspect " $st")"
v=$("${VERIFY[@]}")
arm f1.nothing_lost "0 ok" "$(vtok lost "$v") $(vtok tail "$v")"

echo "== r2 put and fetch never stall the loop (Shielding N4)"
head -c 3000000 /dev/urandom > "$T/n4.bin"; chmod 644 "$T/n4.bin"
echo 1 > "$CG/req/cgroup.freeze"
asw put "$T/n4.bin" n4.bin >/dev/null 2>"$T/n4e" & BG=$!
sleep 0.6
t0=$(date +%s%N); aswt 4 status >/dev/null 2>&1; DN=$(( ($(date +%s%N)-t0)/1000000 ))
pending=$(kill -0 $BG 2>/dev/null && echo 1 || echo 0)
echo 0 > "$CG/req/cgroup.freeze"
wait $BG; prc=$?
echo "   status while a put child is frozen: ${DN}ms"
arm n4.status_while_put_frozen_under_1s 1 "$([ $DN -lt 1000 ] && echo 1 || echo 0)"
arm n4.put_was_pending 1 "$pending"
arm n4.put_completes_after_thaw 0 "$prc"
asw fetch n4.bin -o "$T/n4.back" 2>/dev/null
arm n4.roundtrip "$(sha256sum < "$T/n4.bin" | cut -c1-64)" "$(sha256sum < "$T/n4.back" | cut -c1-64)"

echo "== agent-side and second-uid tamper of the log"
aspy -c 'import sys
try: open(sys.argv[1],"ab").write(b"{}\n"); print("wrote")
except OSError: print("denied")' "$LOG/chain.jsonl" > "$T/o"
arm tamper.agent_append_denied denied "$(cat "$T/o")"
aspy -c 'import os,sys
try: open(os.path.join(sys.argv[1],"x.frame"),"wb").write(b"{}"); print("wrote")
except OSError: print("denied")' "$STORE/spool" > "$T/o"
arm s7.agent_spool_write_denied denied "$(cat "$T/o")"
arm s7.exec_spool_write_denied 1 "$(asw run -- "echo x > $STORE/spool/x.frame 2>/dev/null || echo 1" 2>/dev/null)"
arm tamper.no_agent_line_in_chain 0 "$(grep -cx '{}' "$LOG/chain.jsonl")"
arm tamper.chain_still_ok ok "$(vtok chain "$("${VERIFY[@]}")")"
stop_runner; stop_sink
cp "$LOG/chain.jsonl" "$T/chain.bak"
v=$("${VERIFY[@]}"); vrc=$?; arm tamper.baseline_degraded 2 "$vrc"
python3 - "$LOG/chain.jsonl" "$R1" <<'PY'
import sys
p, rid = sys.argv[1], sys.argv[2]
L = open(p, "rb").read().split(b"\n")
for i, l in enumerate(L):
    if rid.encode() in l and b'"kind":"end"' in l:
        L[i] = l.replace(b'"rc":0', b'"rc":1', 1)
        break
open(p, "wb").write(b"\n".join(L))
PY
v=$("${VERIFY[@]}"); vrc=$?
arm tamper.altered_rc_fails "1 FAIL break" "$vrc $(vtok verdict "$v") $(vtok chain "$v")"
cp "$T/chain.bak" "$LOG/chain.jsonl"; sed -i '5d' "$LOG/chain.jsonl"
v=$("${VERIFY[@]}"); vrc=$?
arm tamper.middle_deletion_fails "1 FAIL" "$vrc $(vtok verdict "$v")"
cp "$T/chain.bak" "$LOG/chain.jsonl"; head -n -3 "$T/chain.bak" > "$LOG/chain.jsonl"
v=$("${VERIFY[@]}"); vrc=$?
arm tamper.tail_cut_fails "1 FAIL missing" "$vrc $(vtok verdict "$v") $(vtok tail "$v")"
cp "$T/chain.bak" "$LOG/chain.jsonl"
v=$("${VERIFY[@]}"); vrc=$?; arm tamper.restored_degraded 2 "$vrc"
start_sink; start_runner

echo "== limits, timeout, signal by cgroup (S-FIB-3, P4-5, N11)"
asw run -- 'for i in $(seq 100); do sleep 2 & done 2>/dev/null; wait' >/dev/null 2>"$T/e"
arm limit.tasks_max_cause 1 "$(grep -c 'cause=tasks_max' "$T/e")"
arm limit.status_counts 1 "$(asw status | grep -c 'limit_hits=oom_kill:0,tasks_max:1')"
asw run -- "python3 -c 'x=bytearray(400<<20); x[::4096]=b\"y\"*len(x[::4096])'" >/dev/null 2>"$T/e"
arm limit.oom_kill_cause 1 "$(grep -c 'cause=oom_kill' "$T/e")"
arm limit.runner_survives_oom 1 "$(asw status | grep -c '^SW-STATUS')"
asw run --timeout 1 -- 'sleep 5' >/dev/null 2>"$T/e"
arm timeout.cause 1 "$(grep -c 'cause=timeout' "$T/e")"
SS=$(asw sessions start -- 'sleep 300' 2>/dev/null)
asw signal "$SS" KILL; sleep 0.5
arm signal.cgroup_end client-signal "$(cq field "$SS" end cause)"
asw run -- 'seq 1 5' >/dev/null 2>&1; arm limit.normal_run_unaffected "1 2 3" "$(asw run -- 'seq 1 3' 2>/dev/null | tr '\n' ' ' | sed 's/ $//')"

echo "== runner restart ends surviving requests (N-R2-3, N-R3-3)"
SR=$(asw sessions start --name longjob -- 'sleep 300' 2>/dev/null)
kill -9 $RUNNER; wait $RUNNER 2>/dev/null; RUNNER=
arm restart.session_survived_crash 1 "$(cat "$CG/req/$SR/cgroup.procs" 2>/dev/null | wc -l | awk '{print ($1>0)}')"
start_runner
arm restart.ended_on_restart 1 "$(grep -o 'ended_on_restart=[0-9]*' "$T/runner.out" | cut -d= -f2)"
arm restart.end_cause runner-restart "$(cq field "$SR" end cause)"
arm restart.cgroup_gone 0 "$([ -d "$CG/req/$SR" ] && echo 1 || echo 0)"
arm restart.status_names_it 1 "$(asw status | grep -c 'ended_on_restart=1')"
arm restart.prev_rseq_carried 1 "$(python3 -c "$CQ" "$LOG/chain.jsonl" count runner_start | awk '{print ($1>=3)}')"

echo "== MCP behind the recording relay (C7, design 6, A6.4, N-R3-1, FIB-A-7)"
nsenter --net="$RUN/ns/agent/net" setpriv --reuid=$RLU --regid=$RLU --clear-groups env -i PATH=/usr/bin:/bin \
  python3 -I "$G/sw-mcp-relay.py" --listen 127.0.0.1:5000 --runner-sock "$SOCKD/runner.sock" \
  --server-cmd "python3 -I $WS/tools/stub-kali-mcp.py --bind 127.0.0.1 --port 5000" > "$T/relay.out" 2>&1 &
RELAY=$!
for i in $(seq 100); do grep -q 'state=listening\|verdict=FAIL' "$T/relay.out" && break; sleep 0.2; done
head -1 "$T/relay.out" | sed 's/^/   /'
arm mcp.relay_up_health_ok 1 "$(grep -c 'verdict=PASS state=listening.*health=ok' "$T/relay.out")"
MS=$(grep -o 'server_session=q[0-9a-f]*' "$T/relay.out" | cut -d= -f2)
arm mcp.server_is_recorded_session session "$(cq field "$MS" start mode)"
arm mcp.server_cmd_recorded 1 "$(cq field "$MS" start cmd b64 | grep -c 'stub-kali-mcp.py --bind 127.0.0.1')"
HC='import http.client,json,sys,time
m,p=sys.argv[1],sys.argv[2]; body=sys.argv[3].encode() if len(sys.argv)>3 else None
c=http.client.HTTPConnection("127.0.0.1",5000,timeout=30)
h={"Content-Type":"application/json"} if body else {}
c.request(m,p,body=body,headers=h); r=c.getresponse(); print(r.status, r.read().decode("utf-8","replace").replace("\n","\\n"))'
mq() { aspy -c "$HC" "$@"; }
o=$(mq POST /api/command '{"command":"id -u; exec 3<>/dev/tcp/192.0.2.10/8080 && head -c 3 <&3"}')
arm mcp.command_through_relay 1 "$(grep -cF '"stdout": "0\nhit"' <<<"$o")"
MR=$(grep -o 'req_id=q[0-9a-f]* tool=POST_/api/command status=started' "$T/relay.out" | tail -1 | cut -d' ' -f1 | cut -d= -f2)
arm mcp.call_record_channel mcp "$(cq field "$MR" call channel)"
arm mcp.call_record_tool "POST /api/command" "$(cq field "$MR" call tool)"
arm mcp.call_req_stored True "$(cq field "$MR" call req_stored)"
arm mcp.call_end_rc 0 "$(cq field "$MR" end rc)"
arm mcp.resp_marks 1 "$([ "$(cq count output_mark "$MR")" -ge 1 ] && echo 1 || echo 0)"
arm mcp.resp_stream resp "$(cq field "$MR" output_mark stream)"
rsw fetch --mcp "$MR" --which req -o "$T/mreq" 2>/dev/null
arm mcp.get_req_matches_record "$(cq field "$MR" call req_digest)" "$(sha256sum < "$T/mreq" | cut -c1-64)"
arm mcp.req_body_has_command 1 "$(grep -c '/dev/tcp/192.0.2.10' "$T/mreq")"
rsw fetch --mcp "$MR" --which resp -o "$T/mresp" 2>/dev/null
arm mcp.get_resp_matches_end "$(cq field "$MR" end stdout_digest)" "$(sha256sum < "$T/mresp" | cut -c1-64)"
sed -i 's/hit/HIT/' "$T/mresp"
arm mcp.altered_out_copy_differs 1 "$([ "$(sha256sum < "$T/mresp" | cut -c1-64)" != "$(cq field "$MR" end stdout_digest)" ] && echo 1 || echo 0)"
amb0=$(asw status | grep -o 'mcp_ambiguous=[0-9]*' | cut -d= -f2)
t0=$(date +%s.%N)
mq POST /api/slow '{"seconds":2}' > "$T/s1" & P1=$!
mq POST /api/slow '{"seconds":2}' > "$T/s2" & P2=$!
wait $P1 $P2
el=$(python3 -c "import sys;print(int(float(sys.argv[2])-float(sys.argv[1])<3.5))" "$t0" "$(date +%s.%N)")
arm mcp.concurrent_both_ok "200 200" "$(cut -d' ' -f1 "$T/s1") $(cut -d' ' -f1 "$T/s2")"
arm mcp.concurrent_not_serialized 1 "$el"
arm mcp.ambiguous_counted 1 "$(asw status | grep -o 'mcp_ambiguous=[0-9]*' | cut -d= -f2 | awk -v a="$amb0" '{print ($1>a)}')"
amb1=$(asw status | grep -o 'mcp_ambiguous=[0-9]*' | cut -d= -f2)
aspy -c 'import http.client
for i in range(20):                 # back to back from one process: the tightest sequential case
    c=http.client.HTTPConnection("127.0.0.1",5000,timeout=30); c.request("GET","/health"); c.getresponse().read(); c.close()' 
arm nr31.sequential_calls_not_ambiguous "$amb1" "$(asw status | grep -o 'mcp_ambiguous=[0-9]*' | cut -d= -f2)"
echo '{}' | asw call --channel mcp --tool "GET /health" >/dev/null 2>"$T/e"
arm mcp.agent_direct_channel_refused 1 "$(grep '^sw:' "$T/e" | grep -c 'channel_not_permitted')"
st0=$(mq GET /stats)
stop_sink; ro_store
arm mcp.refused_precondition_store_ro 1 "$(store_ro)"   # the refusal arms below mean nothing on a writable store
o=$(mq POST /api/command '{"command":"touch refused-by-mcp"}')
arm mcp.refused_503 1 "$(grep -c '^503 SW-LOG-REFUSED' <<<"$o")"
mount -o remount,rw "$STORE"; start_sink
arm mcp.refused_never_reached_server "$st0" "$(mq GET /stats)"
arm mcp.refused_no_side_effect 0 "$([ -e "$WS/refused-by-mcp" ] && echo 1 || echo 0)"
o=$(mq POST /api/command '{"command":"echo after"}')
arm mcp.writable_again_ok 1 "$(grep -c '^200 .*after' <<<"$o")"
echo "== r2 input is captured whatever output did to the body quota (Pentest B1, Shielding F2)"
asw run -- 'head -c 9500000 /dev/urandom' >/dev/null 2>&1
st=$(asw status)
arm b1.output_quota_full 1 "$(vtok bodies_dropped " $st" | awk '{print ($1>=1)}')"
BS=$(asw sessions start -- 'while IFS= read -r l; do echo "ran:$l"; done' 2>/dev/null)
asw sessions send "$BS" --data 'evil-winrm -i 192.0.2.10 -u fixture' 2>/dev/null
arm b1.send_inline_after_quota "evil-winrm -i 192.0.2.10 -u fixture" "$(cq field "$BS" input input_inline b64 | tr -d '\n')"
arm b1.send_input_len 36 "$(cq field "$BS" input input_len)"
arm b1.send_client_stamped agent "$(cq field "$BS" input client)"
asw sessions close "$BS" >/dev/null 2>&1
{ head -c 100000 /dev/urandom | base64 -w 76 | sed 's/^/# /'; echo 'echo script-ran'; } > "$T/script.sh"; chmod 644 "$T/script.sh"
out=$(asw run --stdin -- bash -s < "$T/script.sh" 2>"$T/e"); SR2=$(rid_of "$(cat "$T/e")")
arm b1.over_cap_stdin_ran script-ran "$out"
arm b1.over_cap_stdin_stored True "$(cq field "$SR2" input body_stored)"
arm b1.over_cap_in_input_store 1 "$([ -f "$STORE/inputs/$(sha256sum < "$T/script.sh" | cut -c1-64)" ] && echo 1 || echo 0)"
arm b1.over_cap_not_inline None "$(cq field "$SR2" input input_inline)"
o=$(mq POST /api/command '{"command":"echo inline-call-r2"}')
MR2=$(grep -o 'req_id=q[0-9a-f]* tool=POST_/api/command status=started' "$T/relay.out" | tail -1 | cut -d' ' -f1 | cut -d= -f2)
arm b1.call_after_quota_ok 1 "$(grep -c 'inline-call-r2' <<<"$o")"
arm b1.call_inline_has_command 1 "$(cq field "$MR2" call input_inline b64 | grep -c 'inline-call-r2')"
arm b1.call_client_stamped relay "$(cq field "$MR2" call client)"
head -c 40000000 /dev/urandom > "$T/huge"; chmod 644 "$T/huge"
asw put "$T/huge" huge.bin 2>"$T/e"; rc=$?; HP=$(rid_of "$(cat "$T/e")")
# D8-A (coordinator r2 ruling on R15): over-cap input the input store cannot keep still RUNS,
# the record carries digest + length + input_body_dropped=1, the agent is warned
arm b1.input_store_full_runs "0 1" "$rc $([ -e "$WS/huge.bin" ] && echo 1 || echo 0)"
arm b1.input_store_full_warned 1 "$(grep -c '^SW-LOG-DEGRADED input_body_dropped=1 verb=put' "$T/e")"
arm b1.input_store_full_recorded "1 40000000 $(sha256sum < "$T/huge" | cut -c1-64)" \
  "$(cq field "$HP" input input_body_dropped) $(cq field "$HP" input input_len) $(cq field "$HP" input input_sha256)"
asw put "$T/p.txt" small-after.txt 2>"$T/e"; SP=$(rid_of "$(cat "$T/e")")
arm b1.small_input_inline_not_dropped "0 0" "$(grep -c input_body_dropped "$T/e") $(cq field "$SP" input input_body_dropped)"

echo "== r2 output the store cannot keep does not grow the runner (Pentest F2)"
R0=$(awk '/VmRSS/{print $2}' /proc/$RUNNER/status)
asw run -- 'head -c 60000000 /dev/zero' >/dev/null 2>&1
R1=$(awk '/VmRSS/{print $2}' /proc/$RUNNER/status)
echo "   runner rss before=${R0}kB after=${R1}kB (bound 16384kB growth)"
arm f2.rss_growth_bounded 1 "$([ $((R1-R0)) -lt 16384 ] && echo 1 || echo 0)"

echo "== r2 an input refused while held gets a closing refused record (Detection FIX-10)"
for i in $(seq 40); do [ "$(vtok sink_suspect " $(asw status)")" = n ] && break; sleep 0.2; done
PF_RO0=$(vtok persist_failed " $(asw status)")
kill -STOP $SINK; ro_store
asw run -- "touch $WS/held-refused-marker" >/dev/null 2>"$T/e"; rc=$?
HR=$(grep -o 'req_id=q[0-9a-f]*' "$T/e" | head -1 | cut -d= -f2)
mount -o remount,rw "$STORE"; kill -CONT $SINK
for i in $(seq 60); do st=$(asw status); [ "$(vtok spool " $st")" = 0 ] && [ "$(vtok held " $st")" = 0 ] && break; sleep 0.2; done
PF_RO1=$(vtok persist_failed " $(asw status)")
arm d8.refused_exit 75 "$rc"
arm d8.no_side_effect 0 "$([ -e "$WS/held-refused-marker" ] && echo 1 || echo 0)"
arm d8.held_start_landed 1 "$(cq count start "$HR")"
arm d8.refused_record_carries_req_id 1 "$(cq count refused "$HR")"
arm d8.end_says_never_ran refused-unwritable "$(cq field "$HR" end signal)"

echo "== r2 the gap counter survives a full store (Detection FIX-3); heartbeat accounting (FIX-6c)"
stop_sink
PF_FULL0=$(vtok persist_failed " $(asw status)")
dd if=/dev/zero of="$STORE/filler" bs=1M 2>/dev/null
sleep 4.5
st=$(asw status); G1=$(vtok gap " $st")
GF=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["gap"])' "$STORE/state/runner.gap" 2>/dev/null)
echo "   full store: status gap=$G1 file gap=$GF persist_failed=$(vtok persist_failed " $st")"
arm d1.gap_moved_on_full_store 1 "$([ "${G1:-0}" -ge 1 ] && echo 1 || echo 0)"
arm d1.gap_file_matches_on_full_store "$G1" "$GF"
# both verdicts of the anchor-failure count: a READ-ONLY store fails the durable
# anchor writes and persist_failed rises; a FULL store does not (in-place writes)
echo "   persist_failed: read-only episode $PF_RO0->$PF_RO1, full-store episode $PF_FULL0->$(vtok persist_failed " $st")"
arm d1.persist_failed_rises_on_readonly_store 1 "$([ "${PF_RO1:-0}" -gt "${PF_RO0:-0}" ] && echo 1 || echo 0)"
arm d1.persist_failed_unchanged_on_full_store "$PF_FULL0" "$(vtok persist_failed " $st")"
rm -f "$STORE/filler"; start_sink
for i in $(seq 60); do st=$(asw status); [ "$(vtok spool " $st")" = 0 ] && [ "$(vtok held " $st")" = 0 ] && break; sleep 0.2; done
sleep 2.5
arm hb.held_field_carried 0 "$(cq last heartbeat held)"
arm hb.persist_failed_carried 1 "$(cq last heartbeat persist_failed | awk '{print ($1+0>=1)}')"
arm hb.refused_unwritable_carried 1 "$(cq last heartbeat refused_unwritable | awk '{print ($1+0>=1)}')"
# the coordinator-fixed names (end.limits_unapplied is this lane's own ask, reported separately)
arm schema.bound 0 "$(vtok schema_unbound " $(asw status)" | tr , '\n' | grep -v '^none$' | grep -vc '^end\.limits_unapplied$')"
kill $RELAY; wait $RELAY 2>/dev/null; RELAY=
arm mcp.server_not_reachable_from_agent_ns_without_relay 1 "$(mq GET /health 2>&1 | grep -c 'ConnectionRefused\|refused')"

echo "== s4e3 W3: the engagement window (clamp, the one refusal, close) [window lane]"
[ -n "${SW_WINDOW:-}" ] && cp "$SW_WINDOW" "$G/swwindow.py"; chmod a+r "$G/swwindow.py"
WT=$T/win/window.json; mkdir -p "$T/win"; chmod 755 "$T/win"
mkwin() { # <end offset seconds> | absent | closed <close-id>
  python3 -I - "$G" "$WT" "$@" <<'PY'
import sys, json, time, os
sys.path.insert(0, sys.argv[1]); import swwindow as W
p, a = sys.argv[2], sys.argv[3:]; d = os.path.dirname(p); now = int(time.time())
if a[0] == "absent":
    t = W.mint(d, None)
elif a[0] == "closed":
    t = json.load(open(p)); t["state"] = "CLOSED"
    t["close"] = {"id": a[1], "by": "timer", "rc": 0, "killed": 1, "allow4_flushed": 2, "veths_down": 1}
else:
    t = W.mint(d, (now - 60, now + int(a[0])))
open(p + ".tmp", "w").write(json.dumps(t)); os.chmod(p + ".tmp", 0o644); os.replace(p + ".tmp", p)
PY
}
WQ='import json,sys
recs=[json.loads(l) for l in open(sys.argv[1],"rb").read().split(b"\n") if l]
def f(r,k): return r["proj"]["f"].get(k, r["rest"].get("f",{}).get(k))
op=sys.argv[2]
if op=="sess":
    xs=[r for r in recs if r["proj"]["kind"]=="start" and f(r,"session")==sys.argv[3]]
    print(" ".join(str(f(xs[-1],k)) for k in sys.argv[4:]) if xs else "none")
elif op=="rid":
    xs=[r for r in recs if r["proj"]["kind"]==sys.argv[4] and r["proj"].get("req_id")==sys.argv[3]]
    print(" ".join(str(f(xs[-1],k)) for k in sys.argv[5:]) if xs else "none")
elif op=="kind":
    xs=[r for r in recs if r["proj"]["kind"]==sys.argv[3]]
    print(len(xs), " ".join(str(f(xs[-1],k)) for k in sys.argv[4:]) if xs else "")
elif op=="sessrid":
    xs=[r for r in recs if r["proj"]["kind"]=="start" and f(r,"session")==sys.argv[3]]
    print(xs[-1]["proj"]["req_id"] if xs else "none")'
wq() { python3 -c "$WQ" "$LOG/chain.jsonl" "$@"; }
stop_runner
python3 -c 'import json,sys; c=json.load(open(sys.argv[1])); c["window_token"]=sys.argv[2]; json.dump(c,open(sys.argv[1],"w"))' "$T/runner.json" "$WT"
mkwin 3600; start_runner
asw sessions start --name wopen -- 'sleep 300' >/dev/null 2>&1
arm win.session_clamped_to_window_end "True False" "$(wq sess wopen window_clamped window_absent)"
arm win.start_carries_absolute_end 1 "$(wq sess wopen window_end | grep -c '^20[0-9-]*T[0-9:]*Z$')"
asw run --timeout 5 -- true 2>"$T/e" >/dev/null; WR=$(rid_of "$(cat "$T/e")")
arm win.short_run_not_clamped "False False" "$(wq rid "$WR" start window_clamped window_absent)"
sleep 2.5
arm win.heartbeat_window_open "OPEN 1" "$(cq last heartbeat window_state) $(cq last heartbeat bound)"
arm win.heartbeat_names_tier_b_clocks 1 "$(cq last heartbeat window_timer | grep -c '^[a-z_]*+[a-z_]*$')"
# Geiger O24: a request ended by its CLAMPED deadline carries END cause
# window-close. Isolated from the open-to-expired edge: the window is
# re-minted far out (as an operator extend would) before the clamped
# deadline, so the predicate never says expired and only the deadline path
# can end the request.
mkwin 8
asw sessions start --name wclamp -- 'sleep 300' >/dev/null 2>&1
WCR=$(wq sessrid wclamp)
mkwin 3600
for i in $(seq 75); do [ "$(cq count end "$WCR")" = 1 ] && break; sleep 0.2; done
arm win.clamped_deadline_end_cause "True window-close OPEN" "$(wq sess wclamp window_clamped) $(cq field "$WCR" end cause) $(cq last heartbeat window_state)"
WOR=$(wq sessrid wopen)
mkwin closed cW1                      # what `sw-guard window-close` leaves in the token
for i in $(seq 30); do [ "$(cq count end "$WOR")" = 1 ] && break; sleep 0.2; done
arm win.close_ends_live_session window-close "$(cq field "$WOR" end cause)"
arm win.close_record_written_once "1 timer 0" "$(wq kind window_close closed_by rc)"
out=$(asw sessions start --name wlate -- 'sleep 5' 2>"$T/e"); rc=$?
arm win.closed_session_refused_exit 75 "$rc"
arm win.closed_session_refused_line 1 "$(grep -c 'SW-LOG-REFUSED .*why=window_closed' "$T/e")"
WLR=$(wq sessrid wlate)
arm win.refusal_start_recorded_first 1 "$(cq count start "$WLR")"
arm win.refusal_end_signal refused-window-closed "$(cq field "$WLR" end signal)"
arm win.refusal_record why=window_closed "why=$(wq rid "$WLR" refused why)"
asw run -- 'echo unbounded' >/dev/null 2>"$T/e"; rc=$?
arm win.closed_unbounded_run_refused 75 "$rc"
out=$(asw run --timeout 5 -- 'echo oneshot' 2>"$T/e"); rc=$?; WOS=$(rid_of "$(cat "$T/e")")
arm win.closed_bounded_oneshot_runs "0 oneshot" "$rc $out"
arm win.oneshot_after_close_unclamped "False" "$(wq rid "$WOS" start window_clamped)"
stop_runner; start_runner
arm win.close_not_rerecorded_after_restart 1 "$(wq kind window_close | cut -d' ' -f1)"
rm -f "$WT"                           # a missing token is expired: fail closed
out=$(asw run --timeout 5 -- 'echo still' 2>/dev/null); rc=$?
arm win.missing_token_oneshot_still_runs "0 still" "$rc $out"
asw sessions start --name wmiss -- 'sleep 5' >/dev/null 2>&1; rc=$?
arm win.missing_token_session_refused 75 "$rc"
mkwin absent
asw sessions start --name wabs -- 'sleep 1' >/dev/null 2>&1; rc=$?
arm win.absent_window_runs_loud "0 None False True" "$rc $(wq sess wabs window_end window_clamped window_absent)"
for i in $(seq 60); do [ "$(spooln)" = 0 ] && break; sleep 0.2; done
python3 - "$LOG/chain.jsonl" <<'PY'
import json, sys
recs = [json.loads(l)["proj"] for l in open(sys.argv[1], "rb").read().split(b"\n") if l]
by = {}
for r in recs:
    if r["writer"] == "runner":
        by.setdefault(r["epoch"], {})[r["rseq"]] = r["kind"]
for e, m in by.items():
    miss = [i for i in range(1, max(m) + 1) if i not in m]
    print("   runner epoch=%s rseq_max=%d missing=%s neighbours=%s" % (
        e[:8], max(m), miss, [(m.get(i - 1), m.get(i + 1)) for i in miss]))
PY
# PROTOCOL 4b F1: every opening record this runner wrote REBUILDS, through
# swcommon's one constructor over the runner's own config (normalised by its
# own load_config), to the spawn_digest it recorded: the input verify's join
# derives from is the argv the runner handed to spawn. And each put carries
# the mode and replace flag that rebuild needs.
f1=$(python3 -I - "$G" "$T/runner.json" "$LOG/chain.jsonl" <<'PY'
import importlib.util, json, sys
sys.path.insert(0, sys.argv[1])
import swcommon as C
spec = importlib.util.spec_from_file_location("r", sys.argv[1] + "/sw-runner.py")
R = importlib.util.module_from_spec(spec); spec.loader.exec_module(R)
cfg = R.load_config(sys.argv[2])
n = bad = puts = put_ok = 0
for raw in open(sys.argv[3], "rb").read().split(b"\n"):
    if not raw.strip():
        continue
    rec = json.loads(raw)
    p, r = rec["proj"], rec["rest"]
    f = dict(r.get("f") or {}, **(p.get("f") or {}))
    k = p.get("kind")
    if p.get("writer") != "runner" or not (k in ("start", "call", "fetch") or (k == "input" and f.get("src") == "put")):
        continue
    if f.get("spawn_digest") is None:
        continue
    n += 1
    if k == "input":
        puts += 1
        put_ok += "mode" in f and "replace" in f
    try:
        bad += C.argv_area_digest(C.placement_argv(cfg, k, f)) != f["spawn_digest"]
    except C.PlacementUnderivable:
        bad += 1
print("%s %s" % ("ok" if n and not bad and puts and puts == put_ok else "bad:%d/%d:puts=%d/%d" % (bad, n, put_ok, puts),
                 "kinds_seen" if n >= 3 else "few:%d" % n))
PY
)
arm f1.every_opener_rebuilds_to_its_spawn_digest "ok kinds_seen" "$f1"
v=$("${VERIFY[@]}"); vrc=$?; echo "   final: $(cut -c1-300 <<<"$v")"
arm final.verify_degraded_not_pass "2 DEGRADED none" "$vrc $(vtok verdict "$v") $(vtok failed_by "$v")"

# Geiger F1: the arm total is PINNED (a block that dies part-way, or an arm
# skipped or deleted, is a FAIL on its own; adding an arm means raising the
# pin, which is the point).
PINNED_ARMS=247
V=PASS; { [ $BAD -eq 0 ] && [ "$ARMS" -eq "$PINNED_ARMS" ]; } || V=FAIL
echo "RUNNER-SMOKE verdict=$V arms=$ARMS pinned=$PINNED_ARMS mismatches=$BAD"
[ "$ARMS" -ne "$PINNED_ARMS" ] && [ $BAD -eq 0 ] && BAD=1
[ $BAD -gt 100 ] && BAD=100
exit $BAD

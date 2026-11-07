#!/usr/bin/env bash
# ev-runner-smoke: unit C10 end to end. `tools/ev` as the AGENT submits through
# the real `sw` client to the real runner (C4), recorded by the real sink (C2),
# executed in the exec namespace (C3), and graded by the real sw-verify join
# (C5, PROTOCOL.md section 9) over the ev ledger. Rootless: inside
# `unshare --user` with the subordinate range and a delegated user cgroup, the
# same stack as tools/guard/dev/runner-smoke.sh (whose harness this follows).
# Uids inside: 0 operator/root stand-in, 2000 swexec, 2100 swarnam (agent).
# Addresses: RFC 5737 documentation ranges and the sw-ns link plan only.
#
# Every control shows both verdicts. One line per arm:
#   ARM <name> want=<v> got=<v> ok|MISMATCH
# Last line: EV-RUNNER-SMOKE verdict=PASS|FAIL arms=<n> mismatches=<n>
# Exit status = mismatches (capped at 100); 3 = harness could not start.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
TOOLS=$(cd "$HERE/../.." && pwd)
SRC="$TOOLS/guard"

if [ "${EV_RUNNER_SMOKE_INNER:-}" != 1 ]; then
  me=$(id -un)
  su=$(awk -F: -v u="$me" '$1==u{print $2":"$3; exit}' /etc/subuid)
  sg=$(awk -F: -v u="$me" '$1==u{print $2":"$3; exit}' /etc/subgid)
  if [ -z "$su" ] || [ -z "$sg" ]; then echo "EV-RUNNER-SMOKE verdict=FAIL reason=no_subordinate_ids"; exit 3; fi
  wrap=()
  if command -v systemd-run >/dev/null && systemd-run --user --scope -q true 2>/dev/null; then
    wrap=(systemd-run --user --scope -q -p Delegate=yes --)
  fi
  EV_RUNNER_SMOKE_INNER=1 exec "${wrap[@]}" unshare --user \
    --map-users="0:$(id -u):1" --map-users="1:${su%%:*}:${su##*:}" \
    --map-groups="0:$(id -g):1" --map-groups="1:${sg%%:*}:${sg##*:}" \
    --net --mount -- "$0" "$@"
fi

EXU=2000; AGU=2100; SUB=3000:60000
mount -t tmpfs swharness /mnt || { echo "EV-RUNNER-SMOKE verdict=FAIL reason=no_tmpfs"; exit 3; }
T=/mnt; G=$T/g; RUN=$T/run; WS=$T/ws; FX=$T/fx; SOCKD=$T/sock; LOG=$T/log; STORE=$T/store; EVD=$T/agent/ev
mkdir -p "$G/dev" "$G/tools/guard" "$RUN" "$WS" "$FX" "$SOCKD" "$LOG" "$STORE" "$T/agent"
mount -t tmpfs -o size=48m swlog "$LOG"
mount -t tmpfs -o size=48m swstore "$STORE"
for f in sw sw-runner.py swcommon.py sw-ns.py sw-sinkd.py sw-verify.py; do cp "$SRC/$f" "$G/"; done
for f in ev evlog.py ev_build.py ev_parsers.py roe-lint.py ev-shot-runner; do cp "$TOOLS/$f" "$G/tools/"; done   # roe-lint: the masker loads its shell model (frozen, read only)
cp "$SRC/sw" "$SRC/swcommon.py" "$G/tools/guard/"
cp "$SRC/dev/synthetic-ruleset.nft" "$G/dev/"
chmod -R a+rX "$G"; chmod 711 "$SOCKD"
chown -R $EXU:$EXU "$WS"; chmod 700 "$WS"
chown $AGU:$AGU "$T/agent"; chmod 700 "$T/agent"
chmod 700 "$LOG"
mount --make-rprivate /

ARMS=0; BAD=0
arm() { ARMS=$((ARMS+1))
  if [ "$2" = "$3" ]; then echo "ARM $1 want=$2 got=$3 ok"; else echo "ARM $1 want=$2 got=$3 MISMATCH"; BAD=$((BAD+1)); fi; }
PIDS=(); SINK=; RUNNER=
cleanup() {
  for p in $RUNNER $SINK "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
  python3 -I "$G/sw-ns.py" down --run "$RUN" >/dev/null 2>&1
  if [ -n "${KEEP:-}" ]; then echo "--- runner.log"; cat "$T/runner.log"; echo "--- sink.log"; cat "$T/sink.log"; fi
}
trap cleanup EXIT

# fixtures: competition side with one listener in scope
mkns() { unshare --net sleep infinity >/dev/null 2>&1 & local p=$!; PIDS+=($p); sleep 0.2; touch "$FX/$1"; mount --bind /proc/$p/ns/net "$FX/$1"; }
mkns inet; mkns comp
nsx() { nsenter --net="$FX/$1" -- "${@:2}"; }
ip link add wan0 type veth peer name wan0p netns "$FX/inet" || { echo "EV-RUNNER-SMOKE verdict=FAIL reason=fixture_veth"; exit 3; }
ip link add comp0 type veth peer name comp0p netns "$FX/comp"
ip addr add 203.0.113.2/24 dev wan0; ip link set wan0 up; ip route add default via 203.0.113.1
ip addr add 192.0.2.1/24 dev comp0; ip link set comp0 up
nsx inet ip addr add 203.0.113.1/24 dev wan0p; nsx inet ip link set wan0p up; nsx inet ip link set lo up
nsx comp ip link set lo up; nsx comp ip link set comp0p up
nsx comp ip addr add 192.0.2.10/24 dev comp0p
nsx inet ip route add 169.254.73.0/29 via 203.0.113.2
nsx comp ip route add 169.254.73.0/29 via 192.0.2.1
nsenter --net="$FX/comp" socat TCP-LISTEN:8081,bind=192.0.2.10,fork,reuseaddr SYSTEM:"printf 'HTTP/1.0 200 OK\\r\\nContent-Type: text/html\\r\\n\\r\\n<h1>fixture</h1>'" >/dev/null 2>&1 & PIDS+=($!)
nsenter --net="$FX/comp" socat TCP-LISTEN:8080,bind=192.0.2.10,fork,reuseaddr SYSTEM:"echo hit" >/dev/null 2>&1 & PIDS+=($!)

CGP=$(sed -n 's/^0:://p' /proc/self/cgroup); CG=/sys/fs/cgroup$CGP
mkdir -p "$CG/sup" && for p in $(cat "$CG/cgroup.procs"); do echo "$p" > "$CG/sup/cgroup.procs" 2>/dev/null; done
echo "+pids +memory" > "$CG/cgroup.subtree_control" 2>/dev/null
mkdir -p "$CG/sink" "$CG/rn" "$CG/req"
echo "+pids +memory" > "$CG/req/cgroup.subtree_control" || { echo "EV-RUNNER-SMOKE verdict=FAIL reason=no_cgroup_delegation"; exit 3; }
in_cg() { local c="$1"; shift; bash -c 'echo $$ > "$0/cgroup.procs" && exec "$@"' "$c" "$@"; }

python3 -I "$G/sw-ns.py" up --run "$RUN" --uid $EXU --gid $EXU --workspace "$WS" --subuid $SUB | tail -1
python3 -I "$G/sw-ns.py" load --run "$RUN" --ruleset "$G/dev/synthetic-ruleset.nft" | tail -1

cat > "$T/sink.json" <<J
{"necromancer_id":"fixture-necro","machine_label":"fixture-laptop","swarm":"swarnam",
 "launch_session":"s1","feed_argv":"digest","hb_s":2,"reserve_bytes":0,
 "writers":[{"name":"runner","uid":0,"cgroup":"$CGP/rn"}]}
J
cat > "$T/runner.json" <<J
{"socket":"$SOCKD/runner.sock","sink_socket":"$SOCKD/sink.sock","store":"$STORE",
 "ns_run":"$RUN","ns_tool":"$G/sw-ns.py","workspace":"$WS","req_parent":"$CG/req",
 "principals":{"swexec":{"uid":$EXU,"gid":$EXU}},
 "clients":{"agent":$AGU},
 "channels":{},
 "mode":"DIRECT","hb_s":2,"tasks_max":2048,"memory_max":2147483648,"reserve_bytes":1048576,"body_quota_bytes":8388608,
 "spool_max_bytes":4194304}
J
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
}
# the agent: uid 2100 in the agent namespace, its own evidence dir, no box map, no live profile
aev() { nsenter --net="$RUN/ns/agent/net" setpriv --reuid=$AGU --regid=$AGU --clear-groups \
          env -i PATH=/usr/bin:/bin HOME="$T/agent" SW_RUNNER_SOCK="$SOCKD/runner.sock" EV_DIR="$EVD" \
          EV_PROFILE=/nonexistent-profile EV_JUMPBOX=none EV_AGENT=fixture-agent "$@"; }
asw() { nsenter --net="$RUN/ns/agent/net" setpriv --reuid=$AGU --regid=$AGU --clear-groups \
          env -i PATH=/usr/bin:/bin SW_RUNNER_SOCK="$SOCKD/runner.sock" python3 -I "$G/sw" "$@"; }
# sw-verify (C5) parse_ts requires fractional seconds; ev keeps its second-precision
# timestamps (coordinator ruling s4e2). Until the C5 owner's fix lands, grade with a
# copy whose parse_ts also accepts the ev form, and say so. Removed automatically
# once the real parse_ts accepts it.
VSRC="$G/sw-verify.py"
if [ "$(python3 -I -c 'import importlib.util,sys
s=importlib.util.spec_from_file_location("v",sys.argv[1]);m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
print(1 if m.parse_ts("2026-01-01T00:00:00Z") is None else 0)' "$G/sw-verify.py" 2>/dev/null)" = 1 ]; then
  python3 - "$G/sw-verify.py" "$G/sw-verify-ts.py" <<'PYX'
import sys
s = open(sys.argv[1]).read()
old = 'base, frac = s.rstrip("Z").split(".")'
new = 'base, _, frac = s.rstrip("Z").partition("."); frac = frac or "0"'
assert s.count(old) == 1
open(sys.argv[2], "w").write(s.replace(old, new))
PYX
  VSRC="$G/sw-verify-ts.py"
  echo "NOTE verify_ts_shim=1 (C5 parse_ts rejects second-precision ev timestamps; owner fix pending)"
fi
VERIFY=(python3 -I "$VSRC" --log-dir "$LOG" --state-dir "$STORE/state" --spool "$STORE/spool" --ev-dir "$EVD")
vtok() { grep -o " $1=[^ ]*" <<<"$2" | head -1 | cut -d= -f2; }
EVL() { python3 -c 'import json,sys
recs=[json.loads(l) for l in open(sys.argv[1]) if l.strip()]
k,f=sys.argv[2],sys.argv[3]
xs=[r for r in recs if r.get("kind")==k]
v=xs[-1] if xs else {}
for p in f.split("."):
    v=v.get(p) if isinstance(v,dict) else None
print(v if v is not None else "none")' "$EVD/EVIDENCE-LOG.jsonl" "$@"; }
CQ='import json,sys
recs=[json.loads(l) for l in open(sys.argv[1],"rb").read().split(b"\n") if l]
k,rid,f=sys.argv[2],sys.argv[3],sys.argv[4]
xs=[r for r in recs if r["proj"]["kind"]==k and r["proj"]["req_id"]==rid]
print(sum(1 for _ in xs) if f=="count" else (xs[-1]["proj"]["f"].get(f, xs[-1]["rest"].get("f",{}).get(f)) if xs else "none"))'
cq() { python3 -c "$CQ" "$LOG/chain.jsonl" "$@"; }

start_sink; start_runner
arm up.runner_listening 1 "$(grep -c 'state=listening' "$T/runner.out")"
aev python3 -I "$G/tools/evlog.py" --dir "$EVD" init >/dev/null
aev sh -c 'printf "%s" "{\"teams\": [{\"cidr\": \"192.0.2.0/24\", \"team\": 1}], \"host_octets\": {\"10\": \"ALPHA\"}}" > "$EV_DIR/box-map.json"'

echo "== ev through the runner: one target command, recorded, req_id bound"
TCP="timeout 3 bash -c 'exec 3<>/dev/tcp/192.0.2.10/8080 && head -c 3 <&3'"
out=$(aev "$G/tools/ev" -a access_check -- "$TCP" 2>"$T/e"); rc=$?
sed 's/^/   ev stderr: /' "$T/e"
RID=$(EVL action req_id); RUNID=$(EVL action run_id)
echo "   ev record faults: $(EVL action log_faults)"
arm ev.output_reached_agent hit "$out"
arm ev.rc 0 "$rc"
arm ev.req_id_in_record 1 "$(grep -Ec '^q[0-9a-f]+$' <<<"$RID")"
arm ev.start_in_sink 1 "$(cq start "$RID" count)"
arm ev.run_id_bound "$RUNID" "$(cq start "$RID" run_id)"
OUTP=$(EVL action out.path)
arm ev.stdout_file_is_stdout hit "$(cat "$EVD/$OUTP")"
arm ev.stdout_digest_is_end "$(cq end "$RID" stdout_digest)" "$(EVL action out.sha256)"

# event id on success (design 5.7): a command the masker models, so no logging fault
aev "$G/tools/ev" -a verify -- "printf probe 192.0.2.10" >/dev/null 2>"$T/e2"
sed "s/^/   ev stderr: /" "$T/e2"
arm ev.event_id_printed 1 "$(grep -Ec '^EV-OK req_id=q[0-9a-f]+ E[0-9]{6}-' "$T/e2")"
# opposite verdict: a logging fault (an unknown claim) prints EV-LOG-FAIL, never EV-OK
aev "$G/tools/ev" -a verify -c not-a-claim -- "printf probe 192.0.2.10" >/dev/null 2>"$T/e3"
arm ev.fault_is_loud_not_ok "0 1" "$(grep -c '^EV-OK' "$T/e3") $(grep -c '^EV-LOG-FAIL bad-claim' "$T/e3")"
echo "== verify joins the ev ledger: honest record backed, forged/unbacked zero"
v=$("${VERIFY[@]}"); vrc=$?; echo "   $v" | cut -c1-300
arm join.ev_present LIVE "$(vtok ev "$v")"
arm join.forged 0 "$(vtok forged "$v")"
arm join.unbacked 0 "$(vtok unbacked "$v")"
arm join.not_failed "2 none" "$vrc $(vtok failed_by "$v")"

echo "== FAIL arm: one byte appended to out/<batch>.stdout is forged"
cp "$EVD/$OUTP" "$T/stdout.bak"; printf 'x' >> "$EVD/$OUTP"
v=$("${VERIFY[@]}"); vrc=$?
arm forge.stdout_altered "1 1" "$vrc $(vtok forged "$v")"
cp "$T/stdout.bak" "$EVD/$OUTP"
v=$("${VERIFY[@]}"); vrc=$?
arm forge.restored_back_to_clean "0" "$(vtok forged "$v")"

echo "== FAIL arm: a local-mode record (no runner) with a target is unbacked"
cp "$EVD/EVIDENCE-LOG.jsonl" "$T/ledger.bak"
aev env EV_RUNNER=0 "$G/tools/ev" -a access_check -- "echo 192.0.2.10" >/dev/null 2>&1
arm unbacked.local_record_has_no_req_id none "$(EVL action req_id)"
v=$("${VERIFY[@]}"); vrc=$?
arm unbacked.verify_fails "1 1" "$vrc $(vtok unbacked "$v")"
arm unbacked.ev_backing_fails 1 "$(aev "$G/tools/ev" --backing >/dev/null 2>&1; echo $?)"
cp "$T/ledger.bak" "$EVD/EVIDENCE-LOG.jsonl"
arm unbacked.ev_backing_passes_after 0 "$(aev "$G/tools/ev" --backing >/dev/null 2>&1; echo $?)"

echo "== session through the runner, cited by stored segments (session_action)"
SID=$(aev "$G/tools/ev" --session -a access_check -- "echo sess-a 192.0.2.10; sleep 30" 2>"$T/e")
arm session.req_id 1 "$(grep -Ec '^q[0-9a-f]+$' <<<"$SID")"
sleep 1
asw sessions close "$SID" --grace 2 >/dev/null 2>&1
NSEG=$(python3 -c 'import json,sys
print(sum(1 for l in open(sys.argv[1],"rb").read().split(b"\n") if l and json.loads(l)["proj"]["kind"]=="output_mark" and json.loads(l)["proj"]["req_id"]==sys.argv[2]))' "$LOG/chain.jsonl" "$SID")
arm session.marks_recorded 1 "$([ "$NSEG" -ge 1 ] && echo 1 || echo 0)"
aev "$G/tools/ev" --cite "$SID" "1-$NSEG" -a access_check 2>"$T/e"; crc=$?
arm cite.rc 0 "$crc"
arm cite.record_req_id "$SID" "$(EVL session_action req_id)"
arm cite.target 192.0.2.10 "$(EVL session_action target.addr)"
SEGP=$(EVL session_action segments.path)
arm cite.segments_file_has_output 1 "$(grep -c 'sess-a' "$EVD/$SEGP")"
v=$("${VERIFY[@]}"); vrc=$?
arm cite.verify_clean "0 0" "$(vtok forged "$v") $(vtok unbacked "$v")"
cp "$EVD/$SEGP" "$T/seg.bak"; printf 'y' >> "$EVD/$SEGP"
v=$("${VERIFY[@]}"); vrc=$?
arm cite.altered_segment_forged "1 1" "$vrc $(vtok forged "$v")"
cp "$T/seg.bak" "$EVD/$SEGP"

echo "== paste_issued: the ev record's id is the runner req_id the SW-PASTE line shows"
shown=$(printf 'operator step: check the service\n' | aev "$G/tools/ev" --paste 2>"$T/e")
PRID=$(grep -o 'SW-PASTE req_id=[^ ]*' "$T/e" | cut -d= -f2)
arm paste.shown 1 "$(grep -c 'operator step' <<<"$shown")"
arm paste.ev_req_id_is_runner "$PRID" "$(EVL paste_issued req_id)"
arm paste.in_sink 1 "$(cq paste_issued "$PRID" count)"

echo "== clock: jumpbox not reachable, no target given: a record that names no source (P4-6)"
aev env EV_JUMPBOX=192.0.2.250 "$G/tools/ev" --clock 2>"$T/e" >/dev/null
arm clock.source_named none "$(EVL clock source)"
arm clock.tried jumpbox "$(python3 -c 'import json,sys;print(",".join([json.loads(l) for l in open(sys.argv[1]) if l.strip()][-1].get("tried",[])))' "$EVD/EVIDENCE-LOG.jsonl")"

echo "== ev-shot backend through the runner (FI-4): headless capture in exec, image fetched back"
n0=$(python3 -c "$CQ" "$LOG/chain.jsonl" start none count 2>/dev/null)
aev "$G/tools/ev-shot-runner" --timeout 120 --mode public_state --url http://192.0.2.10:8081/ \
    --out "$T/agent/shot.png" --remote-name t1.png >"$T/o" 2>"$T/e"; src=$?
sed 's/^/   ev-shot-runner: /' "$T/e" | head -5
arm shot.rc 0 "$src"
arm shot.png_fetched 1 "$(head -c 8 "$T/agent/shot.png" 2>/dev/null | od -An -tx1 | tr -d ' \n' | grep -c '^89504e470d0a1a0a$')"
SRID=$(grep -o 'EV-SHOT-RUNNER req_id=[^ ]*' "$T/e" | cut -d= -f2)
arm shot.capture_recorded 1 "$(cq start "$SRID" count)"
arm shot.sandbox_flag_in_record 1 "$(python3 -c 'import json,sys,base64
recs=[json.loads(l) for l in open(sys.argv[1],"rb").read().split(b"\n") if l]
x=[r for r in recs if r["proj"]["kind"]=="start" and r["proj"]["req_id"]==sys.argv[2]]
f=x[-1]["proj"]["f"] if x else {}
c=f.get("cmd") or x[-1]["rest"]["f"].get("cmd") if x else ""
print(1 if c and b"--no-sandbox" in base64.b64decode(c) else 0)' "$LOG/chain.jsonl" "$SRID")"
# opposite verdict: a cookie capture is refused loudly and submits nothing
before=$(grep -c '"kind":"start"' "$LOG/chain.jsonl")
aev "$G/tools/ev-shot-runner" --mode authenticated --url http://192.0.2.10:8081/ --out "$T/agent/s2.png" \
    --remote-name t2.png --cookie-file /dev/null >/dev/null 2>&1; src=$?
arm shot.cookie_refused_nothing_submitted "3 $before" "$src $(grep -c '"kind":"start"' "$LOG/chain.jsonl")"

echo "== refusal: nothing writable anywhere -> ev runs nothing, writes nothing, exits 75"
stop_sink
mount -o remount,ro "$STORE" 2>/dev/null
n0=$(wc -l < "$EVD/EVIDENCE-LOG.jsonl")
aev "$G/tools/ev" -a access_check -- "touch $WS/refused-marker" >/dev/null 2>"$T/e"; rc=$?
arm refused.exit 75 "$rc"
arm refused.no_side_effect 0 "$([ -e "$WS/refused-marker" ] && echo 1 || echo 0)"
arm refused.no_ev_record "$n0" "$(wc -l < "$EVD/EVIDENCE-LOG.jsonl")"
arm refused.loud 1 "$(grep -c 'NO-RECORD runner-refused' "$T/e")"
mount -o remount,rw "$STORE"
aev "$G/tools/ev" -a access_check -- "echo back 192.0.2.10" >/dev/null 2>&1; rc=$?
arm refused.writable_again_runs 0 "$rc"

echo "EV-RUNNER-SMOKE verdict=$([ $BAD -eq 0 ] && echo PASS || echo FAIL) arms=$ARMS mismatches=$BAD"
[ $BAD -gt 100 ] && BAD=100
exit $BAD

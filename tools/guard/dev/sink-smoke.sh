#!/usr/bin/env bash
# Author's smoke check for C2 sink and C5 verify on a live sink (not the T2/T5
# suites). Rootless: user systemd scopes give distinct leaf cgroups; a user
# namespace with a subordinate uid gives a second kernel uid.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
G="$HERE/.."
if [ "${1:-}" != "--inner" ]; then
  exec systemd-run --user --scope -q -p Delegate=yes --unit="swt-sink-$$" "$0" --inner
fi
W="$(mktemp -d)"; trap 'kill $SINK 2>/dev/null; [ -n "${KEEP:-}" ] && echo "kept $W" || rm -rf "$W"' EXIT
CG=/sys/fs/cgroup$(sed -n 's/^0:://p' /proc/self/cgroup)
CGP=$(sed -n 's/^0:://p' /proc/self/cgroup)
mkdir "$CG/sink" "$CG/runner" "$CG/other"
in_cg() { local c="$1"; shift; bash -c 'echo $$ > "$0/cgroup.procs" && exec "$@"' "$c" "$@"; }
ok=0; total=0
# GEIGER GF-4: the comparison is EXACT. A substring match cannot see a token
# that moved (a severity, a `failed_by` beyond the fragment), so every arm
# pins the whole of what it compares: either a complete verdict line, or the
# named fields reduced out of a longer one by `vt` (k=v tokens) or `rj` (keys
# of a SINK-CLIENT reply's JSON). A field that is absent reads __absent__,
# never empty, so a renamed token fails the arm instead of matching nothing.
check() { total=$((total+1)); if [ "$2" = "$3" ]; then ok=$((ok+1)); r=ok; else r=BAD; fi
  echo "arm=$1 $r :: got[${2:0:160}]"
  [ "$r" = BAD ] && echo "         want[${3:0:160}]"
  return 0; }
cat > "$W/pick.py" <<'PY'
import json, sys
mode, line, keys = sys.argv[1], sys.argv[2], sys.argv[3:]
if mode == "json":
    j = line.split("reply=", 1)[1] if "reply=" in line else line
    try:
        d = json.loads(j)
    except ValueError:
        d = {}
else:
    d = {}
    for t in line.split():
        if "=" in t:
            k, v = t.split("=", 1)
            d.setdefault(k, v)
print(" ".join("%s=%s" % (k, d.get(k, "__absent__")) for k in keys))
PY
# The install declares `d 700` for the log and the runner store, and r7 grades
# every record path, so a harness directory left group-writable by the shell's
# umask is now a FAIL. Model the installed mode, never relax the check.
tight() { chmod 700 "$@" 2>/dev/null; return 0; }
vt() { python3 -I "$W/pick.py" kv "$@"; }
rj() { python3 -I "$W/pick.py" json "$@"; }

cat > "$W/sink.json" <<J
{"necromancer_id":"fixture-necro","machine_label":"fixture-laptop","swarm":"swarnam",
 "launch_session":"s1","feed_argv":"digest","hb_s":30,"reserve_bytes":0,
 "writers":[{"name":"runner","uid":$(id -u),"cgroup":"$CGP/runner"}]}
J
SOCK="$W/sink.sock"
# GEIGER GF-4: the two arms that render `failed_by` compare the WHOLE verdict
# line, so a row that moves severity, appears or disappears fails them. Every
# token below was reasoned about, not copied: the altered fixture FAILs by
# `lost,altered_dup` (its nak-ed frames burn rseqs, PROTOCOL section 3) and
# the slice-1 fixture is the clean install's line, which GF-1 requires to
# differ from a stack whose runner never recorded (runner=ABSENT, FAIL).
VERDICT_ALTERED="SW-VERIFY verdict=FAIL rules=n/a dns_fence=n/a invariant=n/a out_of_subtree=n/a uidmap=n/a test_knobs=n/a ns_join=n/a exec_caps=n/a runner_caps=n/a cross_uid_paths=n/a walk_truncated=n/a record_perms=ok append_only=n/a chain=ok records=6 lost=6 tail=ok tail_late=0 altered_dup=1 dup_suppressed=0 sink_altered_dup=0 sink_io_errors=0 sink_refused_frames=0 sink_refused_peers=0 sink_reserve_refused=0 pending=n/a spool_backlog=n/a spool_malformed=n/a bodies_dropped=0 cited_body_dropped=n/a segments_bad=0 incomplete=0 open=0 runner_write_state=ok input_unrecorded=0 input_body_dropped=0 ev_unreadable=n/a wall_step=0 refused=0 forged=n/a unbacked=n/a unwrapped=n/a exec=n/a detached_exec=n/a argv_lost=n/a events_dropped=n/a argv_truncated=n/a argv_unread=n/a exec_unresolved=n/a recorder_dropped=n/a exec_records_lost=n/a tracer_bpf_errors=n/a mcp_ambiguous=0 coverage_gap_s=n/a exec_unclaimed=n/a exec_extra_entry=n/a exec_mismatch=n/a exec_after_end=n/a exec_unseen=n/a join_unmeasured=n/a exec_internet_flows=n/a audit_lost=n/a internet_routable_targets=n/a window=n/a window_clock_disagree=0 bound_outliving=n/a runner=LIVE sink=LIVE tracer=ABSENT flowlog=ABSENT dnslog=ABSENT audit=ABSENT watchdog=ABSENT holder=ABSENT knobs=ABSENT probe=ABSENT ruleset=ABSENT walk=ABSENT anchors=LIVE log=ABSENT spool=ABSENT ev=ABSENT preflight=ABSENT remote=none token=ABSENT degraded_by=tracer_absent,flowlog_absent,dnslog_absent,watchdog_absent,holder_absent,knobs_absent,probe_absent,ruleset_absent,walk_absent,log_absent,spool_absent,ev_absent,token_absent failed_by=lost,altered_dup selftest=ok"
VERDICT_SLICE1="SW-VERIFY verdict=DEGRADED rules=n/a dns_fence=n/a invariant=n/a out_of_subtree=n/a uidmap=n/a test_knobs=n/a ns_join=n/a exec_caps=n/a runner_caps=n/a cross_uid_paths=n/a walk_truncated=n/a record_perms=ok append_only=n/a chain=ok records=5 lost=0 tail=ok tail_late=0 altered_dup=0 dup_suppressed=0 sink_altered_dup=0 sink_io_errors=0 sink_refused_frames=0 sink_refused_peers=0 sink_reserve_refused=0 pending=n/a spool_backlog=n/a spool_malformed=n/a bodies_dropped=0 cited_body_dropped=n/a segments_bad=0 incomplete=0 open=0 runner_write_state=ok input_unrecorded=0 input_body_dropped=0 ev_unreadable=n/a wall_step=0 refused=0 forged=n/a unbacked=n/a unwrapped=n/a exec=n/a detached_exec=n/a argv_lost=n/a events_dropped=n/a argv_truncated=n/a argv_unread=n/a exec_unresolved=n/a recorder_dropped=n/a exec_records_lost=n/a tracer_bpf_errors=n/a mcp_ambiguous=0 coverage_gap_s=n/a exec_unclaimed=n/a exec_extra_entry=n/a exec_mismatch=n/a exec_after_end=n/a exec_unseen=n/a join_unmeasured=n/a exec_internet_flows=n/a audit_lost=n/a internet_routable_targets=n/a window=n/a window_clock_disagree=0 bound_outliving=n/a runner=LIVE sink=LIVE tracer=ABSENT flowlog=ABSENT dnslog=ABSENT audit=ABSENT watchdog=ABSENT holder=ABSENT knobs=ABSENT probe=ABSENT ruleset=ABSENT walk=ABSENT anchors=LIVE log=ABSENT spool=ABSENT ev=ABSENT preflight=ABSENT remote=none token=ABSENT degraded_by=tracer_absent,flowlog_absent,dnslog_absent,watchdog_absent,holder_absent,knobs_absent,probe_absent,ruleset_absent,walk_absent,log_absent,spool_absent,ev_absent,token_absent failed_by=none selftest=ok"
in_cg "$CG/sink" python3 "$G/sw-sinkd.py" --config "$W/sink.json" --log-dir "$W/log" --socket "$SOCK" > "$W/sink.out" &
SINK=$!
for i in $(seq 50); do grep -q state=listening "$W/sink.out" 2>/dev/null && break; sleep 0.1; done
check sink_start "$(vt "$(head -1 "$W/sink.out")" verdict state admission writers)" "verdict=PASS state=listening admission=pidfd writers=1"
CL=(python3 "$HERE/sink-client.py" --socket "$SOCK" --state "$W/runner.state")
START='{"mode":"run","cmd":"b64:nmap -sT 198.51.100.20","cwd":"b64:.","labels":"","minion_claim":null,"principal":"swexec","timeout_s":60,"run_id":null,"batch_id":null,"session":null}'
check admitted "$(rj "$(in_cg "$CG/runner" "${CL[@]}" --kind runner_start --fields '{"prev_rseq_high":0,"ended_on_restart":0,"version":"t","hb_s":30}')" t dup lineno)" "t=ack/1 dup=0 lineno=2"
check start "$(rj "$(in_cg "$CG/runner" "${CL[@]}" --kind start --req-id R1 --fields "$START")" t dup lineno)" "t=ack/1 dup=0 lineno=3"
check dup "$(rj "$(in_cg "$CG/runner" "${CL[@]}" --kind start --req-id R1 --fields "$START" --rseq 2)" t dup lineno)" "t=ack/1 dup=1 lineno=__absent__"
check altered "$(rj "$(in_cg "$CG/runner" "${CL[@]}" --kind start --req-id R1 --fields "${START/198.51.100.20/198.51.100.21}" --rseq 2)" t dup lineno)" "t=ack/1 dup=0 lineno=4"
check unknown_field "$(rj "$(in_cg "$CG/runner" "${CL[@]}" --kind runner_stop --fields '{"rseq_high":1,"writer":"tracer"}')" t why)" "t=nak/1 why=unknown_field:writer"
check kind_not_permitted "$(rj "$(in_cg "$CG/runner" "${CL[@]}" --kind exec --fields '{}')" t why)" "t=nak/1 why=kind_not_permitted"
check reserved_kind "$(rj "$(in_cg "$CG/runner" "${CL[@]}" --kind callback_accept --req-id R1 --fields '{}')" t why)" "t=nak/1 why=reserved_kind"
check control_bytes "$(rj "$(in_cg "$CG/runner" "${CL[@]}" --kind refused --fields '{"verb":"run\u001b[2J","why":"x"}')" t why)" "t=nak/1 why=bad_field:verb"
check forged_peer_other_cgroup "$(rj "$(in_cg "$CG/other" "${CL[@]}" --kind runner_stop --fields '{"rseq_high":1}')" t why)" "t=nak/1 why=admission"
mkdir "$CG/runner/kid"
check child_cgroup_of_writer "$(rj "$(in_cg "$CG/runner/kid" "${CL[@]}" --kind runner_stop --fields '{"rseq_high":1}')" t why)" "t=nak/1 why=admission"
END='{"rc":0,"signal":null,"cause":"exit","stdout_digest":"'$(printf '' | sha256sum | cut -c1-64)'","stdout_bytes":0,"stderr_digest":"'$(printf '' | sha256sum | cut -c1-64)'","stderr_bytes":0,"stdin_digest":"'$(printf '' | sha256sum | cut -c1-64)'","stdin_bytes":0,"dur_ms":5,"detached":0}'
rmdir "$CG/runner/kid"
check end "$(rj "$(in_cg "$CG/runner" "${CL[@]}" --kind end --req-id R1 --fields "$END")" t dup lineno)" "t=ack/1 dup=0 lineno=5"
kill -TERM $SINK; wait $SINK 2>/dev/null
check sink_stop "$(vt "$(tail -1 "$W/sink.out")" verdict state lineno dup_suppressed altered_dup refused_peers refused_frames reserve_refused)" "verdict=PASS state=stopped lineno=6 dup_suppressed=1 altered_dup=1 refused_peers=2 refused_frames=4 reserve_refused=0"
mkdir -p "$W/st"; tight "$W/st"; cp "$W/runner.state" "$W/st/runner.state"
out=$(python3 "$G/sw-verify.py" --log-dir "$W/log" --state-dir "$W/st"); rc=$?
# GEIGER GF-4: the arm that renders failed_by compares the WHOLE verdict
# line, so a row that changes severity, appears or disappears fails it.
echo "  altered line: $out"
check verify_altered_fails "rc=$rc $out" "rc=1 $VERDICT_ALTERED"

# Slice-1-shaped run: a clean runner-only log grades DEGRADED by design and names why.
rm -rf "$W/log" "$W/st"; mkdir -p "$W/st"; tight "$W/st"
in_cg "$CG/sink" python3 "$G/sw-sinkd.py" --config "$W/sink.json" --log-dir "$W/log" --socket "$SOCK" > "$W/sink.out" &
SINK=$!
for i in $(seq 50); do grep -q state=listening "$W/sink.out" 2>/dev/null && break; sleep 0.1; done
CL=(python3 "$HERE/sink-client.py" --socket "$SOCK" --state "$W/st/runner.state")
in_cg "$CG/runner" "${CL[@]}" --kind runner_start --fields '{"prev_rseq_high":0,"ended_on_restart":0,"version":"t","hb_s":30}' >/dev/null
in_cg "$CG/runner" "${CL[@]}" --kind start --req-id R1 --fields "$START" >/dev/null
in_cg "$CG/runner" "${CL[@]}" --kind end --req-id R1 --fields "$END" >/dev/null
kill -TERM $SINK; wait $SINK 2>/dev/null
out=$(python3 "$G/sw-verify.py" --log-dir "$W/log" --state-dir "$W/st"); rc=$?
echo "  slice1 line: $out"
check verify_slice1_degraded "rc=$rc $out" "rc=2 $VERDICT_SLICE1"
check verify_slice1_na_not_zero "$(vt "$out" exec events_dropped mcp_ambiguous runner sink)" "exec=n/a events_dropped=n/a mcp_ambiguous=0 runner=LIVE sink=LIVE"
# R10: whole-record tail cut keeps a valid chain but FAILs against the anchors.
head -n -1 "$W/log/chain.jsonl" > "$W/c" && cat "$W/c" > "$W/log/chain.jsonl"
out=$(python3 "$G/sw-verify.py" --log-dir "$W/log" --state-dir "$W/st"); rc=$?
check verify_tail_cut "rc=$rc $(vt "$out" verdict chain tail lost failed_by)" "rc=1 verdict=FAIL chain=ok tail=missing lost=0 failed_by=tail"
# changed byte in the middle
sed -i '2s/"lineno":2/"lineno":9/' "$W/log/chain.jsonl"
out=$(python3 "$G/sw-verify.py" --log-dir "$W/log" --state-dir "$W/st"); rc=$?
# the changed byte is on the runner_start line, so that record is gone too
check verify_changed_byte "rc=$rc $(vt "$out" verdict chain failed_by)" "rc=1 verdict=FAIL chain=break failed_by=chain,lost,tail,runner_absent"

# GEIGER GF-1 and GF-7: the sink's own counters reach the chain only inside
# `sink_heartbeat`, and verify graded none of them, so a sink refusing every
# writer it saw read exactly like a quiet one. Both verdicts, with hb_s=1 so
# a heartbeat lands inside the arm. The altered-dup pair is GF-7: the per-line
# flag and the sink's counter are written by different code paths, so this arm
# still bites when the flag is dropped.
sed 's/"hb_s":30/"hb_s":1/' "$W/sink.json" > "$W/sink-hb1.json"
sink_counters() {   # sink_counters <logdir> <statedir> <bad 0|1>; prints the verdict line
  local L=$1 SD=$2 bad=$3
  rm -rf "$L" "$SD"; mkdir -p "$SD"; tight "$SD"
  in_cg "$CG/sink" python3 "$G/sw-sinkd.py" --config "$W/sink-hb1.json" --log-dir "$L" \
    --socket "$SOCK" > "$W/sink.out" &
  SINK=$!
  local i; for i in $(seq 50); do grep -q state=listening "$W/sink.out" 2>/dev/null && break; sleep 0.1; done
  local C2=(python3 "$HERE/sink-client.py" --socket "$SOCK" --state "$SD/runner.state")
  in_cg "$CG/runner" "${C2[@]}" --kind runner_start \
    --fields '{"prev_rseq_high":0,"ended_on_restart":0,"version":"t","hb_s":30}' >/dev/null
  in_cg "$CG/runner" "${C2[@]}" --kind start --req-id R1 --fields "$START" >/dev/null
  if [ "$bad" = 1 ]; then
    in_cg "$CG/runner" "${C2[@]}" --kind start --req-id R1 \
      --fields "${START/198.51.100.20/198.51.100.21}" --rseq 2 >/dev/null   # altered dup
    in_cg "$CG/runner" "${C2[@]}" --kind runner_stop \
      --fields '{"rseq_high":1,"writer":"tracer"}' >/dev/null               # nak: refused_frames
    in_cg "$CG/other" "${C2[@]}" --kind runner_stop --fields '{"rseq_high":1}' >/dev/null
  fi
  sleep 1.6                                   # one heartbeat at hb_s=1
  kill -TERM $SINK; wait $SINK 2>/dev/null
  python3 "$G/sw-verify.py" --log-dir "$L" --state-dir "$SD"
}
out=$(sink_counters "$W/logq" "$W/stq" 0)
check sink_counters_quiet "$(vt "$out" verdict sink altered_dup sink_altered_dup sink_io_errors sink_refused_frames sink_refused_peers sink_reserve_refused failed_by)" \
  "verdict=DEGRADED sink=LIVE altered_dup=0 sink_altered_dup=0 sink_io_errors=0 sink_refused_frames=0 sink_refused_peers=0 sink_reserve_refused=0 failed_by=none"
out=$(sink_counters "$W/logb" "$W/stb" 1)
echo "  sink-counters line: $out"
check sink_counters_bad_news_fails "$(vt "$out" verdict altered_dup sink_altered_dup sink_refused_frames sink_refused_peers failed_by)" \
  "verdict=FAIL altered_dup=1 sink_altered_dup=1 sink_refused_frames=1 sink_refused_peers=1 failed_by=tail,altered_dup,sink_altered_dup,sink_refused_frames"

# GEIGER GF-1: a live stack whose RUNNER never recorded anything must not read
# like a correct slice-1 install. Both verdicts: the chain above (runner_start
# present) against the same sink with no runner record at all.
rm -rf "$W/logn" "$W/stn"; mkdir -p "$W/stn"; tight "$W/stn"
in_cg "$CG/sink" python3 "$G/sw-sinkd.py" --config "$W/sink-hb1.json" --log-dir "$W/logn" --socket "$SOCK" > "$W/sink.out" &
SINK=$!
for i in $(seq 50); do grep -q state=listening "$W/sink.out" 2>/dev/null && break; sleep 0.1; done
sleep 1.6
kill -TERM $SINK; wait $SINK 2>/dev/null
out=$(python3 "$G/sw-verify.py" --log-dir "$W/logn" --state-dir "$W/stn"); rc=$?
echo "  runner-never-recorded line: $out"
check verify_runner_never_recorded "rc=$rc $(vt "$out" verdict runner sink records failed_by)" \
  "rc=1 verdict=FAIL runner=ABSENT sink=LIVE records=3 failed_by=runner_absent"

# GEIGER GF-2: the record must not be writable by anyone but its writer, and
# `record_perms` (r7; formerly `log_perms`) is graded over every path verify
# READ a writer's record from, here the log directory and its chain (PROTOCOL
# 9a). Both verdicts on the quiet fixture above.
chmod 0666 "$W/logq/chain.jsonl"
out=$(python3 "$G/sw-verify.py" --log-dir "$W/logq" --state-dir "$W/stq"); rc=$?
check verify_world_writable_chain_fails "rc=$rc $(vt "$out" verdict record_perms failed_by)" \
  "rc=1 verdict=FAIL record_perms=world_writable failed_by=record_perms"
chmod 0640 "$W/logq/chain.jsonl"
out=$(python3 "$G/sw-verify.py" --log-dir "$W/logq" --state-dir "$W/stq"); rc=$?
check verify_operator_owned_chain_ok "rc=$rc $(vt "$out" verdict record_perms failed_by)" \
  "rc=2 verdict=DEGRADED record_perms=ok failed_by=none"

# r7 DERIVATION PROOF. `record_perms` protects every path a reader read a
# REGISTERED writer's record from, and the anchor set those readers walk is
# derived from the writer registry. So registering a new writer, which is what
# anyone must do for its records to be admissible at all, brings its anchor
# under the permission check by construction. The evidence that nothing was
# added to the checker: sw-verify.py is BYTE IDENTICAL between the shipped run
# and this one, and the only edit is one line of the registry in swcommon.py.
DER="$W/der"; mkdir -p "$DER"; tight "$DER"
cp "$G/swcommon.py" "$G/sw-sinkd.py" "$G/sw-verify.py" "$DER/"
cat > "$W/der.py" <<'PY'
import sys
p = sys.argv[1]
s = open(p).read()
old, new = sys.argv[2], sys.argv[3]
assert s.count(old) == 1, "registry anchor moved"
open(p, "w").write(s.replace(old, new))
PY
python3 -I "$W/der.py" "$DER/swcommon.py" "$(printf '%b' 'WRITERS = {"runner": RUNNER_KINDS, "tracer": TRACER_KINDS,\n           "flowlog": FLOWLOG_KINDS, "dnslog": DNSLOG_KINDS}')" "$(printf '%b' 'WRITERS = {"runner": RUNNER_KINDS, "tracer": TRACER_KINDS,\n           "flowlog": FLOWLOG_KINDS, "dnslog": DNSLOG_KINDS,\n           "auditlog": FLOWLOG_KINDS}')" || echo "DER patch FAILED"
cmp -s "$G/sw-verify.py" "$DER/sw-verify.py" && VSAME=identical || VSAME=differs
cmp -s "$G/swcommon.py" "$DER/swcommon.py" && CSAME=identical || CSAME=changed
python3 -I "$DER/sw-verify.py" --selftest-emit "$DER/fx" >"$W/der-emit.out" 2>&1
DST="$DER/fx/clean/state"
# the new writer's anchor exists because the FIXTURE's anchor set is derived
# from the same registry; nothing in this harness named it
NEW_ANCHOR=$([ -f "$DST/auditlog.state" ] && echo present || echo absent)
check der_new_writer_anchor_created "verify=$VSAME swcommon=$CSAME anchor=$NEW_ANCHOR" \
  "verify=identical swcommon=changed anchor=present"
VD=(python3 -I "$DER/sw-verify.py" --log-dir "$DER/fx/clean/log" --state-dir "$DST"
    --spool "$DER/fx/clean/spool" --ev-dir "$DER/fx/clean/ev" --facts "$DER/fx/clean/facts.json")
out=$("${VD[@]}"); rc=$?
check der_control_tight_anchor_ok "rc=$rc $(vt "$out" verdict record_perms failed_by)" \
  "rc=0 verdict=PASS record_perms=ok failed_by=none"
chmod 0666 "$DST/auditlog.state"
out=$("${VD[@]}"); rc=$?
echo "  derivation line: $(vt "$out" verdict record_perms failed_by)"
check der_new_writer_anchor_protected "rc=$rc $(vt "$out" verdict record_perms failed_by)" \
  "rc=1 verdict=FAIL record_perms=world_writable failed_by=record_perms"

# r7: the anchors and the spool live OUTSIDE log_dir, and `tail` and `lost`
# rest on them. Both verdicts on a real sink's own record store.
rm -rf "$W/logr" "$W/str"; mkdir -p "$W/str"; tight "$W/str"
out=$(sink_counters "$W/logr" "$W/str" 0)
RV=(python3 "$G/sw-verify.py" --log-dir "$W/logr" --state-dir "$W/str")
out=$("${RV[@]}"); rc=$?
check record_store_tight_ok "rc=$rc $(vt "$out" verdict record_perms failed_by)" \
  "rc=2 verdict=DEGRADED record_perms=ok failed_by=none"
chmod 0770 "$W/str"
out=$("${RV[@]}"); rc=$?
check record_state_dir_group_writable_fails "rc=$rc $(vt "$out" verdict record_perms failed_by)" \
  "rc=1 verdict=FAIL record_perms=group_writable failed_by=record_perms"
chmod 0700 "$W/str"; chmod 0660 "$W/str/runner.state.alt"
out=$("${RV[@]}"); rc=$?
check record_anchor_alt_slot_group_writable_fails "rc=$rc $(vt "$out" verdict record_perms failed_by)" \
  "rc=1 verdict=FAIL record_perms=group_writable failed_by=record_perms"
chmod 0600 "$W/str/runner.state.alt"

# Second kernel uid (subordinate range) is refused; mapped owner admitted.
cat > "$W/uid2.sh" <<'IN'
set -u
mount -t tmpfs none /mnt && chmod 1777 /mnt
mkdir /mnt/g && cp "$G"/swcommon.py "$G"/sw-sinkd.py /mnt/g/ && cp "$HERE/sink-client.py" /mnt/g/ && chmod -R a+rX /mnt/g
mkdir /mnt/g/dev && mv /mnt/g/sink-client.py /mnt/g/dev/
CGP=$(sed -n 's/^0:://p' /proc/self/cgroup)
printf '{"necromancer_id":"n","machine_label":"m","swarm":"swarnam","writers":[{"name":"runner","uid":0,"cgroup":"%s"}]}' "$CGP" > /mnt/sink.json
python3 /mnt/g/sw-sinkd.py --config /mnt/sink.json --log-dir /mnt/log --socket /mnt/s.sock --socket-mode 666 > /mnt/sink.out &
S=$!; for i in $(seq 50); do grep -q state=listening /mnt/sink.out 2>/dev/null && break; sleep 0.1; done
F='{"rseq_high":0}'
echo "owner: $(python3 -I /mnt/g/dev/sink-client.py --socket /mnt/s.sock --kind runner_stop --fields "$F")"
echo "uid2: $(setpriv --reuid=1 --regid=1 --clear-groups python3 -I /mnt/g/dev/sink-client.py --socket /mnt/s.sock --kind runner_stop --fields "$F")"
kill -TERM $S; wait $S
echo "map: $(sed -n 2p /proc/self/uid_map | tr -s ' ')"
IN
out=$(G="$G" HERE="$HERE" unshare --map-users=0:$(id -u):1 --map-users=1:$(awk -F: -v u="$(id -un)" '$1==u{print $2}' /etc/subuid):1 \
      --map-groups=0:$(id -g):1 --map-groups=1:$(awk -F: -v u="$(id -un)" '$1==u{print $2}' /etc/subgid):1 -m bash "$W/uid2.sh" 2>&1)
check owner_admitted "$(rj "$(echo "$out" | grep '^owner')" t dup lineno)" "t=ack/1 dup=0 lineno=2"
check second_uid_refused "$(vt "$(echo "$out" | grep '^uid2')" uid rseq) $(rj "$(echo "$out" | grep '^uid2')" t why)" "uid=1 rseq=1 t=nak/1 why=admission"

# Shielding F3: the sink as its OWN account (uid 1, the swsink stand-in) admits
# a writer of another uid (uid 2) whose row matches, and still refuses the
# wrong uid and the wrong cgroup. FAIL direction: a mutant whose liveness
# check is pidfd_send_signal(fd, 0) (the pre-F3 sink) admits nobody.
mkdir "$CG/xw" "$CG/xo"
python3 - "$G/sw-sinkd.py" "$W/sinkd-signal0.py" <<'PY'
import sys
s = open(sys.argv[1]).read()
a = "def pidfd_alive(pidfd):\n"
assert s.count(a) == 1
s = s.replace(a, a + "    signal.pidfd_send_signal(pidfd, 0)\n    return True\n\n\ndef _built_pidfd_alive(pidfd):\n")
open(sys.argv[2], "w").write(s)
PY
cat > "$W/xuid.sh" <<'IN'
set -u
mount -t tmpfs none /mnt && chmod 1777 /mnt
mkdir -p /mnt/g/dev && cp "$G"/swcommon.py "$G"/sw-sinkd.py /mnt/g/ && cp "$W/sinkd-signal0.py" /mnt/g/
cp "$HERE/sink-client.py" /mnt/g/dev/ && chmod -R a+rX /mnt/g
printf '{"necromancer_id":"n","machine_label":"m","swarm":"swarnam","writers":[{"name":"runner","uid":2,"cgroup":"%s/xw"}]}' "$CGP" > /mnt/x.json
chmod 644 /mnt/x.json
cl() {  # cl <cgroup leaf> <uid> <socket>
  bash -c 'echo $$ > "$0/cgroup.procs" && exec setpriv --reuid="$1" --regid="$1" --clear-groups python3 -I /mnt/g/dev/sink-client.py --socket "$2" --kind runner_stop --fields "{\"rseq_high\":0}"' "$CG/$1" "$2" "$3"
}
for v in sw-sinkd.py sinkd-signal0.py; do
  setpriv --reuid=1 --regid=1 --clear-groups python3 -I /mnt/g/$v --config /mnt/x.json --log-dir /mnt/log-$v --socket /mnt/s-$v --socket-mode 666 > /mnt/out-$v 2>&1 &
  S=$!; for i in $(seq 50); do grep -q 'state=listening\|verdict=FAIL' /mnt/out-$v 2>/dev/null && break; sleep 0.1; done
  echo "$v sinkuid=$(awk '/^Uid:/{print $2}' /proc/$S/status) right: $(cl xw 2 /mnt/s-$v)"
  echo "$v wronguid: $(cl xw 0 /mnt/s-$v)"
  echo "$v wrongcg: $(cl xo 2 /mnt/s-$v)"
  kill -TERM $S; wait $S
  echo "$v stop: $(tail -1 /mnt/out-$v)"
done
IN
SU=$(awk -F: -v u="$(id -un)" '$1==u{print $2}' /etc/subuid); SG=$(awk -F: -v u="$(id -un)" '$1==u{print $2}' /etc/subgid)
out=$(G="$G" HERE="$HERE" W="$W" CG="$CG" CGP="$CGP" unshare --map-users=0:$(id -u):1 --map-users=1:$SU:2 \
      --map-groups=0:$(id -g):1 --map-groups=1:$SG:2 -m bash "$W/xuid.sh" 2>&1)
R_OWN=$(echo "$out" | grep '^sw-sinkd.py sinkuid')
check f3_sink_runs_as_own_uid "$(vt "$R_OWN" sinkuid uid)" "sinkuid=1 uid=2"
check f3_xuid_writer_admitted "$(rj "$R_OWN" t dup lineno)" "t=ack/1 dup=0 lineno=2"
L=$(echo "$out" | grep '^sw-sinkd.py wronguid')
check f3_xuid_wrong_uid_refused "$(vt "$L" uid rseq) $(rj "$L" t why)" "uid=0 rseq=1 t=nak/1 why=admission"
L=$(echo "$out" | grep '^sw-sinkd.py wrongcg')
check f3_xuid_wrong_cgroup_refused "$(vt "$L" uid rseq) $(rj "$L" t why)" "uid=2 rseq=1 t=nak/1 why=admission"
check f3_xuid_counts "$(vt "$(echo "$out" | grep '^sw-sinkd.py stop')" verdict state lineno dup_suppressed altered_dup refused_peers refused_frames reserve_refused)" "verdict=PASS state=stopped lineno=3 dup_suppressed=0 altered_dup=0 refused_peers=2 refused_frames=0 reserve_refused=0"
L=$(echo "$out" | grep '^sinkd-signal0.py sinkuid')
check f3_mutant_signal0_admits_none "$(vt "$L" uid rseq) $(rj "$L" t why)" "uid=2 rseq=1 t=nak/1 why=admission"
check f3_mutant_counts "$(vt "$(echo "$out" | grep '^sinkd-signal0.py stop')" verdict state lineno refused_peers)" "verdict=PASS state=stopped lineno=2 refused_peers=3"
rmdir "$CG/xw" "$CG/xo" 2>/dev/null

# Detection FIX-3: the writer anchor on a FULL filesystem. As built (in-place,
# preallocated) every bump persists; FAIL direction: the pre-FIX-3 temp-file
# and rename write loses every bump while the writer runs on (loss invisible).
cat > "$W/wsfull.py" <<'PY'
import os, sys, json
sys.path.insert(0, sys.argv[1]); import swcommon as C
d, mode = sys.argv[2], sys.argv[3]
p = os.path.join(d, "runner.state")
ws = C.WriterState(p, "runner")
for _ in range(3):
    ws.next_rseq()
try:
    with open(os.path.join(d, "filler"), "wb") as f:
        while True:
            f.write(b"\0" * 65536)
except OSError:
    pass
failed = 0
for _ in range(5):
    try:
        if mode == "legacy":
            ws.rseq_high += 1
            tmp = p + ".tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, C.canon({"epoch": ws.epoch, "rseq_high": ws.rseq_high, "writer": "runner"}) + b"\n")
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp, p)
        else:
            ws.next_rseq()
    except OSError:
        failed += 1
e, hi = C.read_anchor(p, "runner")
print("WS-FULL mode=%s mem_high=%d file_high=%d failed=%d json_high=%d" % (
    mode, ws.rseq_high, hi, failed, json.loads(open(p).read())["rseq_high"]))
PY
for m in inplace legacy; do
  out=$(unshare -Urm sh -c "mount -t tmpfs -o size=64k none /mnt && python3 -I '$W/wsfull.py' '$G' /mnt $m" 2>&1)
  K="$(vt "$out" mode mem_high file_high failed json_high)"
  if [ $m = inplace ]; then
    check fix3_anchor_persists_on_full_fs "$K" "mode=inplace mem_high=8 file_high=8 failed=0 json_high=8"
  else
    check fix3_mutant_rename_loses_on_full_fs "$K" "mode=legacy mem_high=8 file_high=3 failed=5 json_high=3"
  fi
done

# Detection FIX-5: a REAL short write (ENOSPC partway through a line) on a full
# log filesystem. As built: io_error, the writer resends after space returns,
# the sink terminates the fragment with `sink_torn`, verify grades the chain
# ok and `incomplete` (DEGRADED). FAIL direction: a mutant sink that does not
# terminate the fragment: the next line runs into it, verify grades a break.
python3 - "$G/sw-sinkd.py" "$W/sinkd-noterm.py" <<'PY'
import sys
s = open(sys.argv[1]).read()
for a in ("        if self.unterminated:\n            self._terminate_fragment()\n        wd = C.sha",
          "        if self.unterminated:\n            self._terminate_fragment()\n        r = self.own"):
    assert s.count(a) == 1, a
    s = s.replace(a, a.replace("if self.unterminated:", "if False:"))
open(sys.argv[2], "w").write(s)
PY
cat > "$W/enospc.sh" <<'IN'
set -u
v=$1
mount -t tmpfs -o size=64k none /mnt
case $v in sw-sinkd.py) SD="$G/sw-sinkd.py";; *) cp "$W/$v" "$G/.smoke-$v"; SD="$G/.smoke-$v";; esac
CGP=$(sed -n 's/^0:://p' /proc/self/cgroup)
printf '{"necromancer_id":"n","machine_label":"m","swarm":"swarnam","reserve_bytes":0,"writers":[{"name":"runner","uid":0,"cgroup":"%s"}]}' "$CGP" > "$W/e.json"
rm -rf "$W/est"; mkdir -p "$W/est"; chmod 700 "$W/est"
python3 -I "$SD" --config "$W/e.json" --log-dir /mnt/log --socket "$W/e.sock" > "$W/e.out" 2>&1 &
S=$!; for i in $(seq 50); do grep -q 'state=listening\|verdict=FAIL' "$W/e.out" 2>/dev/null && break; sleep 0.1; done
CLI=(python3 -I "$HERE/sink-client.py" --socket "$W/e.sock" --state "$W/est/runner.state")
F='{"verb":"run","why":"fixture-padding-to-make-a-longer-line-0123456789abcdef0123"}'
# A chain with no runner_start is an UNRECORDED stack, not a quiet one (GF-1).
"${CLI[@]}" --kind runner_start --fields '{"prev_rseq_high":0,"ended_on_restart":0,"version":"t","hb_s":30}' >/dev/null
"${CLI[@]}" --kind refused --fields "$F" >/dev/null
dd if=/dev/zero of=/mnt/filler bs=4096 2>/dev/null
short=0; resend=0
for i in $(seq 40); do
  r=$("${CLI[@]}" --kind refused --fields "$F")
  case "$r" in *io_error*) resend=$(sed -n 's/.*rseq=\([0-9]*\).*/\1/p' <<<"$r"); break;; esac
done
sz=$(stat -c %s /mnt/log/chain.jsonl); tailc=$(tail -c 1 /mnt/log/chain.jsonl | od -An -c | tr -d ' ')
rm -f /mnt/filler
[ -n "$resend" ] && "${CLI[@]}" --kind refused --fields "$F" --rseq "$resend" >/dev/null
"${CLI[@]}" --kind refused --fields "$F" >/dev/null
kill -TERM $S; wait $S
[ "$SD" != "$G/sw-sinkd.py" ] && rm -f "$SD"
v2=$(python3 -I "$G/sw-verify.py" --log-dir /mnt/log --state-dir "$W/est"); rc=$?
echo "ENOSPC sink=$v io_error_at_rseq=${resend:-none} unterminated_tail=$([ "$tailc" != '\n' ] && echo 1 || echo 0) rc=$rc $(grep -o 'verdict=[A-Z]*' <<<"$v2") $(grep -o ' chain=[a-z]*' <<<"$v2") $(grep -o ' incomplete=[0-9]*' <<<"$v2") $(grep -o ' lost=[0-9]*' <<<"$v2") $(grep -o 'failed_by=[^ ]*' <<<"$v2") torn=$(grep -c '"kind":"sink_torn"' /mnt/log/chain.jsonl)"
IN
for v in sw-sinkd.py sinkd-noterm.py; do
  out=$(G="$G" HERE="$HERE" W="$W" unshare -Urm bash "$W/enospc.sh" $v 2>&1 | grep '^ENOSPC')
  echo "  $out"
  # io_error_at_rseq is not pinned: which frame hits ENOSPC depends on the
  # fixture filesystem's geometry, not on the control. It is printed above.
  K="$(vt "$out" unterminated_tail rc verdict chain incomplete lost failed_by torn)"
  if [ $v = sw-sinkd.py ]; then
    check fix5_short_write_torn_incomplete "$K" \
      "unterminated_tail=1 rc=2 verdict=DEGRADED chain=ok incomplete=1 lost=0 failed_by=none torn=1"
  else
    check fix5_mutant_unterminated_breaks "$K" \
      "unterminated_tail=1 rc=1 verdict=FAIL chain=break incomplete=0 lost=1 failed_by=chain,lost torn=0"
  fi
done
# A harness that always exits 0 and renders only a count is not an oracle: a
# reader has to know what the count should be. One verdict word, and the exit
# status carries it (GEIGER GF-4; the other smokes in dev/ already do this).
V=PASS; [ "$ok" -eq "$total" ] || V=FAIL
echo "SINK-SMOKE verdict=$V arms_ok=$ok/$total bad=$((total-ok))"
[ "$V" = PASS ]

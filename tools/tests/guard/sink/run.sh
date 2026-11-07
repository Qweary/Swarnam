#!/usr/bin/env bash
# T2: sink arms (S4E-DESIGN.md r3 R10, R18, S1; addendum A5 slice-1 anchors,
# B3; Shielding AF6; Detection FIB-A-3, FIB-A-4, FIB-A-5, FIB-A-6;
# S-FIB-5 / FIB-R3-1 exact admission; Shielding F3 sink as its own uid;
# PROTOCOL 3 optional fields). Written from the design and
# tools/guard/PROTOCOL.md, not from sw-sinkd.py; the stub writer and chain
# checker (sink/stub.py) import nothing from tools/guard/.
#
# Rootless: a delegated cgroup scope supplies the leaf cgroups the sink admits
# by; mapped second uids play swrun, swarnam, swexec and swrelay.
HERE=$(cd "$(dirname "$0")" && pwd); GS_ROOT=$(cd "$HERE/.." && pwd)
. "$GS_ROOT/lib.sh"; . "$GS_ROOT/bind.sh"; . "$GS_ROOT/harness.sh"
ALL="S1 S1-FORGE R18 R18-NUL IDEM REINST OPTF FIBA3 B3 AF6 FIBA5 SINKUID LOGPERM R10 R10-LINK FIBA6"
skip_all() { local c; for c in $ALL; do skip "$c" pass "sink arm" "$1"; skip "$c" fail "sink arm" "$1"; done; exit 0; }
if [ -z "${GS_IN_NS:-}" ] && ! bind_have "$SW_SINKD"; then GS_GROUP=T2; echo; echo "## T2: sink"; skip_all "BIND: $SW_SINKD absent"; fi
harness_reexec "$0" "$@" || exit 3
group T2 "sink (R10, R18, S1, B3, FIB-A-3/5/6, AF6, idempotent rseq)"
CG=$(harness_cgroup)
[ -n "$CG" ] || skip_all "no delegated cgroup scope (systemd-run --user --scope); admission arms cannot bind"
CGREL=${CG#/sys/fs/cgroup}
STUB=$HERE/stub.py
T=$(mktemp -d "${TMPDIR:-/tmp}/gssink-XXXXXXXX"); chmod 755 "$T"
SK=$T/sock; L=$T/log; SD=$T/state; F=$T/frames; mkdir -p "$SK" "$L" "$SD" "$F"; chmod 755 "$SK" "$F"
# Both are record-bearing: $L holds the chain and the sink's own anchor, $SD
# the writers' anchors. `record_perms` grades every path it read and the
# directory holding it, so these two modes are load-bearing, not incidental:
# at the login umask of 002 they would be born group-writable and the clean
# fixture would FAIL on its own permissions.
chmod 700 "$L" "$SD"                   # the installed mode: no group or other write (record_perms)
# The writer uids cannot traverse the operator's home: run a copy of the stub.
cp "$HERE/stub.py" "$T/stub.py"; chmod 644 "$T/stub.py"; STUB=$T/stub.py
SINKPIDS=""
cleanup() { local p; for p in $SINKPIDS; do kill "$p" 2>/dev/null; done; rm -rf "$T"; rmdir "$CG"/*/* "$CG"/* 2>/dev/null; }
trap cleanup EXIT
for leaf in runner runner/req1 tracer flowlog dnslog other; do mkdir -p "$CG/$leaf"; done

U_RUN=$GS_UID_RUN; U_AGENT=$GS_UID_AGENT; U_EXEC=$GS_UID_EXEC; U_RELAY=$GS_UID_RELAY
mkconf() {  # mkconf <file> <reserve_bytes>
  cat >"$1" <<EOF
{"necromancer_id": "gs-necro1", "machine_label": "gs-laptop1", "swarm": "swarnam",
 "launch_session": "gs-session1", "feed_argv": "digest", "hb_s": 30, "reserve_bytes": $2,
 "writers": [{"name": "runner", "uid": $U_RUN, "cgroup": "$CGREL/runner"},
             {"name": "tracer", "uid": 0, "cgroup": "$CGREL/tracer"},
             {"name": "flowlog", "uid": 0, "cgroup": "$CGREL/flowlog"},
             {"name": "dnslog", "uid": 0, "cgroup": "$CGREL/dnslog"}]}
EOF
}
startsink() {  # startsink <conf> <logdir> <sock>; waits for the socket
  python3 "$SW_SINKD" --config "$1" --log-dir "$2" --socket "$3" --socket-mode 0666 --max-seconds 240 \
    >"$2.out" 2>&1 &
  SINKPIDS="$SINKPIDS $!"
  local i; for i in $(seq 1 50); do [ -S "$3" ] && return 0; sleep 0.1; done; return 1
}
mkconf "$T/conf.json" 0
startsink "$T/conf.json" "$L" "$SK/s" || skip_all "sink did not start: $(tail -n 1 "$L.out" | head -c 80)"
CHAIN=$L/chain.jsonl

# fr ... -> path of a new frame file (unique name: fr runs in a subshell)
fr() { local p; p=$(mktemp "$F/fr-XXXXXXXX"); python3 "$STUB" frame "$@" >"$p"; chmod 644 "$p"; printf '%s' "$p"; }
# w <leaf> <uid> <frame...>: send from a process in cgroup <leaf> as <uid>; prints reply lines
w() {
  local leaf=$1 uid=$2; shift 2
  local o; o=$(mktemp "$T/w-XXXXXX"); chmod 666 "$o"
  local p; p=$(cg_spawn "$leaf" env OUTF="$o" bash -c 'exec >"$OUTF" 2>&1; exec "$@"' _ \
             setpriv --reuid "$uid" --regid "$uid" --clear-groups python3 "$STUB" send "$SK/s" "$@")
  [ -n "$p" ] || { echo "STUB spawnfail"; return; }
  local i; for i in $(seq 1 100); do [ -d "/proc/$p" ] || break; sleep 0.05; done
  cat "$o"
}
lines() { cnt . "$CHAIN"; }
st() { python3 "$STUB" state "$SD/$1.state" "$1" "${@:2}" >/dev/null; }   # bump before send
acked() { printf '%s\n' "$1" | grep -c '^STUB ack dup=0'; }

# ---- S1: writers by exact (uid, leaf cgroup) -----------------------------
E1=$(python3 "$STUB" state "$SD/runner.state" runner 1)
r=$(w runner "$U_RUN" "$(fr runner_start "$E1" 1)")
st runner 2; FR2=$(fr start "$E1" 2); r2=$(w runner "$U_RUN" "$FR2")
st runner 3; r3=$(w runner "$U_RUN" "$(fr output_mark "$E1" 3)")
st runner 4; r4=$(w runner "$U_RUN" "$(fr end "$E1" 4)")
ok=0; [ "$(acked "$(printf '%s\n' "$r" "$r2" "$r3" "$r4")")" = 4 ] && ok=1
arm S1 pass "runner unit (swrun, own leaf): runner_start,start,mark,end acked" $ok "$(printf '%s ' "$r" "$r2" "$r3" "$r4" | head -c 80)"
for wr in tracer flowlog dnslog; do
  E=$(python3 "$STUB" state "$SD/$wr.state" "$wr" 1); eval "EP_$wr=$E"
  r=$(w "$wr" 0 "$(fr "${wr}_start" "$E" 1)")
  arm S1 pass "$wr unit (own uid, own leaf) accepted" "$(acked "$r")" "$r"
done
base=$(lines)
for spec in "runner:$U_AGENT:swarnam in the runner leaf" "runner/req1:$U_EXEC:swexec in a runner request cgroup" \
            "runner/req1:$U_RUN:swrun in a child of the runner leaf" "other:$U_RELAY:swrelay" \
            "other:$U_RUN:swrun outside the runner unit" "runner:0:root uid in the runner leaf"; do
  leaf=${spec%%:*}; rest=${spec#*:}; uid=${rest%%:*}; desc=${rest#*:}
  r=$(w "$leaf" "$uid" "$(fr start "$E1" 90)")
  ok=0; printf '%s' "$r" | grep -q 'nak why=admission' && ok=1
  arm S1 fail "$desc: refused (nak admission)" $ok "$r"
done
arm S1 fail "refused peers wrote 0 lines" "$([ "$(lines)" = "$base" ] && echo 1 || echo 0)" "lines $base->$(lines)"

# ---- S1-FORGE: a frame never names its writer; identity is stamped -------
# rseq 2 is NOT bumped in the tracer state file: a refused frame burns its
# rseq (PROTOCOL 3), so bumping it here would plant a real `lost`.
r=$(w tracer 0 "$(fr start "$EP_tracer" 2)")
arm S1-FORGE fail "tracer peer sends a runner-only kind: refused" "$(printf '%s' "$r" | grep -q 'nak why=kind_not_permitted' && echo 1 || echo 0)" "$r"
st runner 5; r=$(w runner "$U_RUN" "$(fr start "$E1" 5 '+writer="tracer"')")
arm S1-FORGE fail "frame with a writer key: refused" "$(printf '%s' "$r" | grep -q 'nak why=unknown_frame_key' && echo 1 || echo 0)" "$r"
r=$(w runner "$U_RUN" "$(fr start "$E1" 5 'necromancer="evil"')")
arm S1-FORGE fail "frame with a necromancer field: refused" "$(printf '%s' "$r" | grep -q 'nak why=unknown_field' && echo 1 || echo 0)" "$r"
r=$(w runner "$U_RUN" "$(fr start "$E1" 5 --req-id gs-req-5)")
arm S1-FORGE pass "same frame without the forged keys: acked" "$(acked "$r")" "$r"

# ---- R18: framing ---------------------------------------------------------
before=$(lines)
INJ=$(python3 -c 'import base64;print(base64.b64encode(b"echo a\n{\"t\":\"rec/1\",\"kind\":\"end\",\"rseq\":7}\n").decode())')
st runner 6; r=$(w runner "$U_RUN" "$(fr start "$E1" 6 "cmd=\"$INJ\"" --req-id gs-req-6)")
after=$(lines)
arm R18 pass "newline + JSON fragment in command: one ack, exactly one line" "$([ "$(acked "$r")" = 1 ] && [ $((after-before)) = 1 ] && echo 1 || echo 0)" "lines +$((after-before))"
st runner 7; r=$(w runner "$U_RUN" "$(fr start "$E1" 7 'labels="gs\nfake"' --req-id gs-req-7)")
arm R18 fail "control byte in a string field: refused" "$(printf '%s' "$r" | grep -q 'nak why=bad_field' && echo 1 || echo 0)" "$r"
before=$(lines)
f=$(fr start "$E1" 7 'labels="gs\u0000x"' --req-id gs-req-7)
r=$(w runner "$U_RUN" "$f")
arm R18-NUL fail "NUL in a field (JSON \\u0000): refused" "$(printf '%s' "$r" | grep -qE 'nak why=(nul|bad_field)' && echo 1 || echo 0)" "$r"
python3 - "$f" "$F/rawnul.json" <<'PY'
import sys; d=open(sys.argv[1],'rb').read().replace(b'\\u0000', b'\x00'); open(sys.argv[2],'wb').write(d)
PY
chmod 644 "$F/rawnul.json"
r=$(w runner "$U_RUN" "$F/rawnul.json")
arm R18-NUL fail "raw NUL byte in the frame: refused (nak nul)" "$(printf '%s' "$r" | grep -q 'nak why=nul' && echo 1 || echo 0)" "$r"
arm R18-NUL fail "NUL frames wrote 0 lines" "$([ "$(lines)" = "$before" ] && echo 1 || echo 0)"
r=$(w runner "$U_RUN" "$(fr start "$E1" 7 --req-id gs-req-7)")
arm R18-NUL pass "same frame without NUL: acked" "$(acked "$r")" "$r"

# ---- idempotent on (writer, epoch, rseq) ---------------------------------
before=$(lines)
r=$(w runner "$U_RUN" "$FR2")   # the exact bytes of rseq 2 again
ok=0; printf '%s' "$r" | grep -q 'ack dup=1' && [ "$(lines)" = "$before" ] && ok=1
arm IDEM pass "identical re-arrival: ack dup=1, no new line" $ok "$r"

# snapshot for R10 / FIB-A-6 before any altered duplicate exists
st runner 8; w runner "$U_RUN" "$(fr end "$E1" 8 --req-id gs-req-7)" >/dev/null
cp -a "$L" "$T/snap"; cp -a "$SD" "$T/snapstate"

r=$(w runner "$U_RUN" "$(fr start "$E1" 2 "cmd=\"$(python3 -c 'import base64;print(base64.b64encode(b"id -a").decode())')\"")")
ln=$(lines); ad=$(python3 "$STUB" field "$CHAIN" "$ln" proj.altered_dup)
ok=0; [ "$(acked "$r")" = 1 ] && [ "$ad" = true ] && ok=1
arm IDEM fail "different bytes under a seen rseq: appended, altered_dup=true" $ok "$r altered_dup=$ad"

# ---- reinstall: a new epoch reuses rseq 1 without altered_dup ------------
rm -f "$SD/runner.state"; E2=$(python3 "$STUB" state "$SD/runner.state" runner 1)
r=$(w runner "$U_RUN" "$(fr runner_start "$E2" 1)")
ln=$(lines); ad=$(python3 "$STUB" field "$CHAIN" "$ln" proj.altered_dup)
ok=0; [ "$(acked "$r")" = 1 ] && [ "$ad" = __absent__ ] && [ "$E1" != "$E2" ] && ok=1
arm REINST pass "new epoch, rseq 1 again: acked, no altered_dup" $ok "$r altered_dup=$ad"
r=$(w runner "$U_RUN" "$(fr runner_start "$E2" 1 'version="gs2"')")
ln=$(lines); ad=$(python3 "$STUB" field "$CHAIN" "$ln" proj.altered_dup)
arm REINST fail "same epoch, rseq 1, other bytes: altered_dup=true" "$([ "$ad" = true ] && echo 1 || echo 0)" "altered_dup=$ad"

# ---- OPTF: optional fields inside v=1 (PROTOCOL 3 `opt`) ------------------
# A field added inside v=1 may be absent (a writer predating it stays
# admissible) or present; it may never be unknown, and present it must still
# match its grammar. Missing a REQUIRED field is still refused.
st runner 2; r1=$(w runner "$U_RUN" "$(fr end "$E2" 2 --req-id gs-req-o1)")
st runner 3; r2=$(w runner "$U_RUN" "$(fr end "$E2" 3 'limits_unapplied=0' --req-id gs-req-o2)")
st runner 4; r3=$(w runner "$U_RUN" "$(fr start "$E2" 4 'client="swarnam"' --req-id gs-req-o3)")
st runner 5; r4=$(w runner "$U_RUN" "$(fr input "$E2" 5 -input_inline -input_len -input_sha256 -input_cap -input_body_dropped --req-id gs-req-o3)")
st runner 6; r5=$(w runner "$U_RUN" "$(fr heartbeat "$E2" 6 -held -persist_failed -refused_unwritable)")
ok=0; [ "$(acked "$(printf '%s\n' "$r1" "$r2" "$r3" "$r4" "$r5")")" = 5 ] && ok=1
arm OPTF pass "optional fields absent (end, input, heartbeat) or present (end, start): acked" $ok "$(printf '%s ' "$r1" "$r2" "$r3" "$r4" "$r5" | head -c 90)"
r=$(w runner "$U_RUN" "$(fr end "$E2" 7 'gs_unknown=1' --req-id gs-req-o4)")
arm OPTF fail "unknown field in an end frame: nak unknown_field" "$(printf '%s' "$r" | grep -q 'nak why=unknown_field:gs_unknown' && echo 1 || echo 0)" "$r"
r=$(w runner "$U_RUN" "$(fr end "$E2" 7 'limits_unapplied="x"' --req-id gs-req-o4)")
arm OPTF fail "optional field present with the wrong type: nak bad_field" "$(printf '%s' "$r" | grep -q 'nak why=bad_field:limits_unapplied' && echo 1 || echo 0)" "$r"
r=$(w runner "$U_RUN" "$(fr end "$E2" 7 -rc --req-id gs-req-o4)")
arm OPTF fail "required field (rc) missing: nak missing_field" "$(printf '%s' "$r" | grep -q 'nak why=missing_field:rc' && echo 1 || echo 0)" "$r"
r=$(w runner "$U_RUN" "$(fr input "$E2" 7 -digest --req-id gs-req-o4)")
arm OPTF fail "input without its required digest: nak missing_field" "$(printf '%s' "$r" | grep -q 'nak why=missing_field:digest' && echo 1 || echo 0)" "$r"

# ---- FIB-A-3 / B3: identity fields stamped by the sink -------------------
c=$(python3 "$STUB" check "$CHAIN")
n=$(tok "$c" lines); ok=0
[ "$(tok "$c" bad_hash)" = 0 ] && [ "$(tok "$c" bad_prev)" = 0 ] && [ "$(tok "$c" bad_lineno)" = 0 ] \
  && [ "$(tok "$c" missing_fields)" = 0 ] && [ "$(tok "$c" chain_ids)" = 1 ] && [ "$(tok "$c" v1)" = "$n" ] && ok=1
arm FIBA3 pass "every line: v=1, chain_id (128-bit), lineno, prev, identity" $ok "$c"
python3 - "$CHAIN" "$T/nocid.jsonl" <<'PY'
import json,sys
L=open(sys.argv[1]).read().splitlines(); o=json.loads(L[1]); o["proj"].pop("chain_id",None); L[1]=json.dumps(o)
open(sys.argv[2],"w").write("\n".join(L)+"\n")
PY
c2=$(python3 "$STUB" check "$T/nocid.jsonl")
arm FIBA3 fail "a line with chain_id removed: checker sees it" "$(is_pos_int "$(tok "$c2" missing_fields)")" "$c2"
bad=0; for i in $(seq 1 "$n"); do
  [ "$(python3 "$STUB" field "$CHAIN" "$i" proj.necromancer)" = gs-necro1 ] || bad=$((bad+1))
  [ "$(python3 "$STUB" field "$CHAIN" "$i" proj.minion)" = swarnam/gs-laptop1/gs-session1 ] || bad=$((bad+1)); done
arm B3 pass "necromancer and minion stamped from launch state on every line" "$(z $bad)" "mismatch=$bad"
w1=$(python3 "$STUB" field "$CHAIN" 2 proj.writer); w2=$(python3 "$STUB" field "$CHAIN" 1 proj.kind)
arm B3 pass "line 1 is sink_start; runner line stamped writer=runner" "$([ "$w2" = sink_start ] && [ "$w1" = runner ] && echo 1 || echo 0)" "line1=$w2 line2.writer=$w1"
ev=$(grep -c '"evil"' "$CHAIN"); arm B3 fail "forged necromancer frame (S1-FORGE) left no evil line" "$(z "$ev")" "evil_lines=$ev"

# ---- AF6: displayed fields bound to line_hash ----------------------------
python3 - "$CHAIN" "$T/af6.jsonl" <<'PY'
import json,sys
L=open(sys.argv[1]).read().splitlines(); o=json.loads(L[2]); o["proj"]["kind"]="end"; L[2]=json.dumps(o)
open(sys.argv[2],"w").write("\n".join(L)+"\n")
PY
c3=$(python3 "$STUB" check "$T/af6.jsonl")
arm AF6 pass "viewer recompute LH=H(PH||RH) from proj+RH matches every line" "$([ "$(tok "$c" bad_hash)" = 0 ] && echo 1 || echo 0)" "bad_hash=$(tok "$c" bad_hash)"
arm AF6 fail "one displayed proj field rewritten, line_hash kept: detected" "$(is_pos_int "$(tok "$c3" bad_hash)")" "$c3"

# ---- FIB-A-5: reserve: only reserve-eligible kinds below the reserve -----
mkdir -p "$T/log2"; chmod 700 "$T/log2"; mkconf "$T/conf2.json" 1000000000000000
if startsink "$T/conf2.json" "$T/log2" "$SK/s2"; then
  ER=$(python3 "$STUB" state "$T/r2.state" runner 1)
  # w() targets $SK/s; w2 aims at the second sink for these arms
  w2() { local o; o=$(mktemp "$T/w-XXXXXX"); chmod 666 "$o"
    local p; p=$(cg_spawn "$1" env OUTF="$o" bash -c 'exec >"$OUTF" 2>&1; exec "$@"' _ \
      setpriv --reuid "$2" --regid "$2" --clear-groups python3 "$STUB" send "$SK/s2" "${@:3}")
    local i; for i in $(seq 1 100); do [ -d "/proc/$p" ] || break; sleep 0.05; done; cat "$o"; }
  r=$(w2 runner "$U_RUN" "$(fr output_mark "$ER" 2)")
  arm FIBA5 pass "below reserve: output_mark (reserve-eligible) acked" "$(acked "$r")" "$r"
  r=$(w2 runner "$U_RUN" "$(fr end "$ER" 3)")
  arm FIBA5 pass "below reserve: end (metadata) acked" "$(acked "$r")" "$r"
  r=$(w2 runner "$U_RUN" "$(fr paste_issued "$ER" 4)")
  arm FIBA5 fail "below reserve: paste_issued (not reserve-eligible) nak reserve" "$(printf '%s' "$r" | grep -q 'nak why=reserve' && echo 1 || echo 0)" "$r"
  EF=$(python3 "$STUB" state "$T/f2.state" flowlog 1)
  r=$(w2 flowlog 0 "$(fr flow "$EF" 1)")
  arm FIBA5 fail "below reserve: flow record nak reserve" "$(printf '%s' "$r" | grep -q 'nak why=reserve' && echo 1 || echo 0)" "$r"
  cid1=$(python3 "$STUB" field "$CHAIN" 1 proj.chain_id); cid2=$(python3 "$STUB" field "$T/log2/chain.jsonl" 1 proj.chain_id)
  arm FIBA3 pass "two sink creations mint different chain_ids" "$([ -n "$cid2" ] && [ "$cid1" != "$cid2" ] && [ "$cid2" != __absent__ ] && echo 1 || echo 0)"
else skip FIBA5 pass "reserve arms" "second sink did not start"; skip FIBA5 fail "reserve arms" "second sink did not start"; fi

# ---- SINKUID: the sink as its own (non-writer) account (Shielding F3) ------
# Admission polls the peer pidfd for liveness, which needs no permission over
# the peer, so a sink running as swsink admits writers of OTHER uids (a
# signal-0 check would get EPERM and admit nobody). The same sink must still
# refuse a peer that is not a writer row: both verdicts from one instrument.
U_SINK=${GS_UID_SINK:-1008}
L3=$T/log3; SK3=$T/sock3; mkdir -p "$L3" "$SK3" "$CG/sinkleaf"; chmod 700 "$L3"
chown "$U_SINK:$U_SINK" "$L3" "$SK3"; chmod 755 "$SK3"
mkconf "$T/conf3.json" 0; chmod 644 "$T/conf3.json"
# The sink uid cannot traverse the operator's home: run a copy of the sink and
# its library (byte-identical to the code under test).
mkdir -p "$T/sinkbin"; cp "$SW_SINKD" "$SW_GUARD_DIR/swcommon.py" "$T/sinkbin/"; chmod 755 "$T/sinkbin"; chmod 644 "$T/sinkbin"/*
SP3=$(cg_spawn sinkleaf env OUTF="$T/sink3.out" bash -c 'exec >"$OUTF" 2>&1; exec "$@"' _ \
  setpriv --reuid "$U_SINK" --regid "$U_SINK" --clear-groups \
  python3 "$T/sinkbin/$(basename "$SW_SINKD")" --config "$T/conf3.json" --log-dir "$L3" --socket "$SK3/s" --socket-mode 0666 --max-seconds 120)
SINKPIDS="$SINKPIDS $SP3"
for i in $(seq 1 50); do [ -S "$SK3/s" ] && break; sleep 0.1; done
if [ -S "$SK3/s" ]; then
  suid=$(awk '/^Uid:/ {print $2}' "/proc/$SP3/status" 2>/dev/null)
  adm=$(tok "$(grep -a '^SW-SINK' "$T/sink3.out" | tail -n 1)" admission)
  w3() { local o; o=$(mktemp "$T/w-XXXXXX"); chmod 666 "$o"
    local p; p=$(cg_spawn "$1" env OUTF="$o" bash -c 'exec >"$OUTF" 2>&1; exec "$@"' _ \
      setpriv --reuid "$2" --regid "$2" --clear-groups python3 "$STUB" send "$SK3/s" "${@:3}")
    local i; for i in $(seq 1 100); do [ -d "/proc/$p" ] || break; sleep 0.05; done; cat "$o"; }
  E3=$(python3 "$STUB" state "$T/r3.state" runner 1)
  r=$(w3 runner "$U_RUN" "$(fr runner_start "$E3" 1)")
  ok=0; [ "$suid" = "$U_SINK" ] && [ "$suid" != "$U_RUN" ] && [ "$adm" = pidfd ] && [ "$(acked "$r")" = 1 ] && ok=1
  arm SINKUID pass "sink as its own uid, admission=pidfd: runner writer (other uid) acked" $ok "sink_uid=$suid admission=$adm $r"
  r=$(w3 other "$U_RUN" "$(fr runner_start "$E3" 1)")
  arm SINKUID fail "same sink: writer uid from a non-writer cgroup refused (nak admission)" "$(printf '%s' "$r" | grep -q 'nak why=admission' && echo 1 || echo 0)" "$r"
  r=$(w3 runner "$U_SINK" "$(fr runner_start "$E3" 1)")
  arm SINKUID fail "same sink: the sink's own uid in the runner leaf refused (not a writer row)" "$(printf '%s' "$r" | grep -q 'nak why=admission' && echo 1 || echo 0)" "$r"
else
  skip SINKUID pass "sink as its own uid" "sink did not start as uid $U_SINK: $(tail -n 1 "$T/sink3.out" | head -c 80)"
  skip SINKUID fail "sink as its own uid" "sink did not start"
fi

# ---- LOGPERM (GF-2): the agent cannot ALTER or READ the record -------------
# This is the system's central claim and nothing in the suite asserted it:
# with the log directory world-writable and chain.jsonl mode 0666, every
# install arm and c9-install-smoke still passed (Geiger G16, G17). The claim
# is about REACH, so these arms measure reach: a real chain written by the
# real sink into a directory in the mode install.sh declares (0700, owned by
# the sink account, chain 0640), then every write and read a non-writer uid
# can attempt. The opposite arms reproduce Geiger's loosened condition exactly
# and require the same attempts to SUCCEED, so the probe cannot be passing
# because it is blind.
if [ -S "$SK3/s" ]; then
  kill "$SP3" 2>/dev/null; wait "$SP3" 2>/dev/null
  C3=$L3/chain.jsonl
  SINKMODE=$(stat -c %a "$C3" 2>/dev/null); SINKOWN=$(stat -c %u "$C3" 2>/dev/null)
  # The installed condition: install.sh declares `d 700 swsink swlog` for the
  # directory and `install -m 640 -o swsink -g swlog` for the chain file.
  chmod 700 "$L3"; chmod 640 "$C3"; chown "$U_SINK:$U_SINK" "$L3" "$C3"
  # try <uid> <what>: an attempt by <uid>; prints ok when it SUCCEEDED.
  try() {
    local u=$1 what=$2 r
    case $what in
      append)   setpriv --reuid "$u" --regid "$u" --clear-groups sh -c "echo gs-planted >>'$C3'" 2>/dev/null;;
      truncate) setpriv --reuid "$u" --regid "$u" --clear-groups sh -c ":>'$C3'" 2>/dev/null;;
      rewrite)  setpriv --reuid "$u" --regid "$u" --clear-groups sh -c "printf X | dd of='$C3' bs=1 seek=0 conv=notrunc status=none" 2>/dev/null;;
      unlink)   setpriv --reuid "$u" --regid "$u" --clear-groups sh -c "rm -f '$C3'" 2>/dev/null;;
      create)   setpriv --reuid "$u" --regid "$u" --clear-groups sh -c "echo x >'$L3/gs-new'" 2>/dev/null;;
      read)     setpriv --reuid "$u" --regid "$u" --clear-groups sh -c "head -c 1 '$C3' >/dev/null" 2>/dev/null;;
    esac
    r=$?; [ "$r" = 0 ] && echo ok || echo denied
  }
  H0=$(sha "$C3"); N0=$(cnt . "$C3")
  bad=""
  for u in "$U_AGENT:agent" "$U_RELAY:relay" "$U_EXEC:exec" "$U_RUN:runner"; do
    for what in append truncate rewrite unlink create read; do
      [ "$(try "${u%%:*}" "$what")" = denied ] || bad="$bad ${u#*:}/$what"
    done
  done
  ok=0; [ -z "$bad" ] && [ "$(sha "$C3")" = "$H0" ] && [ "$(cnt . "$C3")" = "$N0" ] && ok=1
  arm LOGPERM pass "log dir 0700 + chain 0640 owned by the sink: 24 attempts by 4 non-writer uids all denied, chain byte-identical" $ok "succeeded:${bad:- none} lines=$N0 digest_unchanged=$([ "$(sha "$C3")" = "$H0" ] && echo 1 || echo 0)"
  LPBASE=$ok
  # Geiger's condition, byte for byte: directory world-writable, chain 0666.
  chmod 777 "$L3"; chmod 666 "$C3"
  got=$(try "$U_AGENT" append); n1=$(cnt . "$C3")
  gotr=$(try "$U_AGENT" read); gotw=$(try "$U_AGENT" rewrite)
  if [ "$LPBASE" = 1 ]; then
    arm LOGPERM fail "same attempts with the dir 0777 and the chain 0666: the agent appends, rewrites and reads (probe is live)" "$([ "$got" = ok ] && [ "$gotw" = ok ] && [ "$gotr" = ok ] && [ "$n1" -gt "$N0" ] && echo 1 || echo 0)" "append=$got rewrite=$gotw read=$gotr lines=$N0->$n1"
  else
    skip LOGPERM fail "loosened modes let the agent in" "the strict-mode arm did not hold; a success here proves nothing"
  fi
  # The mode the SINK ITSELF creates the chain with, reported either way: the
  # installed file is created by install.sh, but a chain the sink creates on a
  # fresh install must not be group- or world-writable either.
  ok=0; [ -n "$SINKMODE" ] && [ $((8#$SINKMODE & 8#022)) = 0 ] && [ "$SINKOWN" = "$U_SINK" ] && ok=1
  arm LOGPERM pass "the chain the sink created itself: not group- or world-writable, owned by the sink" $ok "mode=$SINKMODE owner=$SINKOWN"
  chmod 700 "$L3"; chmod 640 "$C3"
else
  skip LOGPERM pass "non-writer uids cannot alter the chain" "the own-uid sink did not start"
  skip LOGPERM fail "loosened modes let the agent in" "the own-uid sink did not start"
fi

# ---- R10 + FIB-A-6: chain and tail, judged by verify ----------------------
if bind_have "$SW_VERIFY"; then
  vr() { python3 "$SW_VERIFY" --log-dir "$1" --state-dir "$2" >"$T/v.out" 2>&1; echo $?; }
  rc=$(vr "$T/snap" "$T/snapstate"); V=$(last_line "$T/v.out" "$VERIFY_PREFIX")
  ok=0; [ "$rc" != 1 ] && [ "$(tok "$V" chain)" = ok ] && [ "$(tok "$V" tail)" = ok ] && ok=1
  arm R10 pass "intact chain: not FAIL, chain=ok tail=ok" $ok "rc=$rc chain=$(tok "$V" chain) tail=$(tok "$V" tail) failed_by=$(tok "$V" failed_by) degraded_by=$(tok "$V" degraded_by)"
  R10_BASE=$ok
  # FAIL arms are anchored: they count only when the intact chain did not FAIL.
  rarm() { if [ "$R10_BASE" = 1 ]; then arm "$@"; else skip "$1" "$2" "$3" "intact chain already FAILs; mutation FAIL is unanchored"; fi; }
  mut() {  # mut <name> <python-expression over lines list L>
    rm -rf "$T/m-$1"; cp -a "$T/snap" "$T/m-$1"
    python3 - "$T/m-$1/chain.jsonl" "$2" <<'PY'
import sys
p=sys.argv[1]; L=open(p,'rb').read().split(b"\n")[:-1]
exec(sys.argv[2]); open(p,'wb').write(b"\n".join(L)+b"\n")
PY
  }
  mut byte 'i=len(L)//2; b=bytearray(L[i]); j=b.index(b"\"ts\":")+8; b[j]=(b[j]+1-48)%10+48 if 48<=b[j]<=57 else 48; L[i]=bytes(b)'
  rc=$(vr "$T/m-byte" "$T/snapstate"); V=$(last_line "$T/v.out" "$VERIFY_PREFIX")
  rarm R10 fail "one changed byte mid-chain: FAIL, chain broken" "$([ "$rc" = 1 ] && [ "$(tok "$V" chain)" != ok ] && echo 1 || echo 0)" "rc=$rc chain=$(tok "$V" chain)"
  mut del 'del L[len(L)//2]'
  rc=$(vr "$T/m-del" "$T/snapstate"); V=$(last_line "$T/v.out" "$VERIFY_PREFIX")
  rarm R10 fail "middle record deleted: FAIL, chain broken" "$([ "$rc" = 1 ] && [ "$(tok "$V" chain)" != ok ] && echo 1 || echo 0)" "rc=$rc chain=$(tok "$V" chain)"
  # ---- R10-LINK (GF-3): the chain's LINKAGE path, not its line-hash path ---
  # The arms above break a line's own hash (a flipped byte) or cut the tail.
  # Neither exercises the other half of `chain`: that line N+1's `prev` is line
  # N's `line_hash`. This mutation re-renders one mid-chain line VALIDLY (its
  # own ph, rh and line_hash recomputed over the changed content, its lineno,
  # prev and chain_id untouched), so every line is internally consistent and
  # the ONLY broken invariant is the next line's `prev`. A verify that compares
  # line hashes but not linkage grades this clean, which is exactly the
  # substitution the hash chain exists to prevent.
  # Prints "RELINK changed=<0|1>": whether the re-rendered line's own
  # line_hash actually moved. A FAIL arm below counts only when it did, so a
  # change that silently altered nothing cannot read as evidence.
  relink() {  # relink <name> <change: python over the dict `o`>: re-render line 2
    rm -rf "$T/m-$1"; cp -a "$T/snap" "$T/m-$1"
    python3 - "$T/m-$1/chain.jsonl" "$2" <<'PY'
import hashlib, json, sys
canon = lambda x: json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
p = sys.argv[1]
L = open(p, "rb").read().split(b"\n")[:-1]
i = 1                                    # line 2: the first runner record
o = json.loads(L[i])
was = o["line_hash"]
exec(sys.argv[2])                        # the content change, if any
ph = hashlib.sha256(canon(o["proj"])).hexdigest()
rh = hashlib.sha256(canon(o["rest"])).hexdigest()
o["ph"], o["rh"] = ph, rh
o["line_hash"] = hashlib.sha256(bytes.fromhex(ph) + bytes.fromhex(rh)).hexdigest()
L[i] = canon(o)                          # proj.lineno, proj.prev, chain_id untouched
open(p, "wb").write(b"\n".join(L) + b"\n")
print("RELINK changed=%d" % int(o["line_hash"] != was))
PY
  }
  # Control: re-render with NO content change. The line's hashes recompute to
  # the same values, so nothing is broken. This is what makes the FAIL arms
  # below evidence about linkage rather than about my re-rendering.
  # The PRIMARY instrument for this control is the independent checker
  # (stub.py check), which shares no code with sw-verify: the property is
  # "line N+1 carries line N's line_hash", and it is checked here by a second
  # implementation of PROTOCOL 7 rather than by the tool under test.
  relink same 'pass' >"$T/relink-same.out"
  SAMECH=$(tok "$(cat "$T/relink-same.out")" changed)
  cs=$(python3 "$STUB" check "$T/m-same/chain.jsonl")
  ok=0; [ "$(tok "$cs" bad_hash)" = 0 ] && [ "$(tok "$cs" bad_prev)" = 0 ] && [ "$SAMECH" = 0 ] && ok=1
  arm R10-LINK pass "re-rendered unchanged: bad_hash=0 bad_prev=0, line_hash unmoved" $ok "$cs hash_moved=$SAMECH"
  SAMEOK=$ok
  # The recorded command's displayed digest is rewritten and the line is then
  # rendered valid: a reader of that line alone cannot tell.
  # The record's displayed timestamp (an identity field every line carries) is
  # rewritten and the line is then rendered valid: a reader of that line alone
  # cannot tell it was substituted.
  relink ts 'o["proj"]["ts"] = o["proj"]["ts"][:17] + ("11" if o["proj"]["ts"][17:19] != "11" else "22") + o["proj"]["ts"][19:]' >"$T/relink-ts.out"
  CHANGED=$(tok "$(cat "$T/relink-ts.out")" changed)
  # Every line is internally consistent (bad_hash=0) and exactly one `prev` is
  # wrong: the line-hash path is NOT what is broken here, so an instrument that
  # grades this clean is missing the linkage comparison specifically.
  c=$(python3 "$STUB" check "$T/m-ts/chain.jsonl")
  LINKBAD=0; [ "$(tok "$c" bad_hash)" = 0 ] && [ "$(tok "$c" bad_prev)" = 1 ] && [ "$(tok "$c" bad_lineno)" = 0 ] && LINKBAD=1
  if [ "$SAMEOK" = 1 ] && [ "$CHANGED" = 1 ]; then
    arm R10-LINK fail "validly re-rendered line: bad_hash=0, bad_prev=1 (linkage only)" "$LINKBAD" "$c hash_moved=$CHANGED"
  else
    skip R10-LINK fail "validly re-rendered mid-chain line" "re-render control not met (unchanged_clean=$SAMEOK unchanged_hash_moved=$SAMECH changed_hash_moved=$CHANGED); a break here would not be about linkage"
  fi
  # The same fixture through sw-verify: it must report chain=break. This arm is
  # the one that catches a verify which stops comparing `prev` (Geiger G1); the
  # two above hold even when sw-verify cannot grade.
  rc=$(vr "$T/m-ts" "$T/snapstate"); V=$(last_line "$T/v.out" "$VERIFY_PREFIX")
  ok=0; [ "$rc" = 1 ] && [ "$(tok "$V" chain)" = break ] && ok=1
  if [ "$LINKBAD" = 1 ] && [ "$SAMEOK" = 1 ]; then
    arm R10-LINK fail "sw-verify on that fixture: chain=break, FAIL (its linkage check)" $ok "rc=$rc chain=$(tok "$V" chain) failed_by=$(tok "$V" failed_by)"
  else
    skip R10-LINK fail "sw-verify sees the linkage break" "the fixture is not a pure linkage break (see the arms above)"
  fi

  mut tail 'L=L[:-1]'
  rc=$(vr "$T/m-tail" "$T/snapstate"); V=$(last_line "$T/v.out" "$VERIFY_PREFIX")
  rarm FIBA6 fail "whole-record tail cut: chain ok, FAIL tail against state file" "$([ "$rc" = 1 ] && [ "$(tok "$V" chain)" = ok ] && [ "$(tok "$V" tail)" != ok ] && echo 1 || echo 0)" "rc=$rc chain=$(tok "$V" chain) tail=$(tok "$V" tail)"
  arm FIBA6 pass "uncut chain against the same state file: tail=ok" "$([ "$(vr "$T/snap" "$T/snapstate")" != 1 ] && [ "$(tok "$(last_line "$T/v.out" "$VERIFY_PREFIX")" tail)" = ok ] && echo 1 || echo 0)"
else
  skip R10 pass "chain/tail via verify" "BIND: $SW_VERIFY absent"; skip R10 fail "chain/tail via verify" "BIND: $SW_VERIFY absent"
  skip FIBA6 pass "tail via state file" "BIND: $SW_VERIFY absent"; skip FIBA6 fail "tail via state file" "BIND: $SW_VERIFY absent"
fi
exit 0

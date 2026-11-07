#!/usr/bin/env bash
# T7: MCP relay arms (S4E-DESIGN.md r3 section 6 and its MCP test arm;
# addendum A6.4, A6.5, C item 2; Detection FIB-A-7, N-R3-1; Shielding N10).
# Written from the design, PROTOCOL.md and the relay/client usage text. The
# MCP server is the code author's STUB (tools/guard/dev/stub-kali-mcp.py),
# used here only as a fixture server, run inside exec as a recorded session.
HERE=$(cd "$(dirname "$0")" && pwd); GS_ROOT=$(cd "$HERE/.." && pwd)
. "$GS_ROOT/lib.sh"; . "$GS_ROOT/bind.sh"; . "$GS_ROOT/harness.sh"; . "$GS_ROOT/stack.sh"
ALL="MCP-CALL MCP-BODY MCP-SEG MCP-CLIENT MCP-INBOUND AMBIG FIBA7-MCP MCP-ACTION"
skip_all() { local c; for c in $ALL; do skip "$c" pass "mcp arm" "$1"; skip "$c" fail "mcp arm" "$1"; done; exit 0; }
RELAY=$SW_GUARD_DIR/sw-mcp-relay.py; STUBMCP=$SW_GUARD_DIR/dev/stub-kali-mcp.py
if [ -z "${GS_IN_NS:-}" ]; then
  GS_GROUP=T7
  { bind_have "$RELAY" && bind_have "$STUBMCP"; } || { echo; echo "## T7: mcp"; skip_all "BIND: relay or stub MCP server absent"; }
fi
harness_reexec "$0" "$@" || exit 3
group T7 "MCP relay (call channel mcp, bodies, segments, mcp_ambiguous, FIB-A-7)"
T=$(mktemp -d "${TMPDIR:-/tmp}/gsmcp-XXXXXXXX")
RPID=
trap '[ -n "$RPID" ] && kill "$RPID" 2>/dev/null; stack_down; rm -rf "$T" /srv/gs-$$ 2>/dev/null' EXIT
# spool_max_bytes=1: with the sink up every record lands; with it down nothing
# is writable anywhere, which is the refusal condition (D8-A).
stack_up "$T" '{"spool_max_bytes": 1}' >"$T/stack.msg" 2>&1 || skip_all "composite did not come up: $(head -c 120 "$T/stack.msg")"
O=$T/o; mkdir -p "$O"; chmod 777 "$O"
cp "$RELAY" "$T/bin/sw-mcp-relay.py"; chmod 644 "$T/bin/sw-mcp-relay.py"
cp "$STUBMCP" "$O/stub-mcp.py"; chmod 644 "$O/stub-mcp.py"
swc put "$O/stub-mcp.py" stub-mcp.py >/dev/null 2>&1
AG=$ST/ns/agent/net
nsenter --net="$AG" setpriv --reuid "$GS_UID_RELAY" --regid "$GS_UID_RELAY" --clear-groups \
  python3 "$T/bin/sw-mcp-relay.py" --listen 127.0.0.1:5000 --runner-sock "$RSOCK" --channel mcp \
  --server-cmd "python3 $WS/stub-mcp.py --bind 127.0.0.1 --port 5099" >"$T/relay.out" 2>&1 &
RPID=$!
# H <tag> <curl args...>: one HTTP request from the agent namespace to the relay
H() { local tag=$1; shift
  nsenter --net="$AG" curl -s -m 20 -o "$O/$tag.body" -w '%{http_code}' "$@" >"$O/$tag.code" 2>/dev/null; cat "$O/$tag.code"; }
up=0; for i in $(seq 1 60); do [ "$(H health http://127.0.0.1:5000/health)" = 200 ] && { up=1; break; }; sleep 0.5; done
[ $up = 1 ] || skip_all "relay or stub server not healthy: $(tail -n 2 "$T/relay.out" | tr '\n' ' ' | head -c 120)"
stats() { H st http://127.0.0.1:5000/stats >/dev/null; python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(sum(v for k,v in d.items() if isinstance(v,int)))' "$O/st.body" 2>/dev/null || echo x; }
last_call_req() { python3 - "$L/chain.jsonl" <<'PY'
import json, sys
r = "__absent__"
for ln in open(sys.argv[1]):
    p = json.loads(ln)["proj"]
    if p.get("kind") == "call":
        r = p.get("req_id")
print(r)
PY
}

# ---- MCP-CALL: one call through the relay, recorded before forwarding ----
s0=$(stats)
printf '{"command": "echo gs-mcp-1"}' >"$O/req1.json"
c=$(H c1 -X POST -H 'Content-Type: application/json' --data-binary @"$O/req1.json" http://127.0.0.1:5000/api/command)
R1=$(last_call_req); s1=$(stats)   # R1 first: stats() is itself a recorded call
ok=0; [ "$c" = 200 ] && grep -q gs-mcp-1 "$O/c1.body" && [ "$R1" != __absent__ ] && [ "$(chain_field call proj.f.channel)" = mcp ] && ok=1
arm MCP-CALL pass "POST /api/command via relay: 200, output back, call record channel=mcp" $ok "http=$c req=$R1 server_hits=$s0->$s1"
BASE=$ok
farm() { if [ "$BASE" = 1 ]; then arm "$@"; else skip "$1" "$2" "$3" "plain MCP call failed; unanchored"; fi; }
c=$(H c2 -X POST -H 'Transfer-Encoding: chunked' -H 'Content-Type: application/json' --data-binary @"$O/req1.json" http://127.0.0.1:5000/api/command)
s2=$(stats)
farm MCP-CALL fail "chunked transfer coding: 501, server never sees it" "$([ "$c" = 501 ] && [ "$s2" = "$s1" ] && echo 1 || echo 0)" "http=$c server_hits=$s1->$s2"

# ---- MCP-BODY: request and response bodies in the runner store ----------
swr fetch --mcp "$R1" --which req -o "$O/f-req" >/dev/null 2>&1
swr fetch --mcp "$R1" --which resp -o "$O/f-resp" >/dev/null 2>&1
# The relay is a byte relay: the stored request may be the whole HTTP request
# (request line, headers, body), so the arm asks that the sent payload is its
# exact tail and that req_digest is the digest of the stored bytes.
tail_ok=$(python3 - "$O/req1.json" "$O/f-req" <<'PY'
import sys
try:
    a = open(sys.argv[1], "rb").read(); b = open(sys.argv[2], "rb").read()
    print(1 if b.endswith(a) else 0)
except OSError:
    print(0)
PY
)
rd=$(chain_field call rest.f.req_digest 2); [ "$rd" = __absent__ ] && rd=$(chain_field call proj.f.req_digest 2)
rd=$(python3 - "$L/chain.jsonl" "$R1" <<'PY'
import json, sys
for ln in open(sys.argv[1]):
    o = json.loads(ln); p = o["proj"]
    if p.get("req_id") == sys.argv[2] and p.get("kind") == "call":
        f = dict(o.get("rest", {}).get("f", {})); f.update(p.get("f", {})); print(f.get("req_digest")); break
PY
)
ok=0; [ "$tail_ok" = 1 ] && [ -s "$O/f-req" ] && [ "$rd" = "$(sha "$O/f-req")" ] && grep -q gs-mcp-1 "$O/f-resp" 2>/dev/null && ok=1
arm MCP-BODY pass "sw fetch --mcp: stored request ends with the sent payload, digest = req_digest; response holds output" $ok "tail_ok=$tail_ok digest_ok=$([ "$rd" = "$(sha "$O/f-req")" ] && echo 1 || echo 0) req_bytes=$(wc -c <"$O/f-req" 2>/dev/null)"
cp "$O/f-req" "$O/f-reqx" 2>/dev/null; printf 'X' >>"$O/f-reqx"
farm MCP-BODY fail "one byte added to the request body: no longer matches req_digest" "$([ -s "$O/f-reqx" ] && [ "$rd" != "$(sha "$O/f-reqx")" ] && [ "$rd" = "$(sha "$O/f-req")" ] && echo 1 || echo 0)"

# ---- MCP-SEG: the response is chained segments, stream resp (P4-3) ------
segs=$(python3 - "$L/chain.jsonl" "$R1" <<'PY'
import hashlib, json, sys
h = "0" * 64; n = bad = 0
for ln in open(sys.argv[1]):
    o = json.loads(ln); p = o["proj"]
    if p.get("req_id") != sys.argv[2] or p.get("kind") != "output_mark":
        continue
    f = dict(o.get("rest", {}).get("f", {})); f.update(p.get("f", {}))
    if f.get("stream") != "resp":
        continue
    n += 1
    h = hashlib.sha256(bytes.fromhex(h) + bytes.fromhex(f["seg_digest"])).hexdigest()
    bad += h != f.get("h")
print(n, bad)
PY
)
arm MCP-SEG pass "call response recorded as >=1 chained resp segment, H_n consistent" "$([ "$(is_pos_int "${segs% *}")" = 1 ] && [ "${segs#* }" = 0 ] && echo 1 || echo 0)" "segments=${segs% *} h_breaks=${segs#* }"
swr read --segments "$R1" 1-1 --stream resp -o "$O/seg1" >/dev/null 2>&1
d1=$(python3 - "$L/chain.jsonl" "$R1" <<'PY'
import json, sys
for ln in open(sys.argv[1]):
    o = json.loads(ln); p = o["proj"]
    if p.get("req_id") == sys.argv[2] and p.get("kind") == "output_mark":
        f = dict(o.get("rest", {}).get("f", {})); f.update(p.get("f", {}))
        if f.get("stream") == "resp" and f.get("seg_idx") == 1:
            print(f["seg_digest"]); break
PY
)
ok=0; [ -s "$O/seg1" ] && [ "$(sha "$O/seg1")" = "$d1" ] && ok=1
arm MCP-SEG pass "read --segments 1-1 --stream resp: bytes match the mark" $ok "match=$ok"
[ -s "$O/seg1" ] && { cp "$O/seg1" "$O/seg1x"; printf 'X' | dd of="$O/seg1x" bs=1 seek=0 conv=notrunc 2>/dev/null; }
farm MCP-SEG fail "one byte changed in the served segment: digest no longer matches" "$([ -s "$O/seg1x" ] && [ "$(sha "$O/seg1x")" != "$d1" ] && echo 1 || echo 0)"

# ---- MCP-CLIENT: only channel clients may call --------------------------
printf '{}' | swc call --channel mcp --tool api/command >"$O/cl.out" 2>&1; r=$?
farm MCP-CLIENT fail "agent uid (not a channel client) call on channel mcp: refused" "$([ $r != 0 ] && echo 1 || echo 0)" "rc=$r $(tail -n 1 "$O/cl.out" | head -c 60)"
arm MCP-CLIENT pass "relay uid (channel client) call: accepted (MCP-CALL)" "$BASE"

# ---- MCP-INBOUND: in-scope inbound to the MCP port does not reach it ----
s3=$(stats)
in_fx comp sh -c "printf 'POST /api/command HTTP/1.0\r\nContent-Length: 27\r\n\r\n{\"command\": \"echo gs-in\"}' | timeout 3 socat -u - TCP4:203.0.113.9:5099,bind=$FX_INSCOPE" >/dev/null 2>&1
in_fx comp sh -c "printf 'POST /api/command HTTP/1.0\r\nContent-Length: 27\r\n\r\n{\"command\": \"echo gs-in\"}' | timeout 3 socat -u - TCP4:169.254.73.2:5099,bind=$FX_INSCOPE" >/dev/null 2>&1
s4=$(stats)
farm MCP-INBOUND fail "competition-side inbound to the MCP port: server hits unchanged" "$([ "$s4" = "$s3" ] && echo 1 || echo 0)" "server_hits=$s3->$s4"
arm MCP-INBOUND pass "the same server is reached through the relay (MCP-CALL)" "$BASE"

# ---- AMBIG: concurrent calls stay concurrent; overlap counted -----------
a0=$(tok "$(swc status 2>&1 | tail -n 1)" mcp_ambiguous)
t0=$(date +%s.%N)
H sl1 -X POST -H 'Content-Type: application/json' --data '{"seconds": 2}' http://127.0.0.1:5000/api/slow >/dev/null & P1=$!
H sl2 -X POST -H 'Content-Type: application/json' --data '{"seconds": 2}' http://127.0.0.1:5000/api/slow >/dev/null & P2=$!
wait "$P1" "$P2"   # not a bare `wait`: the relay is a background job too
t1=$(date +%s.%N); el=$(python3 -c "print(round($t1-$t0,1))")
a1=$(tok "$(swc status 2>&1 | tail -n 1)" mcp_ambiguous)
ok=0; [ "$(cat "$O/sl1.code")" = 200 ] && [ "$(cat "$O/sl2.code")" = 200 ] && python3 -c "import sys; sys.exit(0 if $el < 3.6 else 1)" && ok=1
arm AMBIG pass "two 2 s calls in parallel finish in < 3.6 s (not serialized)" $ok "elapsed=${el}s"
arm AMBIG pass "overlapping calls counted: mcp_ambiguous rises" "$([ "$a1" -gt "$a0" ] 2>/dev/null && echo 1 || echo 0)" "mcp_ambiguous=$a0->$a1"
H sl3 -X POST -H 'Content-Type: application/json' --data '{"seconds": 1}' http://127.0.0.1:5000/api/slow >/dev/null
H sl4 -X POST -H 'Content-Type: application/json' --data '{"seconds": 1}' http://127.0.0.1:5000/api/slow >/dev/null
a2=$(tok "$(swc status 2>&1 | tail -n 1)" mcp_ambiguous)
farm AMBIG fail "two sequential calls: mcp_ambiguous unchanged (no false overlap)" "$([ "$a2" = "$a1" ] && echo 1 || echo 0)" "mcp_ambiguous=$a1->$a2"

# ---- FIBA7-MCP: nothing writable: 503 SW-LOG-REFUSED, server untouched ---
s5=$(stats)
sink_stop
c=$(H rf -X POST -H 'Content-Type: application/json' --data '{"command": "echo gs-refused"}' http://127.0.0.1:5000/api/command)
sink_restart; sleep 0.5
s6=$(stats)
farm FIBA7-MCP fail "nothing writable: relay answers 503 SW-LOG-REFUSED, server hits unchanged" "$([ "$c" = 503 ] && grep -q SW-LOG-REFUSED "$O/rf.body" && [ "$s6" = "$s5" ] && echo 1 || echo 0)" "http=$c server_hits=$s5->$s6"
c=$(H ok2 -X POST -H 'Content-Type: application/json' --data '{"command": "echo gs-mcp-back"}' http://127.0.0.1:5000/api/command)
arm FIBA7-MCP pass "writable again: the same call succeeds" "$([ "$c" = 200 ] && grep -q gs-mcp-back "$O/ok2.body" && echo 1 || echo 0)" "http=$c"

# ---- MCP-ACTION: ev mcp_action kind ------------------------------------
skip MCP-ACTION pass "ev mcp_action cites the call and verifies" "C10 ev kinds (code author 5) not yet landed in this dispatch"
skip MCP-ACTION fail "MCP body altered in out/ FAILs against the runner copy (A6)" "C10 ev kinds (code author 5) not yet landed in this dispatch"
exit 0

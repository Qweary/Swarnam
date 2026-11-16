#!/usr/bin/env bash
# preflight-smoke: author's rootless smoke of sw-preflight's jumpbox route and
# co-tenant facts (s4e8 W1: Pentest N2, and L-T7 moved into preflight). Not a
# T-suite. The "jumpbox" is a FAKE ssh shim: it prints a fixture `--check`
# output, or runs the real jumpbox-l3.sh --check in this scratch netns. No
# real host is contacted; everything runs in `unshare -Urn` (no route out), so
# preflight's infra probes cannot leave the machine. RFC 5737 ranges only.
#
# One line per arm:  ARM <name> want=<v> got=<v> ok|MISMATCH
# Last line: PREFLIGHT-SMOKE verdict=PASS|FAIL arms=<n> pinned=<n> mismatches=<n>
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
SRC=$(cd "$HERE/.." && pwd)
if [ "${SW_PF_INNER:-}" != 1 ]; then
  SW_PF_INNER=1 exec unshare -Urn -- bash "$HERE/$(basename "$0")" "$@"
fi
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
ARMS=0; BAD=0
arm() { ARMS=$((ARMS+1))
  if [ "$2" = "$3" ]; then echo "ARM $1 want=$2 got=$3 ok"; else echo "ARM $1 want=$2 got=$3 MISMATCH"; BAD=$((BAD+1)); fi; }
tok() { grep -o " $2=[^ ]*" <<<" $1" | tail -1 | cut -d= -f2; }

mkdir -p "$W/sh"
cat > "$W/sh/ssh" <<'EOF'
#!/usr/bin/env bash
while [ $# -gt 0 ]; do case "$1" in -o) shift 2 ;; -G) echo "hostname 192.0.2.10"; echo "proxyjump none"; exit 0 ;; *) break ;; esac; done
if [ -n "${SHIM_REAL:-}" ]; then shift; exec bash -c "$*"; fi
cat > /dev/null; cat "$SHIM_FIXTURE"
EOF
chmod 755 "$W/sh/ssh"
# fixture site and profile: allow is 198.51.100.0/24 and 203.0.113.0/24 minus deny
fx() { # file routes cotenants-line
  { printf 'ADDR 192.0.2.10\nADDR 203.0.113.129\n'; printf '%b' "$2"; [ -n "$3" ] && printf '%s\n' "$3"
    printf 'TIME %s\nSW-L3 check tools=ok wg_module=y python=y sudo=root residue=0\n' "$(date +%s)"; } > "$W/$1"; }
fx flagged 'ROUTE default eth0\nROUTE 192.0.2.0/24 eth0\nROUTE 203.0.113.128/25 docker0\n' 'COTENANTS login_uids=3 uid_min=1000 hidepid=n same_uid_sids=1'
fx clean 'ROUTE default eth0\nROUTE 192.0.2.0/24 eth0\n' 'COTENANTS login_uids=0 uid_min=1000 hidepid=y same_uid_sids=2'
# s4e8 W1 fix: a route in another table (wg-quick, Tailscale), and that
# table's own default route, which does not make its device an uplink
fx tables 'ROUTE default eth0\nROUTE default wg0 51820\nROUTE 203.0.113.0/26 wg0 51820\n' ''
# Shielding F4: a raw ESC (and an OSC 52 clipboard write) in a device name
fx escape 'ROUTE default eth0\nROUTE 203.0.113.128/25 br\033]52;c;eA==\a\n' ''
# H2-style spoof, documented and NOT cured: the jumpbox claims its bridge as a
# second main-table default route, so the bridge is read as an uplink
fx spoof 'ROUTE default eth0\nROUTE default docker0\nROUTE 203.0.113.128/25 docker0\n' 'COTENANTS login_uids=0 uid_min=1000 hidepid=n same_uid_sids=0'
fx uplink 'ROUTE default eth0\nROUTE 203.0.113.0/24 eth0\n' ''
pf() { # preflight-binary fixture [extra...]
  local bin="$1" fix="$2"; shift 2
  SHIM_FIXTURE="$W/$fix" python3 -I "$bin" --prefix "$W/px" --site "$HERE/fixture-site.yaml" \
    --profile "$HERE/fixture-profile.yaml" --jumpbox jb --ssh "$W/sh/ssh" --out "$W/out" --applied "$W/none" \
    --route-oracle "$HERE/fixture-routes.json" --roe-lint "$SRC/../roe-lint.py" --probe-timeout 0.3 "$@" 2>&1; }

echo "== N2: a jumpbox route inside allow on a non-uplink device is flagged, never refused"
out=$(pf "$SRC/sw-preflight" flagged); last=$(tail -1 <<<"$out")
arm n2.flagged_warn_not_refused "PASS 1 1" "$(tok "$last" verdict) $(tok "$last" jb_local_in_allow) $(grep -c '^PREFLIGHT WARN jb_local_in_allow=1: .*203.0.113.128/25 dev docker0' <<<"$out")"
arm n2.recorded_in_preflight_json "[['203.0.113.128/25', 'docker0']]" "$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["jb_local_in_allow"])' "$W/out/preflight.json" | tr '"' "'")"
out=$(pf "$SRC/sw-preflight" clean); last=$(tail -1 <<<"$out")
arm n2.clean_reads_zero "PASS 0 0" "$(tok "$last" verdict) $(tok "$last" jb_local_in_allow) $(grep -c '^PREFLIGHT WARN jb_local_in_allow' <<<"$out")"
# capability control: a route inside allow on the default-route device is the
# jumpbox's way to its targets and is not flagged
out=$(pf "$SRC/sw-preflight" uplink); last=$(tail -1 <<<"$out")
arm n2.uplink_route_not_flagged 0 "$(tok "$last" jb_local_in_allow)"
# go-red: the intersection test removed. The mutant must LAND (the anchor
# matched once and the source changed), and then the flagged fixture reads 0
M="$W/mut"; mkdir -p "$M"
for f in sw-preflight swhost.py swcommon.py sw-guard-gen.py sw-ns.py swwindow.py jumpbox-l3.sh; do cp "$SRC/$f" "$M/"; done
landed=$(python3 - "$M/sw-preflight" <<'PY'
import sys, hashlib
p = sys.argv[1]; s = open(p).read(); a = "        if n.version == 4 and any(n.overlaps(a) for a in allow) and (str(n), dev) not in out:\n"
n = s.count(a); t = s.replace(a, "        if False:\n")
open(p, "w").write(t)
print("yes" if n == 1 and hashlib.sha256(t.encode()).digest() != hashlib.sha256(s.encode()).digest() else "no")
PY
)
arm n2.gored_landed yes "$landed"
out=$(pf "$M/sw-preflight" flagged); last=$(tail -1 <<<"$out")
arm n2.gored_reads_unflagged "PASS 0 0" "$(tok "$last" verdict) $(tok "$last" jb_local_in_allow) $(grep -c '^PREFLIGHT WARN jb_local_in_allow' <<<"$out")"

echo "== L-T7: co-tenants, read-only"
out=$(pf "$SRC/sw-preflight" flagged | tail -1)
arm cot.counted "3 ps 1" "$(tok "$out" jb_login_uids) $(tok "$out" jb_login_uids_basis) $(tok "$out" jb_same_uid_sids)"
out=$(pf "$SRC/sw-preflight" clean | tail -1)
arm cot.hidepid_named "0 ps_hidepid 2" "$(tok "$out" jb_login_uids) $(tok "$out" jb_login_uids_basis) $(tok "$out" jb_same_uid_sids)"
# a jumpbox script without the line (an older one): unknown, never 0
out=$(pf "$SRC/sw-preflight" uplink | tail -1)
arm cot.absent_reads_unknown "unknown none unknown" "$(tok "$out" jb_login_uids) $(tok "$out" jb_login_uids_basis) $(tok "$out" jb_same_uid_sids)"

echo "== the real jumpbox-l3.sh --check, in this netns playing the jumpbox"
ip link set lo up
ip link add eth0 type dummy; ip addr add 192.0.2.20/24 dev eth0; ip link set eth0 up
ip route add default via 192.0.2.1 dev eth0
ip link add br-fx type dummy; ip addr add 203.0.113.129/25 dev br-fx; ip link set br-fx up
chk=$(bash "$SRC/jumpbox-l3.sh" --check 2>/dev/null)
arm real.route_lines "1 1" "$(grep -c '^ROUTE default eth0$' <<<"$chk") $(grep -c '^ROUTE 203.0.113.128/25 br-fx$' <<<"$chk")"
arm real.cotenants_line 1 "$(grep -Ec '^COTENANTS login_uids=([0-9]+|unknown) uid_min=[0-9]+ hidepid=[yn] same_uid_sids=([0-9]+|unknown)$' <<<"$chk")"
out=$(SHIM_REAL=1 pf "$SRC/sw-preflight" none); last=$(tail -1 <<<"$out")
arm real.preflight_flags_bridge "1 1" "$(tok "$last" jb_local_in_allow) $(grep -c 'PREFLIGHT WARN jb_local_in_allow=1: .*203.0.113.128/25 dev br-fx' <<<"$out")"

# mutate FILE: stdin holds python (anchor, replacement) tuples; prints yes only
# when every anchor matched exactly once and the file changed (LANDED)
mutate() {
  python3 -c '
import hashlib, sys
p = sys.argv[1]; s = open(p).read(); t = s; ok = True
for a, b in eval("[" + sys.stdin.read() + "]"):
    ok = ok and t.count(a) == 1
    t = t.replace(a, b)
open(p, "w").write(t)
print("yes" if ok and hashlib.sha256(t.encode()).digest() != hashlib.sha256(s.encode()).digest() else "no")' "$1"; }
jbmut() { cp "$SRC/jumpbox-l3.sh" "$W/jb-$1.sh"; mutate "$W/jb-$1.sh"; }

echo "== W1 fix: every routing table and each nexthop (Pentest W1-4)"
out=$(pf "$SRC/sw-preflight" tables); last=$(tail -1 <<<"$out")
arm w14.other_table_route_flagged "PASS 1 1" "$(tok "$last" verdict) $(tok "$last" jb_local_in_allow) $(grep -c 'PREFLIGHT WARN jb_local_in_allow=1: .*203.0.113.0/26 dev wg0' <<<"$out")"
# the real script, in this netns: a multipath route and a table-51820 route,
# both inside allow, on non-uplink devices, and table 51820's own default
for d in eth1 eth2 wg0; do ip link add $d type dummy; ip link set $d up; done
ip addr add 198.18.0.2/24 dev eth1; ip addr add 198.18.1.2/24 dev eth2
ip route add 203.0.113.0/26 nexthop via 198.18.0.1 dev eth1 nexthop via 198.18.1.1 dev eth2
ip route add 203.0.113.64/26 dev wg0 table 51820; ip route add default dev wg0 table 51820
chk=$(bash "$SRC/jumpbox-l3.sh" --check 2>/dev/null)
arm w14.real_nexthops_and_table "1 1 1 1" "$(grep -c '^ROUTE 203.0.113.0/26 eth1$' <<<"$chk") $(grep -c '^ROUTE 203.0.113.0/26 eth2$' <<<"$chk") $(grep -c '^ROUTE 203.0.113.64/26 wg0 51820$' <<<"$chk") $(grep -c '^ROUTE default wg0 51820$' <<<"$chk")"
# br-fx (above), both nexthops, and the table-51820 route
out=$(SHIM_REAL=1 pf "$SRC/sw-preflight" none); last=$(tail -1 <<<"$out")
arm w14.real_preflight_flags_all 4 "$(tok "$last" jb_local_in_allow)"
# go-reds on the jumpbox script, each LANDED: main table only (the W1
# reading), and nexthop lines ignored
arm w14.gored_table_all_landed yes "$(jbmut maintable <<<"('ip -4 route show table all 2>/dev/null', 'ip -4 route show 2>/dev/null')")"
arm w14.gored_main_only_misses_table 0 "$(bash "$W/jb-maintable.sh" --check 2>/dev/null | grep -c '^ROUTE 203.0.113.64/26 wg0')"
arm w14.gored_nexthop_landed yes "$(jbmut nonexthop <<<"('    /^[ \\\\t]+nexthop / {', '    /^NEVER/ {')")"
arm w14.gored_nexthop_ignored_misses_multipath 0 "$(bash "$W/jb-nonexthop.sh" --check 2>/dev/null | grep -c '^ROUTE 203.0.113.0/26 ')"

echo "== W1 fix: device names are checked before they are echoed (Shielding F4)"
ESC=$(printf '\033')
out=$(pf "$SRC/sw-preflight" escape); last=$(tail -1 <<<"$out")
arm f4.escape_line_skipped "PASS 0 1 0" "$(tok "$last" verdict) $(tok "$last" jb_local_in_allow) $(tok "$last" jb_routes_skipped) $(grep -c "$ESC" <<<"$out")"
M4="$W/mut4"; mkdir -p "$M4"
for f in sw-preflight swhost.py swcommon.py sw-guard-gen.py sw-ns.py swwindow.py jumpbox-l3.sh; do cp "$SRC/$f" "$M4/"; done
arm f4.gored_landed yes "$(mutate "$M4/sw-preflight" <<<"('len(parts) in (3, 4) and bool(ifname_re.match(parts[2])) and (', 'len(parts) in (3, 4) and (')")"
out=$(pf "$M4/sw-preflight" escape)
arm f4.gored_escape_reaches_terminal 1 "$([ "$(grep -c "$ESC" <<<"$out")" -ge 1 ] && echo 1 || echo 0)"

echo "== W1 fix: co-tenant counts (Shielding F3, Pentest W1-4), through a ps shim"
# the shim answers the three ps calls the check makes: every uid, this
# check's own session id, and the session ids of this account's processes.
# Uids 1, 100, 999 are system accounts and 65534 is nobody (not counted);
# 60000-60002 sit above any UID_MIN; 0 is this account inside the netns.
mkdir -p "$W/psb"
cat > "$W/psb/ps" <<'EOF'
#!/bin/sh
case "$*" in
  "-eo uid=") printf '%s\n' 0 1 100 999 65534 60000 60001 60001 60002 ;;
  "-o sid= -p "*) echo 500 ;;
  "-o sid= -u "*) printf '%s\n' 500 500 501 502 502 ;;
esac
EOF
chmod 755 "$W/psb/ps"
chk=$(PATH="$W/psb:$PATH" bash "$SRC/jumpbox-l3.sh" --check 2>/dev/null | grep '^COTENANTS')
arm f3.login_uids_exclude_system_and_nobody 3 "$(grep -o 'login_uids=[0-9]*' <<<"$chk" | cut -d= -f2)"
arm w14.same_uid_sids_foreign_only 2 "$(grep -o 'same_uid_sids=[0-9]*' <<<"$chk" | cut -d= -f2)"
arm f3.gored_landed yes "$(jbmut nouidmin <<<"(' && \$1 + 0 >= m + 0', '')")"
arm f3.gored_counts_system_uids 6 "$(PATH="$W/psb:$PATH" bash "$W/jb-nouidmin.sh" --check 2>/dev/null | grep -o 'login_uids=[0-9]*' | cut -d= -f2)"
arm w14.gored_own_sid_landed yes "$(jbmut ownsid <<<"('\$1 != s && ', '')")"
arm w14.gored_own_sid_counted 3 "$(PATH="$W/psb:$PATH" bash "$W/jb-ownsid.sh" --check 2>/dev/null | grep -o 'same_uid_sids=[0-9]*' | cut -d= -f2)"
# documented, not cured: a hostile jumpbox can hide its bridge as an uplink
out=$(pf "$SRC/sw-preflight" spoof | tail -1)
arm h2.spoof_documented_not_cured 0 "$(tok "$out" jb_local_in_allow)"

echo "== W1 fix: TCP-ONLY (Shielding F5), read while preflight still refuses it"
# the CLI refuses TCP-ONLY before it asks the jumpbox (pinned here), so what
# can be read today is the fact path itself: ask_jumpbox and jumpbox_facts
# called in-process with mode TCP-ONLY against the flagged fixture, through
# the same ssh shim. The run() wiring between them is read when W3 lifts
# the refusal.
sed 's/^mode: L3/mode: TCP-ONLY/' "$HERE/fixture-site.yaml" > "$W/tcp-site.yaml"
out=$(SHIM_FIXTURE="$W/flagged" python3 -I "$SRC/sw-preflight" --prefix "$W/px" --site "$W/tcp-site.yaml" \
  --profile "$HERE/fixture-profile.yaml" --jumpbox jb --ssh "$W/sh/ssh" --out "$W/out-tcp" --applied "$W/none" \
  --route-oracle "$HERE/fixture-routes.json" --roe-lint "$SRC/../roe-lint.py" 2>&1 | tail -1)
arm f5.cli_still_refuses_tcponly "FAIL 0" "$(tok "$out" verdict) $(ls "$W/out-tcp" 2>/dev/null | wc -l)"
TF="$W/tcpfacts.py"
cat > "$TF" <<'EOF'
import importlib.machinery, importlib.util, ipaddress, os, sys, tempfile
pf, shim = sys.argv[1], sys.argv[2]
sys.path.insert(0, os.path.dirname(pf))
ld = importlib.machinery.SourceFileLoader("pf_mod", pf)
m = importlib.util.module_from_spec(importlib.util.spec_from_loader("pf_mod", ld)); ld.exec_module(m)
class A: pass
a = A(); a.jumpbox = "jb"; a.ssh = shim; a.ssh_timeout = 8; a.endpoint = None
d = tempfile.mkdtemp()
jb = m.ask_jumpbox(a, "TCP-ONLY", os.path.join(d, "jumpbox-addrs.txt"))
f = {}
m.jumpbox_facts("TCP-ONLY", jb, [ipaddress.ip_network("203.0.113.0/24"), ipaddress.ip_network("198.51.100.0/24")], f)
print(" ".join("%s=%s" % (k, f.get(k, "absent")) for k in ("jb_local_in_allow", "jb_login_uids", "jb_login_uids_basis",
      "jb_same_uid_sids")), "addrs_file=%d" % os.path.exists(os.path.join(d, "jumpbox-addrs.txt")))
EOF
arm f5.tcponly_facts_emitted "jb_local_in_allow=1 jb_login_uids=3 jb_login_uids_basis=ps jb_same_uid_sids=1 addrs_file=1" \
  "$(SHIM_FIXTURE="$W/flagged" TMPDIR="$W" python3 -I "$TF" "$SRC/sw-preflight" "$W/sh/ssh" 2>&1 | tail -1)"
M5="$W/mut5"; mkdir -p "$M5"
for f in sw-preflight swhost.py swcommon.py sw-guard-gen.py sw-ns.py swwindow.py jumpbox-l3.sh; do cp "$SRC/$f" "$M5/"; done
arm f5.gored_landed yes "$(mutate "$M5/sw-preflight" <<<"('JB_FACT_MODES = (\"L3\", \"TCP-ONLY\")\n', 'JB_FACT_MODES = (\"L3\",)\n')")"
arm f5.gored_l3_only_emits_nothing "jb_local_in_allow=absent jb_login_uids=absent jb_login_uids_basis=absent jb_same_uid_sids=absent addrs_file=0" \
  "$(SHIM_FIXTURE="$W/flagged" TMPDIR="$W" python3 -I "$TF" "$M5/sw-preflight" "$W/sh/ssh" 2>&1 | tail -1)"

echo "== W1 second fix: a malformed residue= value is a counted, warned skip (Pentest R4 h1)"
# the hostile value carries a raw ESC and an OSC 52 clipboard write too: it is
# never echoed (the WARN names a count only)
sed 's/ residue=0$/ residue=zqxv9\x1b]52;c;eA==\x07/' "$W/clean" > "$W/resbad"
out=$(pf "$SRC/sw-preflight" resbad); rc=$?; last=$(tail -1 <<<"$out")
rj() { python3 -c 'import json,sys;print(json.load(open(sys.argv[1])).get("jb_check_skipped", "absent"))' "$W/out/preflight.json"; }
arm h1.malformed_residue_skipped "0 PASS 1 1 1 0" "$rc $(tok "$last" verdict) $(tok "$last" l3_residue) $(grep -c '^PREFLIGHT WARN jb_check_skipped=1: ' <<<"$out") $(rj) $(grep -c Traceback <<<"$out")"
arm h1.malformed_residue_not_echoed "0 0" "$(grep -c "$ESC" <<<"$out") $(grep -c zqxv9 <<<"$out")"
# control: a well-formed residue=0 reads 0 and skips nothing
out=$(pf "$SRC/sw-preflight" clean); last=$(tail -1 <<<"$out")
arm h1.clean_residue_control "0 0 0" "$(tok "$last" l3_residue) $(rj) $(grep -c 'jb_check_skipped' <<<"$out")"
# go-red: the parse check removed (the W1 parse) -> the traceback is back
M6="$W/mut6"; mkdir -p "$M6"
for f in sw-preflight swhost.py swcommon.py sw-guard-gen.py sw-ns.py swwindow.py jumpbox-l3.sh; do cp "$SRC/$f" "$M6/"; done
arm h1.gored_landed yes "$(mutate "$M6/sw-preflight" <<<"('            if rv is not None and RESIDUE_RE.match(rv):\n', '            if True:\n')")"
out=$(pf "$M6/sw-preflight" resbad); rc=$?
arm h1.gored_traceback "1 1" "$rc $([ "$(grep -c Traceback <<<"$out")" -ge 1 ] && echo 1 || echo 0)"

echo "== s4e8 (Pentest R12): bare TIME and ADDR lines, a missing residue=, duplicate keys"
CK='SW-L3 check tools=ok wg_module=y python=y sudo=root'
NOW=$(date +%s)
fx2() { printf '%b' "$2" > "$W/$1"; }
fx2 timebare "ADDR 192.0.2.10\nROUTE default eth0\nTIME \n$CK residue=0\n"
fx2 addrbare "ADDR \nADDR 192.0.2.10\nROUTE default eth0\nTIME $NOW\n$CK residue=0\n"
fx2 resmiss  "ADDR 192.0.2.10\nROUTE default eth0\nTIME $NOW\n$CK\n"
fx2 resdup   "ADDR 192.0.2.10\nROUTE default eth0\nTIME $NOW\n$CK residue=3 residue=0\n"
fx2 sudodup  "ADDR 192.0.2.10\nROUTE default eth0\nTIME $NOW\nSW-L3 check tools=ok wg_module=y python=y sudo=none sudo=root residue=0\n"
pj() { python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));print(" ".join(str(d.get(k, "absent")) for k in sys.argv[2:]))' "$W/out/preflight.json" "$@"; }
tb() { grep -c Traceback <<<"$1"; }
# a bare TIME or ADDR line was an IndexError traceback (rc 1, no verdict
# line): it is a counted, warned skip, and the clock skew reads n/a
out=$(pf "$SRC/sw-preflight" timebare); rc=$?; last=$(tail -1 <<<"$out")
arm r12.bare_time_counted_warned_skip "0 PASS 0 1 n/a 1" "$rc $(tok "$last" verdict) $(tb "$out") $(grep -c '^PREFLIGHT WARN jb_lines_skipped=1: ' <<<"$out") $(tok "$last" jb_clock_skew_s) $(pj jb_lines_skipped)"
out=$(pf "$SRC/sw-preflight" addrbare); rc=$?; last=$(tail -1 <<<"$out")
arm r12.bare_addr_counted_warned_skip "0 PASS 0 1 1 1" "$rc $(tok "$last" verdict) $(tb "$out") $(grep -c '^PREFLIGHT WARN jb_lines_skipped=1: ' <<<"$out") $(tok "$last" jumpbox_addrs) $(pj jb_lines_skipped)"
# no residue= at all read l3_residue=0 with no WARN (fail-open on absence)
out=$(pf "$SRC/sw-preflight" resmiss); last=$(tail -1 <<<"$out")
arm r12.missing_residue_reads_one_warned "PASS 1 residue 1 1" "$(tok "$last" verdict) $(tok "$last" l3_residue) $(tok "$last" l3_state) $(grep -c '^PREFLIGHT WARN jb_check_skipped=1: ' <<<"$out") $(pj jb_check_skipped)"
# `residue=3 residue=0`: the last one won and read 0
out=$(pf "$SRC/sw-preflight" resdup); last=$(tail -1 <<<"$out")
arm r12.duplicate_residue_takes_max_warned "PASS 3 residue 1 1" "$(tok "$last" verdict) $(tok "$last" l3_residue) $(tok "$last" l3_state) $(grep -c '^PREFLIGHT WARN jb_check_dup_keys=1: ' <<<"$out") $(pj jb_check_dup_keys)"
# any other key given twice with differing values is not read at all, so
# its reader takes its fail-closed default (sudo unread: L3 not permitted)
out=$(pf "$SRC/sw-preflight" sudodup); last=$(tail -1 <<<"$out")
arm r12.duplicate_sudo_conflict_not_read "FAIL l3_not-permitted 1" "$(tok "$last" verdict) $(tok "$last" reason) $(grep -c '^PREFLIGHT WARN jb_check_dup_keys=1: ' <<<"$out")"
# control: the clean fixture raises none of the three and reads residue 0
out=$(pf "$SRC/sw-preflight" clean); last=$(tail -1 <<<"$out")
arm r12.clean_control "PASS 0 none 0 0 0 0" "$(tok "$last" verdict) $(tok "$last" l3_residue) $(tok "$last" l3_state) $(grep -c -e jb_lines_skipped -e jb_check_dup_keys -e jb_check_skipped <<<"$out") $(pj jb_check_skipped jb_check_dup_keys jb_lines_skipped)"
# go-reds, each LANDED: the c7b38f2 parse of each of the three
pfmut() { local d="$W/mut-r12-$1"; mkdir -p "$d"
  for f in sw-preflight swhost.py swcommon.py sw-guard-gen.py sw-ns.py swwindow.py jumpbox-l3.sh; do cp "$SRC/$f" "$d/"; done; echo "$d"; }
MA=$(pfmut idx)
arm r12.gored_indexerror_landed yes "$(mutate "$MA/sw-preflight" <<<"('            except (ValueError, IndexError):\n                extra[\"lines_skipped\"] += 1     # a bare', '            except ValueError:\n                extra[\"lines_skipped\"] += 1     # a bare')")"
out=$(pf "$MA/sw-preflight" timebare); rc=$?
arm r12.gored_bare_time_traceback "1 1" "$rc $([ "$(tb "$out")" -ge 1 ] && echo 1 || echo 0)"
MB=$(pfmut miss)
arm r12.gored_missing_default_landed yes "$(mutate "$MB/sw-preflight" <<<"('.get(\"residue\") or [None]\n', '.get(\"residue\") or [\"0\"]\n')")"
out=$(pf "$MB/sw-preflight" resmiss); last=$(tail -1 <<<"$out")
arm r12.gored_missing_residue_reads_zero "0 none 0" "$(tok "$last" l3_residue) $(tok "$last" l3_state) $(grep -c 'jb_check_skipped' <<<"$out")"
MC=$(pfmut last)
arm r12.gored_last_wins_landed yes "$(mutate "$MC/sw-preflight" <<<"('                residue = max(residue, int(rv))\n', '                residue = int(rv)\n')")"
out=$(pf "$MC/sw-preflight" resdup); last=$(tail -1 <<<"$out")
arm r12.gored_duplicate_residue_reads_zero "0 none" "$(tok "$last" l3_residue) $(tok "$last" l3_state)"

PINNED_ARMS=50
V=PASS; { [ $BAD -eq 0 ] && [ "$ARMS" -eq "$PINNED_ARMS" ]; } || V=FAIL
echo "PREFLIGHT-SMOKE verdict=$V arms=$ARMS pinned=$PINNED_ARMS mismatches=$BAD"
[ "$ARMS" -ne "$PINNED_ARMS" ] && [ $BAD -eq 0 ] && BAD=1
exit $(( BAD > 100 ? 100 : BAD ))

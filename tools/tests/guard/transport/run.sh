#!/usr/bin/env bash
# T8: transports, slice 1 (S4E-DESIGN.md r3 1.2, 1.3, 1.4, 10; addendum D1
# step 6: DIRECT + L3; TCP-ONLY FAILs naming s4e3; Detection FBB-R2-6;
# Pentest N-6). Written from the design and the scripts' usage text.
# Rootless: preflight runs in the harness (so the declared internet
# interface exists); jumpbox-l3.sh runs as mapped root in a nested netns
# playing the jumpbox. Live checks (L2, L3 over a real jumpbox) stay at s5.
HERE=$(cd "$(dirname "$0")" && pwd); GS_ROOT=$(cd "$HERE/.." && pwd)
. "$GS_ROOT/lib.sh"; . "$GS_ROOT/bind.sh"; . "$GS_ROOT/harness.sh"
PRE=$SW_GUARD_DIR/sw-preflight; JB=$SW_GUARD_DIR/jumpbox-l3.sh
ALL="PRE-DIRECT TCPONLY L3-SETUP L3-TEARDOWN L3-ARGS R19 P4-1-L3"
skip_all() { local c; for c in $ALL; do skip "$c" pass "transport arm" "$1"; skip "$c" fail "transport arm" "$1"; done; exit 0; }
if [ -z "${GS_IN_NS:-}" ]; then
  GS_GROUP=T8
  { bind_have "$PRE" && bind_have "$JB"; } || { echo; echo "## T8: transport"; skip_all "BIND: sw-preflight or jumpbox-l3.sh absent"; }
fi
harness_reexec "$0" "$@" || exit 3
group T8 "transports, slice 1 (preflight, TCP-ONLY refused, L3 jumpbox script)"
harness_world >/dev/null 2>&1 || skip_all "harness world did not build"
T=$(mktemp -d "${TMPDIR:-/tmp}/gstr-XXXXXXXX"); trap 'harness_teardown; rm -rf "$T"' EXIT

# ---- PRE-DIRECT: preflight prints its line; FBB-R2-6 count rendered ------
python3 "$PRE" --profile "$FX/profile-clean.yaml" --site "$FX/site-direct.yaml" --out "$T/pre.json" >"$T/pre.out" 2>&1; r=$?
V=$(last_line "$T/pre.out" "PREFLIGHT ")
ok=0; [ $r = 0 ] && [ "$(tok "$V" verdict)" = PASS ] && [ "$(tok "$V" mode)" = DIRECT ] && [ "$(tok "$V" internet_routable_targets)" != __absent__ ] && ok=1
arm PRE-DIRECT pass "DIRECT preflight: PASS with mode and internet_routable_targets" $ok "rc=$r $(printf '%s' "$V" | head -c 100)"
sed "s/^  - $FX_INET_DNS/  - 203.0.113.10/" "$FX/site-direct.yaml" >"$T/site-badup.yaml"
python3 "$PRE" --profile "$FX/profile-clean.yaml" --site "$T/site-badup.yaml" >"$T/pre2.out" 2>&1; r=$?
V2=$(last_line "$T/pre2.out" "PREFLIGHT ")
if [ "$ok" = 1 ]; then
  arm PRE-DIRECT fail "upstream routed out a competition interface: preflight FAIL" "$([ "$(tok "$V2" verdict)" = FAIL ] && echo 1 || echo 0)" "rc=$r $(printf '%s' "$V2" | head -c 90)"
else skip PRE-DIRECT fail "preflight bad upstream" "clean preflight did not PASS; unanchored"; fi

# ---- TCPONLY: designed, built in s4e3: FAIL naming s4e3 (gen and preflight)
sed 's/^mode: DIRECT/mode: TCP-ONLY/' "$FX/site-direct.yaml" >"$T/site-tcp.yaml"
python3 "$PRE" --profile "$FX/profile-clean.yaml" --site "$T/site-tcp.yaml" >"$T/pre3.out" 2>&1; r=$?
V3=$(last_line "$T/pre3.out" "PREFLIGHT ")
arm TCPONLY fail "preflight mode TCP-ONLY: FAIL naming s4e3" "$([ "$(tok "$V3" verdict)" = FAIL ] && grep -q s4e3 "$T/pre3.out" && echo 1 || echo 0)" "$(printf '%s' "$V3" | head -c 90)"
GEN_PRIOR=$T/prior.json; gen_prior "$GEN_PRIOR" >/dev/null 2>&1; export GEN_PRIOR
gen_run "$T/site-tcp.yaml" "$FX/profile-clean.yaml" "$T/gtcp" - >"$T/gtcp.out" 2>&1; r=$?
arm TCPONLY fail "generator mode TCP-ONLY: FAIL naming s4e3, no script" "$([ $r != 0 ] && grep -q s4e3 "$T/gtcp.out" && [ ! -s "$(gen_script "$T/gtcp")" ] && echo 1 || echo 0)" "rc=$r $(tail -n 1 "$T/gtcp.out" | head -c 80)"
gen_run "$FX/site-direct.yaml" "$FX/profile-clean.yaml" "$T/gdir" - >"$T/gdir.out" 2>&1; r=$?
arm TCPONLY pass "same site with mode DIRECT generates (the refusal is the mode)" "$([ $r = 0 ] && echo 1 || echo 0)" "rc=$r"

# ---- L3: jumpbox-l3.sh in a nested netns playing the jumpbox -------------
# Each nested netns gets a dummy competition-facing link (gsj0) routing the
# documentation targets, since the script checks for a route to them, and a
# private tmpfs on /run for the script's state directory (real root's /run is
# not writable from the user namespace).
K=$(wg genkey | wg pubkey)
# one nested netns for setup + teardown, so teardown sees setup's state
unshare -n -m bash -c 'mount -t tmpfs gsrun /run; 
  ip link set lo up; ip link add gsj0 type dummy; ip link set gsj0 up; ip addr add 198.51.100.200/24 dev gsj0; ip route add 192.0.2.0/24 dev gsj0;  sysctl -qw net.ipv4.ip_forward=0
  bash "$1" --peer "$2" --allow 192.0.2.0/25 --deny 192.0.2.70/32 >"$3/l3up.out" 2>&1; echo $? >"$3/l3up.rc"
  ip -o link show type wireguard | wc -l >"$3/wg.n"; nft list table inet sw_l3 >/dev/null 2>&1 && echo 1 >"$3/tab.n" || echo 0 >"$3/tab.n"
  sysctl -n net.ipv4.ip_forward >"$3/fwd.up"
  bash "$1" --teardown >"$3/l3down.out" 2>&1; echo $? >"$3/l3down.rc"
  ip -o link show type wireguard | wc -l >"$3/wg2.n"; nft list table inet sw_l3 >/dev/null 2>&1 && echo 1 >"$3/tab2.n" || echo 0 >"$3/tab2.n"
  sysctl -n net.ipv4.ip_forward >"$3/fwd.down"
' _ "$JB" "$K" "$T"
V=$(last_line "$T/l3up.out" "SW-L3 ")
ok=0; [ "$(cat "$T/l3up.rc")" = 0 ] && [ "$(tok "$V" verdict)" = PASS ] && [ "$(tok "$V" key)" != __absent__ ] \
  && [ "$(cat "$T/wg.n")" = 1 ] && [ "$(cat "$T/tab.n")" = 1 ] && [ "$(cat "$T/fwd.up")" = 1 ] && ok=1
arm L3-SETUP pass "setup: SW-L3 PASS key=..., one wg link, table inet sw_l3, forwarding on" $ok "rc=$(cat "$T/l3up.rc") wg=$(cat "$T/wg.n") table=$(cat "$T/tab.n") fwd=$(cat "$T/fwd.up")"
V=$(last_line "$T/l3down.out" "SW-L3 ")
ok=0; [ "$(cat "$T/l3down.rc")" = 0 ] && [ "$(tok "$V" verdict)" = PASS ] && [ "$(tok "$V" residue)" = 0 ] \
  && [ "$(cat "$T/wg2.n")" = 0 ] && [ "$(cat "$T/tab2.n")" = 0 ] && [ "$(cat "$T/fwd.down")" = 0 ] && ok=1
arm L3-TEARDOWN pass "teardown: residue=0, link and table gone, prior forwarding (0) restored" $ok "rc=$(cat "$T/l3down.rc") residue=$(tok "$V" residue) wg=$(cat "$T/wg2.n") table=$(cat "$T/tab2.n") fwd=$(cat "$T/fwd.down")"
L3BASE=0; [ "$(cat "$T/l3up.rc")" = 0 ] && L3BASE=1
unshare -n -m bash -c 'mount -t tmpfs gsrun /run; ip link set lo up; bash "$1" --peer "$2" --allow 192.0.2.0/25 >"$3/l3nr.out" 2>&1; echo $? >"$3/l3nr.rc"; ip -o link show type wireguard | wc -l >"$3/l3nr.wg"' _ "$JB" "$K" "$T"
if [ "$L3BASE" = 1 ]; then arm L3-SETUP fail "no route to the targets on the jumpbox: setup FAILs, nothing created" "$([ "$(cat "$T/l3nr.rc")" != 0 ] && [ "$(cat "$T/l3nr.wg")" = 0 ] && echo 1 || echo 0)" "$(tail -n 1 "$T/l3nr.out" | head -c 70)"
else skip L3-SETUP fail "no route to targets" "setup did not PASS; unanchored"; fi
larm() { if [ "$L3BASE" = 1 ]; then arm "$@"; else skip "$1" "$2" "$3" "L3 setup did not PASS; unanchored"; fi; }
# N-6: the read-only --check counts the script's own residue. Measured on a
# live setup (residue must be >0) and after teardown (0). An unrelated link the
# script did not create is not its residue, so it is not used as the probe.
unshare -n -m bash -c 'mount -t tmpfs gsrun /run; ip link set lo up; ip link add gsj0 type dummy; ip link set gsj0 up; ip addr add 198.51.100.200/24 dev gsj0; ip route add 192.0.2.0/24 dev gsj0;
  bash "$1" --peer "$2" --allow 192.0.2.0/25 >/dev/null 2>&1
  bash "$1" --check >"$3/chk-live.out" 2>&1
  bash "$1" --teardown >/dev/null 2>&1
  bash "$1" --check >"$3/chk-after.out" 2>&1
' _ "$JB" "$K" "$T"
Vl=$(last_line "$T/chk-live.out" "SW-L3 check"); Va=$(last_line "$T/chk-after.out" "SW-L3 check")
larm L3-TEARDOWN fail "--check while a setup is live: residue>0 (leftover is reported, N-6)" "$(is_pos_int "$(tok "$Vl" residue)")" "$Vl"
arm L3-TEARDOWN pass "--check after teardown: residue=0" "$([ "$(tok "$Va" residue)" = 0 ] && echo 1 || echo 0)" "$Va"
unshare -n -m bash -c 'mount -t tmpfs gsrun /run; ip link set lo up; ip link add gsj0 type dummy; ip link set gsj0 up; ip addr add 198.51.100.200/24 dev gsj0; ip route add 192.0.2.0/24 dev gsj0; bash "$1" --allow 192.0.2.0/25 >"$2/l3np.out" 2>&1; echo $? >"$2/l3np.rc"; ip -o link show type wireguard | wc -l >"$2/l3np.wg"' _ "$JB" "$T"
larm L3-ARGS fail "setup without --peer: refused (rc 3 or 1), nothing created" "$([ "$(cat "$T/l3np.rc")" != 0 ] && [ "$(cat "$T/l3np.wg")" = 0 ] && echo 1 || echo 0)" "rc=$(cat "$T/l3np.rc")"
unshare -n -m bash -c 'mount -t tmpfs gsrun /run; ip link set lo up; ip link add gsj0 type dummy; ip link set gsj0 up; ip addr add 198.51.100.200/24 dev gsj0; ip route add 192.0.2.0/24 dev gsj0; bash "$1" --peer "$3" --allow 192.0.2.0/33 >"$2/l3bad.out" 2>&1; echo $? >"$2/l3bad.rc"; ip -o link show type wireguard | wc -l >"$2/l3bad.wg"' _ "$JB" "$T" "$K"
larm L3-ARGS fail "setup with an invalid --allow prefix: refused, nothing created" "$([ "$(cat "$T/l3bad.rc")" != 0 ] && [ "$(cat "$T/l3bad.wg")" = 0 ] && echo 1 || echo 0)" "rc=$(cat "$T/l3bad.rc")"
unshare -n -m bash -c 'mount -t tmpfs gsrun /run; ip link add gsj0 type dummy; ip link set gsj0 up; ip addr add 198.51.100.200/24 dev gsj0; ip route add 192.0.2.0/24 dev gsj0; bash "$1" --peer "$3" --allow 192.0.2.0/25 --dry-run >"$2/l3dry.out" 2>&1; echo $? >"$2/l3dry.rc"; ip -o link show type wireguard | wc -l >"$2/l3dry.wg"; nft list tables | wc -l >"$2/l3dry.t"' _ "$JB" "$T" "$K"
arm L3-ARGS pass "--dry-run: rc 0, prints actions, creates nothing" "$([ "$(cat "$T/l3dry.rc")" = 0 ] && [ "$(cat "$T/l3dry.wg")" = 0 ] && [ "$(cat "$T/l3dry.t")" = 0 ] && [ -s "$T/l3dry.out" ] && echo 1 || echo 0)" "rc=$(cat "$T/l3dry.rc")"

# ---- later dispatch / s4e3 -----------------------------------------------
skip R19 pass "TCP-ONLY front accuracy through proxychains" "TCP-ONLY front and helper are s4e3 (A2)"
skip R19 fail "off-limits SOCKS destination refused; name to off-limits scope_denied" "TCP-ONLY front and helper are s4e3 (A2)"
skip P4-1-L3 pass "infra endpoint reachable from exec through the L3 tunnel" "needs a two-netns tunnel composite (laptop + jumpbox); not built this dispatch"
skip P4-1-L3 fail "undeclared pair through the tunnel dropped" "needs a two-netns tunnel composite (laptop + jumpbox); not built this dispatch"
exit 0

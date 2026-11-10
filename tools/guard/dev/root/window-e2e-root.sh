#!/usr/bin/env bash
# window-e2e-root: Shielding FBA-7, FM1's only production path end to end.
# Operator-run (sudo), on a host with NO applied Swarnam stack (it refuses
# otherwise). Value-free: RFC 5737 addresses only; nothing on the host's own
# network, /run/swarnam, or any live table is touched.
#
# What it runs is the SHIPPED path, not a stand-in:
#   - the shipped units/sw-window.service and sw-window.timer (only @GUARD@
#     substituted), installed as runtime units under their real names;
#   - the timer's end written by sw-guard's OWN arm_window_timer (the exact
#     drop-in path and format apply writes), and PID 1 firing it;
#   - the service's own ExecStart (`sw-guard window-close --by timer`) under
#     systemd's PATH, against the runner's REAL request-cgroup path
#     (/sys/fs/cgroup/system.slice/sw-runner.service/req).
# Isolation is added beside the shipped unit by one drop-in, never by editing
# it: NetworkNamespacePath= (a scratch netns holding sw-ex0, sw-ag0, their
# blackhole rules and a generator-shaped allow4 ruleset) and BindPaths= (the
# service's /run/swarnam is a scratch directory, so the token it writes is
# read back here and the host's is never written).
#
# Phase 1 (the close does its job): allow4 AND exec's infra4 sets empty in
# both tables, comp4 kept, and (operator ruling D1-A, Shielding Option B: a
# CONFIRMED close) exec's link kept UP, the agent's up, a process in a request cgroup dead and
# one outside alive, `SW-GUARD window-close verdict=PASS by=timer` in the
# journal, the token CLOSED by the timer, the unit Result=success. Also
# measures FBA-4's assumption: sw-guard's timer_fact reads the timer active
# with its next elapse equal to the end it was armed to (within 1 s).
# Phase 2 (the failing arm): the same, with the unit's ExecStart changed to an
# argv sw-guard rejects (`--by timr`): the timer still fires, the close does
# NOTHING (allow4 still full), Result=exit-code, and no PASS line. The
# instrument sees a timer that fires and a close that does not.
# Phase 3 (D1-A doubt): the same shipped path with exec's blackhole rule
# removed (rc bit 2: the precise close cannot be confirmed): the close is
# COARSE, downs exec's link, still empties allow4 and infra4, and the unit
# fails (rc non-zero), with `close=coarse` in the journal.
#
# One line per arm, then: SW-WINDOW-E2E verdict=PASS|FAIL arms=<n> mismatches=<n>
# (PASS: SW-WINDOW-E2E verdict=PASS arms=22)
set -u
[ "$(id -u)" = 0 ] || { echo "SW-WINDOW-E2E verdict=FAIL reason=not_root (sudo $0)"; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
SRC=$(cd "$HERE/../.." && pwd)
for u in sw-runner.service sw-ns.service sw-window.timer sw-window.service sw-watchdog.service; do
  if [ "$(systemctl is-active "$u" 2>/dev/null)" = active ]; then
    echo "SW-WINDOW-E2E verdict=FAIL reason=live_stack:$u (run on a host with no applied Swarnam stack)"; exit 1
  fi
done
if [ -e /etc/systemd/system/sw-window.service ] || [ -e /etc/systemd/system/sw-window.timer ] \
   || [ -e /sys/fs/cgroup/system.slice/sw-runner.service ]; then
  echo "SW-WINDOW-E2E verdict=FAIL reason=installed_or_live (sw-window units installed, or a runner cgroup exists)"; exit 1
fi
EXPECT_ARMS=22
ARMS=0; BAD=0
arm() { ARMS=$((ARMS+1))
  if [ "$2" = "$3" ]; then echo "ARM $1 want=$2 got=$3 ok"; else echo "ARM $1 want=$2 got=$3 MISMATCH"; BAD=$((BAD+1)); fi; }
NS=swwin-e2e-$$
W=$(mktemp -d /run/sw-window-e2e.XXXXXX)
RS=$W/run-swarnam; mkdir -p "$RS"; chmod 755 "$RS"
U=/run/systemd/system
CGR=/sys/fs/cgroup/system.slice/sw-runner.service
OUTCG=/sys/fs/cgroup/system.slice/sw-window-e2e-outside-$$
SLEEPERS=()
cleanup() {
  systemctl stop sw-window.timer sw-window.service >/dev/null 2>&1
  rm -rf "$U/sw-window.service" "$U/sw-window.timer" "$U/sw-window.service.d" "$U/sw-window.timer.d"
  systemctl daemon-reload
  for p in "${SLEEPERS[@]}"; do kill -9 "$p" 2>/dev/null; done
  for d in "$CGR/req/rE2E" "$CGR/req" "$CGR" "$OUTCG"; do
    [ -e "$d/cgroup.kill" ] && echo 1 > "$d/cgroup.kill" 2>/dev/null
    sleep 0.2; rmdir "$d" 2>/dev/null
  done
  ip netns del "$NS" 2>/dev/null
  rm -rf "$W"
}
trap cleanup EXIT

setup_ns() { # (re)build the scratch namespace's kernel objects
  ip netns list | grep -qw "$NS" || ip netns add "$NS"
  for l in sw-ex0 sw-ag0; do
    ip -n "$NS" link del "$l" 2>/dev/null
    ip -n "$NS" link add "$l" type veth peer name "${l}p"
    ip -n "$NS" link set "$l" up; ip -n "$NS" link set "${l}p" up
  done
  ip -n "$NS" rule del pref 2 2>/dev/null; ip -n "$NS" rule del pref 4 2>/dev/null
  ip -n "$NS" rule add pref 2 iif sw-ex0 blackhole
  ip -n "$NS" rule add pref 4 iif sw-ag0 blackhole
  ip netns exec "$NS" nft -f - <<'NFT'
table netdev sw_p_swexec
delete table netdev sw_p_swexec
table netdev sw_p_swarnam
delete table netdev sw_p_swarnam
table inet sw_guard
delete table inet sw_guard
table netdev sw_p_swexec {
    set comp4 {
        type ipv4_addr
        flags interval
        elements = { 192.0.2.0/24, 198.51.100.0/24 }
    }
    set allow4 {
        type ipv4_addr
        flags interval
        elements = { 192.0.2.10/32, 192.0.2.11/32 }
    }
    set infra4 {
        type ipv4_addr . inet_proto . inet_service
        elements = { 192.0.2.30 . tcp . 22 }
    }
}
table netdev sw_p_swarnam {
    set comp4 {
        type ipv4_addr
        flags interval
        elements = { 192.0.2.0/24, 198.51.100.0/24 }
    }
}
table inet sw_guard {
    set allow4 {
        type ipv4_addr
        flags interval
        elements = { 192.0.2.10/32 }
    }
    set infra4_swexec {
        type ipv4_addr . inet_proto . inet_service
        elements = { 192.0.2.30 . tcp . 22 }
    }
}
NFT
}
nelem() { ip netns exec "$NS" nft -j list set "$1" "$2" "$3" 2>/dev/null | python3 -c 'import json,sys
d=json.load(sys.stdin)["nftables"]; print(sum(len(x["set"].get("elem",[]) or []) for x in d if "set" in x))' 2>/dev/null || echo err; }
linkup() { ip -n "$NS" -j link show dev "$1" | python3 -c 'import json,sys; print(int("UP" in json.load(sys.stdin)[0]["flags"]))' 2>/dev/null || echo err; }
alive() { kill -0 "$1" 2>/dev/null && [ "$(awk '{print $3}' "/proc/$1/stat" 2>/dev/null)" != Z ] && echo 1 || echo 0; }
sleepers() { # one process in a request cgroup, one outside the runner's subtree
  mkdir -p "$CGR/req/rE2E" "$OUTCG"
  bash -c 'echo $$ > "$0/cgroup.procs" && exec sleep 1000' "$CGR/req/rE2E" & IN=$!
  bash -c 'echo $$ > "$0/cgroup.procs" && exec sleep 1000' "$OUTCG" & OUTP=$!
  SLEEPERS+=("$IN" "$OUTP"); sleep 0.5
}
install_units() { # [ExecStart override]
  sed "s#@GUARD@#$SRC#g" "$SRC/units/sw-window.service" > "$U/sw-window.service"
  [ -n "${1:-}" ] && sed -i "s#^ExecStart=.*#ExecStart=$1#" "$U/sw-window.service"
  cp "$SRC/units/sw-window.timer" "$U/sw-window.timer"
  mkdir -p "$U/sw-window.service.d"
  printf '# window-e2e-root isolation only; the shipped unit is unedited above\n[Service]\nNetworkNamespacePath=/run/netns/%s\nBindPaths=%s:/run/swarnam\n' \
    "$NS" "$RS" > "$U/sw-window.service.d/90-e2e.conf"
  systemctl daemon-reload
}
arm_via_sw_guard() { # <end epoch>: sw-guard's own arm_window_timer + timer_fact
  python3 -I - "$SRC" "$1" <<'PY'
import sys, types, importlib.machinery, importlib.util
sys.path.insert(0, sys.argv[1])
ld = importlib.machinery.SourceFileLoader("swguard", sys.argv[1] + "/sw-guard")
M = importlib.util.module_from_spec(importlib.util.spec_from_loader("swguard", ld)); ld.exec_module(M)
a = types.SimpleNamespace(prefix="/", no_systemd=False, test_build=[], runner_cgroup="/system.slice/sw-runner.service/req")
c = M.Ctx(a)
end = int(sys.argv[2])
print("TIMER", M.arm_window_timer(c, {"state": "OPEN", "end_wall": M.W.fmt_utc(end)}))
tf = M.timer_fact(c)
print("FACT", tf["active"], int(isinstance(tf["next_elapse"], int) and abs(tf["next_elapse"] - end) <= 1),
      int(tf["dropin_end"] == end))
PY
}
mono_us() { python3 -c 'import time; print(int(time.clock_gettime(time.CLOCK_MONOTONIC) * 1e6))'; }
wait_fired() { # <CLOCK_MONOTONIC us taken before arming>: until the unit STARTED after it and exited (max 30 s)
  local s e
  for i in $(seq 60); do
    s=$(systemctl show sw-window.service -p ExecMainStartTimestampMonotonic --value)
    e=$(systemctl show sw-window.service -p ExecMainExitTimestampMonotonic --value)
    [ "${s:-0}" -gt "$1" ] && [ "${e:-0}" -ge "$s" ] && break
    sleep 0.5
  done
}

echo "== phase 1: the shipped timer fires the shipped close, end to end"
setup_ns; sleepers; install_units
M0=$(mono_us); T0=$(date +%s); END=$((T0 + 6))
out=$(arm_via_sw_guard "$END"); echo "$out" | sed 's/^/  /'
arm e2e.timer_armed_by_apply_writer armed "$(sed -n 's/^TIMER //p' <<<"$out")"
arm e2e.timer_fact_active_next_elapse_is_end "active 1 1" "$(sed -n 's/^FACT //p' <<<"$out")"
wait_fired "$M0"; F=$(date +%s)
J=$(journalctl -u sw-window.service --since "@$T0" -o cat 2>/dev/null); echo "$J" | sed 's/^/  journal: /'
arm e2e.close_line_pass_by_timer 1 "$(grep -c 'SW-GUARD window-close verdict=PASS by=timer' <<<"$J")"
arm e2e.fired_within_5s_of_end 1 "$([ $((F - END)) -le 5 ] && echo 1 || echo 0)"
arm e2e.unit_result success "$(systemctl show sw-window.service -p Result --value)"
arm e2e.allow4_empty_both_tables "0 0" "$(nelem netdev sw_p_swexec allow4) $(nelem inet sw_guard allow4)"
arm e2e.comp4_kept 2 "$(nelem netdev sw_p_swexec comp4)"
arm e2e.infra4_empty_both_tables "0 0" "$(nelem netdev sw_p_swexec infra4) $(nelem inet sw_guard infra4_swexec)"
# D1-A: a confirmed close keeps exec's link up (its internet, design 3.4)
arm e2e.precise_exec_link_kept_agent_up "1 1 1" "$(linkup sw-ex0) $(linkup sw-ag0) $(grep -c 'close=precise' <<<"$J")"
arm e2e.request_killed_outside_alive "0 1" "$(alive "$IN") $(alive "$OUTP")"
arm e2e.token_closed_by_timer_rc0 "CLOSED timer 0 False" "$(python3 -c 'import json,sys;t=json.load(open(sys.argv[1]));print(t["state"],t["close"]["by"],t["close"]["rc"],t["close"]["coarse"])' "$RS/window.json" 2>/dev/null || echo none)"
arm e2e.host_run_swarnam_untouched 0 "$( [ -e /run/swarnam/window.json ] && [ /run/swarnam/window.json -nt "$W" ] && echo 1 || echo 0)"

echo "== phase 2 (failing arm): the timer fires, the close cannot run"
systemctl stop sw-window.timer sw-window.service >/dev/null 2>&1
rm -f "$RS/window.json"
setup_ns; sleepers; install_units "/usr/bin/python3 -I $SRC/sw-guard window-close --by timr"
arm e2e_fail.mutation_applied 1 "$(grep -c -- '--by timr$' "$U/sw-window.service")"
M1=$(mono_us); T1=$(date +%s); END2=$((T1 + 6))
out=$(arm_via_sw_guard "$END2"); echo "$out" | sed 's/^/  /'
wait_fired "$M1"
J2=$(journalctl -u sw-window.service --since "@$T1" -o cat 2>/dev/null); echo "$J2" | sed 's/^/  journal: /'
arm e2e_fail.unit_result exit-code "$(systemctl show sw-window.service -p Result --value)"
arm e2e_fail.no_pass_line 0 "$(grep -c 'SW-GUARD window-close verdict=PASS' <<<"$J2")"
arm e2e_fail.allow4_still_full "2 1" "$(nelem netdev sw_p_swexec allow4) $(nelem inet sw_guard allow4)"
arm e2e_fail.infra4_still_full "1 1" "$(nelem netdev sw_p_swexec infra4) $(nelem inet sw_guard infra4_swexec)"
arm e2e_fail.exec_link_still_up_request_alive "1 1" "$(linkup sw-ex0) $(alive "$IN")"

echo "== phase 3 (D1-A doubt): exec's blackhole rule missing, so the close is coarse"
systemctl stop sw-window.timer sw-window.service >/dev/null 2>&1
rm -f "$RS/window.json"
setup_ns; ip -n "$NS" rule del pref 2; sleepers; install_units
M2=$(mono_us); T2=$(date +%s); END3=$((T2 + 6))
out=$(arm_via_sw_guard "$END3"); echo "$out" | sed 's/^/  /'
wait_fired "$M2"
J3=$(journalctl -u sw-window.service --since "@$T2" -o cat 2>/dev/null); echo "$J3" | sed 's/^/  journal: /'
arm e2e_doubt.close_line_coarse_fail 1 "$(grep -c 'SW-GUARD window-close verdict=FAIL by=timer.* close=coarse' <<<"$J3")"
arm e2e_doubt.unit_result exit-code "$(systemctl show sw-window.service -p Result --value)"
arm e2e_doubt.sets_empty_exec_down_agent_up "0 0 0 1" "$(nelem netdev sw_p_swexec allow4) $(nelem netdev sw_p_swexec infra4) $(linkup sw-ex0) $(linkup sw-ag0)"
arm e2e_doubt.token_coarse_rc_bit2 "True 2" "$(python3 -c 'import json,sys;t=json.load(open(sys.argv[1]));print(t["close"]["coarse"],t["close"]["rc"]&2)' "$RS/window.json" 2>/dev/null || echo none)"

V=PASS; { [ $BAD -eq 0 ] && [ "$ARMS" -eq "$EXPECT_ARMS" ]; } || V=FAIL
echo "SW-WINDOW-E2E verdict=$V arms=$ARMS mismatches=$BAD"
[ "$V" = PASS ]

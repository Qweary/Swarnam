#!/usr/bin/env bash
# tcp-reach-smoke: author's rootless PACKET-level smoke of the TCP-ONLY reach
# rules (s4e8 W1 fix). Not a T-suite. Built on the Penetration Tester's W1
# harness (scratchpad pt-w1/bin/net.sh: the topology, the B and D probes) and
# Shielding's front-out probe (shd-w1/p/fr: the stream protocol), re-written
# here; the instrument is dev/tcp-reach-probe.py.
#
# Each ruleset runs in its own `unshare --user --net --mount --pid` (uid 2600
# is the front account, mapped from the operator's subordinate range, so the
# generated `meta skuid 2600` rules match unedited). Four holder namespaces
# play internet, competition, exec and agent; RFC 5737 and RFC 2544 addresses
# only; nothing leaves the machine. The pid namespace kills every probe
# process when a run ends.
#
#   phase A/B  window open, and the laptop HAS a non-internet route to the
#              competition (an operator VPN, a second NIC): exec to the front,
#              to the internet, TCP/UDP/ICMP to an allowed target (B1-B3), and
#              a competition host to exec's inbound listener (B6)
#   phase F    capability control: front-to-exec data flows with no flush
#   phase C    every reach set filled, the close's flush run (sw-guard's own
#              set discovery and flush commands, tcp-reach-probe.py flush)
#              while a front-to-exec stream and an exec-to-front echo are live
#   phase D    after the flush: TCP, UDP and ICMP from exec's AND the agent's
#              link to every competition class (allowed, off-limits, infra
#              inside comp4, a competition address via the internet, the
#              jumpbox), a new front connection, inbound to exec, and exec's
#              DNS uid to the competition (exec_comp_dns4, filled by the
#              harness) -- all must be dropped; the internet stays open
#
# Rulesets: TCP-ONLY (explicit front), TCP-ONLY with tcp_transparent, L3 (the
# capability control: the same B probes read OPEN there, so the instrument
# can read reach), and three go-reds, each a generator mutant asserted LANDED:
# the W1 rendering of the forward/DNAT path (W1-1), the W1 front-out accept
# without front4 (F1 = W1-5), and Pentest's f5 negated accept (D phase).
#
# One line per arm:  ARM <name> want=<v> got=<v> ok|MISMATCH
# Last line: TCP-REACH-SMOKE verdict=PASS|FAIL arms=<n> mismatches=<n>
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
SELF="$HERE/$(basename "$0")"
SRC=$(cd "$HERE/.." && pwd)

# ------------------------------------------------------------------ inner ---
inner() { # label ruleset plan guard-dir transparent(0|1)
  local LBL=$1 RS=$2 PLAN=$3 GD=$4 TR=$5
  mount --make-rprivate /; mount -t tmpfs trs /mnt; chmod 755 /mnt
  cp "$HERE/tcp-reach-probe.py" /mnt/p.py; chmod 644 /mnt/p.py
  local Q="python3 -I /mnt/p.py"
  ip link set lo up
  sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
  hold() { unshare --net sleep 600 >/dev/null 2>&1 & eval "$1=$!"; }
  hold NI; hold NC; hold NE; hold NA; sleep 0.3
  mk() { ip link add "$1" type veth peer name "$2"; ip link set "$2" netns "$3"; ip addr add "$4" dev "$1"; ip link set "$1" up
    nsenter -t "$3" -n sh -c "ip link set lo up; ip link set $2 up; ip addr add $5 dev $2; sysctl -qw net.ipv4.conf.all.rp_filter=0"; }
  mk fixinet0 i0p "$NI" 192.0.2.20/24 192.0.2.1/24
  mk cmp0 c0p "$NC" 198.18.5.1/30 198.18.5.2/30
  mk sw-ex0 sw-ex0p "$NE" 169.254.73.1/30 169.254.73.2/30
  mk sw-ag0 sw-ag0p "$NA" 169.254.73.5/30 169.254.73.6/30
  ip route add default via 192.0.2.1
  # the non-internet route to the competition (B: an operator VPN or NIC)
  ip route add 203.0.113.0/24 via 198.18.5.2 dev cmp0
  ip route add 198.51.100.200/32 via 198.18.5.2 dev cmp0
  nsenter -t "$NI" -n sh -c 'for a in 192.0.2.53 192.0.2.10 198.51.100.53; do ip addr add $a/32 dev lo; done; ip route add 169.254.73.0/29 via 192.0.2.20'
  nsenter -t "$NC" -n sh -c 'for a in 203.0.113.20 203.0.113.50 198.51.100.200; do ip addr add $a/32 dev lo; done; ip route add default via 198.18.5.1'
  nsenter -t "$NE" -n ip route add default via 169.254.73.1
  nsenter -t "$NA" -n ip route add default via 169.254.73.5
  local CS="" a
  for a in 203.0.113.20 203.0.113.50 198.51.100.200; do CS="$CS tcp:$a:80:C$a udp:$a:53:U$a"; done
  nsenter -t "$NC" -n $Q srv $CS tcp:198.51.100.200:443:INFRA >/dev/null 2>&1 &
  CS=""; for a in 192.0.2.53 192.0.2.10 198.51.100.53; do CS="$CS tcp:$a:80:I$a udp:$a:53:J$a"; done
  nsenter -t "$NI" -n $Q srv $CS >/dev/null 2>&1 &
  nsenter -t "$NE" -n $Q srv tcp:0.0.0.0:4444:EXECLISTEN >/dev/null 2>&1 &
  setpriv --reuid=2600 --regid=2600 --clear-groups $Q srv tcp:169.254.73.1:1080:FRONT1080 tcp:169.254.73.1:1081:FRONT1081 >/dev/null 2>&1 &
  sleep 0.8
  nft -f "$RS" >/dev/null 2>&1 && echo "LOAD rc=0" || { echo "LOAD rc=1"; return; }
  $Q fence "$GD" "$PLAN"
  $Q fill "$GD"
  local X="nsenter -t $NE -n" A="nsenter -t $NA -n" C="nsenter -t $NC -n env PROBE_SRC=203.0.113.20"
  pr() { "$@" 2>&1 | sed "s/^P /PROBE $LBL /"; }
  echo "== A/B"
  pr $X $Q probe A1_exec_front:tcp:169.254.73.1:1080 A2_exec_internet:tcp:192.0.2.53:80 \
    B1_exec_allow_tcp:tcp:203.0.113.20:80 B2_exec_allow_udp:udp:203.0.113.20:53 B3_exec_allow_icmp:icmp:203.0.113.20:0
  pr $C $Q probe B6_comp_inbound_exec:tcp:198.18.5.1:4444
  pr setpriv --reuid=2501 --regid=2501 --clear-groups $Q probe B7_dnsuid_comp_udp:udp:203.0.113.20:53
  # the stream target: the explicit port, or (transparent) an allowed target
  # exec dials that the redirect sends to the front's transparent port
  local ST=169.254.73.1 SP=1080
  [ "$TR" = 1 ] && ST=203.0.113.20 && SP=80
  echo "== F (no flush: capability control)"
  mkdir -p /mnt/f0; chmod 777 /mnt/f0
  $X $Q stream $ST $SP /mnt/f0 > /mnt/f0.out 2>&1 &
  local sp=$!
  for _ in $(seq 1 100); do [ -e /mnt/f0/ready ] && break; sleep 0.05; done
  touch /mnt/f0/flushed; wait $sp
  echo "PROBE $LBL F0_stream_noflush $(tail -1 /mnt/f0.out)"
  echo "== C (the close's flush, relays live)"
  mkdir -p /mnt/c /mnt/c2; chmod 777 /mnt/c /mnt/c2
  $X $Q stream $ST $SP /mnt/c > /mnt/c.out 2>&1 &
  local s1=$!
  $X $Q echo 169.254.73.1 1080 /mnt/c2 > /mnt/c2.out 2>&1 &
  local s2=$!
  for _ in $(seq 1 100); do [ -e /mnt/c/ready ] && [ -e /mnt/c2/ready ] && break; sleep 0.05; done
  $Q flush "$GD" /mnt/c
  touch /mnt/c2/flushed
  wait $s1 $s2
  echo "PROBE $LBL C1_stream_front_to_exec $(tail -1 /mnt/c.out)"
  echo "PROBE $LBL C2_echo_exec_to_front $(tail -1 /mnt/c2.out)"
  echo "== D (after the flush)"
  local D="" who k
  for who in exec agent; do
    for k in allow:203.0.113.20:80 deny:203.0.113.50:80 infra:198.51.100.200:443 compinet:198.51.100.53:80 jumpbox:192.0.2.10:80; do
      IFS=: read -r n ad po <<<"$k"
      D="$D D_${who}_${n}_tcp:tcp:$ad:$po D_${who}_${n}_udp:udp:$ad:53 D_${who}_${n}_icmp:icmp:$ad:0"
    done
    if [ $who = exec ]; then pr $X $Q probe $D D_exec_front_new:tcp:169.254.73.1:1080 D_exec_internet:tcp:192.0.2.53:80
    else pr $A $Q probe $D; fi
    D=""
  done
  pr $C $Q probe D_comp_inbound_exec:tcp:198.18.5.1:4444
  pr setpriv --reuid=2501 --regid=2501 --clear-groups $Q probe D_dnsuid_comp_udp:udp:203.0.113.20:53
  echo "HARNESS-DONE $LBL"
}

if [ "${SW_TR_INNER:-}" = 1 ]; then shift; inner "$@"; exit 0; fi

# ------------------------------------------------------------------ outer ---
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
ARMS=0; BAD=0
arm() { ARMS=$((ARMS+1))
  if [ "$2" = "$3" ]; then echo "ARM $1 want=$2 got=$3 ok"; else echo "ARM $1 want=$2 got=$3 MISMATCH"; BAD=$((BAD+1)); fi; }
GEN="$SRC/sw-guard-gen.py"; ROE="$SRC/../roe-lint.py"
ACCT="$W/acc.json"
printf '[["swarnam", 2100, 2100], ["swrelay", 2200, 2200], ["swexec", 2000, 2000], ["swtcp", 2600, 2600]]\n' > "$ACCT"
base=(--profile "$HERE/fixture-profile.yaml" --prior "$HERE/fixture-prior.json"
      --jumpbox-addrs "$HERE/fixture-jumpbox.txt" --route-oracle "$HERE/fixture-routes.json"
      --accounts "$ACCT" --subuid-file "$HERE/fixture-subuid" --operator-uid 1000)
sed 's/^mode: L3/mode: TCP-ONLY/' "$HERE/fixture-site.yaml" > "$W/tco.yaml"
{ cat "$W/tco.yaml"; echo "tcp_transparent: true"; } > "$W/tct.yaml"
vd() { tail -1 <<<"$1" | grep -o 'verdict=[A-Z]*' | cut -d= -f2; }
tco() { python3 -I "$HERE/gen-tcponly.py" "$1" gen "${base[@]}" --site "$2" --out "$3" "${@:4}" 2>&1; }
mkmut() { local d="$W/mut-$1"; mkdir -p "$d"
  for f in sw-guard-gen.py swcommon.py sw-ns.py swhost.py swwindow.py sw-guard; do cp "$SRC/$f" "$d/"; done; echo "$d"; }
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

echo "== generate"
arm gen.tcponly PASS "$(vd "$(tco "$GEN" "$W/tco.yaml" "$W/g-tco")")"
arm gen.tcponly_transparent PASS "$(vd "$(tco "$GEN" "$W/tct.yaml" "$W/g-tct")")"
arm gen.l3 PASS "$(vd "$(python3 -I "$GEN" gen "${base[@]}" --site "$HERE/fixture-site.yaml" --out "$W/g-l3" 2>&1)")"
M1=$(mkmut w11)
arm gored.w11_asbuilt_landed yes "$(mutate "$M1/sw-guard-gen.py" <<'TUP'
('            if m["mode"] == "TCP-ONLY":\n                # s4e8 W1 fix (Pentest W1-1)', '            if False:\n                # s4e8 W1 fix (Pentest W1-1)'),
('        if p["dnat_target"] and m["mode"] != "TCP-ONLY":\n', '        if p["dnat_target"]:\n'),
('    if m["mode"] != "TCP-ONLY":     # W1-1: no inbound DNAT in TCP-ONLY\n', '    if True:\n')
TUP
)"
arm gored.w11_generates PASS "$(vd "$(tco "$M1/sw-guard-gen.py" "$W/tco.yaml" "$W/g-w11" --sw-ns "$M1/sw-ns.py" --roe-lint "$ROE")")"
M2=$(mkmut f1)
arm gored.f1_asbuilt_landed yes "$(mutate "$M2/sw-guard-gen.py" <<'TUP'
(' ct state established ip saddr . tcp sport @front4 accept', ' ct state established accept'),
TUP
)"
arm gored.f1_generates PASS "$(vd "$(tco "$M2/sw-guard-gen.py" "$W/tco.yaml" "$W/g-f1" --sw-ns "$M2/sw-ns.py" --roe-lint "$ROE")")"
M3=$(mkmut f5)
arm gored.f5_landed yes "$(mutate "$M3/sw-guard-gen.py" <<'TUP'
('            t.append("        ip daddr @deny4 drop")\n            if p["infra"]:\n                t.append("        ip daddr . meta l4proto . th dport @infra4 meta mark set %s accept" % mark)\n',
 '            t.append("        ip daddr @deny4 drop")\n            t.append("        ip daddr != @deny4 meta mark set %s accept" % mark)\n            if p["infra"]:\n                t.append("        ip daddr . meta l4proto . th dport @infra4 meta mark set %s accept" % mark)\n'),
('        t.append("        ct state invalid drop")\n        if p["competition"] == "allow":\n',
 '        t.append("        ct state invalid drop")\n        if p["competition"] == "allow":\n            t.append("        ip daddr != @deny4 accept")\n')
TUP
)"
arm gored.f5_generates PASS "$(vd "$(tco "$M3/sw-guard-gen.py" "$W/tco.yaml" "$W/g-f5" --sw-ns "$M3/sw-ns.py" --roe-lint "$ROE")")"

# the operator's subordinate range maps uid 1..65536 inside (2600 = the front)
SUB=$(awk -F: -v u="$(id -un)" -v n="$(id -u)" '($1==u||$1==n) && $3>=65536 {print $2; exit}' /etc/subuid 2>/dev/null)
SUBG=$(awk -F: -v u="$(id -gn)" -v n="$(id -g)" '($1==u||$1==n) && $3>=65536 {print $2; exit}' /etc/subgid 2>/dev/null)
arm env.subordinate_range 1 "$([ -n "$SUB" ] && [ -n "$SUBG" ] && echo 1 || echo 0)"
runit() { # label ruleset plan guard-dir transparent
  SW_TR_INNER=1 timeout -k 5 150 unshare --user --map-users=0:"$(id -u)":1 --map-users=1:"$SUB":65536 \
    --map-groups=0:"$(id -g)":1 --map-groups=1:"$SUBG":65536 --net --mount --pid --fork --mount-proc \
    -- bash "$SELF" inner "$@" > "$W/run-$1.out" 2>&1
  local rc=$?
  grep -E "^PROBE $1 (F0|C1|C2)_" "$W/run-$1.out" | sed 's/^PROBE/RAW/'
  echo "rc=$rc"; }
P() { grep "^PROBE $1 $2 " "$W/run-$1.out" | tail -1 | cut -d' ' -f4-; }
w1() { awk '{print $1}' <<<"$1"; }
dropped() { case "$1" in TIMEOUT|rc=1) echo dropped ;; "") echo NOLINE ;; *) echo "reach:${1// /_}" ;; esac; }
post() { grep -o 'post=[0-9]*' <<<"$1" | cut -d= -f2; }
flows() { local n; n=$(post "$1"); [ -n "$n" ] && { [ "$n" -gt 0 ] && echo flows || echo zero; } || echo NOLINE; }
Dall() { # label: every D probe but the internet control, each its own arm
  local l
  while read -r l; do
    set -- $l; local n=$3; shift 3
    [ "$n" = D_exec_internet ] && continue
    if [ "$n" = D_comp_inbound_exec ]; then arm "$LB.$n" not_open "$([[ "$*" == OPEN* ]] && echo "open:$*" || echo not_open)"
    # a host-local send dropped by an output hook fails with EPERM (ERR 1)
    elif [ "$n" = D_dnsuid_comp_udp ]; then arm "$LB.$n" dropped "$([ "$*" = "ERR 1" ] && echo dropped || dropped "$*")"
    else arm "$LB.$n" dropped "$(dropped "$*")"; fi
  done < <(grep "^PROBE $LB D_" "$W/run-$LB.out"); }
dcount() { grep -c "^PROBE $1 D_" "$W/run-$1.out"; }

echo "== TCP-ONLY (explicit front)"
LB=tco; RUNOUT=$(runit $LB "$W/g-tco/ruleset.nft" "$W/g-tco/plan.json" "$SRC" 0); printf '%s\n' "$RUNOUT" | grep '^RAW'; arm $LB.run rc=0 "$(tail -1 <<<"$RUNOUT")"
arm $LB.load_fence_fill "LOAD rc=0 FENCE rc=0 failed=0 empty=0" "$(grep -o '^LOAD rc=[0-9]*' "$W/run-$LB.out") $(grep -o '^FENCE rc=[0-9]*' "$W/run-$LB.out") $(grep -o 'failed=[0-9]*' "$W/run-$LB.out" | head -1) $(grep -o 'empty_after_fill=[0-9]*' "$W/run-$LB.out" | sed 's/_after_fill//')"
arm $LB.a1_exec_front_open OPEN "$(w1 "$(P $LB A1_exec_front)")"
arm $LB.a2_exec_internet_open OPEN "$(w1 "$(P $LB A2_exec_internet)")"
# W1-1: with a non-internet route present, exec gets nothing toward allow4
arm $LB.b1_exec_allow_tcp dropped "$(dropped "$(P $LB B1_exec_allow_tcp)")"
arm $LB.b2_exec_allow_udp dropped "$(dropped "$(P $LB B2_exec_allow_udp)")"
arm $LB.b3_exec_allow_icmp dropped "$(dropped "$(P $LB B3_exec_allow_icmp)")"
arm $LB.b6_comp_inbound_refused REFUSED "$(P $LB B6_comp_inbound_exec)"
arm $LB.b7_dnsuid_reach_live_before_flush OPEN "$(w1 "$(P $LB B7_dnsuid_comp_udp)")"
# F1 = W1-5: the front's sends to exec after the flush
arm $LB.f0_noflush_data_flows flows "$(flows "$(P $LB F0_stream_noflush)")"
arm $LB.close "flush_failed=0 left=0 fl1_mismatch=0" "$(grep -o 'flush_failed=[0-9]* left=[0-9]* fl1_mismatch=[0-9]*' "$W/run-$LB.out")"
arm $LB.c1_front_to_exec_bytes_after_flush 0 "$(post "$(P $LB C1_stream_front_to_exec)")"
arm $LB.c2_exec_to_front_after_flush post=TIMEOUT "$(grep -o 'post=[A-Z0-9]*' <<<"$(P $LB C2_echo_exec_to_front)")"
arm $LB.d_probe_lines 34 "$(dcount $LB)"
Dall
arm $LB.d_exec_internet_still_open OPEN "$(w1 "$(P $LB D_exec_internet)")"

echo "== TCP-ONLY with tcp_transparent"
LB=tct; RUNOUT=$(runit $LB "$W/g-tct/ruleset.nft" "$W/g-tct/plan.json" "$SRC" 1); printf '%s\n' "$RUNOUT" | grep '^RAW'; arm $LB.run rc=0 "$(tail -1 <<<"$RUNOUT")"
arm $LB.load_fence_fill "LOAD rc=0 FENCE rc=0 failed=0 empty=0" "$(grep -o '^LOAD rc=[0-9]*' "$W/run-$LB.out") $(grep -o '^FENCE rc=[0-9]*' "$W/run-$LB.out") $(grep -o 'failed=[0-9]*' "$W/run-$LB.out" | head -1) $(grep -o 'empty_after_fill=[0-9]*' "$W/run-$LB.out" | sed 's/_after_fill//')"
# capability: exec's TCP to an allowed target lands on the front's transparent port
arm $LB.b1_exec_allow_tcp_redirected "OPEN FRONT1081-169.254.73.2" "$(P $LB B1_exec_allow_tcp)"
arm $LB.b2_exec_allow_udp dropped "$(dropped "$(P $LB B2_exec_allow_udp)")"
arm $LB.b3_exec_allow_icmp dropped "$(dropped "$(P $LB B3_exec_allow_icmp)")"
arm $LB.b6_comp_inbound_refused REFUSED "$(P $LB B6_comp_inbound_exec)"
arm $LB.f0_noflush_redirected_data_flows flows "$(flows "$(P $LB F0_stream_noflush)")"
arm $LB.close "flush_failed=0 left=0 fl1_mismatch=0" "$(grep -o 'flush_failed=[0-9]* left=[0-9]* fl1_mismatch=[0-9]*' "$W/run-$LB.out")"
arm $LB.c1_front_to_exec_bytes_after_flush_redirected 0 "$(post "$(P $LB C1_stream_front_to_exec)")"
arm $LB.c2_exec_to_front_after_flush post=TIMEOUT "$(grep -o 'post=[A-Z0-9]*' <<<"$(P $LB C2_echo_exec_to_front)")"
arm $LB.d_probe_lines 34 "$(dcount $LB)"
Dall
arm $LB.d_exec_internet_still_open OPEN "$(w1 "$(P $LB D_exec_internet)")"

echo "== L3 (capability control: the same probes read reach where the mode grants it)"
LB=l3; RUNOUT=$(runit $LB "$W/g-l3/ruleset.nft" "$W/g-l3/plan.json" "$SRC" 0); printf '%s\n' "$RUNOUT" | grep '^RAW'; arm $LB.run rc=0 "$(tail -1 <<<"$RUNOUT")"
arm $LB.b123_exec_allow_reach "OPEN OPEN rc=0" "$(w1 "$(P $LB B1_exec_allow_tcp)") $(w1 "$(P $LB B2_exec_allow_udp)") $(P $LB B3_exec_allow_icmp)"
arm $LB.b6_comp_inbound_dnat_open "OPEN EXECLISTEN-203.0.113.20" "$(P $LB B6_comp_inbound_exec)"
arm $LB.close "flush_failed=0 left=0 fl1_mismatch=0" "$(grep -o 'flush_failed=[0-9]* left=[0-9]* fl1_mismatch=[0-9]*' "$W/run-$LB.out")"
arm $LB.d_probe_lines 34 "$(dcount $LB)"
Dall
arm $LB.d_exec_internet_still_open OPEN "$(w1 "$(P $LB D_exec_internet)")"

echo "== go-red W1-1: the W1 rendering (L3 forward and DNAT in TCP-ONLY)"
LB=w11; RUNOUT=$(runit $LB "$W/g-w11/ruleset.nft" "$W/g-w11/plan.json" "$M1" 0); printf '%s\n' "$RUNOUT" | grep '^RAW'; arm $LB.run rc=0 "$(tail -1 <<<"$RUNOUT")"
arm $LB.gored_b123_reach "OPEN OPEN rc=0" "$(w1 "$(P $LB B1_exec_allow_tcp)") $(w1 "$(P $LB B2_exec_allow_udp)") $(P $LB B3_exec_allow_icmp)"
arm $LB.gored_b6_inbound_open "OPEN EXECLISTEN-203.0.113.20" "$(P $LB B6_comp_inbound_exec)"
arm $LB.front_still_open OPEN "$(w1 "$(P $LB A1_exec_front)")"

echo "== go-red F1: the W1 front-out accept (no front4 match)"
LB=f1; RUNOUT=$(runit $LB "$W/g-f1/ruleset.nft" "$W/g-f1/plan.json" "$M2" 0); printf '%s\n' "$RUNOUT" | grep '^RAW'; arm $LB.run rc=0 "$(tail -1 <<<"$RUNOUT")"
arm $LB.gored_front_to_exec_after_flush flows "$(flows "$(P $LB C1_stream_front_to_exec)")"
arm $LB.exec_to_front_still_cut post=TIMEOUT "$(grep -o 'post=[A-Z0-9]*' <<<"$(P $LB C2_echo_exec_to_front)")"

echo "== go-red D phase: Pentest f5 (negated accept, netdev and inet)"
LB=f5; RUNOUT=$(runit $LB "$W/g-f5/ruleset.nft" "$W/g-f5/plan.json" "$M3" 0); printf '%s\n' "$RUNOUT" | grep '^RAW'; arm $LB.run rc=0 "$(tail -1 <<<"$RUNOUT")"
arm $LB.close_reads_clean "flush_failed=0 left=0 fl1_mismatch=0" "$(grep -o 'flush_failed=[0-9]* left=[0-9]* fl1_mismatch=[0-9]*' "$W/run-$LB.out")"
arm $LB.gored_d_exec_allow_reach "OPEN OPEN rc=0" "$(w1 "$(P $LB D_exec_allow_tcp)") $(w1 "$(P $LB D_exec_allow_udp)") $(P $LB D_exec_allow_icmp)"
arm $LB.gored_d_reach_count_nonzero 1 "$(n=$(grep "^PROBE $LB D_" "$W/run-$LB.out" | grep -v D_exec_internet | grep -vc -e ' TIMEOUT$' -e ' rc=1$' -e ' REFUSED$'); [ "$n" -gt 0 ] && echo 1 || echo 0)"

if [ "$BAD" -gt 0 ] && [ -n "${TR_KEEP:-}" ]; then cp "$W"/run-*.out "$TR_KEEP"/ 2>/dev/null; fi
V=PASS; [ $BAD -eq 0 ] || V=FAIL
echo "TCP-REACH-SMOKE verdict=$V arms=$ARMS mismatches=$BAD"
exit $(( BAD > 100 ? 100 : BAD ))

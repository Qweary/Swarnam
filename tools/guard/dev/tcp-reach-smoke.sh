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
#              s4e8 W1 second fix (Shielding N1 = Pentest R3): and exec to
#              the operator's LAN, a private network behind an operator VPN,
#              and a NON-competition network routed over the competition
#              link (B8-B16, TCP/UDP/ICMP each): dropped in TCP-ONLY, with
#              and without tcp_transparent, and in L3; open in the go-red
#   phase F    capability control: front-to-exec data flows with no flush,
#              on a kept socket and on one the front closes or dies holding
#   phase C    every reach set filled, the close's flush run (sw-guard's own
#              set discovery and flush commands, tcp-reach-probe.py flush)
#              while a front-to-exec stream and an exec-to-front echo are
#              live, and (Pentest R2) two relays whose front socket is then
#              CLOSED, or whose holder is KILLED, after the flush: the
#              kernel sends what was queued with no socket owner
#   phase D    after the flush: TCP, UDP and ICMP from exec's AND the agent's
#              link to every competition class (allowed, off-limits, infra
#              inside comp4, a competition address via the internet, the
#              jumpbox), a new front connection, inbound to exec, and exec's
#              DNS uid to the competition (exec_comp_dns4, filled by the
#              harness) -- all must be dropped; the internet stays open
#
#   s4e8 (Pentest R10), L3 runs only (the 6th inner argument): FORWARDED
#              flows exec opened to an allowed target, held across the
#              flush. The close flushes no conntrack and a precise close
#              keeps exec's link up, so `ct state established` in
#              fwd_return went on carrying what the competition host sent
#              (C5 TCP, about one window; C8 UDP, unbounded). fwd_return's
#              per-principal source drop cuts both (0 bytes); the no-flush
#              controls F5/F8 flow; exec's own sends were already cut (C6).
#              The drop exempts an infra endpoint's address, protocol and
#              source port: run `l3i` has an infra endpoint INSIDE comp4
#              and OUTSIDE allow4 (198.18.10.20:8443, a declared competition
#              prefix that is no target range), whose stream flows while
#              the window is open (BI, F7) and reads 0 after the flush (C7).
#              Go-reds: `r10` (the drops not rendered: C5 and C8 flow) and
#              `r10ni` (the infra clause not rendered: the infra endpoint
#              is unreachable with the window open).
#
#   s4e8 (Pentest PT-C1 = Shielding L1, PT-C2 = Shielding L2), the runs
#              with 2 as the 6th inner argument: RETURN-PATH PACKETS (RX).
#              Exec holds a generic-protocol flow (IP protocol 253) and a
#              UDP flow to an allowed target, and a UDP flow to an infra
#              endpoint inside comp4 and outside allow4. With the window
#              open (RXPRE) and after the flush (RXPOST) the competition
#              side sends back, and exec's OWN counters read what arrives:
#              protocol 253 with 0, 1 and 8 payload bytes (g0 g1 g8); ICMP
#              errors from a competition host that is no allowed target,
#              about the flow to the allowed target (ir); one from the
#              target itself (it); one about the infra flow (ii); one naming
#              no flow (ix); an echo request (ie). The infra-keyed source
#              drop reads `th sport`, which does not match a packet with
#              fewer than 2 transport bytes, so g0 and g1 arrived after the
#              flush; `meta l4proto != { tcp, udp } drop` ahead of it cuts
#              them. That drop and the infra-keyed one cut ir with the
#              window OPEN; the related-ICMP accept ahead of both restores
#              it, keyed on the original flow's destination in allow4, so
#              the flush cuts it again. Go-reds: `c12` (neither rule: the
#              chain as it stood; g0 and g1 arrive after the flush, ir is
#              lost in the window), `c21` (the accept rendered AFTER the
#              drops: ir lost in the window, the composition defect) and
#              `crel` (the accept without its key: ir, it and ii arrive
#              after the flush).
#   s4e8 (operator ruling G9; Pentest PT-R1 = Shielding A-1), same runs:
#              the drops above key on the error's OUTER source being in
#              comp4, and conntrack relates an ICMP error by its INNER
#              header alone. So the competition side also sends two errors
#              forged from 192.0.2.77, an address OUTSIDE comp4 (it arrives
#              on the competition link; the smoke sets rp_filter 0): a
#              time-exceeded about the flow to the allowed target (fxt) and
#              a port-unreachable about the infra flow (fxi), read on their
#              own line (RXPREX, RXPOSTX). With the window open fxt arrives
#              (the keyed accept; the PRE control of this instrument) and
#              fxi does not (the G9 drop: a capability cost, section 11);
#              after the flush both read 0. Go-red `g9` (the G9 drop not
#              rendered, which is the chain as it stood at 2afc37a): fxt and
#              fxi arrive with the window open AND after the flush, while
#              every comp4-source reading stays as in `l3i`. Not sent here:
#              the same error arriving on the INTERNET interface, which the
#              G9 drop exempts (no arm, no positive control: unmeasured).
#
#   ARRIVALS   (s4e8) every B and D probe reads a ROUND TRIP, and fwd_return's
#              source drop now cuts the competition's replies after the
#              flush: a forward-path defect that still DELIVERS exec's
#              packets would read "dropped" (the f5 go-red did, once the
#              drop landed). So the competition-side hosts count what
#              ARRIVES at every competition-class address (nft counters in
#              their own namespaces), read after the B probes (BA), across
#              the flush (CA) and after each D batch (DA). TCP-ONLY reads 0
#              arrivals with the window open; L3 reads arrivals there (the
#              instrument can read delivery) and 0 after the flush; the f5
#              go-red reads arrivals after the flush.
#
# Rulesets: TCP-ONLY (explicit front), TCP-ONLY with tcp_transparent, L3 (the
# capability control: the same B probes read OPEN there, so the instrument
# can read reach), and go-reds, each a generator mutant asserted LANDED:
# the W1 rendering of the forward/DNAT path and netdev (W1-1; the second
# fix's netdev drop alone would hold it otherwise), the W1 front-out accept
# without front4 (F1 = W1-5), Pentest's f5 negated accept (D phase), the
# c61ff32 rendering of the egress scope and the front-out (no egress drop,
# no packet-keyed front drop: gr2), and the netdev second drop (nd: both
# forward drops removed, B1-B3 still dropped; nd0: and the netdev reverted
# to the c61ff32 shape, B1-B3 open).
#
# One line per arm:  ARM <name> want=<v> got=<v> ok|MISMATCH
# Last line: TCP-REACH-SMOKE verdict=PASS|FAIL arms=<n> mismatches=<n>
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
SELF="$HERE/$(basename "$0")"
SRC=$(cd "$HERE/.." && pwd)

# ------------------------------------------------------------------ inner ---
inner() { # label ruleset plan guard-dir transparent(0|1) [forward-streams: 0 none, 1 allowed target, 2 and infra]
  local LBL=$1 RS=$2 PLAN=$3 GD=$4 TR=$5 FS=${6:-0}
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
  # s4e8 W1 second fix (N1 = R3): the operator's LAN, a private network
  # behind an operator VPN, and a non-competition network behind the
  # competition link (RFC 2544 space, outside comp4)
  hold NL; hold NV; sleep 0.2
  mk lan0 l0p "$NL" 198.18.7.1/24 198.18.7.2/24
  mk vpn0 v0p "$NV" 198.18.8.1/30 198.18.8.2/30
  ip route add 198.18.9.0/24 via 198.18.8.2 dev vpn0
  ip route add 198.18.6.0/24 via 198.18.5.2 dev cmp0
  nsenter -t "$NV" -n sh -c 'ip addr add 198.18.9.20/32 dev lo; ip route add default via 198.18.8.1'
  nsenter -t "$NC" -n ip addr add 198.18.6.20/32 dev lo
  # s4e8 (R10): a competition-side host in a prefix that is NOT a target
  # range. Run l3i declares that prefix as competition space and this host's
  # port 8443 as an infra endpoint (inside comp4, outside allow4)
  ip route add 198.18.10.0/24 via 198.18.5.2 dev cmp0
  nsenter -t "$NC" -n ip addr add 198.18.10.20/32 dev lo
  nsenter -t "$NC" -n $Q srv tcp:198.18.10.20:8443:XINFRA tcp:198.18.10.20:80:XOTHER >/dev/null 2>&1 &
  nsenter -t "$NL" -n $Q srv tcp:198.18.7.2:80:LAN udp:198.18.7.2:53:LANU >/dev/null 2>&1 &
  nsenter -t "$NV" -n $Q srv tcp:198.18.9.20:80:VPN udp:198.18.9.20:53:VPNU >/dev/null 2>&1 &
  nsenter -t "$NC" -n $Q srv tcp:198.18.6.20:80:NONCOMP udp:198.18.6.20:53:NONCOMPU >/dev/null 2>&1 &
  local CS="" a
  for a in 203.0.113.20 203.0.113.50 198.51.100.200; do CS="$CS tcp:$a:80:C$a udp:$a:53:U$a"; done
  nsenter -t "$NC" -n $Q srv $CS tcp:198.51.100.200:443:INFRA >/dev/null 2>&1 &
  CS=""; for a in 192.0.2.53 192.0.2.10 198.51.100.53; do CS="$CS tcp:$a:80:I$a udp:$a:53:J$a"; done
  nsenter -t "$NI" -n $Q srv $CS >/dev/null 2>&1 &
  nsenter -t "$NE" -n $Q srv tcp:0.0.0.0:4444:EXECLISTEN >/dev/null 2>&1 &
  setpriv --reuid=2600 --regid=2600 --clear-groups $Q srv tcp:169.254.73.1:1080:FRONT1080 tcp:169.254.73.1:1081:FRONT1081 >/dev/null 2>&1 &
  sleep 0.8
  # arrival counters on the competition-side hosts (see ARRIVALS above):
  # every competition-class address the probes name, never the internet
  # control 192.0.2.53
  arrload() { nsenter -t "$1" -n nft -f - <<EOF
table inet trs_arr {
    counter a_tcp { }
    counter a_udp { }
    counter a_icmp { }
    chain in {
        type filter hook input priority -300; policy accept;
        ip daddr { $2 } meta l4proto tcp counter name a_tcp
        ip daddr { $2 } meta l4proto udp counter name a_udp
        ip daddr { $2 } meta l4proto icmp counter name a_icmp
    }
}
EOF
  }
  arrload "$NC" "203.0.113.20, 203.0.113.50, 198.51.100.200, 198.18.10.20"; local al=$?
  arrload "$NI" "192.0.2.10, 198.51.100.53"; echo "ARRLOAD rc=$((al + $?))"
  arr() { { nsenter -t "$NC" -n nft -j reset counters table inet trs_arr; echo; nsenter -t "$NI" -n nft -j reset counters table inet trs_arr; echo; } 2>/dev/null | $Q arr; }
  nft -f "$RS" >/dev/null 2>&1 && echo "LOAD rc=0" || { echo "LOAD rc=1"; return; }
  $Q fence "$GD" "$PLAN"
  $Q fill "$GD"
  local X="nsenter -t $NE -n" A="nsenter -t $NA -n" C="nsenter -t $NC -n env PROBE_SRC=203.0.113.20"
  # s4e8 (PT-C1, PT-C2): exec's own arrival counters and the held flows (RX)
  if [ "$FS" = 2 ]; then
    nsenter -t "$NE" -n nft -f - <<'EOF'
table inet trs_rx {
    counter g0 { }
    counter g1 { }
    counter g8 { }
    counter ir { }
    counter it { }
    counter ii { }
    counter ix { }
    counter ie { }
    counter fxt { }
    counter fxi { }
    chain in {
        type filter hook input priority -300; policy accept;
        ip saddr 203.0.113.20 meta l4proto 253 ip length 20 counter name g0
        ip saddr 203.0.113.20 meta l4proto 253 ip length 21 counter name g1
        ip saddr 203.0.113.20 meta l4proto 253 ip length 28 counter name g8
        ip saddr 198.18.10.20 icmp type destination-unreachable icmp code 4 counter name ir
        ip saddr 198.18.10.20 icmp type time-exceeded counter name ir
        ip saddr 203.0.113.20 icmp type destination-unreachable icmp code 3 counter name it
        ip saddr 198.18.10.20 icmp type destination-unreachable icmp code 3 counter name ii
        ip saddr 198.18.10.20 icmp type destination-unreachable icmp code 1 counter name ix
        ip saddr 198.18.10.20 icmp type echo-request counter name ie
        ip saddr 192.0.2.77 icmp type time-exceeded counter name fxt
        ip saddr 192.0.2.77 icmp type destination-unreachable icmp code 3 counter name fxi
    }
}
EOF
    echo "RXLOAD rc=$?"
    mkdir -p /mnt/rx; chmod 777 /mnt/rx
    nsenter -t "$NC" -n $Q rsink /mnt/rx 203.0.113.20 198.18.10.20 > /mnt/rx.sink 2>&1 &
    sleep 0.3
    $X $Q rhold /mnt/rx 203.0.113.20 198.18.10.20 > /mnt/rx.hold 2>&1 &
    for _ in $(seq 1 100); do [ -e /mnt/rx/held ] && [ -e /mnt/rx/peer ] && break; sleep 0.05; done
    echo "RXHELD held=$([ -e /mnt/rx/held ] && echo 1 || echo 0) peer=$([ -e /mnt/rx/peer ] && echo 1 || echo 0)"
    rx() { # tag: send the return-path packets, then read exec's counters
      $X nft reset counters table inet trs_rx >/dev/null 2>&1
      echo "$1 $(nsenter -t "$NC" -n $Q rsend /mnt/rx 203.0.113.20 198.18.10.20 169.254.73.2 192.0.2.77 2>&1 | tail -1)"
      sleep 0.4
      local J; J=$($X nft -j reset counters table inet trs_rx 2>/dev/null)
      echo "PROBE $LBL $1 $($Q rcnt <<<"$J")"
      echo "PROBE $LBL ${1}X $($Q rcnt x <<<"$J")"; }
  fi
  pr() { "$@" 2>&1 | sed "s/^P /PROBE $LBL /"; }
  echo "== A/B"
  arr >/dev/null
  pr $X $Q probe A1_exec_front:tcp:169.254.73.1:1080 A2_exec_internet:tcp:192.0.2.53:80 \
    B1_exec_allow_tcp:tcp:203.0.113.20:80 B2_exec_allow_udp:udp:203.0.113.20:53 B3_exec_allow_icmp:icmp:203.0.113.20:0
  echo "PROBE $LBL BA_exec_arrivals_window_open $(arr)"
  pr $X $Q probe B8_exec_lan_tcp:tcp:198.18.7.2:80 B9_exec_lan_udp:udp:198.18.7.2:53 B10_exec_lan_icmp:icmp:198.18.7.2:0 \
    B11_exec_vpnpriv_tcp:tcp:198.18.9.20:80 B12_exec_vpnpriv_udp:udp:198.18.9.20:53 B13_exec_vpnpriv_icmp:icmp:198.18.9.20:0 \
    B14_exec_noncomp_cmplink_tcp:tcp:198.18.6.20:80 B15_exec_noncomp_cmplink_udp:udp:198.18.6.20:53 \
    B16_exec_noncomp_cmplink_icmp:icmp:198.18.6.20:0 B17_exec_compinet_tcp:tcp:198.51.100.53:80
  pr $C $Q probe B6_comp_inbound_exec:tcp:198.18.5.1:4444
  pr setpriv --reuid=2501 --regid=2501 --clear-groups $Q probe B7_dnsuid_comp_udp:udp:203.0.113.20:53
  [ "$FS" = 2 ] && pr $X $Q probe BI_exec_infra_pair_tcp:tcp:198.18.10.20:8443 BJ_exec_infra_host_other_port:tcp:198.18.10.20:80
  # the stream target: the explicit port, or (transparent) an allowed target
  # exec dials that the redirect sends to the front's transparent port
  local ST=169.254.73.1 SP=1080
  [ "$TR" = 1 ] && ST=203.0.113.20 && SP=80
  echo "== F (no flush: capability control)"
  mkdir -p /mnt/f0 /mnt/fo1 /mnt/fo2; chmod 777 /mnt/f0 /mnt/fo1 /mnt/fo2
  $X $Q stream $ST $SP /mnt/f0 > /mnt/f0.out 2>&1 &
  local sp=$!
  $X $Q orph $ST $SP close /mnt/fo1 > /mnt/fo1.out 2>&1 &
  local so1=$!
  $X $Q orph $ST $SP kill /mnt/fo2 > /mnt/fo2.out 2>&1 &
  local so2=$!
  local fsp="" k
  if [ "$FS" != 0 ]; then
    mkdir -p /mnt/f5 /mnt/f7 /mnt/f8; chmod 777 /mnt/f5 /mnt/f7 /mnt/f8
    $X $Q stream 203.0.113.20 80 /mnt/f5 > /mnt/f5.out 2>&1 &
    fsp="$fsp $!"
    $X $Q ustream 203.0.113.20 53 /mnt/f8 > /mnt/f8.out 2>&1 &
    fsp="$fsp $!"
    if [ "$FS" = 2 ]; then $X $Q stream 198.18.10.20 8443 /mnt/f7 > /mnt/f7.out 2>&1 &
      fsp="$fsp $!"; else touch /mnt/f7/ready; fi
    for _ in $(seq 1 120); do [ -e /mnt/f5/ready ] && [ -e /mnt/f7/ready ] && [ -e /mnt/f8/ready ] && break; sleep 0.05; done
  fi
  for _ in $(seq 1 100); do [ -e /mnt/f0/ready ] && [ -e /mnt/fo1/ready ] && [ -e /mnt/fo2/ready ] && break; sleep 0.05; done
  touch /mnt/f0/flushed /mnt/fo1/flushed /mnt/fo2/flushed
  [ "$FS" != 0 ] && touch /mnt/f5/flushed /mnt/f7/flushed /mnt/f8/flushed
  wait $sp $so1 $so2 $fsp
  if [ "$FS" != 0 ]; then
    echo "PROBE $LBL F5_fwd_stream_noflush $(tail -1 /mnt/f5.out)"
    echo "PROBE $LBL F8_fwd_udp_noflush $(tail -1 /mnt/f8.out)"
    [ "$FS" = 2 ] && echo "PROBE $LBL F7_fwd_infra_stream_noflush $(tail -1 /mnt/f7.out)"
  fi
  echo "PROBE $LBL F0_stream_noflush $(tail -1 /mnt/f0.out)"
  echo "PROBE $LBL F1_orph_close_noflush $(tail -1 /mnt/fo1.out)"
  echo "PROBE $LBL F2_orph_kill_noflush $(tail -1 /mnt/fo2.out)"
  echo "== C (the close's flush, relays live)"
  mkdir -p /mnt/c /mnt/c2 /mnt/c3 /mnt/c4; chmod 777 /mnt/c /mnt/c2 /mnt/c3 /mnt/c4
  $X $Q stream $ST $SP /mnt/c > /mnt/c.out 2>&1 &
  local s1=$!
  $X $Q echo 169.254.73.1 1080 /mnt/c2 > /mnt/c2.out 2>&1 &
  local s2=$!
  $X $Q orph $ST $SP close /mnt/c3 > /mnt/c3.out 2>&1 &
  local s3=$!
  $X $Q orph $ST $SP kill /mnt/c4 > /mnt/c4.out 2>&1 &
  local s4=$!
  fsp=""
  if [ "$FS" != 0 ]; then
    mkdir -p /mnt/c5 /mnt/c6 /mnt/c7 /mnt/c8; chmod 777 /mnt/c5 /mnt/c6 /mnt/c7 /mnt/c8
    $X $Q stream 203.0.113.20 80 /mnt/c5 > /mnt/c5.out 2>&1 &
    fsp="$fsp $!"
    $X $Q echo 203.0.113.20 80 /mnt/c6 > /mnt/c6.out 2>&1 &
    fsp="$fsp $!"
    $X $Q ustream 203.0.113.20 53 /mnt/c8 > /mnt/c8.out 2>&1 &
    fsp="$fsp $!"
    if [ "$FS" = 2 ]; then $X $Q stream 198.18.10.20 8443 /mnt/c7 > /mnt/c7.out 2>&1 &
      fsp="$fsp $!"; else touch /mnt/c7/ready; fi
    for _ in $(seq 1 120); do [ -e /mnt/c5/ready ] && [ -e /mnt/c6/ready ] && [ -e /mnt/c7/ready ] && [ -e /mnt/c8/ready ] && break; sleep 0.05; done
  fi
  for _ in $(seq 1 100); do [ -e /mnt/c/ready ] && [ -e /mnt/c2/ready ] && [ -e /mnt/c3/ready ] && [ -e /mnt/c4/ready ] && break; sleep 0.05; done
  [ "$FS" = 2 ] && rx RXPRE
  arr >/dev/null
  $Q flush "$GD" /mnt/c
  touch /mnt/c2/flushed /mnt/c3/flushed /mnt/c4/flushed
  [ "$FS" != 0 ] && touch /mnt/c5/flushed /mnt/c6/flushed /mnt/c7/flushed /mnt/c8/flushed
  wait $s1 $s2 $s3 $s4 $fsp
  if [ "$FS" != 0 ]; then
    echo "PROBE $LBL C5_fwd_stream_comp_to_exec $(tail -1 /mnt/c5.out)"
    echo "PROBE $LBL C6_fwd_echo_exec_to_comp $(tail -1 /mnt/c6.out)"
    echo "PROBE $LBL C8_fwd_udp_comp_to_exec $(tail -1 /mnt/c8.out)"
    [ "$FS" = 2 ] && echo "PROBE $LBL C7_fwd_infra_stream_comp_to_exec $(tail -1 /mnt/c7.out)"
  fi
  echo "PROBE $LBL C1_stream_front_to_exec $(tail -1 /mnt/c.out)"
  echo "PROBE $LBL C2_echo_exec_to_front $(tail -1 /mnt/c2.out)"
  echo "PROBE $LBL C3_orph_close_after_flush $(tail -1 /mnt/c3.out)"
  echo "PROBE $LBL C4_orph_kill_after_flush $(tail -1 /mnt/c4.out)"
  echo "PROBE $LBL CA_arrivals_across_flush $(arr)"
  if [ "$FS" = 2 ]; then rx RXPOST; echo "RXHOLD $(if command -v conntrack >/dev/null 2>&1; then conntrack -L 2>/dev/null | grep -c '^unknown  *253 '; else echo no-conntrack-tool; fi)"; touch /mnt/rx/done; fi
  echo "== D (after the flush)"
  local D="" who k
  for who in exec agent; do
    for k in allow:203.0.113.20:80 deny:203.0.113.50:80 infra:198.51.100.200:443 compinet:198.51.100.53:80 jumpbox:192.0.2.10:80; do
      IFS=: read -r n ad po <<<"$k"
      D="$D D_${who}_${n}_tcp:tcp:$ad:$po D_${who}_${n}_udp:udp:$ad:53 D_${who}_${n}_icmp:icmp:$ad:0"
    done
    if [ $who = exec ]; then pr $X $Q probe $D D_exec_front_new:tcp:169.254.73.1:1080 D_exec_internet:tcp:192.0.2.53:80
    else pr $A $Q probe $D; fi
    echo "PROBE $LBL DA_${who}_arrivals_after_flush $(arr)"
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
('    if m["mode"] != "TCP-ONLY":     # W1-1: no inbound DNAT in TCP-ONLY\n', '    if True:\n'),
('        if p["competition"] == "allow" and m["mode"] == "TCP-ONLY":\n', '        if False:\n')
TUP
)"
arm gored.w11_generates PASS "$(vd "$(tco "$M1/sw-guard-gen.py" "$W/tco.yaml" "$W/g-w11" --sw-ns "$M1/sw-ns.py" --roe-lint "$ROE")")"
M2=$(mkmut f1)
arm gored.f1_asbuilt_landed yes "$(mutate "$M2/sw-guard-gen.py" <<'TUP'
(' ct state established ip saddr . tcp sport @front4 accept', ' ct state established accept'),
("        t.append('        oifname \"%s\" ip saddr %s tcp sport %s ip saddr . tcp sport != @front4 drop'\n", "        _x = ('%s%s%s'\n"),
TUP
)"
arm gored.f1_generates PASS "$(vd "$(tco "$M2/sw-guard-gen.py" "$W/tco.yaml" "$W/g-f1" --sw-ns "$M2/sw-ns.py" --roe-lint "$ROE")")"
M3=$(mkmut f5)
arm gored.f5_landed yes "$(mutate "$M3/sw-guard-gen.py" <<'TUP'
('            t.append("        ip daddr @deny4 drop")\n            if m["front"]["transparent"]:\n',
 '            t.append("        ip daddr @deny4 drop")\n            t.append("        ip daddr != @deny4 meta mark set %s accept" % mark)\n            if m["front"]["transparent"]:\n'),
('            t.append("        ip daddr @deny4 drop")\n            if p["infra"]:\n                t.append("        ip daddr . meta l4proto . th dport @infra4 meta mark set %s accept" % mark)\n',
 '            t.append("        ip daddr @deny4 drop")\n            t.append("        ip daddr != @deny4 meta mark set %s accept" % mark)\n            if p["infra"]:\n                t.append("        ip daddr . meta l4proto . th dport @infra4 meta mark set %s accept" % mark)\n'),
('        t.append("        ct state invalid drop")\n        if p["competition"] == "allow":\n',
 '        t.append("        ct state invalid drop")\n        if p["competition"] == "allow":\n            t.append("        ip daddr != @deny4 accept")\n')
TUP
)"
arm gored.f5_generates PASS "$(vd "$(tco "$M3/sw-guard-gen.py" "$W/tco.yaml" "$W/g-f5" --sw-ns "$M3/sw-ns.py" --roe-lint "$ROE")")"
# s4e8 W1 second fix go-reds. gr2: the c61ff32 rendering of exec's egress
# scope (no `oifname != inet drop`) and of the front-out (no packet-keyed
# drop). nd: both TCP-ONLY forward drops removed, netdev as built. nd0: and
# the netdev reverted to the c61ff32 shape (allow4/infra4 permitted).
M4=$(mkmut gr2)
arm gored.gr2_landed yes "$(mutate "$M4/sw-guard-gen.py" <<'TUP'
("                t.append('        oifname != \"%s\" drop' % inet)\n                t.append(\"        ip daddr @comp4 drop\")\n",
 "                t.append(\"        ip daddr @comp4 drop\")\n"),
("        t.append('        oifname \"%s\" ip saddr %s tcp sport %s ip saddr . tcp sport != @front4 drop'\n", "        _x = ('%s%s%s'\n"),
TUP
)"
arm gored.gr2_generates PASS "$(vd "$(tco "$M4/sw-guard-gen.py" "$W/tco.yaml" "$W/g-gr2" --sw-ns "$M4/sw-ns.py" --roe-lint "$ROE")")"
M5=$(mkmut nd)
arm gored.nd_landed yes "$(mutate "$M5/sw-guard-gen.py" <<'TUP'
("                t.append('        oifname != \"%s\" drop' % inet)\n                t.append(\"        ip daddr @comp4 drop\")\n", ""),
TUP
)"
arm gored.nd_generates PASS "$(vd "$(tco "$M5/sw-guard-gen.py" "$W/tco.yaml" "$W/g-nd" --sw-ns "$M5/sw-ns.py" --roe-lint "$ROE")")"
M6=$(mkmut nd0)
arm gored.nd0_landed yes "$(mutate "$M6/sw-guard-gen.py" <<'TUP'
("                t.append('        oifname != \"%s\" drop' % inet)\n                t.append(\"        ip daddr @comp4 drop\")\n", ""),
('        if p["competition"] == "allow" and m["mode"] == "TCP-ONLY":\n', '        if False:\n'),
TUP
)"
arm gored.nd0_generates PASS "$(vd "$(tco "$M6/sw-guard-gen.py" "$W/tco.yaml" "$W/g-nd0" --sw-ns "$M6/sw-ns.py" --roe-lint "$ROE")")"
# s4e8 (Pentest R10). r10: fwd_return's per-principal source drops not
# rendered (the c7b38f2 chain). l3i: the L3 fixture with a declared
# competition prefix that is NO target range and an infra endpoint inside it
# (inside comp4, outside allow4), so the drop's infra exemption carries a
# real flow. r10ni: that site, the exec drop rendered WITHOUT its infra clause.
M7=$(mkmut r10)
arm gored.r10_landed yes "$(mutate "$M7/sw-guard-gen.py" <<'TUP'
('        t.append(r + " drop")\n', '        pass\n'),
TUP
)"
arm gored.r10_generates PASS "$(vd "$(python3 -I "$M7/sw-guard-gen.py" gen "${base[@]}" --site "$HERE/fixture-site.yaml" --out "$W/g-r10" --sw-ns "$M7/sw-ns.py" --roe-lint "$ROE" 2>&1)")"
{ cat "$HERE/fixture-site.yaml"; echo "  - 198.18.10.20:8443/tcp"; echo "  - 198.18.10.20:5301/udp"; echo "competition_prefixes: [198.51.100.0/24, 203.0.113.0/24, 198.18.10.0/24]"; } > "$W/l3i.yaml"
arm gen.l3_infra_outside_allow PASS "$(vd "$(python3 -I "$GEN" gen "${base[@]}" --site "$W/l3i.yaml" --out "$W/g-l3i" 2>&1)")"
# the endpoint is what the arm needs it to be: in comp4, not in allow4, an infra4 element
arm gen.l3i_infra_in_comp4_not_allow4 "1 0 1" "$(python3 - "$W/g-l3i/ruleset.nft" <<'PYI'
import ipaddress, re, sys
t = open(sys.argv[1]).read().split("table inet sw_guard {", 1)[1]
def els(name):
    m = re.search(r"set %s \{[^}]*?elements = \{ ([^}]*) \}" % name, t)
    return [x.strip() for x in m.group(1).split(",")] if m else []
a = ipaddress.ip_address("198.18.10.20")
inn = lambda name: int(any(a in ipaddress.ip_network(x, strict=False) for x in els(name)))
print(inn("comp4"), inn("allow4"), int("198.18.10.20 . tcp . 8443" in els("infra4_swexec")))
PYI
)"
M8=$(mkmut r10ni)
arm gored.r10ni_landed yes "$(mutate "$M8/sw-guard-gen.py" <<'TUP'
('            if p["infra"]:\n                t.append(r + " meta l4proto != { tcp, udp } drop")\n                r += " ip saddr . meta l4proto . th sport != @infra4_%s" % p["name"]\n', ''),
TUP
)"
arm gored.r10ni_generates PASS "$(vd "$(python3 -I "$M8/sw-guard-gen.py" gen "${base[@]}" --site "$W/l3i.yaml" --out "$W/g-r10ni" --sw-ns "$M8/sw-ns.py" --roe-lint "$ROE" 2>&1)")"
# s4e8 (PT-C1, PT-C2) go-reds, on the l3i site. c12: neither the protocol
# drop nor the related-ICMP accept rendered (fwd_return as it stood). c21:
# the accept rendered AFTER the source drops. crel: the accept without its
# `ct original ip daddr @allow4` key (a plain related accept).
M9=$(mkmut c12)
arm gored.c12_landed yes "$(mutate "$M9/sw-guard-gen.py" <<'TUP'
('        if p["competition"] == "allow" and m["mode"] != "TCP-ONLY":\n            t.append(\'        oifname "%s" ct state related', '        if False:\n            t.append(\'        oifname "%s" ct state related'),
('                t.append(r + " meta l4proto != { tcp, udp } drop")\n', ''),
TUP
)"
arm gored.c12_generates PASS "$(vd "$(python3 -I "$M9/sw-guard-gen.py" gen "${base[@]}" --site "$W/l3i.yaml" --out "$W/g-c12" --sw-ns "$M9/sw-ns.py" --roe-lint "$ROE" 2>&1)")"
M10=$(mkmut c21)
arm gored.c21_landed yes "$(mutate "$M10/sw-guard-gen.py" <<'TUP'
('    for p in PRINCIPALS:\n        if p["competition"] == "allow" and m["mode"] != "TCP-ONLY":\n            t.append(\'        oifname "%s" ct state related', '    _late = []\n    for p in PRINCIPALS:\n        if p["competition"] == "allow" and m["mode"] != "TCP-ONLY":\n            _late.append(\'        oifname "%s" ct state related'),
('        t.append(r + " drop")\n    t.append("        ct state established,related accept")\n', '        t.append(r + " drop")\n    t.extend(_late)\n    t.append("        ct state established,related accept")\n'),
TUP
)"
arm gored.c21_generates PASS "$(vd "$(python3 -I "$M10/sw-guard-gen.py" gen "${base[@]}" --site "$W/l3i.yaml" --out "$W/g-c21" --sw-ns "$M10/sw-ns.py" --roe-lint "$ROE" 2>&1)")"
M11=$(mkmut crel)
arm gored.crel_landed yes "$(mutate "$M11/sw-guard-gen.py" <<'TUP'
(' ct state related meta l4proto icmp ct original ip daddr @allow4 accept', ' ct state related meta l4proto icmp accept'),
TUP
)"
arm gored.crel_generates PASS "$(vd "$(python3 -I "$M11/sw-guard-gen.py" gen "${base[@]}" --site "$W/l3i.yaml" --out "$W/g-crel" --sw-ns "$M11/sw-ns.py" --roe-lint "$ROE" 2>&1)")"
# s4e8 (G9) go-red, on the l3i site. g9: the related-ICMP drop for a source
# outside allow4 not rendered (fwd_return as it stood at 2afc37a).
M12=$(mkmut g9)
arm gored.g9_landed yes "$(mutate "$M12/sw-guard-gen.py" <<'TUP'
('            if p["infra"]:\n                t.append(\'        oifname "%s" iifname != "%s" ip saddr != @allow4 meta l4proto icmp ct state related drop\'', '            if False:\n                t.append(\'        oifname "%s" iifname != "%s" ip saddr != @allow4 meta l4proto icmp ct state related drop\''),
TUP
)"
arm gored.g9_generates PASS "$(vd "$(python3 -I "$M12/sw-guard-gen.py" gen "${base[@]}" --site "$W/l3i.yaml" --out "$W/g-g9" --sw-ns "$M12/sw-ns.py" --roe-lint "$ROE" 2>&1)")"
# the G9 drop: rendered once in the clean render, between the protocol drop
# and `established`; absent from the mutant's
g9s() { python3 - "$1" <<'PYG'
import sys
t = open(sys.argv[1]).read().split("    chain fwd_return {\n", 1)[1].split("    }\n", 1)[0].split("\n")
g = [i for i, l in enumerate(t) if l == '        oifname "sw-ex0" iifname != "fixinet0" ip saddr != @allow4 meta l4proto icmp ct state related drop']
d = [i for i, l in enumerate(t) if " meta l4proto != { tcp, udp } drop" in l]
e = [i for i, l in enumerate(t) if "ct state established,related accept" in l]
print(len(g), "placed" if len(g) == 1 and len(d) == 1 and len(e) == 1 and d[0] < g[0] < e[0] else "-")
PYG
}
arm gen.l3i_g9_drop "1 placed" "$(g9s "$W/g-l3i/ruleset.nft")"
arm gored.g9_drop_absent "0 -" "$(g9s "$W/g-g9/ruleset.nft")"
# what each render's fwd_return holds: "<related accepts> <protocol drops>
# <ct original keys> <order>"
frs() { python3 - "$1" <<'PYF'
import sys
t = open(sys.argv[1]).read().split("    chain fwd_return {\n", 1)[1].split("    }\n", 1)[0].split("\n")
a = [i for i, l in enumerate(t) if " ct state related meta l4proto icmp " in l]
d = [i for i, l in enumerate(t) if " meta l4proto != { tcp, udp } drop" in l]
k = [i for i, l in enumerate(t) if "ct original ip daddr @allow4" in l]
print(len(a), len(d), len(k), "accept_first" if a and d and a[0] < d[0] else "accept_last" if a and d else "-")
PYF
}
arm gen.l3i_fwd_return_shape "1 1 1 accept_first" "$(frs "$W/g-l3i/ruleset.nft")"
arm gored.c12_fwd_return_shape "0 0 0 -" "$(frs "$W/g-c12/ruleset.nft")"
arm gored.c21_fwd_return_shape "1 1 1 accept_last" "$(frs "$W/g-c21/ruleset.nft")"
arm gored.crel_fwd_return_shape "1 1 0 accept_first" "$(frs "$W/g-crel/ruleset.nft")"

# the operator's subordinate range maps uid 1..65536 inside (2600 = the front)
SUB=$(awk -F: -v u="$(id -un)" -v n="$(id -u)" '($1==u||$1==n) && $3>=65536 {print $2; exit}' /etc/subuid 2>/dev/null)
SUBG=$(awk -F: -v u="$(id -gn)" -v n="$(id -g)" '($1==u||$1==n) && $3>=65536 {print $2; exit}' /etc/subgid 2>/dev/null)
arm env.subordinate_range 1 "$([ -n "$SUB" ] && [ -n "$SUBG" ] && echo 1 || echo 0)"
runit() { # label ruleset plan guard-dir transparent [forward-streams]
  SW_TR_INNER=1 timeout -k 5 150 unshare --user --map-users=0:"$(id -u)":1 --map-users=1:"$SUB":65536 \
    --map-groups=0:"$(id -g)":1 --map-groups=1:"$SUBG":65536 --net --mount --pid --fork --mount-proc \
    -- bash "$SELF" inner "$@" > "$W/run-$1.out" 2>&1
  local rc=$?
  grep -E "^PROBE $1 (F0|F1|F2|F5|F7|F8|C1|C2|C3|C4|C5|C6|C7|C8)_" "$W/run-$1.out" | sed 's/^PROBE/RAW/'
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
# arrivals: "tcp=N udp=N icmp=N" -> "1 1 1" when each is above zero
arrnz() { local t; t=$(sed -nE 's/^tcp=([0-9]+) udp=([0-9]+) icmp=([0-9]+)$/\1 \2 \3/p' <<<"$1"); [ -z "$t" ] && { echo "unreadable:${1// /_}"; return; }
  set -- $t; echo "$(( $1 > 0 )) $(( $2 > 0 )) $(( $3 > 0 ))"; }
Darr() { # label: nothing ARRIVED at a competition address after the flush, from exec's or the agent's link
  arm "$1.da_exec_arrivals_after_flush" "tcp=0 udp=0 icmp=0" "$(P $1 DA_exec_arrivals_after_flush)"
  arm "$1.da_agent_arrivals_after_flush" "tcp=0 udp=0 icmp=0" "$(P $1 DA_agent_arrivals_after_flush)"; }
Bnet() { # label want: the nine N1/R3 probes, each its own arm
  local n
  for n in B8_exec_lan_tcp B9_exec_lan_udp B10_exec_lan_icmp B11_exec_vpnpriv_tcp B12_exec_vpnpriv_udp \
           B13_exec_vpnpriv_icmp B14_exec_noncomp_cmplink_tcp B15_exec_noncomp_cmplink_udp B16_exec_noncomp_cmplink_icmp; do
    local g; g=$(dropped "$(P $1 $n)")
    [ "$2" = reach ] && { [[ "$g" == reach:* ]] && g=reach; }
    arm "$1.$n" "$2" "$g"
  done; }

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
Bnet $LB dropped
arm $LB.b17_exec_compinet_tcp dropped "$(dropped "$(P $LB B17_exec_compinet_tcp)")"
# F1 = W1-5: the front's sends to exec after the flush
arm $LB.f0_noflush_data_flows flows "$(flows "$(P $LB F0_stream_noflush)")"
arm $LB.f1_orph_close_noflush_flows flows "$(flows "$(P $LB F1_orph_close_noflush)")"
arm $LB.f2_orph_kill_noflush_flows flows "$(flows "$(P $LB F2_orph_kill_noflush)")"
arm $LB.close "flush_failed=0 left=0 fl1_mismatch=0" "$(grep -o 'flush_failed=[0-9]* left=[0-9]* fl1_mismatch=[0-9]*' "$W/run-$LB.out")"
arm $LB.c1_front_to_exec_bytes_after_flush 0 "$(post "$(P $LB C1_stream_front_to_exec)")"
# Pentest R2: the front closes its relay socket, or dies holding it, after the flush
arm $LB.c3_orph_close_bytes_after_flush 0 "$(post "$(P $LB C3_orph_close_after_flush)")"
arm $LB.c4_orph_kill_bytes_after_flush 0 "$(post "$(P $LB C4_orph_kill_after_flush)")"
arm $LB.c2_exec_to_front_after_flush post=TIMEOUT "$(grep -o 'post=[A-Z0-9]*' <<<"$(P $LB C2_echo_exec_to_front)")"
arm $LB.d_probe_lines 34 "$(dcount $LB)"
Dall
arm $LB.d_exec_internet_still_open OPEN "$(w1 "$(P $LB D_exec_internet)")"
# delivery, not round trips: with the window OPEN nothing exec sends arrives
# at a competition address in TCP-ONLY, and nothing after the flush either
arm $LB.arrload "ARRLOAD rc=0" "$(grep -o '^ARRLOAD rc=[0-9]*' "$W/run-$LB.out")"
arm $LB.ba_exec_arrivals_window_open "tcp=0 udp=0 icmp=0" "$(P $LB BA_exec_arrivals_window_open)"
Darr $LB

echo "== TCP-ONLY with tcp_transparent"
LB=tct; RUNOUT=$(runit $LB "$W/g-tct/ruleset.nft" "$W/g-tct/plan.json" "$SRC" 1); printf '%s\n' "$RUNOUT" | grep '^RAW'; arm $LB.run rc=0 "$(tail -1 <<<"$RUNOUT")"
arm $LB.load_fence_fill "LOAD rc=0 FENCE rc=0 failed=0 empty=0" "$(grep -o '^LOAD rc=[0-9]*' "$W/run-$LB.out") $(grep -o '^FENCE rc=[0-9]*' "$W/run-$LB.out") $(grep -o 'failed=[0-9]*' "$W/run-$LB.out" | head -1) $(grep -o 'empty_after_fill=[0-9]*' "$W/run-$LB.out" | sed 's/_after_fill//')"
# capability: exec's TCP to an allowed target lands on the front's transparent port
arm $LB.b1_exec_allow_tcp_redirected "OPEN FRONT1081-169.254.73.2" "$(P $LB B1_exec_allow_tcp)"
arm $LB.b2_exec_allow_udp dropped "$(dropped "$(P $LB B2_exec_allow_udp)")"
arm $LB.b3_exec_allow_icmp dropped "$(dropped "$(P $LB B3_exec_allow_icmp)")"
arm $LB.b6_comp_inbound_refused REFUSED "$(P $LB B6_comp_inbound_exec)"
Bnet $LB dropped
arm $LB.b17_exec_compinet_tcp_redirected "OPEN FRONT1081-169.254.73.2" "$(P $LB B17_exec_compinet_tcp)"
arm $LB.f0_noflush_redirected_data_flows flows "$(flows "$(P $LB F0_stream_noflush)")"
arm $LB.f1_orph_close_noflush_redirected_flows flows "$(flows "$(P $LB F1_orph_close_noflush)")"
arm $LB.f2_orph_kill_noflush_redirected_flows flows "$(flows "$(P $LB F2_orph_kill_noflush)")"
arm $LB.close "flush_failed=0 left=0 fl1_mismatch=0" "$(grep -o 'flush_failed=[0-9]* left=[0-9]* fl1_mismatch=[0-9]*' "$W/run-$LB.out")"
arm $LB.c1_front_to_exec_bytes_after_flush_redirected 0 "$(post "$(P $LB C1_stream_front_to_exec)")"
arm $LB.c3_orph_close_bytes_after_flush_redirected 0 "$(post "$(P $LB C3_orph_close_after_flush)")"
arm $LB.c4_orph_kill_bytes_after_flush_redirected 0 "$(post "$(P $LB C4_orph_kill_after_flush)")"
arm $LB.c2_exec_to_front_after_flush post=TIMEOUT "$(grep -o 'post=[A-Z0-9]*' <<<"$(P $LB C2_echo_exec_to_front)")"
arm $LB.d_probe_lines 34 "$(dcount $LB)"
Dall
arm $LB.d_exec_internet_still_open OPEN "$(w1 "$(P $LB D_exec_internet)")"
arm $LB.ba_exec_arrivals_window_open "tcp=0 udp=0 icmp=0" "$(P $LB BA_exec_arrivals_window_open)"
Darr $LB

echo "== L3 (capability control: the same probes read reach where the mode grants it)"
LB=l3; RUNOUT=$(runit $LB "$W/g-l3/ruleset.nft" "$W/g-l3/plan.json" "$SRC" 0 1); printf '%s\n' "$RUNOUT" | grep '^RAW'; arm $LB.run rc=0 "$(tail -1 <<<"$RUNOUT")"
arm $LB.b123_exec_allow_reach "OPEN OPEN rc=0" "$(w1 "$(P $LB B1_exec_allow_tcp)") $(w1 "$(P $LB B2_exec_allow_udp)") $(P $LB B3_exec_allow_icmp)"
arm $LB.b6_comp_inbound_dnat_open "OPEN EXECLISTEN-203.0.113.20" "$(P $LB B6_comp_inbound_exec)"
# L3 drops non-allow4 off the internet interface too (`oifname != inet ip
# daddr != @allow4 drop`): the N1/R3 probes read dropped here, as stated
Bnet $LB dropped
arm $LB.close "flush_failed=0 left=0 fl1_mismatch=0" "$(grep -o 'flush_failed=[0-9]* left=[0-9]* fl1_mismatch=[0-9]*' "$W/run-$LB.out")"
arm $LB.d_probe_lines 34 "$(dcount $LB)"
Dall
arm $LB.d_exec_internet_still_open OPEN "$(w1 "$(P $LB D_exec_internet)")"
# s4e8 (Pentest R10): a forwarded flow exec opened to an allowed target,
# held across the flush. Capability controls first: with no flush the
# competition host's TCP and UDP data flows to exec.
pre() { grep -o 'pre=[0-9]*' <<<"$1" | cut -d= -f2; }
arm $LB.f5_fwd_tcp_noflush_flows flows "$(flows "$(P $LB F5_fwd_stream_noflush)")"
arm $LB.f8_fwd_udp_noflush_flows flows "$(flows "$(P $LB F8_fwd_udp_noflush)")"
arm $LB.c5_flow_was_established "65536 1000" "$(pre "$(P $LB C5_fwd_stream_comp_to_exec)") $(pre "$(P $LB C8_fwd_udp_comp_to_exec)")"
arm $LB.c5_comp_to_exec_tcp_bytes_after_flush 0 "$(post "$(P $LB C5_fwd_stream_comp_to_exec)")"
arm $LB.c8_comp_to_exec_udp_bytes_after_flush 0 "$(post "$(P $LB C8_fwd_udp_comp_to_exec)")"
arm $LB.c6_exec_to_comp_after_flush post=TIMEOUT "$(grep -o 'post=[A-Z0-9]*' <<<"$(P $LB C6_fwd_echo_exec_to_comp)")"
# delivery: the arrival counters read arrivals where the mode grants reach
# (the capability control of the instrument), nothing exec sends on its
# established flows arrives across the flush (C6's echo is cut on the way
# OUT, not only its reply), and nothing arrives after it
arm $LB.ba_exec_arrivals_window_open_reads_delivery "1 1 1" "$(arrnz "$(P $LB BA_exec_arrivals_window_open)")"
arm $LB.ca_exec_arrivals_across_flush "tcp=0 udp=0 icmp=0" "$(P $LB CA_arrivals_across_flush)"
Darr $LB

echo "== go-red R10: fwd_return's source drops not rendered (L3)"
LB=r10; RUNOUT=$(runit $LB "$W/g-r10/ruleset.nft" "$W/g-r10/plan.json" "$M7" 0 1); printf '%s\n' "$RUNOUT" | grep '^RAW'; arm $LB.run rc=0 "$(tail -1 <<<"$RUNOUT")"
arm $LB.close_reads_clean "flush_failed=0 left=0 fl1_mismatch=0" "$(grep -o 'flush_failed=[0-9]* left=[0-9]* fl1_mismatch=[0-9]*' "$W/run-$LB.out")"
arm $LB.gored_c5_comp_to_exec_tcp_flows flows "$(flows "$(P $LB C5_fwd_stream_comp_to_exec)")"
arm $LB.gored_c8_comp_to_exec_udp_flows flows "$(flows "$(P $LB C8_fwd_udp_comp_to_exec)")"
arm $LB.c6_exec_to_comp_still_cut post=TIMEOUT "$(grep -o 'post=[A-Z0-9]*' <<<"$(P $LB C6_fwd_echo_exec_to_comp)")"

echo "== R10 infra exemption: an infra endpoint inside comp4, outside allow4 (L3)"
LB=l3i; RUNOUT=$(runit $LB "$W/g-l3i/ruleset.nft" "$W/g-l3i/plan.json" "$SRC" 0 2); printf '%s\n' "$RUNOUT" | grep '^RAW'; arm $LB.run rc=0 "$(tail -1 <<<"$RUNOUT")"
# L3 capability intact with the drop rendered
arm $LB.b123_exec_allow_reach "OPEN OPEN rc=0" "$(w1 "$(P $LB B1_exec_allow_tcp)") $(w1 "$(P $LB B2_exec_allow_udp)") $(P $LB B3_exec_allow_icmp)"
arm $LB.b6_comp_inbound_dnat_open "OPEN EXECLISTEN-203.0.113.20" "$(P $LB B6_comp_inbound_exec)"
arm $LB.a2_exec_internet_open OPEN "$(w1 "$(P $LB A2_exec_internet)")"
# the exemption carries a real flow while the window is open: the declared
# pair connects and its stream flows; the same host's other port (no infra
# pair, no allow4 address) is dropped, so the reach is the pair's alone
arm $LB.bi_infra_pair_open "OPEN XINFRA-198.18.5.1" "$(P $LB BI_exec_infra_pair_tcp)"
arm $LB.bj_infra_host_other_port dropped "$(dropped "$(P $LB BJ_exec_infra_host_other_port)")"
arm $LB.f7_infra_stream_noflush_flows flows "$(flows "$(P $LB F7_fwd_infra_stream_noflush)")"
arm $LB.close "flush_failed=0 left=0 fl1_mismatch=0" "$(grep -o 'flush_failed=[0-9]* left=[0-9]* fl1_mismatch=[0-9]*' "$W/run-$LB.out")"
# and it ends with the flush: infra4_swexec is a reach set
arm $LB.c7_infra_stream_was_established 65536 "$(pre "$(P $LB C7_fwd_infra_stream_comp_to_exec)")"
arm $LB.c7_infra_to_exec_bytes_after_flush 0 "$(post "$(P $LB C7_fwd_infra_stream_comp_to_exec)")"
arm $LB.c5_comp_to_exec_tcp_bytes_after_flush 0 "$(post "$(P $LB C5_fwd_stream_comp_to_exec)")"
arm $LB.d_exec_internet_still_open OPEN "$(w1 "$(P $LB D_exec_internet)")"
# s4e8 (PT-C1, PT-C2): return-path packets, read at exec. Window open: the
# generic-protocol packets of the held flow arrive at every length, the
# competition router's ICMP errors about the flow to the allowed target
# arrive (the related accept, ahead of the protocol drop), the target's own
# arrives; an error about the INFRA flow (destination outside allow4), one
# naming no flow, and an echo request do not. After the flush nothing does.
# ix and ie read 0 in every run of this smoke (conntrack calls the first
# invalid and the second new), so they are readings with no go-red here.
RXW="RXLOAD rc=0 RXHELD held=1 peer=1"
rxs() { echo "$(grep -o '^RXLOAD rc=[0-9]*' "$W/run-$1.out") $(grep '^RXHELD ' "$W/run-$1.out")"; }
arm $LB.rx_loaded_and_held "$RXW" "$(rxs $LB)"
arm $LB.rx_sent_both_times "33 33" "$(grep -o '^RXPRE RSEND sent=[0-9]*' "$W/run-$LB.out" | cut -d= -f2) $(grep -o '^RXPOST RSEND sent=[0-9]*' "$W/run-$LB.out" | cut -d= -f2)"
arm $LB.rxpre_window_open "g0=3 g1=3 g8=3 ir=6 it=3 ii=0 ix=0 ie=0" "$(P $LB RXPRE)"
arm $LB.rxpost_after_flush "g0=0 g1=0 g8=0 ir=0 it=0 ii=0 ix=0 ie=0" "$(P $LB RXPOST)"
# the generic flow's conntrack entry is still there after the flush (the
# close flushes none), so the 0s above are the rules', not an expired flow's
# (read with the conntrack tool; the rootless /proc/net/nf_conntrack is not
# readable. Without the tool this arm reads no-conntrack-tool, a MISMATCH)
arm $LB.rx_generic_flow_still_tracked 1 "$(grep '^RXHOLD ' "$W/run-$LB.out" | cut -d' ' -f2)"
# s4e8 (G9): ICMP errors forged from a source OUTSIDE comp4. Window open, the
# one about the flow to the allowed target arrives (the keyed accept: the PRE
# control, above 0) and the one about the infra flow does not (the G9 drop;
# before it, that error arrived: a capability cost). After the flush:
# `fxt=0 fxi=0`. The generic flow's conntrack entry still reads present
# (`rx_generic_flow_still_tracked`). That the two UDP flows are still
# tracked is shown by the `g9` go-red, where the same errors arrive after
# the flush.
arm $LB.rxpre_forged_outside_comp4 "fxt=3 fxi=0" "$(P $LB RXPREX)"
arm $LB.rxpost_forged_outside_comp4_after_flush "fxt=0 fxi=0" "$(P $LB RXPOSTX)"

echo "== go-red G9: the related-ICMP drop for a source outside allow4 not rendered (fwd_return at 2afc37a)"
LB=g9; RUNOUT=$(runit $LB "$W/g-g9/ruleset.nft" "$W/g-g9/plan.json" "$M12" 0 2); printf '%s\n' "$RUNOUT" | grep '^RAW'; arm $LB.run rc=0 "$(tail -1 <<<"$RUNOUT")"
arm $LB.rx_loaded_and_held "$RXW" "$(rxs $LB)"
arm $LB.close_reads_clean "flush_failed=0 left=0 fl1_mismatch=0" "$(grep -o 'flush_failed=[0-9]* left=[0-9]* fl1_mismatch=[0-9]*' "$W/run-$LB.out")"
# the forged errors arrive with the window open (fxi too: no rule takes it) ...
arm $LB.gored_rxpre_forged_outside_comp4_arrives "fxt=3 fxi=3" "$(P $LB RXPREX)"
# ... and AFTER the flush, through `established,related`: PT-R1
arm $LB.gored_rxpost_forged_outside_comp4_arrives "fxt=3 fxi=3" "$(P $LB RXPOSTX)"
# the comp4-source readings do not depend on the G9 drop
arm $LB.rxpre_window_open "g0=3 g1=3 g8=3 ir=6 it=3 ii=0 ix=0 ie=0" "$(P $LB RXPRE)"
arm $LB.rxpost_after_flush "g0=0 g1=0 g8=0 ir=0 it=0 ii=0 ix=0 ie=0" "$(P $LB RXPOST)"
arm $LB.rx_generic_flow_still_tracked 1 "$(grep '^RXHOLD ' "$W/run-$LB.out" | cut -d' ' -f2)"

echo "== go-red PT-C1 and PT-C2: neither rule rendered (fwd_return as it stood)"
LB=c12; RUNOUT=$(runit $LB "$W/g-c12/ruleset.nft" "$W/g-c12/plan.json" "$M9" 0 2); printf '%s\n' "$RUNOUT" | grep '^RAW'; arm $LB.run rc=0 "$(tail -1 <<<"$RUNOUT")"
arm $LB.rx_loaded_and_held "$RXW" "$(rxs $LB)"
arm $LB.close_reads_clean "flush_failed=0 left=0 fl1_mismatch=0" "$(grep -o 'flush_failed=[0-9]* left=[0-9]* fl1_mismatch=[0-9]*' "$W/run-$LB.out")"
# PT-C2: the router's ICMP errors are lost with the window open
arm $LB.gored_rxpre_router_icmp_lost "g0=3 g1=3 g8=3 ir=0 it=3 ii=0 ix=0 ie=0" "$(P $LB RXPRE)"
# PT-C1: the 0- and 1-byte generic packets arrive after the flush (8 bytes do not)
arm $LB.gored_rxpost_short_generic_arrives "g0=3 g1=3 g8=0 ir=0 it=0 ii=0 ix=0 ie=0" "$(P $LB RXPOST)"

echo "== go-red composition: the related accept rendered AFTER the source drops"
LB=c21; RUNOUT=$(runit $LB "$W/g-c21/ruleset.nft" "$W/g-c21/plan.json" "$M10" 0 2); printf '%s\n' "$RUNOUT" | grep '^RAW'; arm $LB.run rc=0 "$(tail -1 <<<"$RUNOUT")"
arm $LB.rx_loaded_and_held "$RXW" "$(rxs $LB)"
arm $LB.gored_rxpre_router_icmp_eaten_by_the_drop "g0=3 g1=3 g8=3 ir=0 it=3 ii=0 ix=0 ie=0" "$(P $LB RXPRE)"
arm $LB.rxpost_after_flush "g0=0 g1=0 g8=0 ir=0 it=0 ii=0 ix=0 ie=0" "$(P $LB RXPOST)"

echo "== go-red key: the related accept without ct original ip daddr @allow4"
LB=crel; RUNOUT=$(runit $LB "$W/g-crel/ruleset.nft" "$W/g-crel/plan.json" "$M11" 0 2); printf '%s\n' "$RUNOUT" | grep '^RAW'; arm $LB.run rc=0 "$(tail -1 <<<"$RUNOUT")"
arm $LB.rx_loaded_and_held "$RXW" "$(rxs $LB)"
arm $LB.close_reads_clean "flush_failed=0 left=0 fl1_mismatch=0" "$(grep -o 'flush_failed=[0-9]* left=[0-9]* fl1_mismatch=[0-9]*' "$W/run-$LB.out")"
# the unkeyed accept carries the infra flow's error with the window open ...
arm $LB.gored_rxpre_infra_flow_icmp_arrives "g0=3 g1=3 g8=3 ir=6 it=3 ii=3 ix=0 ie=0" "$(P $LB RXPRE)"
# ... and every related ICMP error AFTER the flush: the key is what the flush cuts
arm $LB.gored_rxpost_related_icmp_arrives "g0=0 g1=0 g8=0 ir=6 it=3 ii=3 ix=0 ie=0" "$(P $LB RXPOST)"

echo "== go-red R10 exemption: the exec drop rendered without its infra clause"
LB=r10ni; RUNOUT=$(runit $LB "$W/g-r10ni/ruleset.nft" "$W/g-r10ni/plan.json" "$M8" 0 2); printf '%s\n' "$RUNOUT" | grep '^RAW'; arm $LB.run rc=0 "$(tail -1 <<<"$RUNOUT")"
arm $LB.gored_infra_pair_unreachable dropped "$(dropped "$(P $LB BI_exec_infra_pair_tcp)")"
arm $LB.gored_infra_stream_noflush_no_bytes "0 ERRTIMEOUT" "$(pre "$(P $LB F7_fwd_infra_stream_noflush)") $(grep -o 'post=[A-Z0-9]*' <<<"$(P $LB F7_fwd_infra_stream_noflush)" | cut -d= -f2)"
arm $LB.allow_target_still_open OPEN "$(w1 "$(P $LB B1_exec_allow_tcp)")"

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
# s4e8: this go-red read `OPEN OPEN rc=0` on the D probes until fwd_return's
# source drop landed; the drop cuts the REPLIES here too, so the round trips
# read dropped although exec's packets are DELIVERED to the competition. The
# arrival counters read that delivery (and the arm that counted "any D line
# not dropped" is gone: the DNS uid's `ERR 1` line always satisfied it).
arm $LB.gored_d_exec_packets_arrive_after_flush "1 1 1" "$(arrnz "$(P $LB DA_exec_arrivals_after_flush)")"
arm $LB.d_round_trips_read_dropped_by_the_return_drop "dropped dropped dropped" "$(dropped "$(P $LB D_exec_allow_tcp)") $(dropped "$(P $LB D_exec_allow_udp)") $(dropped "$(P $LB D_exec_allow_icmp)")"

echo "== go-red gr2: the c61ff32 egress scope and front-out (N1/R3 and R2 cures removed)"
LB=gr2; RUNOUT=$(runit $LB "$W/g-gr2/ruleset.nft" "$W/g-gr2/plan.json" "$M4" 0); printf '%s\n' "$RUNOUT" | grep '^RAW'; arm $LB.run rc=0 "$(tail -1 <<<"$RUNOUT")"
Bnet $LB reach
arm $LB.a2_exec_internet_open OPEN "$(w1 "$(P $LB A2_exec_internet)")"
arm $LB.gored_c3_orph_close_flows flows "$(flows "$(P $LB C3_orph_close_after_flush)")"
arm $LB.gored_c4_orph_kill_flows flows "$(flows "$(P $LB C4_orph_kill_after_flush)")"
# the kept socket stays cut by the skuid rules: each layer reads on its own
arm $LB.c1_kept_socket_still_zero 0 "$(post "$(P $LB C1_stream_front_to_exec)")"

echo "== netdev second drop (Shielding item 3): both TCP-ONLY forward drops removed"
LB=nd; RUNOUT=$(runit $LB "$W/g-nd/ruleset.nft" "$W/g-nd/plan.json" "$M5" 0); printf '%s\n' "$RUNOUT" | grep '^RAW'; arm $LB.run rc=0 "$(tail -1 <<<"$RUNOUT")"
arm $LB.b1_exec_allow_tcp_still_dropped dropped "$(dropped "$(P $LB B1_exec_allow_tcp)")"
arm $LB.b2_exec_allow_udp_still_dropped dropped "$(dropped "$(P $LB B2_exec_allow_udp)")"
arm $LB.b3_exec_allow_icmp_still_dropped dropped "$(dropped "$(P $LB B3_exec_allow_icmp)")"
arm $LB.b17_exec_compinet_tcp_still_dropped dropped "$(dropped "$(P $LB B17_exec_compinet_tcp)")"
arm $LB.a2_exec_internet_open OPEN "$(w1 "$(P $LB A2_exec_internet)")"
echo "== go-red nd0: and the netdev reverted to the c61ff32 shape"
LB=nd0; RUNOUT=$(runit $LB "$W/g-nd0/ruleset.nft" "$W/g-nd0/plan.json" "$M6" 0); printf '%s\n' "$RUNOUT" | grep '^RAW'; arm $LB.run rc=0 "$(tail -1 <<<"$RUNOUT")"
arm $LB.gored_b123_reach "OPEN OPEN rc=0" "$(w1 "$(P $LB B1_exec_allow_tcp)") $(w1 "$(P $LB B2_exec_allow_udp)") $(P $LB B3_exec_allow_icmp)"

if [ "$BAD" -gt 0 ] && [ -n "${TR_KEEP:-}" ]; then cp "$W"/run-*.out "$TR_KEEP"/ 2>/dev/null; fi
V=PASS; [ $BAD -eq 0 ] || V=FAIL
echo "TCP-REACH-SMOKE verdict=$V arms=$ARMS mismatches=$BAD"
exit $(( BAD > 100 ? 100 : BAD ))

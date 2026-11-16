#!/usr/bin/env bash
# tcp-helper-smoke: rootless smoke of sw-tcp-helper.py, the jumpbox end of the
# TCP-ONLY front (s4e7 A2a, STANDALONE: no sw-tunnel, bootstrap, unit, apply,
# generator, verify or watchdog).
#
# One private user + mount + net + pid namespace (uid 0 = you, uids 1 and 2 =
# two of your subordinate ids). Inside it the driver builds three network
# namespaces: L (the laptop: the REAL sw-socks front, as uid 2), J (the
# jumpbox: the REAL helper, as uid 1, in its own mount namespace with fixture
# /etc/hosts, nsswitch and resolv.conf and a counting fixture DNS server; and
# the forward stand-in that satisfies the front's SO_PEERCRED check) and T
# (the targets, echo listeners counting accepts). Only loopback, veth and
# dummy links exist, so nothing can reach a real host. Driver:
# tcp-helper-smoke.py; client: socks-client.py.
#
# Every arm prints ARM ... ok|MISMATCH; every go-red applies one control
# removal to a scratch copy of sw-tcp-helper.py (or of sw-socks.py, where
# named) inside the namespace (never the repo), shows it LANDED (the build the
# helper's HELLO or the front's status reports is the mutant's sha256), and
# prints GORED ... clean="..." mutant="..." bites|DOES-NOT-BITE.
# The pid namespace dies with the driver, so nothing it started can outlive it.
#
# Connects are read at the target too: an AF_PACKET SYN counter on T's link
# (and on J's lo), so a SYN that is reset before its handshake still counts.
#
# Connects in flight are read at the target too (inflight: a SYN never
# answered, its kernel retransmit counted). Three groups also run a
# fault-injected scratch copy, never the shipped code: nlslow (a slow netlink
# answer at the SYN), step8 (a slow netlink answer after the connect) and
# clamp.error (one raise in the tick clamp). The fixture DNS also answers over
# TCP, for an answer too large for UDP.
#
# Frames are version 2 (s4e8 W2: Pentest L1 + Shielding FL9): the driver
# sends the helper a KEY over its stdin, answers each SWC2 challenge with a
# MACed SWT2 and checks each SWR2's MAC; the front reads the same key from a
# fixture TUNNEL_CRED. Groups auth and imperson arm the authentication.
#
# imperson also reads J's socket table at the helper's BYE (nothing listens on
# its port by then) and takes the port with a bounded wait, never a fixed one;
# caps.preauth fixes the helper's accept order by reading each connection's
# challenge before opening the next (Pentest F-5).
#
# Usage: tcp-helper-smoke.sh [group,...]   (sb3 names w5a tierb race nlslow
#        step8 inflight clamp g1stale g1exit g1end g1eof consts frames ctrl
#        local order recheck caps timing diff scope auth imperson; default all)
# Last line: TCP-HELPER-SMOKE verdict=PASS|FAIL arms=<n> mismatches=<n>
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
G=$(cd "$HERE/.." && pwd)
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
mkdir "$W/src" "$W/dev"
cp "$G/sw-socks.py" "$G/swwindow.py" "$G/swcommon.py" "$G/sw-tcp-helper.py" "$G/sw-tunnel" "$W/src/"
cp "$G/../roe-lint.py" "$W/src/"          # read only for its ABSOLUTE_FLOOR (diff.floors), never run
cp "$HERE/socks-client.py" "$HERE/tcp-helper-smoke.py" "$W/dev/"
U=$(id -un)
SU=$(awk -F: -v u="$U" '$1==u{print $2; exit}' /etc/subuid)
SG=$(awk -F: -v u="$U" '$1==u{print $2; exit}' /etc/subgid)
if [ -z "$SU" ] || [ -z "$SG" ]; then
  echo "TCP-HELPER-SMOKE verdict=FAIL arms=0 mismatches=1 reason=no_subordinate_ids"
  exit 1
fi
timeout 1500 unshare --map-users=0:"$(id -u)":1 --map-users=1:"$SU":2 \
  --map-groups=0:"$(id -g)":1 --map-groups=1:"$SG":2 \
  --mount --net --pid --fork --kill-child --mount-proc \
  python3 -I "$W/dev/tcp-helper-smoke.py" "$W/src" "$W/dev" "${1:-}" 2>"$W/err" | tee "$W/out"
if ! tail -n 1 "$W/out" | grep -q '^TCP-HELPER-SMOKE verdict='; then
  sed -n '1,20p' "$W/err" | sed 's/^/driver-stderr: /'
  echo "TCP-HELPER-SMOKE verdict=FAIL arms=0 mismatches=1 reason=driver_died"
  exit 1
fi
tail -n 1 "$W/out" | grep -q '^TCP-HELPER-SMOKE verdict=PASS '

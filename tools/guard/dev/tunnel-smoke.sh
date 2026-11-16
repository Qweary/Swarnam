#!/usr/bin/env bash
# tunnel-smoke: rootless smoke of sw-tunnel (s4e8 W2), with REAL ssh against a
# REAL user-level sshd, the REAL sw-tcp-helper started by sw-tunnel's stdin
# bootstrap, and the REAL sw-socks front in front of it.
#
# One private user + mount + net + pid namespace: uid 0 = you (root of the
# root-owned inputs), and four of your subordinate ids: 1 the jumpbox
# account (`op`), 2 the front (`swtcp`), 3 the laptop operator (`lop`, who
# runs sw-tunnel), 4 sshd's privilege-separation user. Network namespaces:
# L (the wrapper's: sw-tunnel, the front, the clients), J (the jumpbox: sshd
# on its link address and the helper) and T (the targets, echo listeners
# counting accepts). Only loopback and veth links exist, so nothing can reach
# a real host; ssh never leaves the namespace. Driver: tunnel-smoke.py.
#
# Every arm prints ARM ... ok|MISMATCH; every go-red applies one control
# removal to a scratch copy of sw-tunnel inside the namespace (never the
# repo), shows it LANDED (the build sw-tunnel prints is the mutant's sha256
# and the anchor matched exactly as many times as stated), and prints
# GORED ... clean="..." mutant="..." bites|DOES-NOT-BITE.
# The pid namespace dies with the driver, so nothing it started can outlive it.
#
# Usage: tunnel-smoke.sh [group,...]   (consts status contract refuse bootstrap
#        up b5 forward drop pdeath closed closebound wedge mode stop hostile own
#        lcheck rc dumpable cap parser dataprobe pcmd envnl swap g7 probe envsplit nonreg stopstart, and
#        one per channel kind: kfwd kx11 kagent ktun kgss klocal kenv krcmd ktty
#        kctl; default all)
# pcmd: a configured ProxyCommand is refused (Pentest F-1). envnl: a variable
# with a control character is kept from `ssh -G` (F-2). swap: a forward swapped
# under FWD_SOCK's name is seen by its inode (F-3). g7: CertificateFile, ${VAR}
# in a key path and a non-default algorithm list are carried (G7, F-4), against
# a second sshd that speaks one cipher. probe: the data probe has one deadline
# (Shielding N-1). rc.preload asserts a WARNING now, not a refusal (G6).
# envsplit: a ${...} split across two variables is refused (Pentest W2 finding 4).
# nonreg: a FIFO in any of the four file keys, a %-token path included, is refused
# at once instead of holding the start (Pentest W2 finding 1). stopstart: a stop
# signal, or --stop, ends a start held in its HELLO wait or its forward probe
# within 5 s (Pentest W2 finding 2).
# envnl.unrelated: a dropped variable's name is not on stderr when the alias
# resolves; no routine line shares the dumpable WARN's prefix (Shielding B-2).
# Needs gcc as well (rc.preload builds a no-op prctl to preload): without it
# that arm reads so=NOT-BUILT, a MISMATCH.
# sw-tunnel's root-owned inputs sit under its code constant PREFIX; the driver
# patches that one line in ITS copy (there is no option for it, FL-8).
# Last line: TUNNEL-SMOKE verdict=PASS|FAIL arms=<n> mismatches=<n>
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
G=$(cd "$HERE/.." && pwd)
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
mkdir "$W/src" "$W/dev"
cp "$G/sw-tunnel" "$G/sw-socks.py" "$G/sw-tcp-helper.py" "$G/swwindow.py" "$G/swcommon.py" "$G/swhost.py" "$W/src/"
cp "$HERE/socks-client.py" "$HERE/tunnel-smoke.py" "$W/dev/"
U=$(id -un)
SU=$(awk -F: -v u="$U" '$1==u{print $2; exit}' /etc/subuid)
SG=$(awk -F: -v u="$U" '$1==u{print $2; exit}' /etc/subgid)
if [ -z "$SU" ] || [ -z "$SG" ]; then
  echo "TUNNEL-SMOKE verdict=FAIL arms=0 mismatches=1 reason=no_subordinate_ids"
  exit 1
fi
if [ ! -x /usr/sbin/sshd ] || ! command -v ssh >/dev/null; then
  echo "TUNNEL-SMOKE verdict=FAIL arms=0 mismatches=1 reason=no_openssh"
  exit 1
fi
timeout 2700 unshare --map-users=0:"$(id -u)":1 --map-users=1:"$SU":4 \
  --map-groups=0:"$(id -g)":1 --map-groups=1:"$SG":4 \
  --mount --net --pid --fork --kill-child --mount-proc \
  python3 -I "$W/dev/tunnel-smoke.py" "$W/src" "$W/dev" "${1:-}" 2>"$W/err" | tee "$W/out"
if ! tail -n 1 "$W/out" | grep -q '^TUNNEL-SMOKE verdict='; then
  sed -n '1,30p' "$W/err" | sed 's/^/driver-stderr: /'
  echo "TUNNEL-SMOKE verdict=FAIL arms=0 mismatches=1 reason=driver_died"
  exit 1
fi
tail -n 1 "$W/out" | grep -q '^TUNNEL-SMOKE verdict=PASS '

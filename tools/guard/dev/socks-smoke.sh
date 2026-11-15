#!/usr/bin/env bash
# socks-smoke: rootless smoke of sw-socks.py, the TCP-ONLY SOCKS front
# (s4e7 A2a, STANDALONE: no unit, apply, generator, verify or watchdog).
#
# One private user + mount + net + pid namespace (uid 0 = you, uids 1 and 2 =
# two of your subordinate ids, only loopback, /run a private tmpfs so the
# front's code-constant forward path needs no knob). Driver: socks-smoke.py;
# stub helper: socks-stub-helper.py (permissive, counts SWT1 frames); client:
# socks-client.py. Targets are echo listeners that count accepts and bytes.
#
# Every arm prints ARM ... ok|MISMATCH; every go-red applies one control
# removal to a scratch copy of sw-socks.py inside the namespace (never the
# repo), shows it LANDED (the front's status `build` is the mutant's sha256),
# and prints GORED ... clean="..." mutant="..." bites|DOES-NOT-BITE.
# The pid namespace dies with the driver, so nothing it started can outlive it.
#
# Frames are version 2 (s4e8 W2): the stub answers with SWC2/SWR2 under the
# smoke's key; the front reads that key, the master's pid and the helper's
# nonce from a fixture TUNNEL_CRED. Groups peer (Geiger N-1), auth (Pentest
# L1, Shielding FL9) and cred (the credential's checks) are new.
#
# Usage: socks-smoke.sh [group,...]   (layer1 expired impostor early corpus
#        slowloris exhaust scope tierb reply status noknob ring heartbeat
#        parse fifo pending accounting peer auth cred; default all)
# Last line: SOCKS-SMOKE verdict=PASS|FAIL arms=<n> mismatches=<n>
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
G=$(cd "$HERE/.." && pwd)
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
mkdir "$W/src" "$W/dev"
cp "$G/sw-socks.py" "$G/swwindow.py" "$G/swcommon.py" "$W/src/"
cp "$HERE/socks-client.py" "$HERE/socks-smoke.py" "$HERE/socks-stub-helper.py" "$W/dev/"
U=$(id -un)
SU=$(awk -F: -v u="$U" '$1==u{print $2; exit}' /etc/subuid)
SG=$(awk -F: -v u="$U" '$1==u{print $2; exit}' /etc/subgid)
if [ -z "$SU" ] || [ -z "$SG" ]; then
  echo "SOCKS-SMOKE verdict=FAIL arms=0 mismatches=1 reason=no_subordinate_ids"
  exit 1
fi
timeout 900 unshare --map-users=0:"$(id -u)":1 --map-users=1:"$SU":2 \
  --map-groups=0:"$(id -g)":1 --map-groups=1:"$SG":2 \
  --mount --net --pid --fork --kill-child --mount-proc \
  python3 -I "$W/dev/socks-smoke.py" "$W/src" "$W/dev" "${1:-}" 2>"$W/err" | tee "$W/out"
if ! tail -n 1 "$W/out" | grep -q '^SOCKS-SMOKE verdict='; then
  sed -n '1,20p' "$W/err" | sed 's/^/driver-stderr: /'
  echo "SOCKS-SMOKE verdict=FAIL arms=0 mismatches=1 reason=driver_died"
  exit 1
fi
tail -n 1 "$W/out" | grep -q '^SOCKS-SMOKE verdict=PASS '

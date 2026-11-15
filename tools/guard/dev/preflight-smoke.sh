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
fx flagged 'ROUTE default eth0\nROUTE 192.0.2.0/24 eth0\nROUTE 203.0.113.128/25 docker0\n' 'COTENANTS uids=3 hidepid=n same_user_sessions=1'
fx clean 'ROUTE default eth0\nROUTE 192.0.2.0/24 eth0\n' 'COTENANTS uids=0 hidepid=y same_user_sessions=2'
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
p = sys.argv[1]; s = open(p).read(); a = "        if n.version == 4 and any(n.overlaps(a) for a in allow):\n"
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
arm cot.counted "3 ps 1" "$(tok "$out" jb_cotenants) $(tok "$out" jb_cotenants_basis) $(tok "$out" jb_same_user_sessions)"
out=$(pf "$SRC/sw-preflight" clean | tail -1)
arm cot.hidepid_named "0 ps_hidepid 2" "$(tok "$out" jb_cotenants) $(tok "$out" jb_cotenants_basis) $(tok "$out" jb_same_user_sessions)"
# a jumpbox script without the line (an older one): unknown, never 0
out=$(pf "$SRC/sw-preflight" uplink | tail -1)
arm cot.absent_reads_unknown "unknown none unknown" "$(tok "$out" jb_cotenants) $(tok "$out" jb_cotenants_basis) $(tok "$out" jb_same_user_sessions)"

echo "== the real jumpbox-l3.sh --check, in this netns playing the jumpbox"
ip link set lo up
ip link add eth0 type dummy; ip addr add 192.0.2.20/24 dev eth0; ip link set eth0 up
ip route add default via 192.0.2.1 dev eth0
ip link add br-fx type dummy; ip addr add 203.0.113.129/25 dev br-fx; ip link set br-fx up
chk=$(bash "$SRC/jumpbox-l3.sh" --check 2>/dev/null)
arm real.route_lines "1 1" "$(grep -c '^ROUTE default eth0$' <<<"$chk") $(grep -c '^ROUTE 203.0.113.128/25 br-fx$' <<<"$chk")"
arm real.cotenants_line 1 "$(grep -Ec '^COTENANTS uids=([0-9]+|unknown) hidepid=[yn] same_user_sessions=([0-9]+|unknown)$' <<<"$chk")"
out=$(SHIM_REAL=1 pf "$SRC/sw-preflight" none); last=$(tail -1 <<<"$out")
arm real.preflight_flags_bridge "1 1" "$(tok "$last" jb_local_in_allow) $(grep -c 'PREFLIGHT WARN jb_local_in_allow=1: .*203.0.113.128/25 dev br-fx' <<<"$out")"

PINNED_ARMS=12
V=PASS; { [ $BAD -eq 0 ] && [ "$ARMS" -eq "$PINNED_ARMS" ]; } || V=FAIL
echo "PREFLIGHT-SMOKE verdict=$V arms=$ARMS pinned=$PINNED_ARMS mismatches=$BAD"
[ "$ARMS" -ne "$PINNED_ARMS" ] && [ $BAD -eq 0 ] && BAD=1
exit $(( BAD > 100 ? 100 : BAD ))

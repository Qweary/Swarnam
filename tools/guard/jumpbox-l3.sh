#!/usr/bin/env bash
# jumpbox-l3.sh: L3 tunnel endpoint on the jumpbox (unit C8, s4e2 slice 1).
#
# Run BY THE OPERATOR over the operator's own existing ssh access. The laptop
# prints the exact line with `sudo sw-guard l3-cmd --jumpbox <alias>`:
#
#   ssh <alias> 'sudo bash -s -- --peer <laptop key> --allow <cidr,...> [--deny <cidr,...>]' < jumpbox-l3.sh
#     success: SW-L3 verdict=PASS key=<line>      (give the key line to `sudo sw-guard l3-peer`)
#   ssh <alias> 'sudo bash -s -- --teardown' < jumpbox-l3.sh
#     success: SW-L3 teardown verdict=PASS residue=0
#   ssh <alias> 'bash -s -- --check' < jumpbox-l3.sh      (read-only, no root)
#   add --dry-run to setup or teardown to print the actions and change nothing.
#
# What it changes, exactly (design S4E-DESIGN.md 1.2, Q10): one WireGuard
# interface, one nft table (inet sw_l3), the IPv4 forwarding switch, and a
# state directory under /run (tmpfs, gone at reboot like the rest). Teardown
# restores the recorded prior forwarding value and counts what is left.
# It NEVER touches a password, key, account, sshd setting or access rule; it
# reads and writes nothing under /etc, nothing in any home directory.
#
# The laptop's filter is the boundary (design 1.1); this table is the second
# layer: from the tunnel only allow minus deny is forwarded, and inbound from
# targets reaches the laptop only for allow minus deny sources, only when no
# local socket on the jumpbox owns the packet (D1-A socket lookup, F25), so
# any jumpbox service, now or later, keeps its own connections.
#
# Value-free: no addresses are written here; the tunnel link plan below is
# link-local and never a target. Exit: 0 PASS, 1 FAIL, 3 USAGE.
set -u
umask 077

TUN=swwg0
TABLE=sw_l3
STATE=/run/sw-l3
PORT=51820
JB_TUN=169.254.74.1
LAPTOP_TUN=169.254.74.2
TUN_PLEN=30
OVERHEAD=80          # WireGuard over IPv6 worst case; over IPv4 it is 60
MODE=setup
DRY=0
PEER=""; ALLOW=""; DENY=""; CF_IF=""

say()  { printf '%s\n' "$*"; }
fail() { say "SW-L3 verdict=FAIL reason=$1"; exit 1; }
tfail() { say "SW-L3 teardown verdict=FAIL reason=$1 residue=${2:-unknown}"; exit 1; }
run() { # every state change goes through here, so --dry-run is complete
  if [ "$DRY" = 1 ]; then say "DRY $*"; return 0; fi
  "$@"
}

while [ $# -gt 0 ]; do
  case "$1" in
    --peer) PEER="${2:-}"; shift 2 ;;
    --allow) ALLOW="${2:-}"; shift 2 ;;
    --deny) DENY="${2:-}"; shift 2 ;;
    --port) PORT="${2:-}"; shift 2 ;;
    --cf-if) CF_IF="${2:-}"; shift 2 ;;
    --teardown) MODE=teardown; shift ;;
    --check) MODE=check; shift ;;
    --dry-run) DRY=1; shift ;;
    *) say "SW-L3 verdict=USAGE unknown=$(printf '%s' "$1" | tr -c 'A-Za-z0-9_-' _ | cut -c1-24)"; exit 3 ;;
  esac
done

# ---------------------------------------------------------------- inputs ---
CIDR_RE='^([0-9]{1,3}\.){3}[0-9]{1,3}(/[0-9]{1,2})?$'
KEY_RE='^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$'
check_cidrs() { # name list
  local x
  [ -z "$2" ] && return 0
  for x in ${2//,/ }; do
    [[ "$x" =~ $CIDR_RE ]] || fail "bad_$1_entry"
  done
}

tools_missing() {
  local t m=""
  for t in ip nft wg sysctl; do command -v "$t" >/dev/null 2>&1 || m="$m${m:+,}$t"; done
  printf '%s' "$m"
}

residue_count() { # what this script would leave behind, counted
  local n=0 prior=""
  ip link show "$TUN" >/dev/null 2>&1 && n=$((n+1))
  nft list table inet "$TABLE" >/dev/null 2>&1 && n=$((n+1))
  [ -d "$STATE" ] && n=$((n+1))
  if [ -n "${1:-}" ]; then
    [ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" = "$1" ] || n=$((n+1))
  fi
  printf '%s' "$n"
}

# ----------------------------------------------------------------- check ---
if [ "$MODE" = check ]; then
  m=$(tools_missing)
  mod=n
  { [ -d /sys/module/wireguard ] || modinfo wireguard >/dev/null 2>&1; } && mod=y
  py=n; command -v python3 >/dev/null 2>&1 && py=y
  res=0
  ip link show "$TUN" >/dev/null 2>&1 && res=$((res+1))
  nft list table inet "$TABLE" >/dev/null 2>&1 && res=$((res+1))   # readable as root only; 0 otherwise
  [ -d "$STATE" ] && res=$((res+1))
  sud=none
  if [ "$(id -u)" = 0 ]; then sud=root
  elif command -v sudo >/dev/null 2>&1; then
    if sudo -n true >/dev/null 2>&1; then sud=nopasswd
    elif sudo -n -l 2>&1 | grep -q 'password is required'; then sud=password; fi
  fi
  # every IPv4 address of this host (F17: all of them go in the laptop's deny set)
  ip -4 -o addr show 2>/dev/null | sed -n 's/.* inet \([0-9.]*\)\/.*/ADDR \1/p'
  # s4e8 W1 (Pentest N2): IPv4 routes, destination and device only, so the
  # laptop can flag a jumpbox-local subnet (a container bridge) that lies
  # inside allow. W1 fix (Pentest W1-4): EVERY table (`table all`: wg-quick
  # and Tailscale keep theirs outside main), and each `nexthop ... dev X` line
  # of a multipath route as its own ROUTE line. A route outside the main
  # table carries its table as a third field. Route TYPES other than unicast
  # (local, broadcast, unreachable, blackhole...) are not printed: the
  # jumpbox's own addresses are the ADDR lines.
  ip -4 route show table all 2>/dev/null | awk '
    /^[0-9.\/]+ |^default / { dst = $1; tbl = ""
      for (i = 2; i < NF; i++) if ($i == "table") tbl = $(i + 1)
      if (tbl == "main") tbl = ""
      d = ""; for (i = 2; i < NF; i++) if ($i == "dev") d = $(i + 1)
      if (d != "") print "ROUTE " dst " " d (tbl != "" ? " " tbl : "")
      next }
    /^[ \t]+nexthop / { if (dst == "") next
      d = ""; for (i = 1; i < NF; i++) if ($i == "dev") d = $(i + 1)
      if (d != "") print "ROUTE " dst " " d (tbl != "" ? " " tbl : "")
      next }
    { dst = "" }'
  # s4e8 W1 (Pentest A2 gate, L-T7 moved into preflight): co-tenants, counted
  # read-only from ps only. W1 fix (Shielding F3, Pentest W1-4):
  #   login_uids     distinct uids at or above UID_MIN (login.defs, else 1000),
  #                  not 65534 (nobody) and not this account, that own a
  #                  process this account can see: system daemons are not
  #                  counted; a lower bound when /proc has hidepid
  #   same_uid_sids  distinct session ids, other than this check's own, that
  #                  hold a process of THIS account: every ssh connection is
  #                  its own session, -T, -N and scp included (who/utmp logs
  #                  only pty logins). A user service manager (systemd --user)
  #                  is a session too, so this is an upper bound on other
  #                  logins of the same account, not a count of them.
  umin=$(awk '$1 == "UID_MIN" && $2 ~ /^[0-9]+$/ { print $2; exit }' /etc/login.defs 2>/dev/null)
  [ -n "$umin" ] || umin=1000
  me=$(id -u)
  ct=unknown; command -v ps >/dev/null 2>&1 && ct=$(ps -eo uid= 2>/dev/null | awk -v me="$me" -v m="$umin" \
    '$1 ~ /^[0-9]+$/ && $1 + 0 >= m + 0 && $1 != 65534 && $1 != me' | sort -u | wc -l)
  hp=n; grep -Eqs '^[^ ]+ /proc proc [^ ]*hidepid=' /proc/mounts && hp=y
  ss=unknown
  if command -v ps >/dev/null 2>&1; then
    mysid=$(ps -o sid= -p $$ 2>/dev/null | tr -d ' ')
    ss=$(ps -o sid= -u "$me" 2>/dev/null | tr -d ' ' | awk -v s="$mysid" '$1 ~ /^[0-9]+$/ && $1 != s && $1 != 0' | sort -u | wc -l)
  fi
  say "COTENANTS login_uids=$ct uid_min=$umin hidepid=$hp same_uid_sids=$ss"
  say "TIME $(date +%s)"
  say "SW-L3 check tools=${m:-ok} wg_module=$mod python=$py sudo=$sud residue=$res"
  exit 0
fi

[ "$(id -u)" = 0 ] || fail not-root

# -------------------------------------------------------------- teardown ---
if [ "$MODE" = teardown ]; then
  prior=""
  if [ -r "$STATE/prior" ]; then
    prior=$(sed -n 's/^ip_forward=\([01]\)$/\1/p' "$STATE/prior")
  fi
  ip link show "$TUN" >/dev/null 2>&1 && run ip link del "$TUN"
  nft list table inet "$TABLE" >/dev/null 2>&1 && run nft delete table inet "$TABLE"
  [ -n "$prior" ] && run sysctl -q -w net.ipv4.ip_forward="$prior"
  [ -d "$STATE" ] && run rm -rf "$STATE"
  if [ "$DRY" = 1 ]; then say "SW-L3 teardown dry-run prior_forward=${prior:-none}"; exit 0; fi
  r=$(residue_count "$prior")
  [ "$r" = 0 ] || tfail residue "$r"
  say "SW-L3 teardown verdict=PASS residue=0 ip_forward=${prior:-unchanged}"
  exit 0
fi

# ----------------------------------------------------------------- setup ---
[[ "$PEER" =~ $KEY_RE ]] || fail bad_or_missing_peer_key
[ -n "$ALLOW" ] || fail missing_allow_set
check_cidrs allow "$ALLOW"
check_cidrs deny "$DENY"
[[ "$PORT" =~ ^[0-9]{1,5}$ ]] && [ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] || fail bad_port
m=$(tools_missing); [ -z "$m" ] || fail "no-tools:$m"
r=$(residue_count)
[ "$r" = 0 ] || fail "residue_present:$r run --teardown first"

prior=$(cat /proc/sys/net/ipv4/ip_forward) || fail cannot_read_forwarding
first=${ALLOW%%,*}; first=${first%%/*}
# competition-facing source address and interface, as routed to the first target
route=$(ip -4 -o route get "$first" 2>/dev/null) || fail no_route_to_targets
cf_addr=$(sed -n 's/.* src \([0-9.]*\).*/\1/p' <<<"$route")
[ -n "$CF_IF" ] || CF_IF=$(sed -n 's/.* dev \([^ ]*\).*/\1/p' <<<"$route")
[ -n "$cf_addr" ] && [ -n "$CF_IF" ] || fail no_competition_source_address
mtu_of() { local m; m=$(ip -o link show dev "$1" 2>/dev/null | sed -n 's/.* mtu \([0-9]*\).*/\1/p'); printf '%s' "${m:-1500}"; }
cf_mtu=$(mtu_of "$CF_IF")
up_if=$(ip -4 -o route show default 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -1)
up_mtu=$(mtu_of "${up_if:-$CF_IF}")
mtu=$(( (up_mtu < cf_mtu ? up_mtu : cf_mtu) - OVERHEAD ))
[ "$mtu" -ge 1280 ] || mtu=1280

elems() { [ -n "$1" ] && printf 'elements = { %s }' "${1//,/, }"; }
fwd_off_drop=""
[ "$prior" = 0 ] && fwd_off_drop="        drop"      # F18: forwarding was off; enabling it opens nothing else
RULES=$(cat <<EOF
table inet $TABLE
delete table inet $TABLE
table inet $TABLE {
    set allow4 { type ipv4_addr; flags interval; $(elems "$ALLOW") }
    set deny4 { type ipv4_addr; flags interval; $(elems "$DENY") }
    chain pre_nat {
        type nat hook prerouting priority dstnat + 10; policy accept;
        iifname "$TUN" return
        fib daddr type != local return
        ip saddr != @allow4 return
        ip saddr @deny4 return
        meta l4proto { tcp, udp } socket transparent 0 return
        meta l4proto { tcp, udp } socket transparent 1 return
        meta l4proto { tcp, udp } dnat ip to $LAPTOP_TUN
    }
    chain forward {
        type filter hook forward priority filter - 10; policy accept;
        iifname "$TUN" goto from_tun
        oifname "$TUN" goto to_tun
$fwd_off_drop
    }
    chain from_tun {
        ct state invalid drop
        ip saddr != $LAPTOP_TUN drop
        ip daddr @deny4 drop
        ip daddr != @allow4 drop
        tcp flags syn tcp option maxseg size set rt mtu
        accept
    }
    chain to_tun {
        ct state invalid drop
        ip saddr @deny4 drop
        ct state established,related accept
        ct status dnat ip saddr @allow4 accept
        drop
    }
    chain post_nat {
        type nat hook postrouting priority srcnat + 10; policy accept;
        iifname "$TUN" oifname != "$TUN" masquerade
    }
}
EOF
)
if [ "$DRY" = 0 ]; then
  printf '%s\n' "$RULES" | nft -c -f - >/dev/null 2>&1 || fail nft_check_failed
fi
run mkdir -p "$STATE"
if [ "$DRY" = 0 ]; then
  printf 'ip_forward=%s\n' "$prior" > "$STATE/prior" || fail cannot_record_prior
fi
undo() { ip link del "$TUN" 2>/dev/null; nft delete table inet "$TABLE" 2>/dev/null
         sysctl -q -w net.ipv4.ip_forward="$prior" 2>/dev/null; rm -rf "$STATE"; fail "$1"; }
if [ "$DRY" = 1 ]; then
  say "DRY wg genkey > $STATE/key"
  pub=DRYRUNDRYRUNDRYRUNDRYRUNDRYRUNDRYRUNDRYRUN0=
else
  wg genkey > "$STATE/key" || undo keygen_failed
  pub=$(wg pubkey < "$STATE/key") || undo keygen_failed
fi
run ip link add "$TUN" type wireguard || undo wireguard_link_unavailable
run wg set "$TUN" private-key "$STATE/key" listen-port "$PORT" peer "$PEER" allowed-ips "$LAPTOP_TUN/32" || undo wg_set_failed
run ip addr add "$JB_TUN/$TUN_PLEN" dev "$TUN" || undo addr_failed
run ip link set "$TUN" mtu "$mtu" up || undo link_up_failed
if [ "$DRY" = 1 ]; then
  say "DRY nft -f - <<table inet $TABLE ($(grep -c '' <<<"$RULES") lines)>>"
else
  printf '%s\n' "$RULES" | nft -f - || undo nft_load_failed
fi
run sysctl -q -w net.ipv4.ip_forward=1 || undo forwarding_failed
key="l3v1:$pub:$PORT:$mtu:$cf_addr:$JB_TUN:$LAPTOP_TUN"
if [ "$DRY" = 1 ]; then say "SW-L3 dry-run prior_forward=$prior cf_if=$CF_IF mtu=$mtu"; exit 0; fi
say "SW-L3 verdict=PASS key=$key"

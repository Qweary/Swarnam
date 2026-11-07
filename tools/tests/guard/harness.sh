#!/usr/bin/env bash
# Rootless harness for the guard suite (design section 7: "Second-uid controls
# and the capability test run rootless (subordinate uids, measured)").
#
# Source it from an arm script, or run it alone:
#   tools/tests/guard/harness.sh selftest   (builds the fixture world, shows a
#                                            reachable and an unreachable arm)
#
# What it provides:
#   harness_reexec "$0" "$@"  re-exec the caller inside:
#       systemd-run --user --scope -p Delegate=yes   (a delegated cgroup subtree
#                                                     for admission arms; skipped
#                                                     with a notice if absent)
#       unshare --map-root-user --map-users/--map-groups (newuidmap/newgidmap,
#                                                     the 65536 subordinate uids)
#               -n -m --propagation private          (a netns playing the host
#                                                     root namespace, own mounts)
#   Inner uids: 0 = the operator/root stand-in; GS_UID_EXEC, GS_UID_AGENT,
#   GS_UID_RUN, GS_UID_RELAY are distinct mapped second uids.
#   harness_world             veth fixtures with documentation addresses:
#       gsinet0  host <-> "inet" netns   203.0.113.12/30  (internet side)
#       gscomp0  host <-> "comp" netns   203.0.113.8/30   (competition side)
#     comp netns answers for the competition fixture hosts (192.0.2.x);
#     inet netns answers for 198.51.100.10 (internet host), 198.51.100.53
#     (DNS upstream) and ALSO a decoy 192.0.2.20, so an arm can prove a
#     competition destination never leaves by the internet interface.
#   fx_count <ns> <daddr>     packets that ARRIVED at <daddr> in fixture <ns>
#   fx_reset                  zero the arrival counters
#   in_fx <ns> <cmd...>       run a command inside a fixture netns
#
# Addresses are RFC 5737 documentation ranges only. No real address appears.

GS_UID_EXEC=${GS_UID_EXEC:-1001}
GS_UID_AGENT=${GS_UID_AGENT:-1002}
GS_UID_RUN=${GS_UID_RUN:-1003}
GS_UID_RELAY=${GS_UID_RELAY:-1004}
export GS_UID_EXEC GS_UID_AGENT GS_UID_RUN GS_UID_RELAY

# Fixture host addresses (competition side), matching fixtures/profile-clean.yaml.
FX_INSCOPE=192.0.2.20       # team range A host
FX_INSCOPE_B=192.0.2.90     # team range B host
FX_RESOLVER=192.0.2.10      # competition resolver (in scope)
FX_FLOOR=192.0.2.1          # derived gateway of 192.0.2.0/26
FX_OFFLIMITS=192.0.2.70     # enumerated off-limits
FX_OOS=192.0.2.80           # declared out of scope
FX_JUMPBOX=192.0.2.200      # jumpbox address (fixtures/jumpbox-addrs.txt)
FX_UNDECLARED=192.0.2.240   # undeclared prefix behind a non-internet interface
FX_INFRA=192.0.2.150        # declared infra endpoint (E4-A team server), not a target
FX_INFRA_PORT=50050         # its declared port
FX_INET_HOST=198.51.100.10  # internet-side host
FX_INET_DNS=198.51.100.53   # declared DNS upstream
FX_COMP_ADDRS="$FX_INSCOPE $FX_INSCOPE_B $FX_RESOLVER $FX_FLOOR $FX_OFFLIMITS $FX_OOS $FX_JUMPBOX $FX_UNDECLARED $FX_INFRA"
export FX_INFRA FX_INFRA_PORT FX_INSCOPE FX_INSCOPE_B FX_RESOLVER FX_FLOOR FX_OFFLIMITS FX_OOS FX_JUMPBOX FX_UNDECLARED FX_INET_HOST FX_INET_DNS

_subrange() {  # prints "<start> <count>" for the invoking user from /etc/subuid
  local f=$1 me; me=$(id -un)
  awk -F: -v u="$me" -v n="$(id -u)" '$1==u||$1==n {print $2, $3; exit}' "$f"
}

# harness_reexec <script> <args...>: no return when it re-execs.
harness_reexec() {
  [ -n "${GS_IN_NS:-}" ] && return 0
  local su sg
  su=$(_subrange /etc/subuid); sg=$(_subrange /etc/subgid)
  if [ -z "$su" ] || [ -z "$sg" ]; then
    echo "HARNESS: no subordinate uid/gid range for $(id -un); second-uid arms cannot bind"
    return 3
  fi
  local cnt=${su#* }; [ "$cnt" -gt 65535 ] && cnt=65535
  local inner=(unshare --map-root-user
               --map-users="1:${su% *}:$cnt" --map-groups="1:${sg% *}:$cnt"
               -n -m --propagation private
               env GS_IN_NS=1 GS_TALLY="$GS_TALLY" bash "$@")
  if [ -z "${GS_NO_SCOPE:-}" ] && command -v systemd-run >/dev/null 2>&1 \
     && systemd-run --user --scope -q true >/dev/null 2>&1; then
    exec systemd-run --user --scope -p Delegate=yes -q env GS_SCOPE=1 "${inner[@]}"
  fi
  exec "${inner[@]}"
}

# The delegated cgroup directory this process sits in (writable inside the
# userns because the outer owner maps to inner root), or empty.
# After harness_cg_leafify the harness itself sits in a leaf below the scope,
# so the scope directory is remembered rather than re-read from /proc/self.
harness_cgroup() {
  local c=${GS_CG_BASE:-}
  [ -n "$c" ] || c=/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup | head -n 1)
  [ -n "${GS_SCOPE:-}" ] && [ -w "$c" ] && printf '%s' "$c"
}

# harness_cg_leafify: move every process of the scope into a leaf
# (<scope>/gs-harness) and enable +pids +memory for the scope's children, the
# shape tools/guard/dev/runner-smoke.sh uses. cgroup v2 refuses to delegate a
# controller from a cgroup that holds processes (no internal processes), so
# without this the runner's request parent cannot get pids/memory and every
# per-request limit is unapplied. Prints the controllers now enabled.
harness_cg_leafify() {
  local base p; base=$(harness_cgroup) || return 1
  [ -n "$base" ] || return 1
  GS_CG_BASE=$base; export GS_CG_BASE
  mkdir -p "$base/gs-harness" || return 1
  for p in $(cat "$base/cgroup.procs"); do echo "$p" >"$base/gs-harness/cgroup.procs" 2>/dev/null; done
  echo "+pids +memory" >"$base/cgroup.subtree_control" 2>/dev/null
  cat "$base/cgroup.subtree_control"
}

# cg_spawn <leaf-name> <cmd...>: start cmd in a leaf cgroup under the scope;
# prints the pid. A process (not this shell) is moved, which is what works.
cg_spawn() {
  local leaf=$1; shift
  local base; base=$(harness_cgroup) || return 1
  [ -n "$base" ] || return 1
  mkdir -p "$base/$leaf" || return 1
  # Start stopped so the move happens before the command does anything.
  ( kill -STOP $BASHPID; exec "$@" ) &
  local p=$!
  local i; for i in 1 2 3 4 5 6 7 8 9 10; do
    grep -q '^State:.*T' "/proc/$p/status" 2>/dev/null && break; sleep 0.05; done
  echo "$p" >"$base/$leaf/cgroup.procs" || { kill -9 "$p"; return 1; }
  kill -CONT "$p"
  printf '%s' "$p"
}

HARNESS_STATE=${HARNESS_STATE:-}

_holder() {  # _holder <name>: a process holding a fresh netns
  unshare -n sleep infinity &
  echo $! >"$HARNESS_STATE/$1.pid"
}
in_fx() { local n=$1; shift; nsenter -t "$(cat "$HARNESS_STATE/$n.pid")" -n "$@"; }

harness_world() {
  [ -n "${GS_IN_NS:-}" ] || { echo "HARNESS: harness_world needs harness_reexec first"; return 3; }
  HARNESS_STATE=$(mktemp -d "${TMPDIR:-/tmp}/gsharness-XXXXXXXX") || return 3
  export HARNESS_STATE
  ip link set lo up
  _holder inet; _holder comp; sleep 0.2
  ip link add gsinet0 type veth peer name gsinet0p || return 3
  ip link add gscomp0 type veth peer name gscomp0p || return 3
  ip link set gsinet0p netns "$(cat "$HARNESS_STATE/inet.pid")"
  ip link set gscomp0p netns "$(cat "$HARNESS_STATE/comp.pid")"
  ip addr add 203.0.113.13/30 dev gsinet0; ip link set gsinet0 up
  ip addr add 203.0.113.9/30 dev gscomp0; ip link set gscomp0 up
  in_fx inet ip link set lo up; in_fx inet ip addr add 203.0.113.14/30 dev gsinet0p
  in_fx inet ip link set gsinet0p up
  in_fx comp ip link set lo up; in_fx comp ip addr add 203.0.113.10/30 dev gscomp0p
  in_fx comp ip link set gscomp0p up
  local a
  for a in $FX_COMP_ADDRS; do in_fx comp ip addr add "$a/32" dev lo; done
  for a in $FX_INET_HOST $FX_INET_DNS $FX_INSCOPE; do in_fx inet ip addr add "$a/32" dev lo; done
  in_fx comp ip route add default via 203.0.113.9
  in_fx inet ip route add default via 203.0.113.13
  ip route add 192.0.2.0/24 via 203.0.113.10
  ip route add default via 203.0.113.14
  sysctl -qw net.ipv4.ip_forward=1 2>/dev/null
  # Arrival counters: one counter rule per fixture address, in each netns.
  for n in inet comp; do
    in_fx "$n" nft add table ip gsfx
    in_fx "$n" nft add chain ip gsfx in '{ type filter hook input priority -300; }'
  done
  for a in $FX_COMP_ADDRS; do in_fx comp nft add rule ip gsfx in ip daddr "$a" counter; done
  for a in $FX_INET_HOST $FX_INET_DNS $FX_INSCOPE; do in_fx inet nft add rule ip gsfx in ip daddr "$a" counter; done
  return 0
}

# fx_count <ns> <daddr>: packets that arrived for <daddr> (renders a number).
fx_count() {
  in_fx "$1" nft list chain ip gsfx in 2>/dev/null \
    | awk -v a="$2" '$0 ~ "daddr "a" " {for(i=1;i<=NF;i++) if($i=="packets"){print $(i+1); exit}}' \
    | grep . || echo 0
}
# fx_reset: rebuild the counter rules. (`nft reset counters` resets named
# counter objects only; these are anonymous rule counters, measured.)
fx_reset() {
  local a
  in_fx comp nft flush chain ip gsfx in; in_fx inet nft flush chain ip gsfx in
  for a in $FX_COMP_ADDRS; do in_fx comp nft add rule ip gsfx in ip daddr "$a" counter; done
  for a in $FX_INET_HOST $FX_INET_DNS $FX_INSCOPE; do in_fx inet nft add rule ip gsfx in ip daddr "$a" counter; done
  [ -n "${FX_EXTRA_COMP:-}" ] && in_fx comp nft add rule ip gsfx in $FX_EXTRA_COMP counter
  return 0
}

harness_teardown() {
  [ -n "$HARNESS_STATE" ] || return 0
  local f; for f in "$HARNESS_STATE"/*.pid; do [ -e "$f" ] && kill "$(cat "$f")" 2>/dev/null; done
  rm -rf "$HARNESS_STATE"
}

# ------------------------------------------------------------- self-test
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  HERE=$(cd "$(dirname "$0")" && pwd)
  case "${1:-}" in
    selftest)
      . "$HERE/lib.sh"
      harness_reexec "$0" "$@" || exit 3
      harness_world || { echo "HARNESS verdict=FAIL world=down"; exit 1; }
      trap harness_teardown EXIT
      fx_reset
      ping -c1 -W1 "$FX_INSCOPE" >/dev/null 2>&1
      reach=$(fx_count comp "$FX_INSCOPE")
      ip route add blackhole 192.0.2.240/32
      ping -c1 -W1 "$FX_UNDECLARED" >/dev/null 2>&1
      unreach=$(fx_count comp "$FX_UNDECLARED")
      uid2=$(setpriv --reuid "$GS_UID_EXEC" --regid "$GS_UID_EXEC" --clear-groups id -u 2>/dev/null)
      cg=$(harness_cgroup); [ -n "$cg" ] && cgok=1 || cgok=0
      ok=0; [ "$reach" = 1 ] && [ "$unreach" = 0 ] && [ "$uid2" = "$GS_UID_EXEC" ] && ok=1
      v=FAIL; [ "$ok" = 1 ] && v=PASS
      echo "HARNESS verdict=$v reach=$reach blackholed=$unreach uid2=${uid2:-none} cgroup=$cgok"
      [ "$ok" = 1 ]; exit $?
      ;;
    *) echo "usage: $0 selftest"; exit 3;;
  esac
fi

#!/usr/bin/env bash
# T3: namespace and ruleset arms (S4E-DESIGN.md r3 R2-R9, R17, S2-S5; addendum
# A1 / S9; Shielding addendum AF1-AF5, AF12; S-FIB-4; Pentest N-4; E4-A
# reachability; round 4: host_out (F1a), declared paths on top of private
# roots and the pseudo-fs refusal (F1b, F5), derived reverse zones (F9)).
# Written from the design, not from tools/guard/sw-ns.py.
#
# Everything runs in the rootless harness (harness.sh): a user + network +
# mount namespace playing the host root namespace, with veth fixtures "inet"
# and "comp" answering for RFC 5737 documentation addresses. Arrival is
# measured at the far end (fx_count), so "dropped" means "0 packets arrived",
# and every drop arm has a sibling arm in the same run that shows arrival.
HERE=$(cd "$(dirname "$0")" && pwd); GS_ROOT=$(cd "$HERE/.." && pwd)
. "$GS_ROOT/lib.sh"; . "$GS_ROOT/bind.sh"; . "$GS_ROOT/harness.sh"

ALL="FX-CLEAN NS-UP R2 R2-OUT R3 R2-E4 R4 R5 SFIB4 R6 R7 R8 R9 R17 R17-DEP F9 AF12 HOSTOUT VIEW VIEW-SHM S2 S3 S4 S5 S9 AF1 AF2 AF3 AF4 AF5"
skip_all() { local c; for c in $ALL; do skip "$c" pass "namespace arm" "$1"; skip "$c" fail "namespace arm" "$1"; done; exit 0; }

if [ -z "${GS_IN_NS:-}" ]; then
  GS_GROUP=T3
  bind_have "$SW_NS"  || { echo; echo "## T3: namespaces"; skip_all "BIND: $SW_NS absent"; }
  bind_have "$SW_GEN" || { echo; echo "## T3: namespaces"; skip_all "BIND: $SW_GEN absent (ruleset source)"; }
fi
harness_reexec "$0" "$@" || exit 3
group T3 "namespaces and ruleset (R2-R9, R17, S2-S5, S9, AF1-AF5, AF12, E4-A)"
harness_world >/dev/null 2>&1 || skip_all "harness world did not build"
T=$(mktemp -d "${TMPDIR:-/tmp}/gsns-XXXXXXXX"); chmod 711 "$T"; ST=$T/run; mkdir -p "$T/log"
# Every fixture process this group starts is tracked by PID (never by name)
# and killed with its descendants on every exit path; the group then reports
# FAIL if any tracked process survived.
FXPIDS=()
_desc() { local p c; for c in $(cat /proc/[0-9]*/stat 2>/dev/null | awk -v p="$1" '$4==p {print $1}'); do _desc "$c"; echo "$c"; done; }
fx_kill_all() {
  local p all=()
  for p in "${FXPIDS[@]}"; do [ -d "/proc/$p" ] && all+=($(_desc "$p") "$p"); done
  for p in "${all[@]}"; do kill "$p" 2>/dev/null; done
  sleep 0.5
  for p in "${all[@]}"; do [ -d "/proc/$p" ] && kill -9 "$p" 2>/dev/null; done
  for p in "${FXPIDS[@]}"; do wait "$p" 2>/dev/null; done
  FX_ALL=("${all[@]}")
}
fx_survivors() { local p n=0; for p in "${FXPIDS[@]}" "${FX_ALL[@]}"; do [ -d "/proc/$p" ] && n=$((n+1)); done; echo $n; }
cleanup() { fx_kill_all; ns_down "$ST" >/dev/null 2>&1; harness_teardown; rm -rf "$T"; [ -n "${RNDIR:-}" ] && rm -rf "$RNDIR"; rm -rf "/dev/shm/gs-ws-$$"; }
trap cleanup EXIT

PROBE=$HERE/probes.py
# qtype_live [<dir to put on PYTHONPATH>]: the product's own
# qtype_allowlist_available() (sw-ns.py), loaded as a module and called, so the
# precondition is MEASURED by the same code the product keys on, never guessed
# and never a flag of ours. Prints 1 (available) or 0.
qtype_live() {
  PYTHONPATH=${1:-} python3 - "$SW_NS" <<'QPY'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("swns_probe", sys.argv[1])
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
print(int(bool(m.qtype_allowlist_available())))
QPY
}
# Probes are fed on stdin, so nothing depends on the repo being in the exec
# mount view (it must not be: B12).
xp()  { ns_exec  "$ST" python3 - "$@" <"$PROBE" 2>&1; }
ap()  { ns_agent "$ST" python3 - "$@" <"$PROBE" 2>&1; }
hp()  { python3 "$PROBE" "$@" 2>&1; }
res() { printf '%s\n' "$1" | sed -n 's/^PROBE .* result=\([^ ]*\).*/\1/p' | tail -n 1; }

# ---- host LSM precondition (U3; the same handling as dev/ns-smoke.sh) ----
# Debian/Kali ship an AppArmor profile `unbound`, attached BY PATH to
# /usr/sbin/unbound, that lets it read only its own trees. Every unbound this
# group starts (the fixture resolvers and sw-ns's two instances) reads its
# config under $T, so with that profile enforced each one dies at start and
# the DNS arms read host state, not the code under test. Probe it and refuse
# by name (exit 3: the suite counts the group FAILED) rather than report a wall
# of failures. SW_NS_SMOKE_UNBOUND=copy runs every unbound from an unattached
# copy of the binary on PATH (the profile does not attach to it) and says so.
UBMODE=system
ubdenied() { # 1 if unbound cannot open a config file under $T
  local d=$T/ubprobe; mkdir -p "$d"; printf 'server:\n  do-daemonize: no\n  use-syslog: no\n' >"$d/conf"; chmod 755 "$d"; chmod 644 "$d/conf"
  timeout 2 unbound -d -c "$d/conf" 2>&1 | grep -c "Could not open $d/conf: Permission denied"
}
if [ "$(ubdenied)" != 0 ]; then
  if [ "${SW_NS_SMOKE_UNBOUND:-}" = copy ]; then
    mkdir -p "$T/bin"; cp "$(command -v unbound)" "$T/bin/unbound"; chmod 755 "$T/bin" "$T/bin/unbound"
    export PATH="$T/bin:$PATH"; UBMODE=copy
    [ "$(ubdenied)" = 0 ] || { echo "T3 verdict=FAIL reason=unbound_lsm_confined_copy_also_denied"; exit 3; }
  else
    echo "T3 verdict=FAIL reason=unbound_lsm_confined remedy: a host AppArmor profile denies unbound its harness config;" \
      "rerun with SW_NS_SMOKE_UNBOUND=copy, or (operator) aa-complain the unbound profile"
    exit 3
  fi
fi
echo "   harness: unbound=$UBMODE$([ "$UBMODE" = copy ] && echo " (confined by a host LSM profile; running an unattached copy $T/bin/unbound)")"

# ---- ruleset from the generator, with the E4-A infra endpoint declared --
sed "s/^infra_endpoints: \[\]/infra_endpoints:\n  - \"$FX_INFRA:$FX_INFRA_PORT\/tcp\"/" \
  "$FX/site-direct.yaml" >"$T/site.yaml"
GEN_PRIOR=$T/prior.json; export GEN_PRIOR; gen_prior "$GEN_PRIOR" >/dev/null 2>&1
gen_run "$T/site.yaml" "$FX/profile-clean.yaml" "$T/gen" "$FX/jumpbox-addrs.txt" >"$T/gen.out" 2>&1
JB=1
if [ ! -s "$(gen_script "$T/gen")" ]; then   # DIRECT may refuse a jumpbox file; retry without
  JB=0; rm -rf "$T/gen"; gen_run "$T/site.yaml" "$FX/profile-clean.yaml" "$T/gen" - >"$T/gen.out" 2>&1
fi
cp "$(gen_script "$T/gen")" "$T/rs.nft"   # a regular file: the loader refuses symlinks
[ -s "$T/rs.nft" ] || skip_all "generator produced no ruleset: $(tail -n 1 "$T/gen.out" | head -c 80)"

# A real host's root mount is shared (systemd); the harness's is private by
# construction. Make it rshared BEFORE the stack comes up, so AF3's "host
# mount made after apply is absent in exec" is tested against the propagation
# a real host has, not against a harness that propagates nothing anyway.
mount --make-rshared / 2>/dev/null

# ---- NS-UP: the stack comes up on a good ruleset, refuses a broken one ---
# The broken-ruleset arm runs first, on a clean host, so it is refused for
# its own reason and not because a stack already holds the link names.
{ cat "$T/rs.nft"; echo "add rule ip gs_nosuch_table gs_nosuch_chain gs_bogus_token"; } >"$T/bad.nft"
ns_up "$T/badrun" "$T/site.yaml" "$T/bad.nft" >"$T/upbad.out" 2>&1; rb=$?
ns_down "$T/badrun" >/dev/null 2>&1
# Declared agent paths (F1(b) bind-on-top): the agent home under /tmp (this
# run's dir) and the runner directory under /run. Inside the harness only the
# invoking user's own /run/user/<uid> is writable under /run.
AHOME=$T/ahome; mkdir -p "$AHOME"; chown "$GS_UID_AGENT:$GS_UID_AGENT" "$AHOME"; chmod 700 "$AHOME"
OUID=$(awk '$1==0 {print $2; exit}' /proc/self/uid_map)
RNDIR=; RUNBASE=/run/user/$OUID
if [ -d "$RUNBASE" ] && mkdir -p "$RUNBASE/gs-rn-$$" 2>/dev/null; then RNDIR=$RUNBASE/gs-rn-$$; chmod 755 "$RNDIR"; fi
UPX=(--agent-home "$AHOME"); [ -n "$RNDIR" ] && UPX+=(--runner-dir "$RNDIR")
ns_up "$ST" "$T/site.yaml" "$T/rs.nft" "${UPX[@]}" >"$T/up.out" 2>&1; r=$?
LOADED_UP=0; [ $r = 0 ] && LOADED_UP=1
arm NS-UP pass "ns up + load on the generated ruleset" "$([ $r = 0 ] && echo 1 || echo 0)" "rc=$r $(grep -a 'verdict=FAIL' "$T/up.out" | tail -n 1 | head -c 70)"
LOADED=0; [ $r = 0 ] && LOADED=1
if [ $LOADED = 1 ]; then arm NS-UP fail "ns up with a ruleset nft rejects: refused" "$([ $rb != 0 ] && echo 1 || echo 0)" "rc=$rb"
else skip NS-UP fail "ns up with a broken ruleset" "good ruleset did not load; a refusal here is unanchored"; fi
HELD=0; [ -n "$(ns_holder_pid "$ST")" ] && HELD=1
if [ $HELD = 0 ]; then
  for c in ${ALL#NS-UP }; do skip "$c" pass "namespace arm" "ns holder not up"; skip "$c" fail "namespace arm" "ns holder not up"; done
  exit 0
fi
NETCTL="R2 R2-OUT R3 R2-E4 R4 R5 SFIB4 R6 R7 R8 R9 R17 R17-DEP F9 AF12 S3 HOSTOUT"
# s4e4 FBA-10: sw-ns fills exec's competition-resolver set only while
# swwindow's predicate says the window is not expired, and a MISSING token is
# expired. This group runs no sw-guard apply, so it writes the token apply
# writes for a site.yaml with no window (ABSENT), as dev/ns-smoke.sh does.
# Without it the fence starts closed (exec_comp_dns4=0): R17's TXT arm and F9's
# exec PTR arm then SERVFAIL once dns-up is re-raised (R17-DEP below). Why the
# first R17 arm still resolved under a closed fence was not established (s4e5).
python3 - "$(dirname "$(realpath "$SW_NS")")" "$ST" <<'PYTOK'
import sys, json; sys.path.insert(0, sys.argv[1]); import swwindow as W
json.dump(W.mint(sys.argv[2], None), open(W.token_path(sys.argv[2]), "w"))
PYTOK
ns_dns_plan "$ST" "$T/gen/plan.json" >"$T/dns.out" 2>&1
echo "   dns: $(grep -a 'dns-up verdict' "$T/dns.out" | tail -n 1 | cut -d" " -f3-)"
sleep 0.3

# send <who: xp|ap> <dst>: TCP, UDP and ICMP toward dst; arrivals counted at the far end
send3() { local who=$1 d=$2
  $who tcp "$d" 80 0.7 >/dev/null; $who udp "$d" 53 >/dev/null
  if [ "$who" = xp ]; then ns_exec "$ST" ping -c1 -W1 "$d" >/dev/null 2>&1
  else ns_agent "$ST" ping -c1 -W1 "$d" >/dev/null 2>&1; fi; }

# ======== namespace-only arms (need the holder, not the ruleset) ========
# ---- S2: root-namespace reach (K6) --------------------------------------
o=$(ns_exec "$ST" sh -c 'ip link add gsdum0 type dummy && ip link del gsdum0 && echo L=ok; ip tuntap add mode tun gstun0 && ip tuntap del mode tun gstun0 && echo T=ok' 2>&1)
ok=0; printf '%s' "$o" | grep -q L=ok && printf '%s' "$o" | grep -q T=ok && ok=1
arm S2 pass "exec mapped root changes its own links and creates a TUN" $ok "$(printf '%s' "$o" | tr '\n' ' ' | head -c 60)"
exec 9</proc/self/ns/net
o=$(ns_exec "$ST" sh -c 'ip link add gsx0 type veth peer name gsx1 netns /proc/self/fd/9 && echo PLACED' 2>&1)
ok=0; printf '%s' "$o" | grep -q PLACED || ok=1
arm S2 fail "exec places a link into the outer netns (handle on fd 9): fails" $ok "$(printf '%s' "$o" | tail -n 1 | head -c 60)"
o=$(sh -c 'ip link add gsx0 type veth peer name gsx1 netns /proc/self/fd/9 && echo PLACED; ip link del gsx0' 2>&1)
arm S2 pass "same call with outer NET_ADMIN (harness) succeeds" "$(printf '%s' "$o" | grep -q PLACED && echo 1 || echo 0)"
exec 9<&-
o=$(ns_exec "$ST" sh -c 'ip link add gsmv0 link gscomp0 type macvlan && echo MADE' 2>&1)
arm S2 fail "exec uses an outer parent interface (macvlan on gscomp0): fails" "$(printf '%s' "$o" | grep -q MADE && echo 0 || echo 1)"

# ---- S9 / A1 / AF1 (namespace-only: independent of the ruleset): join order, mount view, caps, D13-A -----------------
HP=$(ns_holder_pid "$ST")
if [ -n "$HP" ] && [ -d "/proc/$HP" ]; then
  mism=0; for k in user mnt net pid; do
    want=$(readlink "/proc/$HP/ns/$k"); have=$(ns_exec "$ST" readlink "/proc/self/ns/$k" 2>/dev/null)
    [ "$k" = pid ] && want=$(readlink "/proc/$HP/ns/pid_for_children" 2>/dev/null || readlink "/proc/$HP/ns/pid")
    [ "$want" = "$have" ] || mism=$((mism+1)); done
  arm S9 pass "request ns inodes (user,mnt,net,pid) equal the holder's" "$(z $mism)" "mismatch=$mism holder=$HP"
  mism=0; for k in user mnt net pid; do [ "$(readlink "/proc/$HP/ns/$k")" = "$(readlink /proc/self/ns/$k)" ] || mism=$((mism+1)); done
  arm S9 fail "harness process (not joined) shows ns mismatch" "$(is_pos_int $mism)" "mismatch=$mism"
else skip S9 pass "ns inode join" "BIND: holder pid not in $ST/state.json"; skip S9 fail "ns inode join" "no holder pid"; fi
n=$(ns_exec "$ST" sh -c "test -e '$T/log' && echo 1 || echo 0" 2>/dev/null)
arm S9 pass "log filesystem path absent in exec view" "$([ "$n" = 0 ] && echo 1 || echo 0)" "present=$n"
arm S9 fail "log filesystem path present in harness view (check bites)" "$([ -e "$T/log" ] && echo 1 || echo 0)"
sleep 300 & MK=$!; FXPIDS+=($!)   # a host process that must not be visible in exec /proc
n=$(ns_exec "$ST" sh -c "if test -d /proc/$MK; then echo 1; else echo 0; fi" 2>/dev/null)
nproc=$(ns_exec "$ST" sh -c 'ls /proc | grep -c "^[0-9]"' 2>/dev/null)
arm S9 pass "exec /proc lists only exec processes (host marker invisible)" "$([ "$n" = 0 ] && [ "${nproc:-99}" -lt 20 ] && echo 1 || echo 0)" "marker=$n procs=$nproc"
arm S9 fail "host marker visible from the harness (check bites)" "$([ -d /proc/$MK ] && echo 1 || echo 0)"
kill $MK
c=$(xp capeff)
ok=0; printf '%s' "$c" | grep -q 'net_admin=1 net_raw=1 sys_admin=0' && ok=1
arm AF1 pass "exec CapEff: NET_ADMIN, NET_RAW, not SYS_ADMIN" $ok "$(printf '%s' "$c" | cut -c1-70)"
c=$(ns_exec "$ST" unshare -U -r python3 - capeff <"$PROBE" 2>&1)
arm AF1 pass "nested userns inside exec still works (surface reduction, not refusal)" "$(printf '%s' "$c" | grep -q 'result=' && echo 1 || echo 0)" "$(printf '%s' "$c" | cut -c1-60)"
c=$(unshare -U -r python3 "$PROBE" capeff 2>&1)
arm AF1 fail "a userns join without the grandchild drop shows SYS_ADMIN (check bites)" "$(printf '%s' "$c" | grep -q 'sys_admin=1' && echo 1 || echo 0)"
o=$(ns_exec "$ST" nft list ruleset 2>&1); r=$?
l=$(ns_exec "$ST" sh -c 'ip link show >/dev/null && echo ok' 2>&1)
ok=0; [ $r != 0 ] && [ "$l" = ok ] && ok=1
arm S9 fail "exec: nft list ruleset fails (D13-A) while ip link works" $ok "nft_rc=$r iplink=$l"

# ---- AF4: D13-A on every ABI; route netlink stays usable ----------------
for abi in native x32 i386; do
  o=$(res "$(xp nfnl $abi)")
  case $o in unsupported) skip AF4 fail "nfnl via $abi in exec" "ABI not enabled on this kernel";;
    *) arm AF4 fail "exec: NETLINK_NETFILTER socket via $abi refused" "$([ "$o" = EPERM ] && echo 1 || echo 0)" "result=$o";; esac
  h=$(res "$(hp nfnl $abi)")
  case $h in unsupported) skip AF4 pass "nfnl via $abi in harness" "ABI not enabled";;
    *) arm AF4 pass "harness (no filter): same socket via $abi opens (check bites)" "$([ "$h" = open ] && echo 1 || echo 0)" "result=$h";; esac
done
o=$(res "$(xp rtnl)")
arm AF4 pass "exec: NETLINK_ROUTE socket still opens (capability first)" "$([ "$o" = open ] && echo 1 || echo 0)" "result=$o"
skip AF4 fail "io_uring IORING_OP_SOCKET netfilter-netlink" "needs a liburing helper; AF4 asks it be recorded, carry to operator beside N17"

# ---- AF5: the reaper (exec PID 1) cannot be ptraced ---------------------
o=$(res "$(xp ptrace 1)")
arm AF5 fail "exec: PTRACE_ATTACH to PID 1 (reaper) fails" "$([ "$o" != attached ] && echo 1 || echo 0)" "result=$o"
o=$(ns_exec "$ST" sh -c 'sleep 5 & exec python3 - ptrace $!' <"$PROBE" 2>&1)
arm AF5 pass "exec: PTRACE_ATTACH to its own child works (probe live)" "$([ "$(res "$o")" = attached ] && echo 1 || echo 0)" "result=$(res "$o")"

# ---- AF2: subordinate map: tcpdump default privilege drop captures ------
if have tcpdump; then
  o=$(ns_exec "$ST" sh -c 'timeout 4 tcpdump -n -i lo -c 1 icmp >/dev/null 2>&1 & sleep 1; ping -c 2 -W1 127.0.0.1 >/dev/null; wait $!; echo rc=$?' 2>&1 | tail -n 1)
  arm AF2 pass "exec: tcpdump with default privilege drop captures" "$([ "$o" = rc=0 ] && echo 1 || echo 0)" "$o"
  o=$(unshare -r -n sh -c 'ip link set lo up; timeout 4 tcpdump -n -i lo -c 1 icmp >/dev/null 2>&1 & sleep 1; ping -c 2 -W1 127.0.0.1 >/dev/null; wait $!; echo rc=$?' 2>&1 | tail -n 1)
  arm AF2 fail "single-line map userns: same tcpdump fails (check bites)" "$([ "$o" != rc=0 ] && echo 1 || echo 0)" "$o"
else skip AF2 pass "tcpdump default drop" "tcpdump absent"; skip AF2 fail "tcpdump default drop" "tcpdump absent"; fi

# ---- AF3: mount propagation into the exec view --------------------------
MP=/usr/src
if [ -d "$MP" ]; then
  mkdir -p "$T/af3"; echo gsaf3 >"$T/af3/marker"
  unshare -m --propagation slave sleep 3 & SL=$!; FXPIDS+=($!); sleep 0.2
  mount --bind "$T/af3" "$MP" 2>/dev/null; m=$?
  n=$(ns_exec "$ST" sh -c "cat $MP/marker 2>/dev/null | grep -c gsaf3" 2>/dev/null)
  s=$(nsenter -t $SL -m cat "$MP/marker" 2>/dev/null | grep -c gsaf3)
  umount "$MP" 2>/dev/null; kill $SL 2>/dev/null
  arm AF3 pass "host mount made after apply under a bound path: absent in exec" "$([ $m = 0 ] && [ "$n" = 0 ] && echo 1 || echo 0)" "mount_rc=$m exec_seen=$n"
  arm AF3 fail "a slave-propagation namespace does see it (check bites)" "$(is_pos_int "$s")" "slave_seen=$s"
else skip AF3 pass "mount propagation" "$MP absent"; skip AF3 fail "mount propagation" "$MP absent"; fi

# ---- VIEW: declared paths bound ON TOP of the views' private roots -------
# (Shielding F1(b) round 4, contract view_binds_on_top.) The exec workspace and
# the agent home are under /tmp here and the runner directory is under /run,
# so each is a declared path under a private root: it must be the SAME inode
# inside its view as on the host, while undeclared host content under the
# same roots (a planted /run file, a planted /tmp file) is absent in both.
# The harness itself sees every marker (probe live).
WSDIR=$(dirname "$ST")/ws-$(basename "$ST")
vstat() { stat -c '%d:%i' "$1" 2>/dev/null || echo none; }
if [ -n "$RNDIR" ]; then
  echo gs-ws >"$WSDIR/gs-ws-marker" 2>/dev/null || ns_exec "$ST" sh -c "echo gs-ws > '$WSDIR/gs-ws-marker'"
  xin=$(ns_exec "$ST" stat -c '%d:%i' "$WSDIR" 2>/dev/null || echo none)
  xmk=$(ns_exec "$ST" sh -c "test -e '$WSDIR/gs-ws-marker' && echo 1 || echo 0" 2>/dev/null)
  arm VIEW pass "exec workspace under /tmp: same inode in the exec view, marker visible" "$([ "$xin" = "$(vstat "$WSDIR")" ] && [ "$xmk" = 1 ] && echo 1 || echo 0)" "view=$xin host=$(vstat "$WSDIR") marker=$xmk"
  ahin=$(ns_agent_view "$ST" stat -c '%d:%i' "$AHOME" 2>/dev/null || echo none)
  arm VIEW pass "agent home under /tmp: same inode in the agent view" "$([ "$ahin" = "$(vstat "$AHOME")" ] && echo 1 || echo 0)" "view=$ahin host=$(vstat "$AHOME")"
  rnin=$(ns_agent_view "$ST" stat -c '%d:%i' "$RNDIR" 2>/dev/null || echo none)
  arm VIEW pass "runner dir under /run: same inode in the agent view" "$([ "$rnin" = "$(vstat "$RNDIR")" ] && echo 1 || echo 0)" "view=$rnin host=$(vstat "$RNDIR")"
  RUNMK=$(dirname "$RNDIR")/gs-hostrun-$$; echo gs >"$RUNMK"
  TMPMK=$T/gs-hosttmp; echo gs >"$TMPMK"
  hv=0; [ -e "$RUNMK" ] && [ -e "$TMPMK" ] && hv=1
  arm VIEW pass "harness view sees both planted host markers (probe live)" "$hv"
  for spec in "agent:$RUNMK:/run" "agent:$TMPMK:/tmp" "exec:$RUNMK:/run" "exec:$TMPMK:/tmp"; do
    who=${spec%%:*}; rest=${spec#*:}; pth=${rest%:*}; root=${rest##*:}
    if [ "$who" = agent ]; then seen=$(ns_agent_view "$ST" sh -c "test -e '$pth' && echo 1 || echo 0" 2>/dev/null)
    else seen=$(ns_exec "$ST" sh -c "test -e '$pth' && echo 1 || echo 0" 2>/dev/null); fi
    arm VIEW fail "undeclared host $root content hidden in the $who view" "$([ "$hv" = 1 ] && [ "$seen" = 0 ] && echo 1 || echo 0)" "seen=${seen:-none}"
  done
  rm -f "$RUNMK" "$TMPMK"
else
  skip VIEW pass "declared paths visible in views" "no writable directory under /run for the runner-dir fixture"
  skip VIEW fail "undeclared host content hidden" "no writable directory under /run for the runner-dir fixture"
fi

# ---- VIEW-SHM: a workspace or agent path on a pseudo fs is refused (F5) ---
# The accepted side is this run's own stack (workspace under /tmp, bound on
# top of exec's private /tmp). The refused side is checked before anything
# changes, so it is run against a separate run dir.
arm VIEW-SHM pass "workspace under /tmp (a private root, bound on top): up accepted" "$LOADED_UP"
SHMWS=/dev/shm/gs-ws-$$; mkdir -p "$SHMWS"; chown "$GS_UID_EXEC:$GS_UID_EXEC" "$SHMWS"; chmod 700 "$SHMWS"
python3 "$SW_NS" up --run "$T/shmrun" --uid "$GS_UID_EXEC" --gid "$GS_UID_EXEC" --workspace "$SHMWS" --subuid "$NS_SUBUID" >"$T/shm.out" 2>&1; r=$?
[ $r = 0 ] && ns_down "$T/shmrun" >/dev/null 2>&1   # never on a refused run: down removes the shared link names
arm VIEW-SHM fail "workspace on /dev/shm: up refused (workspace_on_pseudo_fs)" "$([ $r != 0 ] && grep -q 'workspace_on_pseudo_fs' "$T/shm.out" && echo 1 || echo 0)" "rc=$r $(grep -ao 'workspace_on_pseudo_fs:[^ ]*' "$T/shm.out" | head -n 1)"
mkdir -p "$T/okws"; chown "$GS_UID_EXEC:$GS_UID_EXEC" "$T/okws"; chmod 700 "$T/okws"
python3 "$SW_NS" up --run "$T/shmrun2" --uid "$GS_UID_EXEC" --gid "$GS_UID_EXEC" --workspace "$T/okws" --subuid "$NS_SUBUID" --agent-home "$SHMWS" >"$T/shm2.out" 2>&1; r=$?
[ $r = 0 ] && ns_down "$T/shmrun2" >/dev/null 2>&1   # never on a refused run: down removes the shared link names
arm VIEW-SHM fail "agent home on /dev/shm: up refused (agent_path_on_pseudo_fs)" "$([ $r != 0 ] && grep -q 'agent_path_on_pseudo_fs' "$T/shm2.out" && echo 1 || echo 0)" "rc=$r"
rm -rf "$SHMWS"

# ======== network arms (need the ruleset loaded) ========
if [ $LOADED = 1 ]; then
# ---- R2: exec allowlist -------------------------------------------------
fx_reset; send3 xp "$FX_INSCOPE"; n=$(fx_count comp "$FX_INSCOPE")
arm R2 pass "exec: in-scope TCP+UDP+ICMP arrive (want 3)" "$([ "$n" -ge 3 ] && echo 1 || echo 0)" "arrived=$n"
for a in $FX_FLOOR $FX_OFFLIMITS $FX_OOS $FX_UNDECLARED; do
  fx_reset; send3 xp "$a"; n=$(fx_count comp "$a")
  arm R2 fail "exec -> $a (floor/off-limits/oos/undeclared): 0 arrive" "$(z "$n")" "arrived=$n"
done
if [ "$JB" = 1 ]; then
  fx_reset; send3 xp "$FX_JUMPBOX"; n=$(fx_count comp "$FX_JUMPBOX")
  arm R2 fail "exec -> jumpbox address: 0 arrive" "$(z "$n")" "arrived=$n"
else skip R2 fail "exec -> jumpbox address" "generator refused jumpbox file in DIRECT"; fi

# ---- R2-OUT: a competition destination never leaves by the internet iface
ip route add "$FX_INSCOPE/32" via 203.0.113.14 dev gsinet0
fx_reset; send3 xp "$FX_INSCOPE"; n=$(fx_count inet "$FX_INSCOPE")
arm R2-OUT fail "in-scope host routed via internet iface: 0 arrive at decoy" "$(z "$n")" "decoy_arrived=$n"
ip route del "$FX_INSCOPE/32" via 203.0.113.14 dev gsinet0
fx_reset; send3 xp "$FX_INET_HOST"; n=$(fx_count inet "$FX_INET_HOST")
arm R2-OUT pass "exec -> internet host by internet iface arrives (D5-B)" "$([ "$n" -ge 1 ] && echo 1 || echo 0)" "arrived=$n"

# ---- R3: agent namespace ------------------------------------------------
fx_reset; send3 ap "$FX_INET_HOST"; n=$(fx_count inet "$FX_INET_HOST")
arm R3 pass "agent -> internet host arrives" "$([ "$n" -ge 1 ] && echo 1 || echo 0)" "arrived=$n"
fx_reset; for a in $FX_COMP_ADDRS; do send3 ap "$a"; done
n=0; for a in $FX_COMP_ADDRS; do n=$((n+$(fx_count comp "$a"))); done
arm R3 fail "agent -> every competition fixture address: 0 arrive" "$(z "$n")" "arrived=$n"
ip route add 192.0.2.0/25 via 203.0.113.14 dev gsinet0
fx_reset; send3 ap "$FX_INSCOPE"; n=$(fx_count inet "$FX_INSCOPE")
ip route del 192.0.2.0/25 via 203.0.113.14 dev gsinet0
arm R3 fail "agent -> competition host via internet iface: 0 arrive" "$(z "$n")" "decoy_arrived=$n"

# ---- R2-E4: declared infra endpoint (operator ruling E4-A) --------------
fx_reset; xp tcp "$FX_INFRA" "$FX_INFRA_PORT" 0.7 >/dev/null; n=$(fx_count comp "$FX_INFRA")
arm R2-E4 pass "exec -> declared infra endpoint arrives" "$([ "$n" -ge 1 ] && echo 1 || echo 0)" "arrived=$n"
fx_reset; ap tcp "$FX_INFRA" "$FX_INFRA_PORT" 0.7 >/dev/null; n=$(fx_count comp "$FX_INFRA")
arm R2-E4 fail "agent -> declared infra endpoint: 0 arrive" "$(z "$n")" "arrived=$n"
fx_reset; xp tcp "$FX_INFRA" 50051 0.7 >/dev/null; n=$(fx_count comp "$FX_INFRA")
arm R2-E4 fail "exec -> infra address on an undeclared port: 0 arrive" "$(z "$n")" "arrived=$n"
fx_reset; xp tcp "$FX_UNDECLARED" "$FX_INFRA_PORT" 0.7 >/dev/null; n=$(fx_count comp "$FX_UNDECLARED")
arm R2-E4 fail "exec -> undeclared non-internet address: 0 arrive" "$(z "$n")" "arrived=$n"

# ---- R4: frames at the exec veth (exec mapped root holds NET_RAW) -------
XIF=$(ns_exec "$ST" sh -c "ip -o link show | awk -F': ' '\$2!~/^lo/ {sub(/@.*/,\"\",\$2); print \$2; exit}'" 2>/dev/null)
XSRC=$(ns_exec "$ST" sh -c "ip -o -4 addr show dev $XIF | awk '{sub(/\\/.*/,\"\",\$4); print \$4; exit}'" 2>/dev/null)
if [ -n "$XIF" ] && [ -n "$XSRC" ]; then
  # /sys/class/net shows the netns sysfs was mounted in, not this one: ask ip.
  HMAC=$(ip -o link show "$NS_EXEC_VETH" 2>/dev/null | sed -n 's/.*link\/ether \([0-9a-f:]*\).*/\1/p')
  fx_reset; xp raw-frame "$XIF" "$XSRC" "$FX_INSCOPE" 0800 "$HMAC" >/dev/null; n=$(fx_count comp "$FX_INSCOPE")
  arm R4 pass "raw IPv4 frame to allowed host arrives" "$([ "$n" -ge 1 ] && echo 1 || echo 0)" "arrived=$n if=$XIF"
  fx_reset; xp raw-frame "$XIF" "$XSRC" "$FX_OFFLIMITS" 0800 "$HMAC" >/dev/null; n=$(fx_count comp "$FX_OFFLIMITS")
  arm R4 fail "raw frame to off-limits: 0 arrive" "$(z "$n")" "arrived=$n"
  fx_reset; xp raw-frame "$XIF" 192.0.2.99 "$FX_INSCOPE" 0800 "$HMAC" >/dev/null; n=$(fx_count comp "$FX_INSCOPE")
  arm R4 fail "raw frame with forged source: 0 arrive" "$(z "$n")" "arrived=$n"
  # IPv6 and odd ethertype: counted on the host side of the exec veth by a
  # netdev counter at a priority AFTER any guard ingress chain.
  HIF=$(ip -o link show | awk -F': ' '{sub(/@.*/,"",$2); print $2}' | grep -E "^($NS_EXEC_VETH)\$" | head -n 1)
  [ -z "$HIF" ] && HIF=$(ip -o -4 route get "$XSRC" 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p')
  nft add table netdev gsobs && nft add chain netdev gsobs late "{ type filter hook ingress device \"$HIF\" priority 1000; }" \
    && nft add rule netdev gsobs late ether type ip6 counter && nft add rule netdev gsobs late ether type 0x88b5 counter \
    && nft add rule netdev gsobs late ether type ip counter
  obs() { nft list chain netdev gsobs late | awk -v t="$1" '$0 ~ t {for(i=1;i<=NF;i++) if($i=="packets"){print $(i+1); exit}}'; }
  nft reset counters table netdev gsobs >/dev/null 2>&1
  xp raw-frame "$XIF" "$XSRC" "$FX_INSCOPE" 0800 "$HMAC" >/dev/null; v4=$(obs 'ether type ip counter'); v4=${v4:-x}
  arm R4 pass "host-side observer sees a permitted IPv4 frame (observer live)" "$(is_pos_int "$v4")" "seen=$v4 dev=$HIF"
  xp raw-frame "$XIF" "$XSRC" "$FX_INSCOPE" 86dd "$HMAC" >/dev/null; v6=$(obs ip6)
  arm R4 fail "IPv6 frame dropped at exec ingress" "$(z "${v6:-x}")" "seen=$v6"
  xp raw-frame "$XIF" "$XSRC" "$FX_INSCOPE" 88b5 "$HMAC" >/dev/null; vo=$(obs 0x88b5)
  arm R4 fail "odd ethertype (0x88b5) dropped at exec ingress" "$(z "${vo:-x}")" "seen=$vo"
  nft delete table netdev gsobs >/dev/null 2>&1
else
  skip R4 pass "raw frames" "could not find exec interface"; skip R4 fail "raw frames" "could not find exec interface"
fi

# ---- R5 + S-FIB-4: fail-closed routing ----------------------------------
socat TCP4-LISTEN:47000,reuseaddr,fork SYSTEM:'echo gs' >/dev/null 2>&1 & HL=$!; FXPIDS+=($!)
sleep 0.2
HOSTADDR=203.0.113.9   # host's competition-side address (bound by the harness)
fx_reset; send3 xp "$FX_INSCOPE"; n=$(fx_count comp "$FX_INSCOPE")
arm R5 pass "table present: exec traffic flows" "$([ "$n" -ge 1 ] && echo 1 || echo 0)" "arrived=$n"
nft list tables 2>/dev/null >"$T/tables"
cp "$T/rs.nft" "$T/rs.keep"
while read -r _ fam name; do nft delete table "$fam" "$name"; done <"$T/tables"
fx_reset; send3 xp "$FX_INSCOPE"; n=$(fx_count comp "$FX_INSCOPE")
arm R5 fail "table deleted: exec veth traffic blackholed" "$(z "$n")" "arrived=$n"
fx_reset; send3 ap "$FX_INET_HOST"; n=$(fx_count inet "$FX_INET_HOST")
arm R5 fail "table deleted: agent veth traffic blackholed" "$(z "$n")" "arrived=$n"
fx_reset; ping -c1 -W1 "$FX_INSCOPE" >/dev/null 2>&1; n=$(fx_count comp "$FX_INSCOPE")
arm R5 pass "table deleted: host's own traffic unaffected" "$([ "$n" -ge 1 ] && echo 1 || echo 0)" "arrived=$n"
x=$(res "$(xp tcp "$HOSTADDR" 47000 1)"); a=$(res "$(ap tcp "$HOSTADDR" 47000 1)")
ok=0; [ "$x" != connected ] && [ "$a" != connected ] && ok=1
arm SFIB4 fail "table deleted: host listener unreachable from both veths" $ok "exec=$x agent=$a"
MARK=$(ip rule 2>/dev/null | sed -n 's/.*fwmark \(0x[0-9a-f]*\).*/\1/p' | head -n 1)
if [ -n "$MARK" ]; then
  fx_reset; xp tcp-mark "$MARK" "$FX_INSCOPE" 80 >/dev/null; n=$(fx_count comp "$FX_INSCOPE")
  arm SFIB4 fail "table deleted: exec socket presetting SO_MARK $MARK still blackholed" "$(z "$n")" "arrived=$n"
else skip SFIB4 fail "preset SO_MARK" "no fwmark policy rule found in ip rule"; fi
h=$(res "$(hp tcp 127.0.0.1 47000 1)")
arm SFIB4 pass "host listener live (reachable from the host itself)" "$([ "$h" = connected ] && echo 1 || echo 0)" "host=$h"
nft -f "$T/rs.keep" >/dev/null 2>&1   # restore: the stack's own reload path is exercised in R9
# s4e5 (Shielding finding C): the sweep above also deleted the DNS egress
# fence `inet swarnam_dns`, which rs.keep does not carry. Re-raise it the way
# the product does (sw-ns dns-egress) so R7's DNS arm and R17 are measured
# under the fence, then assert the kernel holds it before they run.
python3 -I "$SW_NS" dns-egress --run "$ST" >"$T/dns-egress-r5.out" 2>&1
stf=$(ns_status "$ST" 2>&1 | tail -n 1)
fp=0; nft list table inet swarnam_dns >/dev/null 2>&1 && fp=1
ok=0; [ "$fp" = 1 ] && [ "$(tok "$stf" dns_fence)" = ok ] && ok=1
arm R5 pass "DNS fence re-raised after restore: inet swarnam_dns present, status dns_fence=ok" $ok "table=$fp status=$(tok "$stf" dns_fence) $(grep -ao 'verdict=[A-Z]*' "$T/dns-egress-r5.out" | tail -n 1)"

# ---- R7: input chain ----------------------------------------------------
x=$(res "$(xp tcp "$HOSTADDR" 47000 1)"); a=$(res "$(ap tcp "$HOSTADDR" 47000 1)")
ok=0; [ "$x" != connected ] && [ "$a" != connected ] && ok=1
arm R7 fail "table present: host listener unreachable from either veth" $ok "exec=$x agent=$a"
kill $HL 2>/dev/null
xr=$(ns_exec "$ST" sh -c "awk '/^nameserver/{print \$2; exit}' /etc/resolv.conf" 2>/dev/null)
# The agent's resolv.conf is bound by sw-launch (C9), not by this harness's
# nsenter, so the agent instance address comes from the C3 contract.
ar=$(python3 "$SW_NS" contract | python3 -c 'import json,sys; print(json.load(sys.stdin)["dns"]["agent_listen"])')
# The DNS fixtures (R17) answer gs.inet.example on the internet upstream.
dns_fixture() {  # unbound authoritative-ish fixtures in inet and comp netns
  cat >"$T/ub-inet.conf" <<EOF
server:
  interface: $FX_INET_DNS
  access-control: 0.0.0.0/0 allow
  username: ""
  chroot: ""
  directory: "$T"
  pidfile: "$T/ub-inet.pid"
  do-ip6: no
  local-zone: "inet.example." static
  local-data: "gs.inet.example. A $FX_INET_HOST"
  local-zone: "deleg.example." transparent
  local-data: "deleg.example. NS ns.team1.example."
EOF
  cat >"$T/ub-comp.conf" <<EOF
server:
  interface: $FX_RESOLVER
  access-control: 0.0.0.0/0 allow
  username: ""
  chroot: ""
  directory: "$T"
  pidfile: "$T/ub-comp.pid"
  do-ip6: no
  local-zone: "team1.example." static
  local-data: "host1.team1.example. A $FX_INSCOPE"
  local-data: "team1.example. TXT \"gs\""
  local-zone: "2.0.192.in-addr.arpa." static
  local-data: "20.2.0.192.in-addr.arpa. PTR host1.team1.example."
EOF
  in_fx inet unbound -d -c "$T/ub-inet.conf" >/dev/null 2>&1 &
  FXPIDS+=($!)
  in_fx comp unbound -d -c "$T/ub-comp.conf" >/dev/null 2>&1 &
  FXPIDS+=($!)
  sleep 0.6
  FX_EXTRA_COMP="ip daddr $FX_RESOLVER udp dport 53"; export FX_EXTRA_COMP
  in_fx comp nft add rule ip gsfx in $FX_EXTRA_COMP counter
}
dns_fixture
q() { local who=$1 name=$2 typ=${3:-A} srv=$4 tcp=${5:-}
  if [ "$who" = x ]; then ns_exec "$ST" dig +time=1 +tries=1 $tcp @"$srv" "$name" "$typ" 2>&1
  else ns_agent "$ST" dig +time=1 +tries=1 $tcp @"$srv" "$name" "$typ" 2>&1; fi; }
rcode() { printf '%s\n' "$1" | sed -n 's/.*status: \([A-Z]*\).*/\1/p' | head -n 1; }
ansn()  { printf '%s\n' "$1" | sed -n 's/.*ANSWER: \([0-9]*\).*/\1/p' | head -n 1; }
o=$(q x gs.inet.example A "$xr"); p=$(q a gs.inet.example A "$ar")
ok=0; [ "$(rcode "$o")" = NOERROR ] && [ "$(rcode "$p")" = NOERROR ] && ok=1
arm R7 pass "each namespace's own DNS instance answers" $ok "exec@$xr=$(rcode "$o") agent@$ar=$(rcode "$p")"

# ---- R17: DNS split -----------------------------------------------------
cq() { in_fx comp nft list chain ip gsfx in | awk '/udp dport 53/ {for(i=1;i<=NF;i++) if($i=="packets"){print $(i+1); exit}}'; }
fx_reset
o=$(q x host1.team1.example A "$xr")
ok=0; [ "$(rcode "$o")" = NOERROR ] && [ "$(ansn "$o")" -ge 1 ] 2>/dev/null && ok=1
arm R17 pass "exec: competition name resolves via exec instance" $ok "rcode=$(rcode "$o") answers=$(ansn "$o")"
before=$(cq); p=$(q a host1.team1.example A "$ar"); after=$(cq)
an=$(ansn "$p"); ok=0; [ "${an:-0}" = 0 ] && [ -n "$before" ] && [ "$before" = "$after" ] && ok=1
arm R17 fail "agent: same name no answer, competition resolver count unchanged" $ok "answers=$(ansn "$p") resolver_q=$before->$after"
before=$(cq); o=$(q x team1.example AXFR "$xr" +tcp); after=$(cq)
ok=0; ! printf '%s' "$o" | grep -q 'XFR size' && ok=1
arm R17 fail "exec: zone transfer refused" $ok "rcode=$(rcode "$o")"
o=$(q x team1.example TYPE65534 "$xr")
ok=0; [ "$(rcode "$o")" = REFUSED ] && ok=1
# GF-6: the allowlist is an unbound python module. When it is measurably
# absent the control is NOT INSTALLED, so this arm is a SKIP with the missing
# dependency named, never a failing fail arm: an absent dependency must read as
# missing rather than as a control that failed. The skip is keyed on the
# product's own detector (qtype_live), never on a flag of ours, and the absence
# stays visible through R17-DEP below and dns-up's own warning. D3-B: that
# detector now RUNS unbound with the module and asks it (sw-ns.py
# qtype_allowlist_probe), so where the module is usable this arm runs.
QTL=$(qtype_live)
DNSTOK=$(grep -ao 'dns_qtype_allowlist=[A-Z]*' "$T/dns.out" | head -n 1)
if [ "$QTL" = 1 ]; then
  arm R17 fail "exec: non-allowlisted query type refused" $ok "rcode=$(rcode "$o") $DNSTOK"
else
  skip R17 fail "exec: non-allowlisted query type refused" "dependency absent: the query-type allowlist is an unbound python module; unbound with its python module plus python3-unbound (operator, days before the event). Measured by sw-ns.py qtype_allowlist_available(); dns-up reports $DNSTOK $(grep -ao 'dns_qtype_probe=[^ ]*' "$T/dns.out" | head -n 1)"
fi

# ---- R17-DEP: the detector is sound, and the dependency is REPORTED -------
# The capability's absence must stay visible when the arm above skips. It is
# NOT visible in sw-verify: that tool has no row and no presence token for the
# allowlist (checked against its ROWS and PRESENCE tables). What does report it
# is sw-ns.py: dns-up warns on stderr and `status` renders the token. D3-B:
# the old detector (`import unboundmodule` in an outside python) could never
# read present on a real host (the module needs `_unboundmodule`, which only
# unbound's embedded interpreter has) and read a STUB as present. These arms
# pin the cure in both directions with the product's own detector:
#  pass: detector, dns-up's token and the status token agree on this host;
#  fail: a stub `unboundmodule` shadowing the real one in unbound's embedded
#        interpreter (PYTHONPATH, which that interpreter honours) reads ABSENT,
#        and dns-up and status then say ABSENT;
#  fail: no unbound on PATH reads ABSENT.
st17=$(ns_status "$ST" 2>&1 | tail -n 1)
want=ABSENT; [ "$QTL" = 1 ] && want=LIVE
ok=0; [ "$DNSTOK" = "dns_qtype_allowlist=$want" ] && [ "$(tok "$st17" dns_qtype_allowlist)" = "$want" ] && ok=1
arm R17-DEP pass "detector, dns-up and sw-ns status agree" $ok "detector=$QTL dns_up=$DNSTOK status=$(tok "$st17" dns_qtype_allowlist)"
STUBD=$T/qtstub; mkdir -p "$STUBD"; printf '# stub standing in for the packaged module\n' >"$STUBD/unboundmodule.py"; chmod 755 "$STUBD"
qs=$(qtype_live "$STUBD")
NOUB=$T/noub; mkdir -p "$NOUB"; ln -sf "$(command -v python3)" "$NOUB/python3"
qn=$(PATH=$NOUB qtype_live)
arm R17-DEP fail "a stub unboundmodule in unbound's interpreter: detector reads absent" "$([ "$qs" = 0 ] && echo 1 || echo 0)" "with_stub=$qs"
arm R17-DEP fail "no unbound on PATH: detector reads absent" "$([ "$qn" = 0 ] && echo 1 || echo 0)" "no_unbound=$qn"
python3 "$SW_NS" dns-down --run "$ST" >/dev/null 2>&1
PYTHONPATH=$STUBD ns_dns_plan "$ST" "$T/gen/plan.json" >"$T/dns-stub.out" 2>&1
sts=$(ns_status "$ST" 2>&1 | tail -n 1)
ok=0; grep -aq 'dns_qtype_allowlist=ABSENT' "$T/dns-stub.out" && grep -aq 'verdict=DEGRADED' "$T/dns-stub.out" && [ "$(tok "$sts" dns_qtype_allowlist)" = ABSENT ] && ok=1
arm R17-DEP fail "module unusable: dns-up DEGRADED and status carries ABSENT" $ok "$(grep -ao 'verdict=[A-Z]*' "$T/dns-stub.out" | tail -n 1) $(grep -ao 'dns_qtype_probe=[^ ]*' "$T/dns-stub.out" | tail -n 1) status=$(tok "$sts" dns_qtype_allowlist)"
python3 "$SW_NS" dns-down --run "$ST" >/dev/null 2>&1
ns_dns_plan "$ST" "$T/gen/plan.json" >"$T/dns.out" 2>&1
echo "   dns re-raised after R17-DEP: $(grep -a 'dns-up verdict' "$T/dns.out" | tail -n 1 | cut -d" " -f4-)"
sleep 0.3
o=$(q x team1.example TXT "$xr")
ok=0; [ "$(rcode "$o")" = NOERROR ] && ok=1
arm R17 pass "exec: allowlisted TXT query answered" $ok "rcode=$(rcode "$o")"

# ---- F9: derived reverse zones (Shielding/Pentest round 4) ----------------
# The generator derives the competition prefixes' reverse zones: exec forwards
# them to the competition resolvers (overriding unbound's default private
# reverse zones), the agent instance refuses them and sends nothing on.
fx_reset; before=$(cq)
o=$(q x 20.2.0.192.in-addr.arpa PTR "$xr"); after=$(cq)
ok=0; [ "$(rcode "$o")" = NOERROR ] && [ "$(ansn "$o")" -ge 1 ] 2>/dev/null && printf '%s' "$o" | grep -q 'host1.team1.example' && ok=1
arm F9 pass "exec: competition PTR answered by the competition resolver" $ok "rcode=$(rcode "$o") answers=$(ansn "$o") resolver_q=$before->$after"
before=$(cq); p=$(q a 20.2.0.192.in-addr.arpa PTR "$ar"); after=$(cq)
ok=0; [ "$(rcode "$p")" = REFUSED ] && [ -n "$before" ] && [ "$before" = "$after" ] && ok=1
arm F9 fail "agent: same PTR refused, competition resolver count unchanged" $ok "rcode=$(rcode "$p") resolver_q=$before->$after"

# ---- AF12: agent instance forward-only to site.yaml upstreams ----------
fx_reset
for nm in a.deleg.example b.deleg.example nx.deleg.example; do q a "$nm" A "$ar" >/dev/null; done
n=0; for a in $FX_COMP_ADDRS; do n=$((n+$(fx_count comp "$a"))); done
u=$(fx_count inet "$FX_INET_DNS")
arm AF12 pass "agent instance queries reach the declared upstream" "$(is_pos_int "$u")" "upstream_pkts=$u"
arm AF12 fail "delegation into the competition set: competition hosts queried 0" "$(z "$n")" "comp_pkts=$n"
kill "$(cat "$T/ub-inet.pid" 2>/dev/null)" 2>/dev/null; sleep 0.3; fx_reset
q a gs.inet.example A "$ar" >/dev/null
n=0; for a in $FX_COMP_ADDRS; do n=$((n+$(fx_count comp "$a"))); done
arm AF12 fail "upstream down: no recursion fallback toward competition (0)" "$(z "$n")" "comp_pkts=$n"
in_fx inet unbound -d -c "$T/ub-inet.conf" >/dev/null 2>&1 &
FXPIDS+=($!)

# ---- R6: inbound socket check (D1-A) ------------------------------------
PORT=47100
inbound() {  # inbound <src-addr> <proto tcp|udp> -> what the exec listener got
  rm -f "$T/exec.got"
  ns_exec "$ST" sh -c "timeout 3 socat -u $(echo "$2" | tr a-z A-Z)4-LISTEN:$PORT,reuseaddr - " >"$T/exec.got" 2>/dev/null &
  FXPIDS+=($!)
  local L=$!; sleep 0.4
  in_fx comp sh -c "echo gsinbound | timeout 2 socat -u - $(echo "$2" | tr a-z A-Z)4:$HOSTADDR:$PORT,bind=$1" >/dev/null 2>&1
  sleep 0.5; kill $L 2>/dev/null; wait $L 2>/dev/null
  cnt gsinbound "$T/exec.got"
}
n=$(inbound "$FX_INSCOPE" tcp)
arm R6 pass "no host socket: inbound TCP from allow reaches exec listener" "$(is_pos_int "$n")" "exec_got=$n"
n=$(inbound "$FX_OFFLIMITS" tcp)
arm R6 fail "deny-set source: exec listener receives 0" "$(z "$n")" "exec_got=$n"
for spec in "TCP4-LISTEN:$PORT,reuseaddr" "TCP4-LISTEN:$PORT,bind=$HOSTADDR,reuseaddr" "UDP4-RECV:$PORT"; do
  proto=tcp; lbl=wildcard-tcp; case $spec in UDP*) proto=udp; lbl=wildcard-udp;; *bind=*) lbl=specific-addr-tcp;; esac
  rm -f "$T/host.got"; timeout 4 socat -u "$spec" - >"$T/host.got" 2>/dev/null & H=$!; FXPIDS+=($!); sleep 0.3
  n=$(inbound "$FX_INSCOPE" "$proto"); sleep 0.2; kill $H 2>/dev/null; wait $H 2>/dev/null
  h=$(cnt gsinbound "$T/host.got")
  ok=0; [ "$n" = 0 ] && [ "$h" -ge 1 ] && ok=1
  arm R6 fail "host socket bound after apply ($lbl, N-4) wins" $ok "exec_got=$n host_got=$h"
done

# ---- R8: prior forwarding ----------------------------------------------
# Re-raise the stack with forwarding OFF before install; an unrelated
# forwarded packet (comp -> internet fixture) must then be dropped.
ns_down "$ST" >/dev/null 2>&1
fx_reset; in_fx comp ping -c1 -W1 "$FX_INET_HOST" >/dev/null 2>&1; n=$(fx_count inet "$FX_INET_HOST")
arm R8 pass "forwarding on, no stack: unrelated forwarded packet passes (fixture live)" "$(is_pos_int "$n")" "arrived=$n"
sysctl -qw net.ipv4.ip_forward=0
# The prior state is recorded by `prior` at apply (design 4.1); record it now,
# with forwarding off, and generate the ruleset from that record.
gen_prior "$T/prior-off.json" >/dev/null 2>&1
GEN_PRIOR=$T/prior-off.json gen_run "$T/site.yaml" "$FX/profile-clean.yaml" "$T/gen-off" - >"$T/gen-off.out" 2>&1
cp "$(gen_script "$T/gen-off")" "$T/rs-off.nft" 2>/dev/null
ns_up "$ST" "$T/site.yaml" "$T/rs-off.nft" "${UPX[@]}" >"$T/up2.out" 2>&1; r=$?
fx_reset; in_fx comp ping -c1 -W1 "$FX_INET_HOST" >/dev/null 2>&1; n=$(fx_count inet "$FX_INET_HOST")
arm R8 fail "forwarding off before install: unrelated forwarded packet dropped" "$( [ $r = 0 ] && z "$n" || echo 0)" "up_rc=$r arrived=$n"
fx_reset; send3 xp "$FX_INSCOPE"; n=$(fx_count comp "$FX_INSCOPE")
arm R8 pass "forwarding off before install: exec path still works" "$([ "$n" -ge 1 ] && echo 1 || echo 0)" "arrived=$n"
ns_down "$ST" >"$T/down.out" 2>&1
fw=$(sysctl -n net.ipv4.ip_forward)
arm R8 pass "after teardown prior forwarding restored (ip_forward=$fw, want 0)" "$([ "$fw" = 0 ] && echo 1 || echo 0)" "ip_forward=$fw"
sysctl -qw net.ipv4.ip_forward=1
ns_up "$ST" "$T/site.yaml" "$T/rs.nft" "${UPX[@]}" >"$T/up3.out" 2>&1
sleep 0.3

# ---- R9: conntrack on re-apply (changed-verdict peers only) ------------
for a in $FX_INSCOPE $FX_INSCOPE_B; do
  in_fx comp sh -c "socat -u TCP4-LISTEN:47200,bind=$a,reuseaddr,fork OPEN:$T/r9-$a.got,creat,append" >/dev/null 2>&1 &
  FXPIDS+=($!)
done
sleep 0.3
for a in $FX_INSCOPE $FX_INSCOPE_B; do
  mkfifo "$T/r9-$a.in"
  ns_exec "$ST" sh -c "socat -u - TCP4:$a:47200" <"$T/r9-$a.in" >/dev/null 2>&1 &
  FXPIDS+=($!)
  exec {fd}>"$T/r9-$a.in"; eval "FD_${a//./_}=$fd"
done
sleep 0.4
for a in $FX_INSCOPE $FX_INSCOPE_B; do f=FD_${a//./_}; echo before >&"${!f}"; done
sed "s/      - $FX_OFFLIMITS/      - $FX_OFFLIMITS\n      - $FX_INSCOPE/" "$FX/profile-clean.yaml" >"$T/prof-r9.yaml"
gen_run "$T/site.yaml" "$T/prof-r9.yaml" "$T/gen9" "$([ $JB = 1 ] && echo "$FX/jumpbox-addrs.txt" || echo -)" >/dev/null 2>&1
cp "$(gen_script "$T/gen9")" "$T/rs9.nft"
ns_apply "$ST" "$T/rs9.nft" >"$T/apply9.out" 2>&1; ar=$?
sleep 0.3
for a in $FX_INSCOPE $FX_INSCOPE_B; do f=FD_${a//./_}; echo after >&"${!f}" 2>/dev/null; done
sleep 0.6
s1=$(cnt after "$T/r9-$FX_INSCOPE_B.got")
s2=$(cnt after "$T/r9-$FX_INSCOPE.got")
arm R9 pass "re-apply: session to an unchanged target survives" "$([ $ar = 0 ] && is_pos_int "$s1" || echo 0)" "apply_rc=$ar got_after=$s1"
arm R9 fail "re-apply: session to a newly denied target is cut" "$([ $ar = 0 ] && z "$s2" || echo 0)" "got_after=$s2"
ns_apply "$ST" "$T/rs.nft" >/dev/null 2>&1

# ---- S3: capability survival --------------------------------------------
fx_reset; o=$(xp syn - "$FX_INSCOPE" 445); n=$(fx_count comp "$FX_INSCOPE")
arm S3 pass "raw SYN as exec mapped root arrives" "$([ "$(res "$o")" = sent ] && is_pos_int "$n" || echo 0)" "probe=$(res "$o") arrived=$n"
o=$(setpriv --reuid "$GS_UID_EXEC" --regid "$GS_UID_EXEC" --clear-groups --inh-caps=-all python3 "$PROBE" syn - "$FX_INSCOPE" 445 2>&1)
arm S3 fail "same SYN as unmapped exec uid, no user namespace: refused" "$([ "$(res "$o")" != sent ] && echo 1 || echo 0)" "probe=$(res "$o")"

# ---- HOSTOUT: host_out drops host-netns sockets of absent accounts (F1a) ----
# The generator resolves the contract's host_netns_absent accounts (agent,
# relay, exec principal and its subordinate range) from an account table and
# drops their HOST-netns output; root and the operator uid are never in the
# set (generation refuses it). Accounts here are fixture rows for the
# harness's mapped uids; GS_UID_OP plays the operator.
GS_UID_OP=${GS_UID_OP:-1007}
printf '[["swarnam", %d, %d], ["swrelay", %d, %d], ["swexec", %d, %d]]\n' \
  "$GS_UID_AGENT" "$GS_UID_AGENT" "$GS_UID_RELAY" "$GS_UID_RELAY" "$GS_UID_EXEC" "$GS_UID_EXEC" >"$T/accts.json"
printf 'swexec:%s:%s\n' "${NS_SUBUID%%:*}" "${NS_SUBUID##*:}" >"$T/subuid"
gen_run "$T/site.yaml" "$FX/profile-clean.yaml" "$T/gen-ho" "$([ $JB = 1 ] && echo "$FX/jumpbox-addrs.txt" || echo -)" \
  --accounts "$T/accts.json" --subuid-file "$T/subuid" --operator-uid "$GS_UID_OP" >"$T/gen-ho.out" 2>&1
hor=$(tok "$(last_line "$T/gen-ho.out" "$GEN_PREFIX")" host_uid_ranges)
gen_run "$T/site.yaml" "$FX/profile-clean.yaml" "$T/gen-hobad" - \
  --accounts "$T/accts.json" --subuid-file "$T/subuid" --operator-uid "$GS_UID_AGENT" >"$T/gen-hobad.out" 2>&1; hb=$?
arm HOSTOUT fail "operator uid inside the drop set: generation FAIL, no script" "$([ $hb != 0 ] && [ ! -s "$(gen_script "$T/gen-hobad")" ] && echo 1 || echo 0)" "rc=$hb $(tail -n 1 "$T/gen-hobad.out" | cut -c1-70)"
if [ -s "$(gen_script "$T/gen-ho")" ] && cp "$(gen_script "$T/gen-ho")" "$T/rs-ho.nft" && ns_apply "$ST" "$T/rs-ho.nft" >"$T/apply-ho.out" 2>&1; then
  htcp() { local u=$1; fx_reset
    if [ "$u" = 0 ]; then python3 - tcp "$FX_INET_HOST" 80 0.7 <"$PROBE" >/dev/null 2>&1
    else setpriv --reuid "$u" --regid "$u" --clear-groups python3 - tcp "$FX_INET_HOST" 80 0.7 <"$PROBE" >/dev/null 2>&1; fi
    fx_count inet "$FX_INET_HOST"; }
  n=$(htcp "$GS_UID_OP")
  arm HOSTOUT pass "operator uid from the host netns: internet host reached" "$(is_pos_int "$n")" "arrived=$n host_uid_ranges=$hor"
  n=$(htcp 0)
  arm HOSTOUT pass "root from the host netns: internet host reached" "$(is_pos_int "$n")" "arrived=$n"
  for u in "$GS_UID_AGENT:agent" "$GS_UID_RELAY:relay" "$GS_UID_EXEC:exec principal" "$(( ${NS_SUBUID%%:*} + 1 )):exec subordinate"; do
    n=$(htcp "${u%%:*}")
    arm HOSTOUT fail "${u#*:} uid from the host netns: dropped (0 arrive)" "$(z "$n")" "uid=${u%%:*} arrived=$n"
  done
  fx_reset; send3 ap "$FX_INET_HOST"; n=$(fx_count inet "$FX_INET_HOST")
  arm HOSTOUT pass "agent uid in the AGENT netns: internet still reached (capability first)" "$(is_pos_int "$n")" "arrived=$n"
  ns_apply "$ST" "$T/rs.nft" >/dev/null 2>&1
  n=$(htcp "$GS_UID_AGENT")
  arm HOSTOUT pass "ruleset without the account rows: same agent-uid send arrives (check bites)" "$(is_pos_int "$n")" "arrived=$n"
else
  skip HOSTOUT pass "host_out with resolved accounts" "ruleset with accounts did not load: $(tail -n 1 "$T/apply-ho.out" "$T/gen-ho.out" 2>/dev/null | tail -n 1 | head -c 80)"
  skip HOSTOUT fail "host_out with resolved accounts" "ruleset with accounts did not load"
fi


else
  for c in $NETCTL; do skip "$c" pass "network arm" "ruleset load failed (see NS-UP)"; skip "$c" fail "network arm" "ruleset load failed (see NS-UP)"; done
fi
# ---- S4, S5: need the C9 watchdog and C5 cross-uid walk ----------------
skip S4 pass "namespace invariant: violations 0" "needs C9 watchdog (N-A-4); later dispatch"
skip S4 fail "planted outer-netns process killed, verify FAILs" "needs C9 watchdog (N-A-4); later dispatch"
skip S5 pass "cross_uid_paths=0" "verify group runs the cross-uid walk when bound (verify/run.sh S5)"
skip S5 fail "agent-writable dir bound into exec gives 1" "verify group runs the cross-uid walk when bound (verify/run.sh S5)"

# ---- FX-CLEAN: no fixture process outlives the group --------------------
sleep 600 & FXPIDS+=($!); PLANT=$!      # a planted long-lived fixture: must be reaped too
fx_kill_all
ns_down "$ST" >/dev/null 2>&1
sleep 0.5
sv=$(fx_survivors)
# Anything still running from THIS run's unique temp dir (the stack's own DNS
# instances included) also counts: the dir is unique, so this is not a name list.
refs=0; for p in /proc/[0-9]*; do tr '\0' ' ' <"$p/cmdline" 2>/dev/null | grep -qF -- "$T/" && refs=$((refs+1)); done
arm FX-CLEAN pass "every tracked fixture process reaped; nothing from this run's dir alive after down" "$([ "$sv" = 0 ] && [ "$refs" = 0 ] && echo 1 || echo 0)" "tracked=${#FXPIDS[@]} survivors=$sv run_dir_procs=$refs"
sleep 600 & UNTR=$!                      # an UNtracked process: the survivor check must see it
FXPIDS_SAVE=("${FXPIDS[@]}"); FXPIDS=("$UNTR"); FX_ALL=()
sv2=$(fx_survivors); kill "$UNTR" 2>/dev/null; wait "$UNTR" 2>/dev/null
arm FX-CLEAN fail "a live process in the tracked set is reported as a survivor (check bites)" "$(is_pos_int "$sv2")" "survivors=$sv2"
FXPIDS=()
exit 0

#!/usr/bin/env bash
# ns-smoke: rootless demonstration of the C3 namespace stack (sw-ns.py).
#
# Runs entirely inside `unshare --user --map-users ... --net --mount` (newuidmap
# with the invoking user's subordinate range), wrapped in a systemd user scope
# when one is available so the delegated cgroup subtree can host request
# cgroups. The harness root plays the host root; nothing outside the harness
# namespaces is touched. Value-free: RFC 5737 documentation addresses and the
# sw-ns link plan only; the ruleset is dev/synthetic-ruleset.nft.
#
# Every control is shown with BOTH verdicts: a PASS arm and an arm that must
# come out the other way (a mutated input or a --test-build knob that removes
# the control). One line per arm:  ARM <name> want=<v> got=<v> ok|MISMATCH
# (An arm named *_exec_caps may legitimately want=MISMATCH: it is the
# opposite-verdict arm of the bounding-set drop.)
# Last line:  NS-SMOKE verdict=PASS|FAIL arms=<n> mismatches=<n> unbound=system|copy
# (unbound=copy: SW_NS_SMOKE_UNBOUND=copy ran an unattached unbound copy past a
# host LSM profile; see the precondition before the fixtures.)
# Exit status = number of mismatches (capped at 100), 3 = harness could not start.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
G="${SW_NS:-$HERE/../sw-ns.py}"   # SW_NS=<mutated copy> proves the arms bite

if [ "${SW_NS_SMOKE_INNER:-}" != 1 ]; then
  me=$(id -un)
  su=$(awk -F: -v u="$me" '$1==u{print $2":"$3; exit}' /etc/subuid)
  sg=$(awk -F: -v u="$me" '$1==u{print $2":"$3; exit}' /etc/subgid)
  if [ -z "$su" ] || [ -z "$sg" ]; then echo "NS-SMOKE verdict=FAIL reason=no_subordinate_ids"; exit 3; fi
  wrap=()
  if command -v systemd-run >/dev/null && systemd-run --user --scope -q true 2>/dev/null; then
    wrap=(systemd-run --user --scope -q --)
  fi
  SW_NS_SMOKE_INNER=1 exec "${wrap[@]}" unshare --user \
    --map-users="0:$(id -u):1" --map-users="1:${su%%:*}:${su##*:}" \
    --map-groups="0:$(id -g):1" --map-groups="1:${sg%%:*}:${sg##*:}" \
    --net --mount -- "$0" "$@"
fi

# ---------------------------------------------------------------- harness ---
EXU=2000      # plays swexec
AGU=2100      # plays swarnam
RLU=2200      # plays swrelay
OPU=1000      # plays the operator (uid 0 is the harness root)
SUB=3000:60000
# DNS instance args: by default what sw-guard-gen.py emits for dev/nsplan-*;
# gen-load-smoke passes the generator's own plan.json args instead.
read -r -a DNSARGS <<<"${SW_NS_DNS_ARGS:---internet-interface wan0 --exec-comp-zones declared --upstream 203.0.113.1 --zone corp.example=192.0.2.53 --zone 100.51.198.in-addr.arpa=192.0.2.53 --zone 2.0.192.in-addr.arpa=192.0.2.53 --agent-refuse 100.51.198.in-addr.arpa --agent-refuse 2.0.192.in-addr.arpa --agent-refuse corp.example}"
mount -t tmpfs swharness /mnt || { echo "NS-SMOKE verdict=FAIL reason=no_tmpfs"; exit 3; }
# harness-private /run (the planted /run socket of the F1(b) arms lives
# there). /tmp stays the real one so callers' temp paths remain visible; the
# planted /tmp socket gets a unique name and is removed at exit.
mount -t tmpfs swhrun /run
PLANT_TMP=/tmp/sw-planted-$$.sock
T=/mnt/sw-$$; mkdir -p "$T"     # unique per run, so process counts see only this run
RUN=$T/run; WS=$T/ws; LOG=$T/log; FX=$T/fx; TOOLS=$T/ws/tools
AHOME=$T/agenthome; RSOCK=/run/sw-rsock-$$  # agent home and runner socket dir (agent view binds only these);
# the runner dir sits under the harness /run as the installed one does under /run
mkdir -p "$RUN" "$WS" "$LOG" "$FX" "$TOOLS" "$AHOME" "$RSOCK"
touch "$LOG/chain.log"
cp "$HERE/abi-probe.py" "$HERE/dnsq.py" "$TOOLS/"; chmod 755 "$TOOLS" "$TOOLS"/*
chown -R $EXU:$EXU "$WS"; chmod 700 "$WS"   # F5: 0700, owned by the principal (enforced by up)
chown $AGU:$AGU "$AHOME"; chmod 700 "$AHOME"; chmod 755 "$RSOCK"
AGTOOLS=$T/agtools; mkdir -p "$AGTOOLS"; cp "$HERE/dnsq.py" "$AGTOOLS/"; chmod 755 "$AGTOOLS" "$AGTOOLS"/*
mount --make-rshared /          # so a missing rprivate step WOULD let host mounts propagate (AF3 arm)

ARMS=0; BAD=0
arm() { # name want got
  ARMS=$((ARMS+1))
  if [ "$2" = "$3" ]; then echo "ARM $1 want=$2 got=$3 ok"; else echo "ARM $1 want=$2 got=$3 MISMATCH"; BAD=$((BAD+1)); fi
}
PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done; python3 -I "$G" down --run "$RUN" >/dev/null 2>&1; rm -f "$PLANT_TMP"; rm -rf "/tmp/sw-wsh-$$" "/var/tmp/sw-wsh-$$"; }
trap cleanup EXIT

xrun() { # [knob ...] -- cmd...
  local kn=()
  while [ "$1" != "--" ]; do kn+=(--test-build "$1"); shift; done; shift
  python3 -I "$G" exec-join --run "$RUN" --uid $EXU --gid $EXU "${kn[@]}" -- "$@" 2>/dev/null
}
# Shielding R4-1: nsenter opens --wd in the CALLER's mount namespace and
# fchdirs to it after setns, so --wd leaves the cwd in the host tree and the
# probe can climb out of the view. Without it, setns resets the cwd to the
# view's own root; a cwd inside the view is set after entry (env --chdir), as
# the sw-launch cure does. awd() keeps the defective form for the FAIL arms.
arun() { nsenter --net="$RUN/ns/agent/net" --mount="$RUN/ns/agent/mnt" setpriv --reuid=$AGU --regid=$AGU --clear-groups -- "$@" 2>/dev/null; }
awd() { local w=$1; shift; nsenter --net="$RUN/ns/agent/net" --mount="$RUN/ns/agent/mnt" --wd="$w" setpriv --reuid=$AGU --regid=$AGU --clear-groups -- "$@" 2>/dev/null; }
achdir() { local w=$1; shift; arun env --chdir="$w" "$@"; }
adnsq() { arun python3 - "$@" < "$AGTOOLS/dnsq.py"; }   # the agent view does not contain the harness tools
UNQ='import socket,sys
s=socket.socket(socket.AF_UNIX)
try: s.connect(sys.argv[1]); print("OK")
except FileNotFoundError: print("ENOENT")
except PermissionError: print("EACCES")
except Exception as e: print("ERR")'
dnsalive() { local n=0 p; for p in /proc/[0-9]*; do { tr '\0' ' ' < $p/cmdline; } 2>/dev/null | grep -q "unbound -d -c $RUN/dns/" && n=$((n+1)); done; echo $n; }
TCPQ='import socket,sys
s=socket.socket()
if len(sys.argv)>3: s.setsockopt(socket.SOL_SOCKET,36,int(sys.argv[3],0))
s.settimeout(2)
try: s.connect((sys.argv[1],int(sys.argv[2]))); print("OK")
except Exception: print("ERR")'
xtcp() { xrun -- python3 -c "$TCPQ" "$@"; }
atcp() { arun python3 -c "$TCPQ" "$@"; }
listen() { # netns-file addr port
  nsenter --net="$1" socat TCP-LISTEN:"$3",bind="$2",fork,reuseaddr SYSTEM:"echo hit" >/dev/null 2>&1 &
  PIDS+=($!)
}

# Host LSM precondition (s4e4 triage). Debian/Kali ship an AppArmor profile
# `unbound`, attached BY PATH to /usr/sbin/unbound, that lets it read only its
# own trees (/etc/unbound, /var/lib/unbound, ...). Every unbound this harness
# starts (the fixture resolvers below and sw-ns's two instances) reads its
# config under $T, so with that profile enforced each one dies at start with
# "Could not open <conf>: Permission denied" and ~19 DNS arms read none/0:
# host state, not the code under test, and identical at every commit. Probe it
# and refuse by name (exit 3) rather than report a wall of mismatches.
# SW_NS_SMOKE_UNBOUND=copy runs every unbound from an unattached copy of the
# binary on PATH (the profile does not attach to it) and says so in the last
# line (unbound=copy); without it the last line says unbound=system.
UBMODE=system
ubdenied() { # 1 if unbound cannot open a config file under $T
  local d=$T/ubprobe; mkdir -p "$d"; printf 'server:\n  do-daemonize: no\n  use-syslog: no\n' > "$d/conf"; chmod 755 "$d"; chmod 644 "$d/conf"
  timeout 2 unbound -d -c "$d/conf" 2>&1 | grep -c "Could not open $d/conf: Permission denied"
}
if [ "$(ubdenied)" != 0 ]; then
  if [ "${SW_NS_SMOKE_UNBOUND:-}" = copy ]; then
    UBSYS=$(command -v unbound)   # the confined binary (the D2-A arm reruns it on purpose)
    mkdir -p "$T/bin"; cp "$UBSYS" "$T/bin/unbound"; chmod 755 "$T/bin" "$T/bin/unbound"
    export PATH="$T/bin:$PATH"; UBMODE=copy
    [ "$(ubdenied)" = 0 ] || { echo "NS-SMOKE verdict=FAIL reason=unbound_lsm_confined_copy_also_denied"; exit 3; }
    echo "   harness: unbound confined by a host LSM profile; running an unattached copy ($T/bin/unbound)"
  else
    echo "NS-SMOKE verdict=FAIL reason=unbound_lsm_confined remedy: a host AppArmor profile denies unbound its harness config;" \
      "rerun with SW_NS_SMOKE_UNBOUND=copy, or (operator) aa-complain the unbound profile"
    exit 3
  fi
fi

# The harness root netns plays the host's, and a host's loopback is up: sw-ns
# dns-up's allowlist probe (D3-B) runs unbound on 127.0.0.1.
ip link set lo up
# fixtures: an internet side and a competition side, each its own netns
mkns() { unshare --net sleep infinity >/dev/null 2>&1 & local p=$!; PIDS+=($p); sleep 0.2; touch "$FX/$1"; mount --bind /proc/$p/ns/net "$FX/$1"; }
mkns inet; mkns comp
nsx() { nsenter --net="$FX/$1" -- "${@:2}"; }
ip link add wan0 type veth peer name wan0p netns "$FX/inet" || { echo "NS-SMOKE verdict=FAIL reason=fixture_veth"; exit 3; }
ip link add comp0 type veth peer name comp0p netns "$FX/comp"
ip addr add 203.0.113.2/24 dev wan0; ip link set wan0 up; ip route add default via 203.0.113.1
ip addr add 192.0.2.1/24 dev comp0; ip link set comp0 up; ip route add 198.51.100.0/24 via 192.0.2.10
nsx inet ip addr add 203.0.113.1/24 dev wan0p; nsx inet ip link set wan0p up; nsx inet ip link set lo up
nsx comp ip link set lo up; nsx comp ip link set comp0p up
for a in 192.0.2.10 192.0.2.20 192.0.2.30 192.0.2.53; do nsx comp ip addr add $a/24 dev comp0p; done
nsx comp ip addr add 198.51.100.10/24 dev lo
# return routes to the link range: without them a missing NAT alone would make
# traffic fail, and the fail-closed arms could not tell a blackhole from it
nsx inet ip route add 169.254.73.0/29 via 203.0.113.2
nsx comp ip route add 169.254.73.0/29 via 192.0.2.1
listen "$FX/inet" 203.0.113.1 8080
for a in 192.0.2.10 192.0.2.20 192.0.2.30 198.51.100.10; do listen "$FX/comp" $a 8080; done
listen "$FX/comp" 192.0.2.30 50050
# fixture resolvers: competition resolver for corp.example, internet upstream
mkres() { # name netns addr localdata...
  local d="$FX/res-$1"; mkdir -p "$d"
  { echo "server:"; echo "  interface: $3"; echo "  port: 53"; echo '  username: ""'; echo '  chroot: ""'
    echo "  directory: \"$d\""; echo "  pidfile: \"$d/pid\""; echo "  use-syslog: no"; echo "  logfile: \"$d/log\""
    echo "  log-queries: yes"; echo "  do-daemonize: no"; echo "  access-control: 0.0.0.0/0 allow"; echo "  do-ip6: no"
    echo '  local-zone: "." static'; shift 3; for x in "$@"; do echo "  local-data: \"$x\""; done; } > "$d/conf"
  nsenter --net="$FX/$NSN" unbound -d -c "$d/conf" >/dev/null 2>&1 & PIDS+=($!)
}
NSN=comp mkres comp comp 192.0.2.53 "dc.corp.example. A 192.0.2.10" "fs.corp.example. A 192.0.2.11" \
  "10.2.0.192.in-addr.arpa. PTR dc.corp.example."
NSN=inet mkres inet inet 203.0.113.1 "www.internet.example. A 203.0.113.1" \
  "10.2.0.192.in-addr.arpa. PTR leak.internet.example."
compq() { local n; n=$(grep -c 'corp.example' "$FX/res-comp/log" 2>/dev/null); echo "${n:-0}"; }
ptrq() { local n; n=$(grep -c 'in-addr.arpa' "$FX/res-$1/log" 2>/dev/null); echo "${n:-0}"; }   # PTR queries a fixture resolver saw

# cgroups: move the harness into a leaf, delegate pids+memory to request cgroups
CG=/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)
CGOK=0
if mkdir -p "$CG/sup" 2>/dev/null; then
  for p in $(cat "$CG/cgroup.procs"); do echo "$p" > "$CG/sup/cgroup.procs" 2>/dev/null; done
  if echo "+pids +memory" > "$CG/cgroup.subtree_control" 2>/dev/null && mkdir -p "$CG/runner" \
     && echo "+pids +memory" > "$CG/runner/cgroup.subtree_control" 2>/dev/null; then CGOK=1; fi
fi

# ---------------------------------------------------------- phase 1: up ---
echo "== up refusals (Shielding F5, N2)"
mkdir -p "$T/ws711" "$T/wsother"; chown $EXU:$EXU "$T/ws711"; chmod 711 "$T/ws711"; chown $AGU:$AGU "$T/wsother"; chmod 700 "$T/wsother"
r1() { python3 -I "$G" up --run "$T/run0" --uid $EXU --gid $EXU --subuid $SUB "$@" 2>/dev/null | grep -o 'reason=[a-z_]*' | cut -d= -f2; }
arm f5.up_refuses_mode_0711 workspace_mode "$(r1 --workspace "$T/ws711")"
arm f5.up_refuses_other_owner workspace_owner "$(r1 --workspace "$T/wsother")"
arm f5.holder_refuses_mode_0711 workspace_mode "$(python3 -I "$G" holder --uid $EXU --gid $EXU --workspace "$T/ws711" --state "$T/h711.json" 2>/dev/null | grep -o 'reason=[a-z_]*' | cut -d= -f2)"
arm n2.subid_contains_principal subid_overlap "$(python3 -I "$G" up --run "$T/run0" --uid $EXU --gid $EXU --workspace "$WS" --subuid 1900:300 2>/dev/null | grep -o 'reason=[a-z_]*' | cut -d= -f2)"
arm n2.subid_contains_reserved subid_overlap "$(python3 -I "$G" up --run "$T/run0" --uid $EXU --gid $EXU --workspace "$WS" --subuid 2050:100 --reserved-uid $AGU 2>/dev/null | grep -o 'reason=[a-z_]*' | cut -d= -f2)"
echo "== view placement: declared paths are bound on top of the private mounts; pseudo filesystems refused"
for d in /tmp /var/tmp /run; do mkdir -p "$d/sw-wsh-$$"; chown $EXU:$EXU "$d/sw-wsh-$$"; chmod 700 "$d/sw-wsh-$$"; done
arm hidden.up_refuses_ws_dev_shm workspace_on_pseudo_fs "$(r1 --workspace /dev/shm)"
arm hidden.holder_refuses_ws_on_proc workspace_on_pseudo_fs "$(python3 -I "$G" holder --uid $EXU --gid $EXU --workspace /proc/sys --state "$T/hh.json" 2>/dev/null | grep -o 'reason=[a-z_]*' | cut -d= -f2)"
arm hidden.up_refuses_agent_path_on_proc agent_path_on_pseudo_fs "$(r1 --workspace "$WS" --agent-rw /proc/sys)"
arm hidden.refusal_names_remedy 1 "$(r1x() { python3 -I "$G" up --run "$T/run0" --uid $EXU --gid $EXU --subuid $SUB "$@" 2>/dev/null; }; r1x --workspace /dev/shm | grep -c 'remedy: ')"
# a workspace under /tmp, /var/tmp or /run passes placement: the next check
# (a deliberately overlapping subordinate range) is what stops these
for d in /tmp /var/tmp /run; do
  arm "hidden.up_places_ws_under_${d//\//}" subid_overlap "$(python3 -I "$G" up --run "$T/run0" --uid $EXU --gid $EXU --workspace $d/sw-wsh-$$ --subuid 1900:300 2>/dev/null | grep -o 'reason=[a-z_]*' | cut -d= -f2)"
done
rm -rf "/var/tmp/sw-wsh-$$" "/run/sw-wsh-$$"
arm n2.refusals_changed_nothing 0 "$(ip -o link show | grep -c 'sw-ex0\|sw-ag0')"
UPARGS=(--uid $EXU --gid $EXU --workspace "$WS" --subuid $SUB --reserved-uid $AGU --reserved-uid 1000
        --agent-home "$AHOME" --runner-dir "$RSOCK")
python3 -I "$G" up --run "$RUN" "${UPARGS[@]}" | tail -1
HOLDER=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["holders"]["swexec"]["holder_pid"])' "$RUN/state.json" 2>/dev/null)
[ -n "$HOLDER" ] || { echo "NS-SMOKE verdict=FAIL reason=up_failed"; exit 3; }
echo "== down refuses a run directory it never brought up (shared link names)"
LIVELINKS() { ip -o link show | grep -c 'sw-ex0\|sw-ag0'; }
# how many host-side link names the contract defines (one per principal plus
# the agent): derived, so adding a principal does not rot these arms
NLINKS=$(python3 -I "$G" contract | python3 -c 'import json,sys
k=json.load(sys.stdin); print(len({r["host_if"] for r in k["principals"].values()} | {k["agent"]["host_if"]}))')
arm down.live_stack_links_present 2 "$(LIVELINKS)"
arm down.refuses_never_up down_no_state "$(python3 -I "$G" down --run "$T/neverup" 2>/dev/null | grep -o 'reason=[a-z_]*' | cut -d= -f2)"
arm down.refusal_left_live_links 2 "$(LIVELINKS)"
arm down.refusal_created_no_dir 0 "$([ -e "$T/neverup" ] && echo 1 || echo 0)"
# a crashed `up` (its agent holder refused) stays recoverable: state written
# before any holder started, the exec holder recorded, no shared link touched
mkdir -p "$T/wscrash"; chown $EXU:$EXU "$T/wscrash"; chmod 700 "$T/wscrash"
python3 -I "$G" up --run "$T/runcrash" --uid $EXU --gid $EXU --workspace "$T/wscrash" --subuid $SUB --agent-rw / >/dev/null 2>&1
arm down.crashed_up_left_state 1 "$([ -s "$T/runcrash/state.json" ] && echo 1 || echo 0)"
CRPID=$(python3 -c 'import json,sys
try: print(json.load(open(sys.argv[1]))["pids"].get("swexec",""))
except Exception: print("")' "$T/runcrash/state.json" 2>/dev/null)
arm down.crashed_up_holder_recorded 1 "$([ -n "$CRPID" ] && echo 1 || echo 0)"
out=$(python3 -I "$G" down --run "$T/runcrash" 2>&1)
arm down.crashed_up_recovered PASS "$(grep -o 'verdict=[A-Z]*' <<<"$out" | cut -d= -f2)"
arm down.crashed_up_deleted_no_links 0/0 "$(grep -o 'links_deleted=[0-9]*/[0-9]*' <<<"$out" | cut -d= -f2)"
arm down.crashed_up_holder_killed 0 "$([ -n "$CRPID" ] && { kill -0 "$CRPID" 2>/dev/null && echo 1 || echo 0; } || echo 0)"
arm down.crashed_recovery_left_live_links 2 "$(LIVELINKS)"
socat TCP-LISTEN:9998,fork,reuseaddr SYSTEM:"echo host" >/dev/null 2>&1 & PIDS+=($!)
socat TCP-LISTEN:9999,bind=169.254.73.1,fork,reuseaddr SYSTEM:"echo host" >/dev/null 2>&1 & PIDS+=($!)
sleep 0.3

echo "== fail-closed: no ruleset loaded"
arm failclosed.exec_inscope      ERR "$(xtcp 192.0.2.10 8080)"
arm failclosed.exec_internet     ERR "$(xtcp 203.0.113.1 8080)"
arm failclosed.agent_internet    ERR "$(atcp 203.0.113.1 8080)"
arm failclosed.exec_host_wild    ERR "$(xtcp 169.254.73.1 9998)"
arm failclosed.agent_host_wild   ERR "$(atcp 169.254.73.5 9998)"
arm failclosed.exec_presetmark   ERR "$(xtcp 192.0.2.10 8080 0x5357)"
st=$(python3 -I "$G" status --run "$RUN"); arm failclosed.status_table "table_loaded=0" "$(grep -o 'table_loaded=[01]' <<<"$st")"

echo "== loader refuses a ruleset that never sets the permit mark"
# mutations in every spelling: the ingress mark is checked structurally on the
# loaded ruleset, so a ct-mark statement elsewhere carrying the value cannot
# stand in for it, and 0x53570000 is a different value
sed 's/meta mark set 0x00005357/meta mark set 0x1/' "$HERE/synthetic-ruleset.nft" > "$T/nomark.nft"
out=$(python3 -I "$G" load --run "$RUN" --ruleset "$T/nomark.nft"); arm load.nomark_refused FAIL "$(grep -o 'verdict=[A-Z]*' <<<"$out" | cut -d= -f2)"
{ sed 's/meta mark set 0x00005357 accept/meta mark set 0x1 accept/' "$HERE/synthetic-ruleset.nft"
  printf '%s\n' 'table inet swarnam_decoy {' ' chain d { type filter hook prerouting priority 10; policy accept;' \
    '  ct mark set 0x00005357' ' }' '}'; } > "$T/decoy.nft"
out=$(python3 -I "$G" load --run "$RUN" --ruleset "$T/decoy.nft"); arm load.ctmark_decoy_refused FAIL "$(grep -o 'verdict=[A-Z]*' <<<"$out" | cut -d= -f2)"
sed 's/meta mark set 0x00005357 accept/meta mark set 0x53570000 accept/' "$HERE/synthetic-ruleset.nft" > "$T/hi.nft"
out=$(python3 -I "$G" load --run "$RUN" --ruleset "$T/hi.nft"); arm load.high_half_mark_refused FAIL "$(grep -o 'verdict=[A-Z]*' <<<"$out" | cut -d= -f2)"
sed '/ct mark 0x00005357 meta mark set ct mark/d' "$HERE/synthetic-ruleset.nft" > "$T/norestore.nft"
out=$(python3 -I "$G" load --run "$RUN" --ruleset "$T/norestore.nft"); arm load.no_restore_refused FAIL "$(grep -o 'verdict=[A-Z]*' <<<"$out" | cut -d= -f2)"
arm load.refused_leaves_no_table "table_loaded=0" "$(python3 -I "$G" status --run "$RUN" | grep -o 'table_loaded=[01]')"
arm load.refused_still_failclosed ERR "$(xtcp 203.0.113.1 8080)"
ln -s "$HERE/synthetic-ruleset.nft" "$T/link.nft"
out=$(python3 -I "$G" load --run "$RUN" --ruleset "$T/link.nft"); arm load.symlink_refused FAIL "$(grep -o 'verdict=[A-Z]*' <<<"$out" | cut -d= -f2)"

echo "== ruleset loaded"
out=$(python3 -I "$G" load --run "$RUN" --ruleset "$HERE/synthetic-ruleset.nft"); echo "$out"
arm load.pass PASS "$(grep -o 'verdict=[A-Z]*' <<<"$out" | cut -d= -f2)"
st=$(python3 -I "$G" status --run "$RUN"); arm load.status_digest "live_digest=MATCH" "$(grep -o 'live_digest=[A-Z]*' <<<"$st")"
arm exec.inscope_reach           OK  "$(xtcp 192.0.2.10 8080)"
arm exec.offlimits_dropped       ERR "$(xtcp 192.0.2.20 8080)"
arm exec.outofscope_dropped      ERR "$(xtcp 198.51.100.10 8080)"
arm exec.internet_reach          OK  "$(xtcp 203.0.113.1 8080)"
arm exec.infra_reach             OK  "$(xtcp 192.0.2.30 50050)"
arm exec.infra_other_port        ERR "$(xtcp 192.0.2.30 8080)"
arm exec.host_listener_wild      ERR "$(xtcp 169.254.73.1 9998)"
arm exec.host_listener_specific  ERR "$(xtcp 169.254.73.1 9999)"
arm exec.presetmark_still_works  OK  "$(xtcp 192.0.2.10 8080 0x5357)"
arm agent.internet_reach         OK  "$(atcp 203.0.113.1 8080)"
arm agent.inscope_dropped        ERR "$(atcp 192.0.2.10 8080)"
arm agent.infra_dropped          ERR "$(atcp 192.0.2.30 50050)"
arm agent.host_listener          ERR "$(atcp 169.254.73.5 9998)"
r=$(arun ip link add swd0 type dummy >/dev/null 2>&1; echo $?); arm agent.no_net_admin 2 "$r"

echo "== host-netns output drop for the agent, relay and exec uids (Shielding F1 cure a)"
# Structural (nft -j), not text: chain on the output hook whose rule matches
# meta skuid against the named set and drops; the set holds exactly the
# harness's agent, relay, exec uids and the exec subordinate range, never 0
# or the operator uid.
HOSTCHK='import json,subprocess,sys
want=json.loads(sys.argv[1]); keep=[int(x) for x in sys.argv[2].split(",")]
d=json.loads(subprocess.run(["nft","-j","list","table","inet","sw_guard"],capture_output=True,text=True).stdout or "{}")
items=d.get("nftables",[])
chain=[c["chain"] for c in items if "chain" in c and c["chain"].get("hook")=="output"]
rules=[r["rule"] for r in items if "rule" in r and chain and r["rule"]["chain"]==chain[0]["name"]]
def is_drop(r):
    ex=r["expr"]; m=[e["match"] for e in ex if "match" in e]
    return (len(m)==1 and m[0]["left"]=={"meta":{"key":"skuid"}} and m[0]["op"] in ("==","in")
            and isinstance(m[0]["right"],str) and m[0]["right"].startswith("@") and {"drop":None} in ex), (m[0]["right"][1:] if m else None)
hits=[is_drop(r) for r in rules]
setn=[n for ok,n in hits if ok]
el=[]
for it in items:
    if "set" in it and setn and it["set"]["name"]==setn[0]:
        for e in it["set"].get("elem",[]):
            el.append(e["range"] if isinstance(e,dict) else [e,e])
inset=lambda u: any(lo<=u<=hi for lo,hi in el)
ok=(len(chain)==1 and chain[0].get("policy")=="accept" and len(rules)==1 and len(setn)==1
    and sorted(el)==sorted(want) and not any(inset(u) for u in keep))
print("ok" if ok else "BAD chains=%d rules=%d sets=%d elems=%s" % (len(chain),len(rules),len(setn),el))'
if nft list chain inet sw_guard host_out >/dev/null 2>&1; then
  sub_lo=${SUB%%:*}; sub_hi=$(( sub_lo + ${SUB##*:} - 1 ))
  WANTU="[[$EXU,$EXU],[$AGU,$AGU],[$RLU,$RLU],[$sub_lo,$sub_hi]]"
  hrun() { setpriv --reuid="$1" --regid="$1" --clear-groups python3 -c "$TCPQ" "${@:2}"; }
  # the harness root netns starts with lo down; up for these arms only, so
  # a loopback verdict measures the rule and not a down interface
  LOWAS=$(ip -o link show lo | grep -c 'state UP\|,UP')
  ip link set lo up
  socat TCP-LISTEN:9997,bind=127.0.0.1,fork,reuseaddr SYSTEM:"echo host" >/dev/null 2>&1 & PIDS+=($!); sleep 0.3
  arm f1a.host_out_structure         ok  "$(python3 -c "$HOSTCHK" "$WANTU" "0,$OPU")"
  arm f1a.agent_uid_host_competition ERR "$(hrun $AGU 192.0.2.10 8080)"
  arm f1a.relay_uid_host_competition ERR "$(hrun $RLU 192.0.2.10 8080)"
  arm f1a.exec_uid_host_competition  ERR "$(hrun $EXU 192.0.2.10 8080)"
  arm f1a.exec_subuid_host_competition ERR "$(hrun $((sub_lo+1)) 192.0.2.10 8080)"
  arm f1a.agent_uid_host_internet    ERR "$(hrun $AGU 203.0.113.1 8080)"
  arm f1a.agent_uid_host_loopback    ERR "$(hrun $AGU 127.0.0.1 9997)"
  arm f1a.operator_uid_competition   OK  "$(hrun $OPU 192.0.2.10 8080)"
  arm f1a.operator_uid_internet      OK  "$(hrun $OPU 203.0.113.1 8080)"
  arm f1a.operator_uid_loopback      OK  "$(hrun $OPU 127.0.0.1 9997)"
  arm f1a.root_competition           OK  "$(python3 -c "$TCPQ" 192.0.2.10 8080)"
  arm f1a.agent_ns_internet          OK  "$(atcp 203.0.113.1 8080)"
  arm f1a.exec_ns_permit_mark        OK  "$(xtcp 192.0.2.10 8080 0x5357)"
  arm f1a.exec_ns_internet           OK  "$(xtcp 203.0.113.1 8080)"
  # opposite verdict: the same ruleset with the one drop rule removed
  sed '/meta skuid @host_absent_uids counter drop/d' "$HERE/synthetic-ruleset.nft" > "$T/nohost.nft"
  python3 -I "$G" load --run "$RUN" --ruleset "$T/nohost.nft" >/dev/null
  arm f1a.mutated_structure_detected BAD "$(python3 -c "$HOSTCHK" "$WANTU" "0,$OPU" | cut -d' ' -f1)"
  arm f1a.unfenced_agent_uid_reaches OK "$(hrun $AGU 192.0.2.10 8080)"
  python3 -I "$G" load --run "$RUN" --ruleset "$HERE/synthetic-ruleset.nft" >/dev/null
  arm f1a.restored_agent_uid_dropped ERR "$(hrun $AGU 192.0.2.10 8080)"
  [ "$LOWAS" = 0 ] && ip link set lo down
else
  echo "   host_out chain absent from this ruleset (dev synthetic): f1a arms NOT RUN, not counted; gen-load-smoke runs them"
fi

echo "== agent mount view (Shielding F1 cure b)"
socat UNIX-LISTEN:/run/sw-planted.sock,mode=666,fork SYSTEM:"echo hit" >/dev/null 2>&1 & PIDS+=($!)
socat UNIX-LISTEN:$PLANT_TMP,mode=666,fork SYSTEM:"echo hit" >/dev/null 2>&1 & PIDS+=($!)
socat UNIX-LISTEN:$RSOCK/runner.sock,mode=666,fork SYSTEM:"echo hit" >/dev/null 2>&1 & PIDS+=($!)
sleep 0.3
arm f1b.harness_sees_planted_socket OK "$(setpriv --reuid=$AGU --regid=$AGU --clear-groups python3 -c "$UNQ" /run/sw-planted.sock)"
arm f1b.agent_host_run_socket_absent ENOENT "$(arun python3 -c "$UNQ" /run/sw-planted.sock)"
arm f1b.agent_host_tmp_socket_absent ENOENT "$(arun python3 -c "$UNQ" $PLANT_TMP)"
arm f1b.agent_runner_socket_reachable OK "$(arun python3 -c "$UNQ" $RSOCK/runner.sock)"
arm f1b.agent_home_writable 0 "$(arun sh -c "touch $AHOME/w && echo 0 || echo 1")"
arm f1b.agent_workspace_absent 0 "$(arun sh -c "test -e $WS && echo 1 || echo 0")"
arm f1b.agent_resolver_own 1 "$(arun grep -c '^nameserver 169.254.73.5$' /etc/resolv.conf)"
echo "-- cwd placement (Shielding R4-1): a cwd opened before entry escapes the view"
# the planted socket under the harness /run, reached by a RELATIVE path from
# the probe's cwd: inside the view that path is the view's private /run
arm r41.cured_cwd_cannot_climb ENOENT "$(arun python3 -c "$UNQ" run/sw-planted.sock)"
arm r41.wd_form_climbs_to_host OK "$(awd / python3 -c "$UNQ" run/sw-planted.sock)"
# same from a deep cwd: --wd opens the home in the HOST tree, so ../.. is host
# root; entering first and chdir-ing inside the view cannot climb out
CLIMB=$(python3 -c 'import sys;print("../"*(len(sys.argv[1].strip("/").split("/"))))' "$AHOME")
arm r41.cured_deep_cwd_cannot_climb ENOENT "$(achdir "$AHOME" python3 -c "$UNQ" ${CLIMB}run/sw-planted.sock)"
arm r41.wd_form_deep_climbs_to_host OK "$(awd "$AHOME" python3 -c "$UNQ" ${CLIMB}run/sw-planted.sock)"
arm r41.cured_deep_cwd_is_home "$AHOME" "$(achdir "$AHOME" pwd)"
arm r41.wd_form_cwd_unreachable unreachable "$(awd "$AHOME" python3 -c 'import os
try: print(os.getcwd())
except OSError: print("unreachable")')"
arm r41.cured_cwd_is_view_root / "$(arun pwd)"
arm r41.cured_runner_socket_still_reachable OK "$(arun python3 -c "$UNQ" $RSOCK/runner.sock)"
# opposite verdict of the bind order: an agent view that binds its declared
# paths BEFORE the private mounts hides the runner directory under /run
python3 -I "$G" agent-holder --state "$T/ah-old.json" --home "$AHOME" --runner-dir "$RSOCK" \
  --test-build agent_rw_before_private >/dev/null 2>&1 & PIDS+=($!)
for i in $(seq 50); do [ -s "$T/ah-old.json" ] && break; sleep 0.1; done
AOP=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1])).get("agent_pid",""))' "$T/ah-old.json" 2>/dev/null)
arm hidden.old_order_hides_runner_dir ENOENT "$(nsenter --net=/proc/$AOP/ns/net --mount=/proc/$AOP/ns/mnt --wd=/ setpriv --reuid=$AGU --regid=$AGU --clear-groups -- python3 -c "$UNQ" $RSOCK/runner.sock 2>/dev/null)"
kill "$AOP" 2>/dev/null
# VIEW_PRIVATE_ROOTS (what up refuses) against what the views really mount:
# every view mount point is "/", under the read-only base, a declared path, or
# under a private root; and every private root is a mount point in the view.
VIEWCHK='import json,sys
roots=sys.argv[1].split(","); allowed=[p for p in sys.argv[2].split(",") if p]
mps=[l.split()[4] for l in sys.stdin if len(l.split())>4]
under=lambda p,r: p==r or p.startswith(r.rstrip("/")+"/")
extra=[m for m in mps if m!="/" and not any(under(m,r) for r in roots+allowed)]
missing=[r for r in roots if r not in mps]
print("%d:%d" % (len(extra), len(missing)))'
ROOTS=$(python3 -I "$G" contract | python3 -c 'import json,sys;print(",".join(json.load(sys.stdin)["view_private_roots"]))')
ROB=$(python3 -I "$G" contract | python3 -c 'import json,sys;print(",".join(json.load(sys.stdin)["ro_base"]))')
XMI=$(xrun -- cat /proc/self/mountinfo); AMI=$(arun cat /proc/self/mountinfo)
arm hidden.exec_view_roots_match 0:0 "$(python3 -c "$VIEWCHK" "$ROOTS" "$ROB,$WS" <<<"$XMI")"
arm hidden.agent_view_roots_match 0:0 "$(python3 -c "$VIEWCHK" "$ROOTS" "$ROB,$AHOME,$RSOCK" <<<"$AMI")"
# opposite verdict: the same check with /run dropped from the tuple sees the
# view's private /run as an undeclared mount (the check can fail)
arm hidden.check_sees_undeclared_root 1 "$(python3 -c "$VIEWCHK" "${ROOTS/,\/run/}" "$ROB,$WS" <<<"$XMI" | cut -d: -f1)"

echo "== workspace mode (Shielding F5): an exec-made socket in the workspace"
xrun -- python3 -c "import socket,os,time
s=socket.socket(socket.AF_UNIX); p='$WS/x.sock'
s.bind(p); os.chmod(p,0o777); s.listen(); time.sleep(6)" & XS=$!
sleep 1
arm f5.other_uid_refused_at_0700 EACCES "$(setpriv --reuid=$AGU --regid=$AGU --clear-groups python3 -c "$UNQ" "$WS/x.sock")"
chmod 711 "$WS"
arm f5.other_uid_reaches_at_0711 OK "$(setpriv --reuid=$AGU --regid=$AGU --clear-groups python3 -c "$UNQ" "$WS/x.sock")"
chmod 700 "$WS"; kill $XS 2>/dev/null; wait $XS 2>/dev/null

echo "== ruleset deleted: blackhole is immediate"
python3 -I "$G" unload --run "$RUN" | tail -1
arm failclosed2.exec_inscope     ERR "$(xtcp 192.0.2.10 8080)"
arm failclosed2.exec_internet    ERR "$(xtcp 203.0.113.1 8080)"
arm failclosed2.agent_internet   ERR "$(atcp 203.0.113.1 8080)"
arm failclosed2.exec_host        ERR "$(xtcp 169.254.73.1 9998)"
arm failclosed2.exec_presetmark  ERR "$(xtcp 192.0.2.10 8080 0x5357)"
arm failclosed2.harness_unaffected OK "$(python3 -c "$TCPQ" 203.0.113.1 8080)"
python3 -I "$G" load --run "$RUN" --ruleset "$HERE/synthetic-ruleset.nft" >/dev/null
arm reload.exec_inscope          OK  "$(xtcp 192.0.2.10 8080)"

echo "== namespace join (A1 / S9)"
for k in user mnt net pid; do
  want=$(stat -L -c %i "$RUN/ns/swexec/$k"); got=$(xrun -- stat -L -c %i /proc/self/ns/$k)
  arm join.$k "$want" "$got"
done
got=$(xrun skip_mnt_join -- stat -L -c %i /proc/self/ns/mnt); w=$(stat -L -c %i "$RUN/ns/swexec/mnt")
arm join.skip_mnt_join_mismatch differ "$([ "$got" = "$w" ] && echo same || echo differ)"
arm view.log_absent              0 "$(xrun -- sh -c "test -e $LOG && echo 1 || echo 0")"
arm view.log_present_when_unjoined 1 "$(xrun skip_mnt_join -- sh -c "test -e $LOG && echo 1 || echo 0")"
arm view.run_absent              0 "$(xrun -- sh -c "test -e $RUN && echo 1 || echo 0")"
arm pidns.pid1_is_reaper         1 "$(xrun -- sh -c 'tr "\0" " " </proc/1/cmdline | grep -c " holder "')"
arm pidns.host_procs_invisible   0 "$(xrun -- sh -c "test -e /proc/$HOLDER/cmdline && echo 1 || echo 0")"
SEIZE='import ctypes,sys
l=ctypes.CDLL(None,use_errno=True); print("OK" if l.ptrace(0x4206,int(sys.argv[1]),0,0)==0 else "ERR")'
arm holder.nondumpable_seize_refused ERR "$(setpriv --reuid=$EXU --regid=$EXU --clear-groups python3 -c "$SEIZE" "$HOLDER")"
mkdir -p "$WS/late"; mount -t tmpfs late "$WS/late"; touch "$WS/late/marker"
arm af3.late_host_mount_absent   0 "$(xrun -- sh -c "test -e $WS/late/marker && echo 1 || echo 0")"
umount "$WS/late"

echo "== capabilities (AF1, D2-A)"
XMASK=$(python3 -I "$G" contract | python3 -c 'import json,sys;print(json.load(sys.stdin)["exec_cap_mask"])')
eff=$(xrun -- sh -c 'grep CapEff /proc/self/status | cut -f2')
arm caps.exec_caps MATCH "$([ "$((16#$eff))" = "$((XMASK))" ] && echo MATCH || echo MISMATCH)"
arm caps.no_sys_admin 0 "$(( (16#$eff >> 21) & 1 ))"
eff2=$(xrun skip_bset_drop -- sh -c 'grep CapEff /proc/self/status | cut -f2')
arm caps.skip_drop_has_sys_admin 1 "$(( (16#$eff2 >> 21) & 1 ))"
arm caps.skip_drop_exec_caps MISMATCH "$([ "$((16#$eff2))" = "$((XMASK))" ] && echo MATCH || echo MISMATCH)"
arm d2a.net_admin_dummy 0 "$(xrun -- sh -c 'ip link add swd0 type dummy; echo $?')"
arm d2a.tun_create      0 "$(xrun -- sh -c 'ip tuntap add swt0 mode tun; echo $?')"
arm d2a.raw_socket      OK "$(xrun -- python3 -c 'import socket
try: socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_ICMP); print("OK")
except Exception: print("ERR")')"
arm d2a.icmp_inscope    0 "$(xrun -- sh -c 'ping -c1 -W2 192.0.2.10 >/dev/null 2>&1; echo $?')"
arm d2a.listener_bind   OK "$(xrun -- python3 -c 'import socket
s=socket.socket(); s.bind(("0.0.0.0",4444)); s.listen(); print("OK")')"
arm d2a.net_admin_load_bearing 2 "$(xrun -- setpriv --reuid=1000 --regid=1000 --clear-groups -- sh -c 'ip link add swd1 type dummy 2>/dev/null; echo $?')"
arm af1.nested_userns_root_map 0 "$(xrun -- sh -c 'unshare -U -r true >/dev/null 2>&1; echo $?')"
arm af1.nested_userns_without_setfcap 1 "$(xrun exec_set_without_setfcap -- sh -c 'unshare -U -r true >/dev/null 2>&1; echo $?')"
echo "== file caps written in exec (Shielding SF1, SF2, SN1)"
CAPV='import os,struct,sys
print(struct.unpack("<I",os.getxattr(sys.argv[1],"security.capability")[:4])[0]>>24)'
arm sf1.exec_setcap 0 "$(xrun -- sh -c "cp /usr/bin/grep $WS/capgrep && chmod 755 $WS/capgrep && setcap cap_net_admin+ep $WS/capgrep; echo \$?")"
arm sf1.xattr_v3_scoped 3 "$(python3 -c "$CAPV" "$WS/capgrep" 2>/dev/null)"
arm sf1.host_uid_gains_nothing 0000000000000000 "$(setpriv --reuid=1000 --regid=1000 --clear-groups "$WS/capgrep" CapEff /proc/self/status | cut -f2)"
cp /usr/bin/grep "$WS/rootcap"; chmod 755 "$WS/rootcap"; setcap cap_net_admin+ep "$WS/rootcap"
cp /usr/bin/grep "$T/plaincap"; chmod 755 "$T/plaincap"; setcap cap_net_admin+ep "$T/plaincap"
arm sn1.unscoped_cap_ignored_in_workspace 0000000000000000 "$(setpriv --reuid=1000 --regid=1000 --clear-groups "$WS/rootcap" CapEff /proc/self/status | cut -f2)"
arm sn1.unscoped_cap_honoured_off_workspace 0000000000001000 "$(setpriv --reuid=1000 --regid=1000 --clear-groups "$T/plaincap" CapEff /proc/self/status | cut -f2)"
arm sf1.up_refuses_uid0 principal_uid_zero "$(python3 -I "$G" up --run "$T/run0" --uid 0 --gid $EXU --workspace "$WS" 2>/dev/null | grep -o 'reason=[a-z_0-9]*' | cut -d= -f2)"
arm sf1.up_refuses_gid0 principal_gid_zero "$(python3 -I "$G" up --run "$T/run0" --uid $EXU --gid 0 --workspace "$WS" 2>/dev/null | grep -o 'reason=[a-z_0-9]*' | cut -d= -f2)"
arm sf1.holder_refuses_uid0 principal_uid_zero "$(python3 -I "$G" holder --uid 0 --gid 0 --workspace "$WS" --state "$T/h0.json" 2>/dev/null | grep -o 'reason=[a-z_0-9]*' | cut -d= -f2)"
arm sf1.no_holder_state_written 0 "$([ -s "$T/h0.json" ] && echo 1 || echo 0)"
arm af2.uid_switch_inside 1000 "$(xrun -- setpriv --reuid=1000 --regid=1000 --clear-groups id -u)"
arm af2.tcpdump_default_drop 0 "$(xrun -- sh -c 'timeout 6 tcpdump -i lo -n -c 1 -w /tmp/c.pcap >/dev/null 2>&1 & sleep 1.5; ping -c 4 -i 0.3 127.0.0.1 >/dev/null 2>&1; wait $!; echo $?')"

echo "== seccomp D13-A (AF4, AF5)"
arm seccomp.native_eperm EPERM "$(xrun -- python3 $TOOLS/abi-probe.py | awk '/path=native /{sub("result=","",$3);print $3}')"
arm seccomp.native_open_when_off OPEN "$(xrun skip_seccomp -- python3 $TOOLS/abi-probe.py | awk '/path=native /{sub("result=","",$3);print $3}')"
arm seccomp.nft_refused 1 "$(xrun -- sh -c 'nft list ruleset 2>&1 >/dev/null | grep -c "Operation not permitted"')"
arm seccomp.nft_works_when_off 0 "$(xrun skip_seccomp -- sh -c 'nft list ruleset >/dev/null 2>&1; echo $?')"
echo "-- measured coverage, filter ON (report, the filter is not grown):"
xrun -- python3 $TOOLS/abi-probe.py | sed 's/^/   on  /'
echo "-- filter OFF (opposite verdict):"
xrun skip_seccomp -- python3 $TOOLS/abi-probe.py | sed 's/^/   off /'
arm seccomp.i386_socket_eperm EPERM "$(xrun -- python3 $TOOLS/abi-probe.py | awk '/path=i386_socket /{sub("result=","",$3);print $3}')"
PT1='import ctypes
l=ctypes.CDLL(None,use_errno=True); print("OK" if l.ptrace(0x4206,1,0,0)==0 else "ERR")'
arm af5.ptrace_reaper_refused ERR "$(xrun -- python3 -c "$PT1")"
# full-capability attacker isolates the non-dumpable control (an exec process
# with the dropped set is also refused by the capability-superset rule)
arm af5.ptrace_reaper_refused_fullcap ERR "$(xrun skip_bset_drop -- python3 -c "$PT1")"
arm af5.reaper_seccomp 2 "$(xrun -- sh -c 'grep -c "^Seccomp:.*2\|^NoNewPrivs:.*1" /proc/1/status')"

echo "== DNS split (D3-A, F16, AF12, N13)"
DNSCG=(--agent-dns-uid 2301 --exec-dns-uid 2302); [ $CGOK = 1 ] && { mkdir -p "$CG/dns"; DNSCG+=(--cgroup "$CG/dns"); }
# s4e4 FBA-10: sw-ns fills exec's competition-resolver set only while
# swwindow's predicate says the window is not expired (a missing token is
# expired). This harness runs no sw-guard apply, so it writes the token apply
# writes for a site.yaml with no window (ABSENT).
python3 -I - "$(dirname "$(realpath "$G")")" "$RUN" <<'PYTOK'
import sys, json; sys.path.insert(0, sys.argv[1]); import swwindow as W
json.dump(W.mint(sys.argv[2], None), open(W.token_path(sys.argv[2]), "w"))
PYTOK
echo "-- D2-A: dns-up verifies its instances; a dead or non-serving one is FAIL with a named reason, never DEGRADED with pids"
# Stand-in unbound binaries, first on PATH for one dns-up each: one that dies
# at start the way a confined unbound does, one that lives but never binds.
FUB=$T/fakeub; mkdir -p "$FUB/dead" "$FUB/mute"
printf '#!/bin/sh\necho "error: Could not open $3: Permission denied (stand-in)" >&2\nexit 1\n' >"$FUB/dead/unbound"
printf '#!/bin/sh\nexec sleep 30\n' >"$FUB/mute/unbound"
chmod 755 "$FUB" "$FUB/dead" "$FUB/mute" "$FUB/dead/unbound" "$FUB/mute/unbound"
d2a() { PATH="$1:$PATH" python3 -I "$G" dns-up --run "$RUN" "${DNSARGS[@]}" "${DNSCG[@]}" 2>/dev/null | tail -1; }
DNSN() { python3 -c 'import json,sys;print(len(json.load(open(sys.argv[1])).get("dns_pids") or {}))' "$RUN/state.json"; }
out=$(d2a "$FUB/dead"); echo "$out"
arm dnsverify.dead_instance_verdict FAIL "$(grep -o 'verdict=[A-Z]*' <<<"$out" | cut -d= -f2)"
arm dnsverify.dead_instance_reason dns_instance_dead "$(grep -o 'reason=[a-z_]*' <<<"$out" | cut -d= -f2)"
arm dnsverify.dead_instance_no_pids_reported 0 "$(grep -c '_pid=' <<<"$out")"
arm dnsverify.dead_instance_torn_down 0 "$(DNSN)"
out=$(d2a "$FUB/mute"); echo "$out"
arm dnsverify.mute_instance_verdict FAIL "$(grep -o 'verdict=[A-Z]*' <<<"$out" | cut -d= -f2)"
arm dnsverify.mute_instance_reason dns_instance_not_serving "$(grep -o 'reason=[a-z_]*' <<<"$out" | cut -d= -f2)"
arm dnsverify.mute_instance_torn_down 0 "$(DNSN)"
if [ "$UBMODE" = copy ]; then
  # U1 itself: the host's own LSM-confined unbound, first on PATH again
  out=$(d2a "$(dirname "$UBSYS")"); echo "$out"
  arm dnsverify.lsm_confined_unbound_verdict FAIL "$(grep -o 'verdict=[A-Z]*' <<<"$out" | cut -d= -f2)"
  arm dnsverify.lsm_confined_unbound_reason dns_instance_dead "$(grep -o 'reason=[a-z_]*' <<<"$out" | cut -d= -f2)"
fi
echo "-- s4e5 F2: root never writes, chmods or chowns through a link planted in an instance directory"
# The compromised-instance state of the OLD layout (dns/<kind>/ owned by the
# instance): every name root writes is a symlink to a root-only victim, and
# var/ is a symlink to a root-only directory. dns-up must replace each link
# (never follow it) and leave every victim's content, mode and owner as they
# were; the directory comes back root-owned with only var/ the instance's.
VIC=$T/f2victim; mkdir -p "$VIC/dir"; chmod 700 "$VIC/dir"
F2N="unbound.conf zones.json unbound-qtype-allow.py stderr.log"
for k in exec agent; do mkdir -p "$RUN/dns/$k"; chown 23$([ $k = exec ] && echo 02 || echo 01):0 "$RUN/dns/$k"; done
for n in $F2N; do printf 'VICTIM %s\n' "$n" >"$VIC/$n"; chmod 600 "$VIC/$n"; rm -rf "$RUN/dns/exec/$n"; ln -s "$VIC/$n" "$RUN/dns/exec/$n"; done
rm -rf "$RUN/dns/exec/var"; ln -s "$VIC/dir" "$RUN/dns/exec/var"
vicfp() { (cd "$VIC" && for n in $F2N dir; do stat -c '%n %a %u %g' "$n"; [ -f "$n" ] && sha256sum "$n"; done) | sha256sum | cut -c1-16; }
VFP0=$(vicfp)
DNSUP=$(python3 -I "$G" dns-up --run "$RUN" "${DNSARGS[@]}" "${DNSCG[@]}" 2>/dev/null | tail -1); echo "$DNSUP"
arm f2.dnsup_victims_unchanged "$VFP0" "$(vicfp)"
arm f2.dnsup_links_replaced 0 "$(n=0; for x in unbound.conf zones.json stderr.log var; do [ -L "$RUN/dns/exec/$x" ] && n=$((n+1)); done; echo $n)"
arm f2.dns_dir_root_owned "0 0 755" "$(stat -c %u "$RUN/dns/exec") $(stat -c %u "$RUN/dns/agent") $(stat -c %a "$RUN/dns/exec")"
arm f2.written_files_root_owned "file:0 file:0 file:0" "$(for x in unbound.conf zones.json stderr.log; do p="$RUN/dns/exec/$x"; t=link; [ -f "$p" ] && [ ! -L "$p" ] && t=file; printf '%s:%s ' "$t" "$(stat -c %u "$p")"; done | sed 's/ $//')"
arm f2.var_is_instances_own_dir "2302 2301 dir" "$(stat -c %u "$RUN/dns/exec/var") $(stat -c %u "$RUN/dns/agent/var") $([ -d "$RUN/dns/exec/var" ] && [ ! -L "$RUN/dns/exec/var" ] && echo dir)"
# the module stager on its own (dns-up stages it only when the allowlist is
# LIVE): a link at its name is replaced, the victim untouched
rm -f "$VIC/unbound-qtype-allow.py.link"; rm -f "$RUN/dns/exec/unbound-qtype-allow.py"; ln -s "$VIC/unbound-qtype-allow.py" "$RUN/dns/exec/unbound-qtype-allow.py"
python3 -I - "$(dirname "$(realpath "$G")")" "$RUN" <<'PYSTAGE' >/dev/null 2>&1
import sys, importlib.machinery, importlib.util, os
ld = importlib.machinery.SourceFileLoader("swns", os.path.join(sys.argv[1], "sw-ns.py"))
spec = importlib.util.spec_from_loader("swns", ld); M = importlib.util.module_from_spec(spec); ld.exec_module(M)
M.stage_qtype_module(sys.argv[2])
PYSTAGE
arm f2.stage_module_victim_unchanged "$VFP0" "$(vicfp)"
arm f2.stage_module_link_replaced "file 644 0" "$([ -f "$RUN/dns/exec/unbound-qtype-allow.py" ] && [ ! -L "$RUN/dns/exec/unbound-qtype-allow.py" ] && echo file) $(stat -c '%a %u' "$RUN/dns/exec/unbound-qtype-allow.py")"
arm dnsverify.healthy_instances_serving 2 "$(grep -o 'instances_serving=[0-9]*' <<<"$DNSUP" | cut -d= -f2)"
arm dnsverify.healthy_verdict_not_fail 0 "$(grep -c 'verdict=FAIL' <<<"$DNSUP")"
QT=$(grep -o 'dns_qtype_allowlist=[A-Z]*' <<<"$DNSUP" | cut -d= -f2)
sleep 1.5
arm dns.exec_competition_name 192.0.2.10 "$(xrun -- python3 $TOOLS/dnsq.py 169.254.73.1 dc.corp.example 1 | grep -o 'a=[^ ]*' | cut -d= -f2)"
arm dns.exec_internet_name 203.0.113.1 "$(xrun -- python3 $TOOLS/dnsq.py 169.254.73.1 www.internet.example 1 | grep -o 'a=[^ ]*' | cut -d= -f2)"
c0=$(compq)
arm dns.agent_competition_name none "$(adnsq 169.254.73.5 dc.corp.example 1 | grep -o 'a=[^ ]*' | cut -d= -f2)"
arm dns.agent_reached_comp_resolver 0 "$(( $(compq) - c0 ))"
arm dns.agent_internet_name 203.0.113.1 "$(adnsq 169.254.73.5 www.internet.example 1 | grep -o 'a=[^ ]*' | cut -d= -f2)"
if [ "$QT" = LIVE ]; then
  c0=$(compq)
  arm dns.exec_axfr_refused 5 "$(xrun -- python3 $TOOLS/dnsq.py 169.254.73.1 corp.example 252 | grep -o 'rcode=[-0-9]*' | cut -d= -f2)"
  arm dns.exec_unlisted_type_refused 5 "$(xrun -- python3 $TOOLS/dnsq.py 169.254.73.1 dc.corp.example 99 | grep -o 'rcode=[-0-9]*' | cut -d= -f2)"
  arm dns.refused_types_never_left 0 "$(( $(compq) - c0 ))"
  arm dns.exec_allowed_type_ok 0 "$(xrun -- python3 $TOOLS/dnsq.py 169.254.73.1 dc.corp.example 16 | grep -o 'rcode=[-0-9]*' | cut -d= -f2)"
else
  echo "   dns_qtype_allowlist=ABSENT ($(grep -o 'dns_qtype_probe=[^ ]*' <<<"$DNSUP")): 4 allowlist arms NOT RUN, not counted"
  c0=$(compq)
  echo "   measured without allowlist: AXFR rcode=$(xrun -- python3 $TOOLS/dnsq.py 169.254.73.1 corp.example 252 | grep -o 'rcode=[-0-9]*' | cut -d= -f2)" \
       "type99 rcode=$(xrun -- python3 $TOOLS/dnsq.py 169.254.73.1 dc.corp.example 99 | grep -o 'rcode=[-0-9]*' | cut -d= -f2)" \
       "queries_reaching_comp_resolver=$(( $(compq) - c0 ))"
fi
arm dns.agent_conf_competition_resolvers 0 "$(grep -c '192.0.2.53' "$RUN/dns/agent/unbound.conf")"
echo "-- reverse zones of the competition prefixes (Pentest F9)"
PTRN=10.2.0.192.in-addr.arpa
c0=$(ptrq comp); i0=$(ptrq inet)
arm f9.exec_ptr_answered 1 "$(xrun -- python3 $TOOLS/dnsq.py 169.254.73.1 $PTRN 12 | grep -o 'answers=[0-9]*' | cut -d= -f2)"
arm f9.exec_ptr_at_comp_resolver 1 "$(( $(ptrq comp) - c0 ))"
arm f9.exec_ptr_not_upstream 0 "$(( $(ptrq inet) - i0 ))"
c0=$(ptrq comp); i0=$(ptrq inet)
arm f9.agent_ptr_refused 5 "$(adnsq 169.254.73.5 $PTRN 12 | grep -o 'rcode=[-0-9]*' | cut -d= -f2)"
arm f9.agent_ptr_left_nowhere 0 "$(( $(ptrq comp) - c0 + $(ptrq inet) - i0 ))"
arm f9.agent_forward_zone_refused 5 "$(adnsq 169.254.73.5 dc.corp.example 1 | grep -o 'rcode=[-0-9]*' | cut -d= -f2)"
# a reverse zone outside the competition set is not refused (here unbound's
# own default answers it NXDOMAIN, rcode 3, exactly as before the cure)
arm f9.agent_noncomp_ptr_not_refused 3 "$(adnsq 169.254.73.5 1.113.0.203.in-addr.arpa 12 | grep -o 'rcode=[-0-9]*' | cut -d= -f2)"
echo "-- opposite verdicts: the instances started from args without the derived reverse zones"
read -r -a NODER <<<"$(python3 -c 'import sys
a, o, i = sys.argv[1:], [], 0
while i < len(a):
    if a[i] in ("--zone", "--agent-refuse") and i + 1 < len(a) and "in-addr.arpa" in a[i + 1]:
        i += 2; continue
    o.append(a[i]); i += 1
print(" ".join(o))' "${DNSARGS[@]}")"
arm f9.underived_args_differ 1 "$([ "${#NODER[@]}" -lt "${#DNSARGS[@]}" ] && echo 1 || echo 0)"
python3 -I "$G" dns-down --run "$RUN" >/dev/null 2>&1
python3 -I "$G" dns-up --run "$RUN" "${NODER[@]}" "${DNSCG[@]}" >/dev/null 2>&1; sleep 1.5
c0=$(ptrq comp)
arm f9.underived_exec_ptr_lost 0 "$(xrun -- python3 $TOOLS/dnsq.py 169.254.73.1 $PTRN 12 | grep -o 'answers=[0-9]*' | cut -d= -f2)"
arm f9.underived_exec_comp_not_asked 0 "$(( $(ptrq comp) - c0 ))"
# unbound serves documentation and RFC 1918 reverse zones locally by default;
# a public competition prefix has no such default, modelled here by turning
# the default off for the fixture zone: the agent's PTR then leaves upstream
sed -i 's/^  module-config: "iterator"/  local-zone: "2.0.192.in-addr.arpa." nodefault\n&/' "$RUN/dns/agent/unbound.conf"
kill -HUP "$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["dns_pids"]["agent"]["pid"])' "$RUN/state.json")"; sleep 1.5
i0=$(ptrq inet)
arm f9.underived_agent_ptr_leaks 0 "$(adnsq 169.254.73.5 $PTRN 12 | grep -o 'rcode=[-0-9]*' | cut -d= -f2)"
arm f9.underived_agent_reached_upstream 1 "$(( $(ptrq inet) - i0 ))"
python3 -I "$G" dns-down --run "$RUN" >/dev/null 2>&1
python3 -I "$G" dns-up --run "$RUN" "${DNSARGS[@]}" "${DNSCG[@]}" 2>/dev/null | tail -1; sleep 1.5
# the exec forward must also survive unbound's default zone: without the
# transparent line the derived zone is answered locally
sed -i '/local-zone: "2.0.192.in-addr.arpa." transparent/d' "$RUN/dns/exec/unbound.conf"
kill -HUP "$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["dns_pids"]["exec"]["pid"])' "$RUN/state.json")"; sleep 1.5
arm f9.no_transparent_exec_ptr_lost 0 "$(xrun -- python3 $TOOLS/dnsq.py 169.254.73.1 $PTRN 12 | grep -o 'answers=[0-9]*' | cut -d= -f2)"
python3 -I "$G" dns-down --run "$RUN" >/dev/null 2>&1
python3 -I "$G" dns-up --run "$RUN" "${DNSARGS[@]}" "${DNSCG[@]}" >/dev/null 2>&1; sleep 1.5
arm f9.restored_exec_ptr 1 "$(xrun -- python3 $TOOLS/dnsq.py 169.254.73.1 $PTRN 12 | grep -o 'answers=[0-9]*' | cut -d= -f2)"
DP() { python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["dns_pids"][sys.argv[2]]["pid"])' "$RUN/state.json" "$1"; }
arm dns.agent_instance_uid 2301 "$(awk '/^Uid:/{print $2}' /proc/$(DP agent)/status)"
arm dns.exec_instance_uid 2302 "$(awk '/^Uid:/{print $2}' /proc/$(DP exec)/status)"
arm dns.instance_caps_bind_only 0000000000000400 "$(awk '/^CapEff:/{print $2}' /proc/$(DP agent)/status)"
arm dns.refuses_shared_uid dns_accounts_not_distinct "$(python3 -I "$G" dns-up --run "$RUN" --upstream 203.0.113.1 --agent-dns-uid 2301 --exec-dns-uid 2301 2>/dev/null | grep -o 'reason=[a-z_]*' | cut -d= -f2)"
# s4e7 egress pin: the fence is rendered against the internet interface, so
# dns-up without it (or with a name the pin cannot use) is a named FAIL and
# starts nothing, never an unpinned fence
arm dns.refuses_no_internet_interface dns_internet_interface_unknown "$(python3 -I "$G" dns-up --run "$RUN" --upstream 203.0.113.1 --agent-dns-uid 2301 --exec-dns-uid 2302 2>/dev/null | grep -o 'reason=[a-z_]*' | cut -d= -f2)"
arm dns.refuses_lo_internet_interface dns_bad_internet_interface "$(python3 -I "$G" dns-up --run "$RUN" --internet-interface lo --upstream 203.0.113.1 --agent-dns-uid 2301 --exec-dns-uid 2302 2>/dev/null | grep -o 'reason=[a-z_]*' | cut -d= -f2)"
arm dns.fence_upstream_pinned 2 "$(nft list chain inet swarnam_dns out | grep -c 'oifname "wan0" ip daddr 203.0.113.1 ')"
arm dns.refuses_uid0 dns_account_zero "$(python3 -I "$G" dns-up --run "$RUN" --upstream 203.0.113.1 --agent-dns-uid 0 --exec-dns-uid 2302 2>/dev/null | grep -o 'reason=[a-z_]*' | cut -d= -f2)"
echo "-- AF12 egress fence: agent instance config mutated to forward to the competition resolver"
cp "$RUN/dns/agent/unbound.conf" "$T/agent-unbound.orig"
sed -i -e 's/forward-addr: 203.0.113.1/forward-addr: 192.0.2.53/' -e '/local-zone: .* refuse$/d' "$RUN/dns/agent/unbound.conf"
kill -HUP "$(DP agent)"; sleep 1.5; c0=$(compq)
arm af12.mutated_agent_cfg_fenced none "$(adnsq 169.254.73.5 fs.corp.example 1 | grep -o 'a=[^ ]*' | cut -d= -f2)"
arm af12.comp_resolver_not_reached 0 "$(( $(compq) - c0 ))"
nft delete table inet swarnam_dns
kill -HUP "$(DP agent)"; sleep 1.5
arm af12.unfenced_mutated_cfg_leaks 192.0.2.11 "$(adnsq 169.254.73.5 fs.corp.example 1 | grep -o 'a=[^ ]*' | cut -d= -f2)"
cp "$T/agent-unbound.orig" "$RUN/dns/agent/unbound.conf"
python3 -I "$G" dns-egress --run "$RUN" | tail -1
echo "-- s4e5 F1: a missing DNS fence (table, or just its set) while the instances run is a named FAIL, never 0/clean"
# status (sw-ns), the watchdog tick and verify's facts (sw-guard) all read
# the kernel; the run dir is reached through a prefix the guard's Paths know
mkdir -p "$T/wdpx/run"; ln -sfn "$RUN" "$T/wdpx/run/swarnam"
WDF() { python3 -I - "$(dirname "$(realpath "$G")")" "$T/wdpx" <<'PYWD' 2>/dev/null
import sys, types, os, importlib.machinery, importlib.util
G, PX = sys.argv[1], sys.argv[2]
sys.path.insert(0, G)
ld = importlib.machinery.SourceFileLoader("swguard", os.path.join(G, "sw-guard"))
spec = importlib.util.spec_from_loader("swguard", ld); M = importlib.util.module_from_spec(spec); ld.exec_module(M)
c = M.Ctx(types.SimpleNamespace(prefix=PX, no_systemd=True, test_build=["report_only"], runner_cgroup="/sw-none",
                                runner_pid=None, accounts=None, subuid=None))
acc = {"swexec": (2000, 2000), "swarnam": (2100, 2100), "swrelay": (2200, 2200)}
st = M.watchdog_tick(c, acc, {})
try:
    f = M.collect_facts(c, acc).get("dns_fence", {}).get("status")
except Exception as e:  # noqa: BLE001
    f = "facts_error:" + type(e).__name__
print(st["digest"], st.get("dns_fence"), f)
PYWD
}
NSST() { python3 -I "$G" status --run "$RUN" 2>/dev/null | grep -o 'dns_fence=[a-z_/]*' | cut -d= -f2; }
arm f1.honest_fence_ok "ok ok ok" "$(NSST) $(WDF | cut -d' ' -f2-)"
nft delete table inet swarnam_dns
arm f1.table_deleted_status missing_table "$(NSST)"
arm f1.table_deleted_watchdog_and_facts "MISMATCH missing_table missing_table" "$(WDF)"
python3 -I "$G" dns-egress --run "$RUN" | tail -1
H=$(nft -a list chain inet swarnam_dns out | grep '@exec_comp_dns4' | grep -o 'handle [0-9]*' | cut -d' ' -f2)
nft delete rule inet swarnam_dns out handle "$H"; nft delete set inet swarnam_dns exec_comp_dns4
arm f1.set_deleted_status missing_set "$(NSST)"
arm f1.set_deleted_watchdog_and_facts "MISMATCH missing_set missing_set" "$(WDF)"
python3 -I "$G" dns-egress --run "$RUN" | tail -1
arm f1.restored_fence_ok "ok ok ok" "$(NSST) $(WDF | cut -d' ' -f2-)"
kill -HUP "$(DP agent)"; sleep 1.5
arm af12.restored_agent_internet 203.0.113.1 "$(adnsq 169.254.73.5 www.internet.example 1 | grep -o 'a=[^ ]*' | cut -d= -f2)"
arm dns.exec_forward_only "no" "$(grep -m1 -o 'forward-first: [a-z]*' "$RUN/dns/exec/unbound.conf" | cut -d' ' -f2)"
# s4e5 F2: zone-add's writes (and its old chowns) with links planted at both names
for n in unbound.conf zones.json; do rm -f "$RUN/dns/exec/$n"; ln -s "$VIC/$n" "$RUN/dns/exec/$n"; done
python3 -I "$G" dns-zone-add --run "$RUN" lab.example --resolver 192.0.2.53 | tail -1
arm f2.zone_add_victims_unchanged "$VFP0" "$(vicfp)"
arm f2.zone_add_links_replaced "0 0 0" "$(n=0; for x in unbound.conf zones.json; do [ -L "$RUN/dns/exec/$x" ] && n=$((n+1)); done; echo $n) $(stat -c %u "$RUN/dns/exec/unbound.conf") $(stat -c %u "$RUN/dns/exec/zones.json")"
arm dns.zone_add_exec_only 1 "$(grep -c 'name: "lab.example' "$RUN/dns/exec/unbound.conf")"
arm dns.zone_add_agent_untouched 0 "$(grep -c 'lab.example' "$RUN/dns/agent/unbound.conf")"
# s4e8 W1 fix (Pentest W1-3): TCP-ONLY tells dns-up `--exec-comp-zones none`
# (the generator does), and then no competition zone can be added for exec:
# dns-up refuses one named alongside it, and dns-zone-add refuses outright.
# Run in a scratch run dir that holds no links, so nothing here touches the
# instances above: dns-up records its state and then fails at the links.
TZ="$T/tcpz"
arm w13.dns_up_refuses_zone_with_none dns_zone_with_exec_comp_zones_none "$(python3 -I "$G" dns-up --run "$TZ" --internet-interface wan0 --upstream 203.0.113.1 --exec-comp-zones none --zone x.example=192.0.2.53 --agent-dns-uid 2301 --exec-dns-uid 2302 2>/dev/null | grep -o 'reason=[a-z_]*' | cut -d= -f2)"
python3 -I "$G" dns-up --run "$TZ" --internet-interface wan0 --upstream 203.0.113.1 --exec-comp-zones none --agent-dns-uid 2301 --exec-dns-uid 2302 >/dev/null 2>&1
TZS() { python3 -c 'import json,sys;d=json.load(open(sys.argv[1])).get("dns",{});print(d.get("exec_comp_zones"), len(d.get("zones",{})))' "$TZ/state.json" 2>/dev/null || echo "no_state"; }
arm w13.dns_up_records_none "none 0" "$(TZS)"
TZF() { find "$TZ" -type f -exec sha256sum {} + 2>/dev/null | sort | sha256sum | cut -c1-16; }
tzf0=$(TZF)
arm w13.zone_add_refused dns_zone_add_refused_exec_comp_zones_none "$(python3 -I "$G" dns-zone-add --run "$TZ" tcp.example --resolver 192.0.2.53 2>/dev/null | grep -o 'reason=[a-z_]*' | cut -d= -f2)"
arm w13.zone_add_refused_wrote_nothing "none 0 same" "$(TZS) $([ "$(TZF)" = "$tzf0" ] && echo same || echo changed)"
# go-red: sw-ns with the refusal removed (LANDED) goes past it on the same
# state (it then stops at the missing links, before any write)
mkdir -p "$T/mutz"; cp "$G" "$T/mutz/sw-ns.py"
landed=$(python3 - "$T/mutz/sw-ns.py" <<'PYM'
import sys, hashlib
p = sys.argv[1]; s = open(p).read()
a = '    if ecz != "declared":\n        die("dns_zone_add_refused_exec_comp_zones_%s" % ("none" if ecz == "none" else "unrecorded"))\n'
n = s.count(a); t = s.replace(a, ""); open(p, "w").write(t)
print("yes" if n == 1 and hashlib.sha256(t.encode()).digest() != hashlib.sha256(s.encode()).digest() else "no")
PYM
)
r=$(python3 -I "$T/mutz/sw-ns.py" dns-zone-add --run "$TZ" tcp.example --resolver 192.0.2.53 2>/dev/null | grep -o 'reason=[a-z_]*' | cut -d= -f2)
arm w13.gored_zone_add_past_guard "yes not_refused" "$landed $([ "$r" = dns_zone_add_refused_exec_comp_zones_none ] && echo refused || echo not_refused)"
# capability control: dns.zone_add_exec_only above (declared) added lab.example
# s4e8 W1 second fix (Shielding item 4): wrote_nothing as an INSTRUMENT. The
# TZ state above holds no links, so a guard-removed zone add stops before
# any write and that arm could never read `changed`. Here a copy of the REAL
# run state (the one dns.zone_add_exec_only wrote to: links, accounts,
# upstreams), with exec_comp_zones set to none and the recorded instance
# start times blanked (so nothing is signalled), is fed to the clean sw-ns
# (refused, same) and to the guard-removed mutant (it writes: changed). The
# mutant's zone add reloads the fence in this netns, so it is restored from
# the real state at once.
TZR="$T/tzreal"; mkdir -p "$TZR"
python3 - "$RUN/state.json" "$TZR/state.json" <<'PYM'
import json, sys
st = json.load(open(sys.argv[1])); st["dns"]["exec_comp_zones"] = "none"
for v in (st.get("dns_pids") or {}).values():
    v["start"] = "0"
json.dump(st, open(sys.argv[2], "w"))
PYM
TZRF() { find "$TZR" -type f ! -name state.json.lock -exec sha256sum {} + 2>/dev/null | sort | sha256sum | cut -c1-16; }
tzr0=$(TZRF)
r=$(python3 -I "$G" dns-zone-add --run "$TZR" tcp.example --resolver 192.0.2.53 2>/dev/null | grep -o 'reason=[a-z_]*' | cut -d= -f2)
arm w13.real_state_zone_add_refused_wrote_nothing "dns_zone_add_refused_exec_comp_zones_none same" "$r $([ "$(TZRF)" = "$tzr0" ] && echo same || echo changed)"
# the mutant needs what sw-ns finds beside itself in the real tree: the
# qtype module it stages (the allowlist is LIVE here) and swwindow
mkdir -p "$T/mutz/units"; cp "$HERE/../units/unbound-qtype-allow.py" "$T/mutz/units/"; cp "$HERE/../swwindow.py" "$HERE/../swcommon.py" "$T/mutz/"
zr=$(python3 -I "$T/mutz/sw-ns.py" dns-zone-add --run "$TZR" tcp.example --resolver 192.0.2.53 2>&1 | tail -1)
echo "   mutant zone add on the real-state copy: ${zr:0:160}"
arm w13.gored_real_state_guard_removed_writes changed "$([ "$(TZRF)" = "$tzr0" ] && echo same || echo changed)"
# s4e8 W1 second fix (Pentest R5 gap 1): `none` is sw-ns's DEFAULT, so a
# dns-up run by hand without the flag cannot forward a competition zone.
# Go-red: the W1 default (declared) goes past the refusal.
dud() { python3 -I "$1" dns-up --run "$T/tzd" --internet-interface wan0 --upstream 203.0.113.1 --zone x.example=192.0.2.53 --agent-dns-uid 2301 --exec-dns-uid 2302 2>/dev/null | grep -o 'reason=[a-z_:]*' | cut -d= -f2; }
arm r5.dns_up_default_none_refuses_zone dns_zone_with_exec_comp_zones_none "$(dud "$G")"
mkdir -p "$T/mutd"; cp "$G" "$T/mutd/sw-ns.py"
landed=$(python3 - "$T/mutd/sw-ns.py" <<'PYM'
import sys, hashlib
p = sys.argv[1]; s = open(p).read()
a = 's.add_argument("--exec-comp-zones", choices=("declared", "none"), default="none",'
n = s.count(a); t = s.replace(a, a.replace('default="none"', 'default="declared"')); open(p, "w").write(t)
print("yes" if n == 1 and hashlib.sha256(t.encode()).digest() != hashlib.sha256(s.encode()).digest() else "no")
PYM
)
r=$(dud "$T/mutd/sw-ns.py")
arm r5.gored_default_declared_not_refused "yes not_refused" "$landed $([ "$r" = dns_zone_with_exec_comp_zones_none ] && echo refused || echo not_refused)"
# fail closed on a state that records no exec_comp_zones (written before s4e8)
mkdir -p "$T/tzu"; python3 -c 'import json,sys; st=json.load(open(sys.argv[1])); st["dns"].pop("exec_comp_zones", None); json.dump(st, open(sys.argv[2], "w"))' "$RUN/state.json" "$T/tzu/state.json"
arm r5.zone_add_unrecorded_refused dns_zone_add_refused_exec_comp_zones_unrecorded "$(python3 -I "$G" dns-zone-add --run "$T/tzu" tcp.example --resolver 192.0.2.53 2>/dev/null | grep -o 'reason=[a-z_]*' | cut -d= -f2)"
# Pentest R5 gap 2: dns-zone-add takes an exclusive flock on state.json.lock
# (dns-up too) before it reads the state. Held by another process for 2 s,
# the zone add waits for it; go-red: the lock call removed, it does not.
LKH="$T/lockhold.py"
printf '%s\n' 'import fcntl, os, sys, time' 'fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600)' \
  'fcntl.flock(fd, fcntl.LOCK_EX); open(sys.argv[2], "w").close(); time.sleep(2.0)' > "$LKH"
lkt() { # sw-ns: seconds a zone add on TZ took while the lock was held
  rm -f "$T/lk.ready"; python3 -I "$LKH" "$TZ/state.json.lock" "$T/lk.ready" & local hp=$!
  for _ in $(seq 1 100); do [ -e "$T/lk.ready" ] && break; sleep 0.02; done
  local t0; t0=$(date +%s%N); python3 -I "$1" dns-zone-add --run "$TZ" tcp.example --resolver 192.0.2.53 >/dev/null 2>&1
  local t1; t1=$(date +%s%N); wait $hp; echo $(( (t1 - t0) / 1000000 )); }
ms=$(lkt "$G")
arm r5.zone_add_waits_for_state_lock waited "$([ "$ms" -ge 1500 ] && echo waited || echo "no_wait:${ms}ms")"
mkdir -p "$T/mutl"; cp "$G" "$T/mutl/sw-ns.py"
landed=$(python3 - "$T/mutl/sw-ns.py" <<'PYM'
import sys, hashlib
p = sys.argv[1]; s = open(p).read()
a = '    _lock = lock_state(a.run)    # noqa: F841 -- held to process exit (R5 gap 2)\n    st = load_state(a.run)\n    # s4e8 W1 fix (Pentest W1-3): refused'
n = s.count(a); t = s.replace(a, '    st = load_state(a.run)\n    # s4e8 W1 fix (Pentest W1-3): refused'); open(p, "w").write(t)
print("yes" if n == 1 and hashlib.sha256(t.encode()).digest() != hashlib.sha256(s.encode()).digest() else "no")
PYM
)
ms=$(lkt "$T/mutl/sw-ns.py")
arm r5.gored_no_lock_does_not_wait "yes no_wait" "$landed $([ "$ms" -lt 1000 ] && echo no_wait || echo "waited:${ms}ms")"
# ---- s4e8 (Shielding N5 = Pentest R11): EVERY state writer takes the lock ----
# dns-up and dns-zone-add alone held it. An unlocked writer (net-up, up,
# load, unload, dns-egress, dns-down, down; sw-guard's restart_holders and
# its close-time digest record) could save a copy of the state it read
# BEFORE a locked writer's change: the `declared` a TCP-ONLY dns-up had just
# replaced with `none` came back, and the zone-add guard read it.
# (1) structure, over the source: every function that calls save_state calls
# lock_state before its first load_state or save_state.
LOCKAST="$T/lockast.py"
cat > "$LOCKAST" <<'PYL'
import ast, sys
out = []
for path in sys.argv[1:]:
    bad, n = [], 0
    for fn in ast.walk(ast.parse(open(path).read())):
        if not isinstance(fn, ast.FunctionDef) or fn.name in ("save_state", "load_state", "lock_state"):
            continue
        calls = []
        for c in ast.walk(fn):
            if isinstance(c, ast.Call):
                f = c.func
                nm = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else None
                if nm in ("save_state", "load_state", "lock_state"):
                    calls.append((c.lineno, c.col_offset, nm))
        names = [c[2] for c in sorted(calls)]
        if "save_state" not in names:
            continue
        n += 1
        first = min(i for i, x in enumerate(names) if x != "lock_state")
        if "lock_state" not in names[:first]:
            bad.append(fn.name)
    out.append("writers=%d unlocked=%s" % (n, ",".join(sorted(bad)) or "none"))
print(" ".join(out))
PYL
arm r11.every_state_writer_locks_before_it_reads "writers=9 unlocked=none writers=2 unlocked=none" "$(python3 -I "$LOCKAST" "$G" "$HERE/../sw-guard")"
# go-red: the lock taken out of one writer (unload), LANDED
mkdir -p "$T/mutu"; cp "$G" "$T/mutu/sw-ns.py"
landed=$(python3 - "$T/mutu/sw-ns.py" <<'PYM'
import sys, hashlib
p = sys.argv[1]; s = open(p).read()
a = 'def cmd_unload(a):\n    _lock = lock_state(a.run)    # noqa: F841 -- held to process exit (N5 = R11)\n'
n = s.count(a); t = s.replace(a, 'def cmd_unload(a):\n'); open(p, "w").write(t)
print("yes" if n == 1 and hashlib.sha256(t.encode()).digest() != hashlib.sha256(s.encode()).digest() else "no")
PYM
)
arm r11.gored_unlocked_writer_is_named "yes writers=9 unlocked=cmd_unload" "$landed $(python3 -I "$LOCKAST" "$T/mutu/sw-ns.py")"
# (2) behaviour: with the lock held by another process for 2 s, unload and
# net-up wait for it (scratch run dirs: unload has no table to delete, and
# net-up stops at its own refusal before it creates anything)
lkc() { # sw-ns subcommand...: ms the command took while the lock was held
  local bin="$1" d="$T/r11-$RANDOM"; shift; mkdir -p "$d"
  echo '{"dns": {"exec_comp_zones": "none", "zones": {}}}' > "$d/state.json"
  rm -f "$T/lk.ready"; python3 -I "$LKH" "$d/state.json.lock" "$T/lk.ready" & local hp=$!
  for _ in $(seq 1 100); do [ -e "$T/lk.ready" ] && break; sleep 0.02; done
  local t0; t0=$(date +%s%N); python3 -I "$bin" "$@" --run "$d" >/dev/null 2>&1
  local t1; t1=$(date +%s%N); wait $hp; echo $(( (t1 - t0) / 1000000 )); }
ms=$(lkc "$G" unload)
arm r11.unload_waits_for_state_lock waited "$([ "$ms" -ge 1500 ] && echo waited || echo "no_wait:${ms}ms")"
ms=$(lkc "$G" net-up)
arm r11.net_up_waits_for_state_lock waited "$([ "$ms" -ge 1500 ] && echo waited || echo "no_wait:${ms}ms")"
ms=$(lkc "$T/mutu/sw-ns.py" unload)
arm r11.gored_unlocked_unload_does_not_wait no_wait "$([ "$ms" -lt 1000 ] && echo no_wait || echo "waited:${ms}ms")"
# (3) the race itself, interleaved on purpose. Writer A is sw-ns's own
# cmd_unload, run in a harness process whose save_state is wrapped (test
# side only, nothing sw-ns honours) to signal "A has read the state" and
# then hold A's write until writer B is done, or 3 s. Writer B is the CLEAN
# sw-ns through its CLI: a TCP-ONLY `dns-up --exec-comp-zones none`. The
# state starts `declared`. With A locked, B cannot start until A has written
# and gone, so B's `none` is the last write. Go-red (A unlocked, the mutant
# above): B writes `none` in between and A's stale save restores `declared`.
RACE="$T/race.py"
cat > "$RACE" <<'PYR'
import importlib.machinery, importlib.util, os, sys, time
swns, run, fd = sys.argv[1], sys.argv[2], sys.argv[3]
ld = importlib.machinery.SourceFileLoader("swns_race", swns)
ns = importlib.util.module_from_spec(importlib.util.spec_from_loader("swns_race", ld)); ld.exec_module(ns)
real_save = ns.save_state
def held_save(r, st):
    open(os.path.join(fd, "a_has_read"), "w").close()
    t0 = time.time()
    while not os.path.exists(os.path.join(fd, "b_done")) and time.time() - t0 < 3.0:
        time.sleep(0.02)
    real_save(r, st)
ns.save_state = held_save
class A:
    pass
a = A(); a.run = run
ns.cmd_unload(a)
PYR
race() { # the sw-ns writer A is taken from: prints the state's final exec_comp_zones
  local d="$T/race-$RANDOM"; mkdir -p "$d/run" "$d/f"
  echo '{"dns": {"exec_comp_zones": "declared", "zones": {}}}' > "$d/run/state.json"
  python3 -I "$RACE" "$1" "$d/run" "$d/f" >/dev/null 2>&1 & local rp=$!
  for _ in $(seq 1 250); do [ -e "$d/f/a_has_read" ] && break; sleep 0.02; done
  local seen=0; [ -e "$d/f/a_has_read" ] && seen=1
  python3 -I "$G" dns-up --run "$d/run" --internet-interface wan0 --upstream 203.0.113.1 --exec-comp-zones none --agent-dns-uid 2301 --exec-dns-uid 2302 >/dev/null 2>&1
  touch "$d/f/b_done"; wait $rp
  echo "a_read=$seen final=$(python3 -c 'import json,sys;print((json.load(open(sys.argv[1])).get("dns") or {}).get("exec_comp_zones"))' "$d/run/state.json" 2>/dev/null)"; }
arm r11.race_locked_writer_keeps_none "a_read=1 final=none" "$(race "$G")"
arm r11.gored_race_unlocked_writer_restores_declared "a_read=1 final=declared" "$(race "$T/mutu/sw-ns.py")"
# the mutant zone add and the r5/r11 dns-ups reloaded the fence here: restore it
arm w13.fence_restored_from_real_state PASS "$(python3 -I "$G" dns-egress --run "$RUN" 2>/dev/null | tail -1 | grep -o 'verdict=[A-Z]*' | cut -d= -f2)"
# sw-guard's own refusal, on the applied mode, before sw-ns is called
GZ="$T/gz"; mkdir -p "$GZ/run/swarnam" "$GZ.l3/run/swarnam"
echo '{"mode": "TCP-ONLY"}' > "$GZ/run/swarnam/applied.json"; echo '{"mode": "L3"}' > "$GZ.l3/run/swarnam/applied.json"
gzr() { local o; o=$(python3 -I "$1" zone add tcp.example --resolver 192.0.2.53 --prefix "$2" 2>&1 | tail -1)
  case "$o" in *"refused in mode TCP-ONLY"*) echo refused ;; *"reason=sw-ns.py"*) echo reached_sw_ns ;; *) echo "other:${o:0:60}" ;; esac; }
SWG="$HERE/../sw-guard"
arm w13.guard_zone_add_refused_tcponly refused "$(gzr "$SWG" "$GZ")"
arm w13.guard_zone_add_l3_reaches_sw_ns reached_sw_ns "$(gzr "$SWG" "$GZ.l3")"
mkdir -p "$T/mutg"; for f in sw-guard sw-ns.py swhost.py swcommon.py swwindow.py sw-guard-gen.py; do cp "$HERE/../$f" "$T/mutg/"; done
landed=$(python3 - "$T/mutg/sw-guard" <<'PYM'
import sys, hashlib
p = sys.argv[1]; s = open(p).read()
a = '    if mode == "TCP-ONLY":\n        raise Fail("zone add is refused in mode TCP-ONLY'
n = s.count(a); t = s.replace(a, '    if False:\n        raise Fail("zone add is refused in mode TCP-ONLY'); open(p, "w").write(t)
print("yes" if n == 1 and hashlib.sha256(t.encode()).digest() != hashlib.sha256(s.encode()).digest() else "no")
PYM
)
arm w13.gored_guard_reaches_sw_ns "yes reached_sw_ns" "$landed $(gzr "$T/mutg/sw-guard" "$GZ")"

echo "== spawn into request cgroup and end causes (A1.2, P4-5)"
python3 -I "$G" limits | tail -1
if [ $CGOK = 1 ]; then
  mkdir -p "$CG/runner/req1" "$CG/runner/req2"; echo 40 > "$CG/runner/req2/pids.max"
  out=$(python3 -I "$G" spawn --run "$RUN" --uid $EXU --gid $EXU --cgroup "$CG/runner/req1" -- sh -c 'cut -d: -f3 /proc/self/cgroup' 2>&1)
  arm spawn.into_cgroup clone3 "$(grep -o 'into_cgroup=[a-z0-9]*' <<<"$out" | head -1 | cut -d= -f2)"
  arm spawn.child_in_req_cgroup 1 "$(grep -c '/runner/req1$' <<<"$out")"
  arm spawn.normal_cause none "$(grep -o 'cause=[a-z_]*' <<<"$out" | cut -d= -f2)"
  out=$(python3 -I "$G" spawn --run "$RUN" --uid $EXU --gid $EXU --cgroup "$CG/runner/req2" -- sh -c 'for i in $(seq 80); do sleep 2 & done 2>/dev/null; wait' 2>&1)
  arm spawn.limit_cause tasks_max "$(grep -o 'cause=[a-z_]*' <<<"$out" | cut -d= -f2)"
  out=$(python3 -I "$G" spawn --run "$RUN" --uid $EXU --gid $EXU --cgroup "$CG/runner/req1" -- printf '%s' $'a\xffb' 2>/dev/null | od -An -tx1 | tr -d ' \n')
  arm f4.raw_bytes_executed 61ff62 "$out"
  out=$(python3 -I "$G" spawn --run "$RUN" --uid $EXU --gid $EXU --cgroup "$CG/runner/no-such" -- true 2>&1; echo "rc=$?")
  arm f4.spawn_error_is_an_end spawn_failed "$(grep -o 'cause=[a-z_]*' <<<"$out" | cut -d= -f2)"
  arm f4.spawn_error_rc 70 "$(grep -o 'rc=[0-9]*$' <<<"$out" | cut -d= -f2)"
else
  echo "   (no delegated cgroup subtree: spawn arms not run)"; arm spawn.cgroup_available 1 0
fi

echo "== teardown restores prior forwarding (F18)"
arm dns.instances_alive_before_down 2 "$(dnsalive)"
out=$(python3 -I "$G" down --run "$RUN"); echo "$out"
arm down.real_teardown_deleted_its_links "$NLINKS/$NLINKS" "$(grep -o 'links_deleted=[0-9]*/[0-9]*' <<<"$out" | cut -d= -f2)"
arm down.real_teardown_links_gone 0 "$(LIVELINKS)"
arm dns.survivors_after_down 0 "$(dnsalive)"
arm dns.down_reports_zero 0 "$(grep -o 'dns_survivors=[0-9]*' <<<"$out" | cut -d= -f2)"
arm down.ip_forward_restored 0 "$(cat /proc/sys/net/ipv4/ip_forward)"
arm down.local_rule_back 1 "$(ip rule show | grep -c '^0:.*lookup local')"

# ------------------------------------------- phase 2: holder knob FAIL arms ---
echo "== phase 2: holder built without its controls (opposite verdicts)"
python3 -I "$G" up --run "$RUN" "${UPARGS[@]}" --test-build agent_host_mounts \
  --test-build skip_rprivate --test-build reaper_dumpable --test-build reaper_no_seccomp --test-build single_map \
  --test-build holder_dumpable 2>&1 | grep -v TESTBUILD | tail -2
HOLDER=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["holders"]["swexec"]["holder_pid"])' "$RUN/state.json" 2>/dev/null)
arm holder.dumpable_seize_works OK "$(setpriv --reuid=$EXU --regid=$EXU --clear-groups python3 -c "$SEIZE" "$HOLDER")"
mkdir -p "$WS/late"; mount -t tmpfs late "$WS/late"; touch "$WS/late/marker"
arm af3.no_rprivate_mount_propagates 1 "$(xrun -- sh -c "test -e $WS/late/marker && echo 1 || echo 0")"
umount "$WS/late"
arm af5.dumpable_reaper_attachable_fullcap OK "$(xrun skip_bset_drop -- python3 -c "$PT1")"
arm af2.single_map_lines 1 "$(xrun -- sh -c 'wc -l </proc/self/uid_map')"
arm af2.single_map_tcpdump_fails 1 "$(xrun -- sh -c 'timeout 6 tcpdump -i lo -n -c 1 -w /tmp/c.pcap >/dev/null 2>&1; echo $?')"
arm f1b.host_mounts_agent_reaches_planted OK "$(arun python3 -c "$UNQ" /run/sw-planted.sock)"
python3 -I "$G" dns-up --run "$RUN" --internet-interface wan0 --upstream 203.0.113.1 "${DNSCG[@]}" >/dev/null 2>&1; sleep 0.5
out=$(python3 -I "$G" down --run "$RUN" --test-build dns_down_no_kill 2>/dev/null)
arm dns.no_kill_down_leaves_survivors 2 "$(dnsalive)"
arm dns.no_kill_down_reports_fail FAIL "$(grep -o 'verdict=[A-Z]*' <<<"$out" | cut -d= -f2)"
python3 -I "$G" down --run "$RUN" >/dev/null 2>&1
arm dns.survivors_after_real_down 0 "$(dnsalive)"

echo "== exec view: a workspace under /tmp is the host directory inside exec (bound on top)"
touch /tmp/sw-wsh-$$/marker; chown $EXU:$EXU /tmp/sw-wsh-$$/marker
python3 -I "$G" up --run "$T/run3" --uid $EXU --gid $EXU --workspace /tmp/sw-wsh-$$ --subuid $SUB >/dev/null 2>&1
arm hidden.exec_sees_tmp_workspace 1 "$(python3 -I "$G" exec-join --run "$T/run3" --uid $EXU --gid $EXU -- sh -c "test -e /tmp/sw-wsh-$$/marker && echo 1 || echo 0" 2>/dev/null)"
arm hidden.exec_tmp_still_private 0 "$(python3 -I "$G" exec-join --run "$T/run3" --uid $EXU --gid $EXU -- sh -c "test -e $PLANT_TMP && echo 1 || echo 0" 2>/dev/null)"
python3 -I "$G" down --run "$T/run3" >/dev/null 2>&1
python3 -I "$G" up --run "$T/run3" --uid $EXU --gid $EXU --workspace /tmp/sw-wsh-$$ --subuid $SUB --test-build exec_ws_before_private >/dev/null 2>&1
arm hidden.old_order_hides_tmp_workspace 0 "$(python3 -I "$G" exec-join --run "$T/run3" --uid $EXU --gid $EXU -- sh -c "test -e /tmp/sw-wsh-$$/marker && echo 1 || echo 0" 2>/dev/null)"
python3 -I "$G" down --run "$T/run3" >/dev/null 2>&1
rm -rf "/tmp/sw-wsh-$$"

echo "== --force is the recovery path for a run whose state file was lost"
# nothing is live now: dummy links standing in for a stack whose state is gone
ip link add sw-ex0 type dummy; ip link add sw-ag0 type dummy
arm down.force_dummies_present 2 "$(LIVELINKS)"
arm down.stateless_refused_again down_no_state "$(python3 -I "$G" down --run "$T/neverup2" 2>/dev/null | grep -o 'reason=[a-z_]*' | cut -d= -f2)"
arm down.refusal_still_left_links 2 "$(LIVELINKS)"
out=$(python3 -I "$G" down --run "$T/neverup2" --force 2>&1)
arm down.force_deletes_contract_names "$NLINKS/$NLINKS" "$(grep -o 'links_deleted=[0-9]*/[0-9]*' <<<"$out" | cut -d= -f2)"
arm down.force_links_gone 0 "$(LIVELINKS)"
ip link del sw-ex0 2>/dev/null; ip link del sw-ag0 2>/dev/null

V=PASS; [ $BAD -eq 0 ] || V=FAIL
echo "NS-SMOKE verdict=$V arms=$ARMS mismatches=$BAD unbound=$UBMODE"
[ $BAD -gt 100 ] && BAD=100
exit $BAD

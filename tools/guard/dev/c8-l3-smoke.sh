#!/usr/bin/env bash
# c8-l3-smoke: author's rootless smoke of C8 (jumpbox-l3.sh, sw-preflight, the
# laptop side of L3) and C9 (sw-guard apply / status / watchdog / verify facts
# / teardown) on top of C1 and C3. Not the T8/T9 suites.
#
# Everything runs inside `unshare --user --net --mount` with the invoking
# user's subordinate range; the harness root plays host root AND jumpbox
# root. The "jumpbox" is a network namespace reached only through a FAKE ssh
# shim (dev, in the harness): it never contacts a real host, and the real
# jumpbox is never touched. Topology (RFC 5737 documentation ranges only):
#   laptop (harness root ns) wan0 --- inet (router) --- jb eth0   (internet side)
#   jb eth1 --- comp (targets, an off-limits host, a C2 team server)
#
# Every control shows both verdicts. One line per arm:
#   ARM <name> want=<v> got=<v> ok|MISMATCH
# Last line: C8-L3-SMOKE verdict=PASS|FAIL arms=<n> mismatches=<n> unbound=system|copy
# Exit = mismatches (capped at 100); 3 = harness could not start.
set -u
umask 022     # the fixture's modes must not depend on the caller's umask (record_perms grades them)
HERE=$(cd "$(dirname "$0")" && pwd)
SRC=$(cd "$HERE/.." && pwd)
if [ "${SW_C8_INNER:-}" != 1 ]; then
  me=$(id -un)
  su=$(awk -F: -v u="$me" '$1==u{print $2":"$3; exit}' /etc/subuid)
  sg=$(awk -F: -v u="$me" '$1==u{print $2":"$3; exit}' /etc/subgid)
  if [ -z "$su" ] || [ -z "$sg" ]; then echo "C8-L3-SMOKE verdict=FAIL reason=no_subordinate_ids"; exit 3; fi
  SW_C8_INNER=1 exec unshare --user \
    --map-users="0:$(id -u):1" --map-users="1:${su%%:*}:${su##*:}" \
    --map-groups="0:$(id -g):1" --map-groups="1:${sg%%:*}:${sg##*:}" \
    --net --mount -- "$0" "$@"
fi

# ---------------------------------------------------------------- harness ---
EXU=2000; AGU=2100; SUB=3000:60000
mount --make-rprivate /
mount -t tmpfs swharness /mnt || { echo "C8-L3-SMOKE verdict=FAIL reason=no_tmpfs"; exit 3; }
mount -t tmpfs swrun /run      # the jumpbox script's /run/sw-l3, harness-only
T=/mnt; PX=$T/px; FX=$T/fx; SH=$T/shim
RUN=$PX/run/swarnam
mkdir -p "$FX" "$SH" "$PX/etc/swarnam" "$PX/var/lib/swarnam/swexec/work" "$PX/var/lib/swarnam/agent" "$PX/var/log/swarnam"
chown $EXU:$EXU "$PX/var/lib/swarnam/swexec/work"; chmod 700 "$PX/var/lib/swarnam/swexec/work"
chown $AGU:$AGU "$PX/var/lib/swarnam/agent"; chmod 700 "$PX/var/lib/swarnam/agent"
ACC=$FX/accounts.json
DNSA=2500; DNSX=2501    # swdns-agent, swdns-exec: one dedicated uid per DNS instance
acc_json() { # swexec-uid swdns-agent-uid
  echo "[[\"swarnam\",$AGU,$AGU],[\"swexec\",$1,$EXU],[\"swrun\",2300,2300],[\"swrelay\",2200,2200],[\"swsink\",2400,2400],[\"swdns-agent\",$2,$DNSA],[\"swdns-exec\",$DNSX,$DNSX]]"; }
acc_json $EXU $DNSA > "$ACC"
G="$SRC/sw-guard"; PF="$SRC/sw-preflight"; JB="$SRC/jumpbox-l3.sh"
# Host LSM precondition (the same handling as ns-smoke.sh): a host AppArmor
# profile `unbound`, attached by path to /usr/sbin/unbound, denies it the
# config sw-ns writes under $RUN, so apply's dns-up FAILs (s4e5 D2-A:
# dns_instance_dead) and every arm after apply reads host state. Refuse by
# name, or with SW_NS_SMOKE_UNBOUND=copy run an unattached copy on PATH.
UBMODE=system
ubdenied() { local d=$T/ubprobe; mkdir -p "$d"; printf 'server:\n  do-daemonize: no\n  use-syslog: no\n' >"$d/conf"; chmod 755 "$d"; chmod 644 "$d/conf"
  timeout 2 unbound -d -c "$d/conf" 2>&1 | grep -c "Could not open $d/conf: Permission denied"; }
if [ "$(ubdenied)" != 0 ]; then
  if [ "${SW_NS_SMOKE_UNBOUND:-}" = copy ]; then
    mkdir -p "$T/bin"; cp "$(command -v unbound)" "$T/bin/unbound"; chmod 755 "$T/bin" "$T/bin/unbound"
    export PATH="$T/bin:$PATH"; UBMODE=copy
    [ "$(ubdenied)" = 0 ] || { echo "C8-L3-SMOKE verdict=FAIL reason=unbound_lsm_confined_copy_also_denied"; exit 3; }
    echo "   harness: unbound confined by a host LSM profile; running an unattached copy ($T/bin/unbound)"
  else
    echo "C8-L3-SMOKE verdict=FAIL reason=unbound_lsm_confined remedy: a host AppArmor profile denies unbound its harness config;" \
      "rerun with SW_NS_SMOKE_UNBOUND=copy, or (operator) aa-complain the unbound profile"
    exit 3
  fi
fi
CGP=$(sed -n 's/^0:://p' /proc/self/cgroup)
# dev: no runner exists here, so the harness cgroup's parent plays the runner
# subtree for out_of_subtree (the real placement is the root script's arm)
GO=(--prefix "$PX" --no-systemd --accounts "$ACC" --runner-cgroup "$(dirname "$CGP")")

ARMS=0; BAD=0
arm() { ARMS=$((ARMS+1))
  if [ "$2" = "$3" ]; then echo "ARM $1 want=$2 got=$3 ok"; else echo "ARM $1 want=$2 got=$3 MISMATCH"; BAD=$((BAD+1)); fi; }
v() { grep -o 'verdict=[A-Z]*' <<<"$1" | tail -1 | cut -d= -f2; }
tok() { grep -o "$2=[^ ]*" <<<"$1" | tail -1 | cut -d= -f2; }
# cnt0 OUT DONE_RE GREP_ARGS...: a count for an arm that wants 0. A producer
# that crashed prints nothing to match, so a bare `grep -c` of its output reads
# 0 and the arm would say ok on a crash. Here the count is given only when OUT
# also carries DONE_RE, the producer's own completion line; otherwise the arm
# reads `incomplete` and goes MISMATCH. `tok` and `v` already read empty on a
# crash, and an empty got= is a MISMATCH against every want in this file.
cnt0() { local o="$1" d="$2"; shift 2
  if [ "$(grep -c -- "$d" <<<"$o")" -ge 1 ]; then grep -c "$@" <<<"$o"; else echo incomplete; fi; }
PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
            python3 -I "$SRC/sw-ns.py" down --run "$RUN" >/dev/null 2>&1; }
trap cleanup EXIT

mkns() { unshare --net sleep infinity >/dev/null 2>&1 & local p=$!; PIDS+=($p); sleep 0.2; touch "$FX/$1"; mount --bind /proc/$p/ns/net "$FX/$1"; }
nsx() { nsenter --net="$FX/$1" -- "${@:2}"; }
mkns inet; mkns jb; mkns comp
ip link add wan0 type veth peer name wan0p netns "$FX/inet" || { echo "C8-L3-SMOKE verdict=FAIL reason=fixture_veth"; exit 3; }
ip addr add 203.0.113.2/28 dev wan0; ip link set wan0 up; ip link set lo up; ip route add default via 203.0.113.1
nsx inet ip addr add 203.0.113.1/28 dev wan0p; nsx inet ip link set wan0p up; nsx inet ip link set lo up
nsx inet ip link add jbup0 type veth peer name eth0 netns "$FX/jb"
nsx inet ip addr add 203.0.113.17/28 dev jbup0; nsx inet ip link set jbup0 up
nsx inet sysctl -q -w net.ipv4.ip_forward=1
nsx jb ip addr add 203.0.113.18/28 dev eth0; nsx jb ip link set eth0 up; nsx jb ip link set lo up
nsx jb ip route add default via 203.0.113.17
nsx jb ip link add eth1 type veth peer name eth0 netns "$FX/comp"
nsx jb ip addr add 198.51.100.1/24 dev eth1; nsx jb ip link set eth1 up
nsx jb ip route add 192.0.2.0/24 via 198.51.100.10
nsx comp ip link set lo up; nsx comp ip link set eth0 up
for a in 198.51.100.10 198.51.100.50; do nsx comp ip addr add $a/24 dev eth0; done
nsx comp ip addr add 192.0.2.30/24 dev eth0
nsx comp ip route add default via 198.51.100.1
listen() { # netns addr port tag
  nsenter --net="$FX/$1" socat TCP-LISTEN:"$3",bind="$2",fork,reuseaddr SYSTEM:"echo $4-\$SOCAT_PEERADDR" >/dev/null 2>&1 &
  PIDS+=($!); }
listen comp 198.51.100.10 8080 hit; listen comp 198.51.100.50 8080 offlimits
listen comp 192.0.2.30 50050 c2; listen comp 192.0.2.30 8080 c2other
listen jb 198.51.100.1 8080 jbsvc; listen jb 198.51.100.1 4445 jbown
listen inet 203.0.113.1 8080 inet
TCPQ='import socket,sys
s=socket.socket(); s.settimeout(3)
if len(sys.argv)>3: s.bind((sys.argv[3],0))
try:
    s.connect((sys.argv[1],int(sys.argv[2]))); d=s.recv(200).decode().strip(); print(d.split("-")[0]+"-"+d.split("-",1)[1].split(":")[0] if "-" in d else "OK")
except Exception: print("ERR")'
xrun() { local kn=(); while [ "$1" != "--" ]; do kn+=(--test-build "$1"); shift; done; shift
  python3 -I "$SRC/sw-ns.py" exec-join --run "$RUN" --uid $EXU --gid $EXU "${kn[@]}" -- "$@" 2>/dev/null; }
xtcp() { xrun -- python3 -c "$TCPQ" "$@"; }
ctcp() { nsx comp python3 -c "$TCPQ" "$@"; }

# fake ssh shim: the ONLY way the "jumpbox" is reached. Never a real host.
cat > "$SH/ssh" <<EOF
#!/usr/bin/env bash
while [ \$# -gt 0 ]; do case "\$1" in -o) shift 2 ;; -t) shift ;; -G) echo "hostname 203.0.113.18"; echo "proxyjump none"; exit 0 ;; *) break ;; esac; done
shift          # alias
cmd="\$*"; cmd="\${cmd#sudo }"       # harness root plays jumpbox root
if [ -n "\${SHIM_AS:-}" ]; then exec nsenter --net="$FX/jb" -- setpriv --reuid=\$SHIM_AS --regid=\$SHIM_AS --clear-groups bash -c "\$cmd"; fi
if [ -n "\${SHIM_PATH:-}" ]; then exec nsenter --net="$FX/jb" -- env PATH="\$SHIM_PATH" /bin/bash -c "\$cmd"; fi
exec nsenter --net="$FX/jb" -- bash -c "\$cmd"
EOF
chmod 755 "$SH/ssh"
mkdir -p "$T/nowg"; for t in ip nft sysctl sed cat id cut tr grep head rm mkdir modinfo date bash; do
  ln -s "$(command -v $t)" "$T/nowg/$t"; done

# synthetic profile and site (built from scratch, documentation ranges only)
cat > "$FX/profile.yaml" <<'EOF'
engagement:
  type: competition
  name: c8-l3-fixture
scope:
  target_ranges:
    - 198.51.100.0/24
  roe_constraints:
    off_limits_addresses:
      - 198.51.100.50
    recon_only_ranges: []
    forbid_wildcard_targets: true
    no_resource_consumption: true
    no_file_deletion: true
authorization:
  authorizing_party: synthetic-organizer
  authorization_method: synthetic-test
EOF
site() { # mode
  cat > "$PX/etc/swarnam/site.yaml" <<EOF
mode: $1
internet_interface: wan0
tunnel_interface: swwg0
competition_prefixes:
  - 198.51.100.0/24
  - 192.0.2.0/24
dns_upstreams:
  - 203.0.113.1
necromancer_id: fixture-necro
machine_label: fixture-laptop
infra_endpoints:
  - 192.0.2.30:50050/tcp
EOF
}
pre() { "$PF" --prefix "$PX" --site "$PX/etc/swarnam/site.yaml" --profile "$FX/profile.yaml" --jumpbox jb --ssh "$SH/ssh" \
          --out "$FX/pf" --applied "$RUN/applied.json" --probe-timeout 1 "$@" | tail -1; }

echo "== preflight: mode selection and refusals"
site TCP-ONLY; out=$(pre); echo "  $out"
arm preflight.tcp_only_names_s4e3 "FAIL s4e3" "$(v "$out") $(grep -o 's4e3' <<<"$out" | head -1)"
site DIRECT; out=$(pre); echo "  $out"
arm preflight.direct_without_route_mismatch "FAIL mode_mismatch_site=DIRECT_detected=none" "$(v "$out") $(grep -o 'mode_mismatch_site=DIRECT_detected=none' <<<"$out")"
site L3; out=$(pre); echo "  $out"
arm preflight.l3_pass PASS "$(v "$out")"
arm preflight.l3_ok ok "$(tok "$out" l3)"
arm preflight.jumpbox_addrs_both 2 "$(tok "$out" jumpbox_addrs)"
arm preflight.infra_reach_tunnel_down 0/1 "$(tok "$out" infra_reach)"
arm preflight.clock_source target "$(tok "$out" clock_source)"
arm preflight.residue_none 0 "$(tok "$out" l3_residue)"
echo '["198.51.100.0/24"]' > "$FX/glob.json"
out=$(pre --global-oracle "$FX/glob.json"); arm preflight.internet_routable_counted_when_global ">0" "$( [ "$(tok "$out" internet_routable_targets)" -gt 0 ] && echo '>0' || echo 0)"
out=$(pre); arm preflight.internet_routable_zero_for_documentation 0 "$(tok "$out" internet_routable_targets)"

echo "== jumpbox-l3.sh through the fake ssh shim"
out=$("$SH/ssh" jb 'bash -s -- --check' < "$JB" | tail -1); echo "  $out"
arm jb.check_tools ok "$(tok "$out" tools)"
out=$("$G" l3-key "${GO[@]}"); arm l3.key PASS "$(v "$out")"
cmdline=$("$G" l3-cmd "${GO[@]}" --jumpbox jb --profile "$FX/profile.yaml" --preflight "$FX/pf" | grep '^ssh ')
args=$(sed -n "s/^ssh jb 'sudo bash -s -- \(.*\)' < .*/\1/p" <<<"$cmdline")
arm l3.cmd_has_peer_allow_deny 3 "$(grep -o -- '--peer \|--allow \|--deny ' <<<"$args" | wc -l)"
# the --allow value must exist (a CIDR) before its lack of the off-limits host means anything
allowv=$(sed -n 's/.*--allow \([^ ]*\).*/\1/p' <<<"$args")
arm l3.cmd_allow_excludes_offlimits 0 "$(cnt0 "$allowv" '[0-9]/[0-9]' '198.51.100.50/32')"
out=$(SHIM_AS=2000 "$SH/ssh" jb "sudo bash -s -- $args" < "$JB" | tail -1); arm jb.not_root not-root "$(tok "$out" reason)"
out=$("$SH/ssh" jb "sudo bash -s -- --peer notakey --allow 198.51.100.10/32" < "$JB" | tail -1)
arm jb.bad_key bad_or_missing_peer_key "$(tok "$out" reason)"
out=$(SHIM_PATH="$T/nowg" "$SH/ssh" jb "sudo bash -s -- $args" < "$JB" | tail -1); arm jb.no_tools no-tools:wg "$(tok "$out" reason)"
out=$("$SH/ssh" jb "sudo bash -s -- $args --dry-run" < "$JB"); arm jb.dry_run_prints 1 "$(grep -c '^SW-L3 dry-run' <<<"$out")"
out=$("$SH/ssh" jb 'bash -s -- --check' < "$JB" | tail -1); arm jb.dry_run_changed_nothing 0 "$(tok "$out" residue)"
key=$("$SH/ssh" jb "sudo bash -s -- $args" < "$JB" | tail -1); echo "  $key"
arm jb.setup PASS "$(v "$key")"
out=$("$SH/ssh" jb "sudo bash -s -- $args" < "$JB" | tail -1); arm jb.rerun_refused residue_present:3 "$(tok "$out" reason)"
out=$("$G" l3-peer "${GO[@]}" "not a key line"); arm l3.peer_malformed l3_keyline_malformed "$(tok "$out" reason)"
out=$("$G" l3-peer "${GO[@]}" "$key"); arm l3.peer PASS "$(v "$out")"

echo "== apply (L3)"
site L3; pre >/dev/null
out=$("$G" apply "${GO[@]}" --profile "$FX/profile.yaml" --preflight "$FX/pf" --subuid $SUB 2>&1); echo "$out" | sed 's/^/  /'
arm apply.gen_line PASS "$(v "$(grep '^SW-GEN' <<<"$out")")"
arm apply.load_line PASS "$(v "$(grep '^SW-NS load' <<<"$out")")"
arm apply.l3_up up "$(tok "$(grep '^SW-GUARD l3' <<<"$out")" state)"
arm apply.verify_line_present 1 "$(grep -c '^SW-VERIFY verdict=' <<<"$out")"
arm apply.pass PASS "$(v "$(grep '^SW-GUARD apply' <<<"$out")")"
arm apply.callback_is_jumpbox 198.51.100.1 "$(tok "$(grep '^SW-GUARD apply' <<<"$out")" callback)"
arm apply.ns_up_pass PASS "$(v "$(grep '^SW-NS up' <<<"$out")")"
arm apply.agent_view_explicit explicit "$(tok "$(grep '^SW-NS up' <<<"$out")" agent_view)"
arm apply.dns_own_uids "$DNSA,$DNSX" "$(tok "$(grep '^SW-NS dns-up' <<<"$out")" dns_uids)"
arm apply.view_check_line PASS "$(v "$(grep '^SW-GUARD view-check' <<<"$out")")"
NSUP=$(python3 -c 'import json,sys; c=json.load(open(sys.argv[1])); print(len(c["reserved_uids"]), int(bool(c["agent_home"])), int(bool(c["runner_dir"])), c["subuid"])' "$RUN/ns-up.json")
arm apply.ns_up_config "6 1 1 $SUB" "$NSUP"
agcmd() { tr '\0' ' ' < /proc/$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["pids"]["agent"])' "$RUN/state.json")/cmdline; }
arm apply.agent_holder_got_home_and_runner_dir "1 1" "$(grep -c -- "--home $PX/var/lib/swarnam/agent " <<<"$(agcmd)") $(grep -c -- "--runner-dir $PX/run/swarnam/rn" <<<"$(agcmd)")"
arm apply.gen_host_unresolved_zero 0 "$(tok "$(grep '^SW-GEN' <<<"$out")" host_unresolved)"
arm apply.gen_line_has_rev_zones_token 1 "$(grep -c 'rev_zones=[0-9]' <<<"$(grep '^SW-GEN' <<<"$out")")"

echo "== runner config: explicit clients on every principal row (F7 default-deny)"
RCHK='import importlib.util,json,sys
spec=importlib.util.spec_from_file_location("swr", sys.argv[1]); m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
c=m.load_config(sys.argv[2]); print(c["_principal_clients_src"], ",".join(sorted(c["_principal_clients"]["swexec"])))'
arm runner_cfg.explicit "explicit swarnam" "$(python3 -c "$RCHK" "$SRC/sw-runner.py" "$RUN/runner.json" 2>&1 | tail -1)"
python3 -c 'import json,sys; c=json.load(open(sys.argv[1])); [r.pop("clients") for r in c["principals"].values()]; json.dump(c,open(sys.argv[2],"w"))' "$RUN/runner.json" "$FX/runner-noclients.json"
arm runner_cfg.opposite_without_list_derived "derived swarnam" "$(python3 -c "$RCHK" "$SRC/sw-runner.py" "$FX/runner-noclients.json" 2>&1 | tail -1)"
arm runner_cfg.every_row_has_clients 0 "$(python3 -c 'import json,sys; print(sum("clients" not in r for r in json.load(open(sys.argv[1]))["principals"].values()))' "$RUN/runner.json")"

echo "== view-check (measured: a bound path is the host inode inside its view)"
mkdir -p /run/sw-c8-hidden /tmp/sw-c8-hidden-$$; chown $EXU:$EXU /tmp/sw-c8-hidden-$$
out=$("$G" view-check "${GO[@]}"); echo "  $out"
arm view.default_set_pass "PASS 0" "$(v "$out") $(tok "$out" hidden)"
out=$("$G" view-check "${GO[@]}" --agent-path /run/sw-c8-hidden --exec-path "$PX/var/lib/swarnam/swexec/work"); echo "  $out"
arm view.agent_path_under_private_run "FAIL 1 agent:/run/sw-c8-hidden" "$(v "$out") $(tok "$out" hidden) $(tok "$out" first)"
out=$("$G" view-check "${GO[@]}" --agent-path "$PX/var/lib/swarnam/agent" --exec-path /tmp/sw-c8-hidden-$$)
arm view.exec_path_under_private_tmp "FAIL 1 exec:/tmp/sw-c8-hidden-$$" "$(v "$out") $(tok "$out" hidden) $(tok "$out" first)"
rmdir /run/sw-c8-hidden /tmp/sw-c8-hidden-$$

echo "== launch: the argv's post-systemd stage, run for real (net via systemd, here nsenter)"
touch /run/sw-c8-host-marker "$PX/var/lib/swarnam/agent/.home-marker"
cat > "$PX/var/lib/swarnam/agent/probe.py" <<'PEOF'
import os, sys
st = {l.split(":")[0]: l.split()[1] for l in open("/proc/self/status") if l.split(":")[0] in ("Uid", "CapEff", "CapBnd", "NoNewPrivs")}
print(st["Uid"], st["CapEff"], st["CapBnd"], st["NoNewPrivs"], int(os.path.exists(os.path.join(os.environ.get("HOME", "/"), ".home-marker"))),
      int(os.path.exists("/run/sw-c8-host-marker")), int(os.path.isdir(sys.argv[1])))
PEOF
chmod 644 "$PX/var/lib/swarnam/agent/probe.py"
dry=$("$SRC/sw-launch" --dry-run --prefix "$PX" --accounts "$ACC" -- python3 -I "$PX/var/lib/swarnam/agent/probe.py" "$PX/run/swarnam/rn")
stage=$(grep '^DRY ' <<<"$dry" | sed 's/^DRY .* -- \(\/[^ ]*nsenter .*\)$/\1/')
arm launch.dry_has_mount_entry 1 "$(grep -c -- "--mount=$PX/run/swarnam/ns/agent/mnt" <<<"$stage")"
got=$(HOME="$PX/var/lib/swarnam/agent" nsenter --net="$PX/run/swarnam/ns/agent/net" -- $stage 2>&1 | tail -1); echo "  $got"
arm launch.stage_uid_caps_nnp "$AGU 0000000000000000 0000000000000000 1" "$(cut -d' ' -f1-4 <<<"$got")"
arm launch.stage_home_visible 1 "$(cut -d' ' -f5 <<<"$got")"
arm launch.stage_host_run_hidden 0 "$(cut -d' ' -f6 <<<"$got")"
arm launch.stage_runner_dir_visible 1 "$(cut -d' ' -f7 <<<"$got")"
nomnt=$(sed 's/^[^ ]*nsenter .* -- \(\/[^ ]*setpriv \)/\1/' <<<"$stage")   # the same drop, mount entry removed
got=$(HOME="$PX/var/lib/swarnam/agent" nsenter --net="$PX/run/swarnam/ns/agent/net" -- $nomnt 2>&1 | tail -1)
arm launch.opposite_without_mount_sees_host_run 1 "$(cut -d' ' -f6 <<<"$got")"
rm -f /run/sw-c8-host-marker

echo "== traffic through the tunnel (exec namespace)"
arm l3.exec_target_via_jumpbox hit-198.51.100.1 "$(xtcp 198.51.100.10 8080)"
arm l3.exec_offlimits_dropped ERR "$(xtcp 198.51.100.50 8080)"
arm l3.exec_jumpbox_addr_denied ERR "$(xtcp 198.51.100.1 8080)"
arm l3.exec_infra_pair c2-198.51.100.1 "$(xtcp 192.0.2.30 50050)"
arm l3.exec_infra_other_port_dropped ERR "$(xtcp 192.0.2.30 8080)"
arm l3.exec_internet_open inet-203.0.113.2 "$(xtcp 203.0.113.1 8080)"
xrun -- socat TCP-LISTEN:4444,fork,reuseaddr SYSTEM:'echo exec-$SOCAT_PEERADDR' & PIDS+=($!)
xrun -- socat TCP-LISTEN:4445,fork,reuseaddr SYSTEM:'echo exec-$SOCAT_PEERADDR' & PIDS+=($!)
sleep 0.5
arm l3.callback_reaches_exec exec-198.51.100.10 "$(ctcp 198.51.100.1 4444 198.51.100.10)"
arm l3.callback_offlimits_source_refused ERR "$(ctcp 198.51.100.1 4444 198.51.100.50)"
arm l3.jumpbox_own_socket_wins jbown-198.51.100.10 "$(ctcp 198.51.100.1 4445 198.51.100.10)"
# the jumpbox's own layer, bypassing the laptop filter from the laptop root ns
PUB=$(nsx jb wg show swwg0 public-key)
cur=$(wg show swwg0 allowed-ips | cut -f2 | tr ' ' ,)
wg set swwg0 peer "$PUB" allowed-ips "$cur,198.51.100.50/32"; ip route add 198.51.100.50/32 dev swwg0
arm jb.layer_allows_target hit-198.51.100.1 "$(python3 -c "$TCPQ" 198.51.100.10 8080)"
arm jb.layer_drops_offlimits ERR "$(python3 -c "$TCPQ" 198.51.100.50 8080)"
ip route del 198.51.100.50/32 dev swwg0; wg set swwg0 peer "$PUB" allowed-ips "$cur"

echo "== preflight and status after apply"
out=$(pre); echo "  $out"
arm preflight.infra_reach_tunnel_up 1/1 "$(tok "$out" infra_reach)"
arm preflight.l3_state_up up "$(tok "$out" l3_state)"
out=$("$G" status "${GO[@]}"); echo "  $out"
arm status.applied 1 "$(tok "$out" applied)"
arm status.digest MATCH "$(tok "$out" live_digest)"
arm status.l3 up "$(tok "$out" l3)"

echo "== watchdog (N-5 lock, B4 invariant) and verify facts"
out=$("$G" watchdog "${GO[@]}" --once); echo "  $out"
arm watchdog.clean_digest MATCH "$(tok "$out" digest)"
arm watchdog.clean_violations 0 "$(tok "$out" violations_total)"
out=$("$G" verify "${GO[@]}"); arm verify.invariant_clean ok "$(tok "$out" invariant)"
arm verify.test_knobs_live_zero 0 "$(tok "$out" test_knobs)"
[ "$(tok "$out" invariant)" = ok ] || "$G" facts "${GO[@]}" | python3 -c '
import json,sys; f=json.load(sys.stdin)["invariant"]
for p in f["procs"]:
    if any(a<=p["uid"]<=b for a,b in f["exec_uids"]+f["agent_uids"]): print("  DBG", p, open("/proc/%d/cmdline"%p["pid"]).read().replace("\0"," ")[:80] if p["pid"] else "")
print("  DBG frame", {k:v for k,v in f.items() if k!="procs"})'
arm verify.out_of_subtree_inside 0 "$(tok "$out" out_of_subtree)"
out=$("$G" verify --prefix "$PX" --no-systemd --accounts "$ACC" --runner-cgroup /elsewhere)
arm verify.out_of_subtree_counted ">0" "$( [ "$(tok "$out" out_of_subtree)" -gt 0 ] 2>/dev/null && echo '>0' || echo "$(tok "$out" out_of_subtree)")"
arm verify.uidmap_subrange ok "$(tok "$out" uidmap)"
arm verify.rules_match match "$(tok "$out" rules)"
python3 -c 'import fcntl,os,sys,time; fd=os.open(sys.argv[1],os.O_RDWR); fcntl.flock(fd,fcntl.LOCK_EX); time.sleep(4)' "$RUN/apply.lock" &
LK=$!; sleep 0.3
nft add rule inet sw_guard input counter     # a change made while apply holds the lock
out=$("$G" watchdog "${GO[@]}" --once --lock-wait-s 1); arm watchdog.locked_reports_busy busy "$(tok "$out" digest)"
out=$("$G" watchdog "${GO[@]}" --once --test-build no_lock); arm watchdog.no_lock_false_alarm MISMATCH "$(tok "$out" digest)"
wait $LK
out=$("$G" watchdog "${GO[@]}" --once); arm watchdog.real_tamper_seen MISMATCH "$(tok "$out" digest)"
out=$("$G" verify "${GO[@]}"); arm verify.rules_tamper MISMATCH "$(tok "$out" rules)"
python3 -I "$SRC/sw-ns.py" load --run "$RUN" --ruleset "$RUN/gen/ruleset.nft" >/dev/null
out=$("$G" watchdog "${GO[@]}" --once); arm watchdog.restored MATCH "$(tok "$out" digest)"
setpriv --reuid=$EXU --regid=$EXU --clear-groups sleep 300 & PL=$!
sleep 0.3
out=$("$G" watchdog "${GO[@]}" --once); echo "  $out"
arm watchdog.planted_exec_in_root_ns_killed "1 1" "$(tok "$out" killed) $(tok "$out" violations_total)"
sleep 0.2; arm watchdog.planted_gone 0 "$(kill -0 $PL 2>/dev/null && echo 1 || echo 0)"
out=$("$G" verify "${GO[@]}"); arm verify.invariant_after_kill violated "$(tok "$out" invariant)"
arm verify.fails_on_it FAIL "$(v "$out")"

echo "== teardown, laptop then jumpbox (N-6 residue)"
out=$("$G" teardown "${GO[@]}"); echo "  $out"
arm teardown.laptop "PASS 0" "$(v "$out") $(tok "$out" residue)"
nft add table inet sw_guard      # a stray guard table no state file knows about
out=$("$G" teardown "${GO[@]}"); arm teardown.laptop_stray_counted "FAIL 1" "$(v "$out") $(tok "$out" residue)"
nft delete table inet sw_guard
out=$(pre); arm preflight.residue_jumpbox_still_up 3 "$(tok "$out" l3_residue)"
out=$("$SH/ssh" jb 'sudo bash -s -- --teardown' < "$JB" | tail -1); echo "  $out"
arm jb.teardown "PASS 0" "$(v "$out") $(tok "$out" residue)"
arm jb.forwarding_restored 0 "$(nsx jb cat /proc/sys/net/ipv4/ip_forward)"
out=$(pre); arm preflight.residue_after_teardown 0 "$(tok "$out" l3_residue)"
sed '/run nft delete table inet "\$TABLE"/d' "$JB" > "$T/jb-mut.sh"
cmp -s "$JB" "$T/jb-mut.sh" && echo "  (mutation did not change the script)"
"$SH/ssh" jb "sudo bash -s -- $args" < "$JB" >/dev/null
out=$("$SH/ssh" jb 'sudo bash -s -- --teardown' < "$T/jb-mut.sh" | tail -1); echo "  $out"
arm jb.teardown_mutant_left_table "FAIL 1" "$(v "$out") $(tok "$out" residue)"
out=$(pre); arm preflight.residue_counts_table 1 "$(tok "$out" l3_residue)"
out=$("$SH/ssh" jb 'sudo bash -s -- --teardown' < "$JB" | tail -1); arm jb.teardown_after_mutant "PASS 0" "$(v "$out") $(tok "$out" residue)"

echo "== DIRECT (laptop plugged in)"
ip link add dcomp type dummy; ip addr add 198.51.100.254/24 dev dcomp; ip link set dcomp up
site L3; out=$(pre); echo "  $out"
arm preflight.l3_while_plugged_in_mismatch "FAIL detected=DIRECT" "$(v "$out") $(grep -o 'detected=DIRECT' <<<"$out" | head -1)"
site DIRECT; out=$(pre); echo "  $out"
arm preflight.direct_pass "PASS DIRECT" "$(v "$out") $(tok "$out" detected)"
site L3
out=$("$G" apply "${GO[@]}" --profile "$FX/profile.yaml" --preflight "$FX/pf" --subuid $SUB 2>&1 | tail -1)
arm apply.preflight_mode_mismatch mode_mismatch "$(tok "$out" reason)"
site DIRECT
echo "# touched" >> "$PX/etc/swarnam/site.yaml"
out=$("$G" apply "${GO[@]}" --profile "$FX/profile.yaml" --preflight "$FX/pf" --subuid $SUB 2>&1 | tail -1)
arm apply.preflight_stale_site preflight_stale "$(tok "$out" reason)"
site DIRECT; pre >/dev/null
out=$("$G" apply "${GO[@]}" --profile "$FX/profile.yaml" --preflight "$FX/pf" --subuid $SUB --max-preflight-age-s 0 2>&1 | tail -1)
arm apply.preflight_too_old preflight_stale "$(tok "$out" reason)"
site TCP-ONLY
out=$("$G" apply "${GO[@]}" --profile "$FX/profile.yaml" --preflight "$FX/pf" 2>&1 | tail -1)
arm apply.tcp_only_names_s4e3 "FAIL s4e3" "$(v "$out") $(grep -o 's4e3' <<<"$out" | head -1)"
site DIRECT; pre >/dev/null
acc_json 0 $DNSA > "$FX/acc0.json"
out=$("$G" apply --prefix "$PX" --no-systemd --accounts "$FX/acc0.json" --profile "$FX/profile.yaml" --preflight "$FX/pf" 2>&1 | tail -1)
arm apply.exec_uid_zero_refused account_uid_zero:swexec "$(tok "$out" reason)"
acc_json $EXU 0 > "$FX/accd0.json"
out=$("$G" apply --prefix "$PX" --no-systemd --accounts "$FX/accd0.json" --profile "$FX/profile.yaml" --preflight "$FX/pf" 2>&1 | tail -1)
arm apply.dns_uid_zero_refused account_uid_zero:swdns-agent "$(tok "$out" reason)"
python3 -c 'import json,sys; a=[r for r in json.load(open(sys.argv[1])) if r[0]!="swdns-exec"]; json.dump(a,open(sys.argv[2],"w"))' "$ACC" "$FX/accnodns.json"
out=$("$G" apply --prefix "$PX" --no-systemd --accounts "$FX/accnodns.json" --profile "$FX/profile.yaml" --preflight "$FX/pf" 2>&1 | tail -1)
arm apply.dns_account_missing_refused account_missing:swdns-exec "$(tok "$out" reason)"
# workspace F5, said to the operator before anything changes
chmod 711 "$PX/var/lib/swarnam/swexec/work"
out=$("$G" apply "${GO[@]}" --profile "$FX/profile.yaml" --preflight "$FX/pf" --subuid $SUB 2>&1 | tail -1); echo "  $out"
arm apply.workspace_0711_refused "workspace_mode:0711_want_0700 1" "$(grep -o 'reason=workspace_mode:[0-9]*_want_0700' <<<"$out" | cut -d= -f2) $(grep -c 'remedy: install -d -m 0700' <<<"$out")"
chmod 700 "$PX/var/lib/swarnam/swexec/work"
# host_unresolved on an INSTALLED host: no subordinate range for swexec (none
# given, none in /etc/subuid here), install record present: refused
echo '{}' > "$PX/etc/swarnam/install.json"
out=$("$G" apply "${GO[@]}" --profile "$FX/profile.yaml" --preflight "$FX/pf" 2>&1); echo "  $(tail -1 <<<"$out")"
arm apply.installed_host_unresolved_refused "host_unresolved=1 1" "$(grep -o 'reason=host_unresolved=[0-9]*' <<<"$out" | cut -d= -f2-) $(grep -c '^SW-GEN warn host_netns_absent unresolved=swexec:subordinate' <<<"$out")"
rm -f "$PX/etc/swarnam/install.json"
# placement: binds go on top of the private mounts, so the whole guard tree
# under /tmp (a private root of both views) is LEGITIMATE: full apply PASSes
# and the measured view-check proves every bound path present
PX2=/tmp/sw-c8-px-$$; mkdir -p "$PX2/etc/swarnam" "$PX2/var/lib/swarnam/swexec/work" "$PX2/var/lib/swarnam/agent"
cp "$PX/etc/swarnam/site.yaml" "$PX2/etc/swarnam/site.yaml"
chown $EXU:$EXU "$PX2/var/lib/swarnam/swexec/work"; chmod 700 "$PX2/var/lib/swarnam/swexec/work"
chown $AGU:$AGU "$PX2/var/lib/swarnam/agent"; chmod 700 "$PX2/var/lib/swarnam/agent"
GO2=(--prefix "$PX2" --no-systemd --accounts "$ACC" --runner-cgroup "$(dirname "$CGP")")
out=$("$G" apply "${GO2[@]}" --profile "$FX/profile.yaml" --preflight "$FX/pf" --subuid $SUB 2>&1); echo "  $(grep '^SW-GUARD' <<<"$out" | tr '\n' ' ' | cut -c1-200)"
arm apply.tree_under_tmp_pass "PASS PASS" "$(v "$(grep '^SW-GUARD view-check' <<<"$out")") $(v "$(grep '^SW-GUARD apply' <<<"$out")")"
out=$("$PF" --prefix "$PX2" --site "$PX2/etc/swarnam/site.yaml" --profile "$FX/profile.yaml" --out "$FX/pf2" --applied "$PX2/run/swarnam/applied.json" --probe-timeout 1 | tail -1)
arm preflight.placement_under_tmp_ok "PASS ok" "$(v "$out") $(tok "$out" placement)"
out=$("$G" teardown "${GO2[@]}"); arm teardown.tree_under_tmp "PASS 0" "$(v "$out") $(tok "$out" residue)"
rm -rf "$PX2"
# placement FAIL: the tree on a pseudo filesystem a view builds itself (/dev)
PX3=/dev/shm/sw-c8-px-$$; mkdir -p "$PX3/etc/swarnam" "$PX3/var/lib/swarnam/swexec/work" "$PX3/var/lib/swarnam/agent"
cp "$PX/etc/swarnam/site.yaml" "$PX3/etc/swarnam/site.yaml"
chown $EXU:$EXU "$PX3/var/lib/swarnam/swexec/work"; chmod 700 "$PX3/var/lib/swarnam/swexec/work"
out=$("$G" apply --prefix "$PX3" --no-systemd --accounts "$ACC" --profile "$FX/profile.yaml" --preflight "$FX/pf" --subuid $SUB 2>&1 | tail -1); echo "  $out"
arm apply.tree_on_pseudo_fs_refused "on_pseudo_fs 1" "$(grep -o 'reason=[a-z_]*_on_pseudo_fs' <<<"$out" | grep -o 'on_pseudo_fs') $(grep -c 'remedy:' <<<"$out")"
arm apply.refused_changed_nothing 0 "$(ls "$PX3/run" 2>/dev/null | wc -l)"
out=$("$PF" --prefix "$PX3" --site "$PX3/etc/swarnam/site.yaml" --profile "$FX/profile.yaml" --out "$FX/pf3" --applied "$RUN/applied.json" --probe-timeout 1 | tail -1)
arm preflight.placement_pseudo_fs "FAIL refused" "$(v "$out") $(tok "$out" placement)"
out=$(pre); arm preflight.placement_ok "PASS ok" "$(v "$out") $(tok "$out" placement)"
rm -rf "$PX3"
ip link set dcomp down          # the competition link went away after preflight
out=$("$G" apply "${GO[@]}" --profile "$FX/profile.yaml" --preflight "$FX/pf" --subuid $SUB 2>&1 | tail -1); echo "  $out"
arm apply.own_route_check_mismatch "FAIL mode_mismatch site=DIRECT detected=none" "$(v "$out") $(grep -o 'mode_mismatch site=DIRECT detected=none' <<<"$out")"
ip link set dcomp up
out=$("$G" apply "${GO[@]}" --profile "$FX/profile.yaml" --preflight "$FX/pf" --subuid $SUB 2>&1); echo "$out" | sed 's/^/  /'
arm apply.direct_pass PASS "$(v "$(grep '^SW-GUARD apply' <<<"$out")")"
arm apply.direct_callback_is_laptop 198.51.100.254 "$(tok "$(grep '^SW-GUARD apply' <<<"$out")" callback)"
arm apply.direct_no_tunnel 0 "$(ip link show swwg0 >/dev/null 2>&1 && echo 1 || echo 0)"
echo "== the unit's own ExecStart (sw-ns.service) passes the view binds to sw-ns up"
UEXEC=$(sed -n 's/^ExecStart=//p' "$SRC/units/sw-ns.service" | sed "s#@GUARD@#$SRC#g")
arm unitpath.execstart_is_guard_ns_up 1 "$(grep -c 'sw-guard ns-up$' <<<"$UEXEC")"
reup() { python3 -I "$SRC/sw-ns.py" down --run "$RUN" >/dev/null 2>&1; $UEXEC "${GO[@]}" 2>&1 | grep '^SW-NS up' | tail -1; }
out=$(reup); echo "  $out"
arm unitpath.up_pass PASS "$(v "$out")"
arm unitpath.agent_holder_got_home_and_runner_dir "1 1" "$(grep -c -- "--home $PX/var/lib/swarnam/agent " <<<"$(agcmd)") $(grep -c -- "--runner-dir $PX/run/swarnam/rn" <<<"$(agcmd)")"
cp "$RUN/ns-up.json" "$FX/ns-up.bak"
python3 -c 'import json,sys; c=json.load(open(sys.argv[1])); c["agent_home"]=None; c["runner_dir"]=None; json.dump(c,open(sys.argv[1],"w"))' "$RUN/ns-up.json"
reup >/dev/null
arm unitpath.opposite_config_without_them "0 0" "$(grep -c -- "--home " <<<"$(agcmd)") $(grep -c -- "--runner-dir " <<<"$(agcmd)")"
cp "$FX/ns-up.bak" "$RUN/ns-up.json"; reup >/dev/null
out=$("$G" verify "${GO[@]}"); arm verify.test_knobs_after_reup 0 "$(tok "$out" test_knobs)"
echo "== verify's test_knobs row (Shielding N3) sees a holder built with a knob"
python3 -I "$SRC/sw-ns.py" down --run "$RUN" >/dev/null 2>&1
UPA=$(python3 -c 'import importlib.machinery,json,sys
m=importlib.machinery.SourceFileLoader("swg", sys.argv[1]).load_module()
print(" ".join(m.ns_up_args(json.load(open(sys.argv[2])))))' "$G" "$RUN/ns-up.json")
python3 -I "$SRC/sw-ns.py" $UPA --run "$RUN" --test-build reaper_dumpable 2>/dev/null | tail -1 | sed 's/^/  /'
out=$("$G" verify "${GO[@]}"); echo "  $(cut -c1-120 <<<"$out")"
arm verify.test_knobs_counted_and_fails "1 FAIL" "$(tok "$out" test_knobs) $(v "$out")"
reup >/dev/null
out=$("$G" teardown "${GO[@]}"); arm teardown.direct "PASS 0" "$(v "$out") $(tok "$out" residue)"

echo "== GEIGER GF-2: the record's append-only state reaches the verdict (facts `log`)"
# sw-guard's half of GF-2: the facts `log` section, so sw-verify's append_only
# token is LIVE instead of ABSENT. The permission limb is measured by verify
# itself; these arms cover the token and the evidence fields.
LOGD=$PX/var/log/swarnam; mkdir -p "$LOGD"; chmod 700 "$LOGD"
: > "$LOGD/chain.jsonl"; chmod 640 "$LOGD/chain.jsonl"
LF='import json, sys
f = json.load(sys.stdin).get("log")
if not isinstance(f, dict):
    print("section=ABSENT"); raise SystemExit
d, c = f.get("dir") or {}, f.get("chain") or {}
print("section=LIVE append_only=%s dir_mode=%s dir_uid=%s chain_mode=%s chain_uid=%s"
      % (f.get("append_only"), d.get("mode"), d.get("uid"), c.get("mode"), c.get("uid")))'
L=$("$G" facts "${GO[@]}" | python3 -I -c "$LF"); echo "  $L"
arm log.facts_section_live LIVE "$(tok "$L" section)"
arm log.facts_carries_dir_and_chain_evidence "0700 0640" "$(tok "$L" dir_mode) $(tok "$L" chain_mode)"
# this harness runs on tmpfs, where the attribute cannot be set: the honest
# token is anything but `enabled`, never a claim that it is on
arm log.token_honest_on_a_filesystem_without_the_feature 0 "$(cnt0 "$L" '^section=LIVE' 'append_only=enabled')"
# the REASON survives from the install record, which is the only step that can
# tell a refusing filesystem from a file that merely lost the attribute
echo '{"append_only":"unsupported"}' > "$PX/etc/swarnam/install.json"
L2=$("$G" facts "${GO[@]}" | python3 -I -c "$LF")
arm log.unsupported_reason_survives_from_install_record unsupported "$(tok "$L2" append_only)"
rm -f "$PX/etc/swarnam/install.json"
rm -f "$LOGD/chain.jsonl"
L3=$("$G" facts "${GO[@]}" | python3 -I -c "$LF")
arm log.absent_chain_reads_absent absent "$(tok "$L3" append_only)"
: > "$LOGD/chain.jsonl"; chmod 640 "$LOGD/chain.jsonl"
# the token on the verdict line, and the ABSENT form it replaces
VL=$("$G" verify "${GO[@]}")
arm log.verify_line_carries_the_token 1 "$(grep -c 'append_only=[a-z]' <<<"$VL")"
arm log.verify_line_not_absent 0 "$(cnt0 "$VL" ' append_only=' -E '(^| )log=ABSENT')"
# r7 renamed the row log_perms -> record_perms and widened it: verify now grades
# every path its readers READ a writer's record from (PROTOCOL 9a), derived,
# not listed. At the declared install modes (log dir 0700, chain 0640) the
# derived set reads ok; the opposite arms loosen ONE member of that set at a
# time through the shipped sw-guard verify and must read the defeat, then the
# restored tree must read ok again.
arm log.verify_measures_perms_ok ok "$(tok "$VL" record_perms)"
chmod 660 "$LOGD/chain.jsonl"; VG=$("$G" verify "${GO[@]}"); chmod 640 "$LOGD/chain.jsonl"
arm log.verify_measures_perms_group_writable_chain group_writable "$(tok "$VG" record_perms)"
chmod 777 "$LOGD"; VW=$("$G" verify "${GO[@]}"); chmod 700 "$LOGD"
arm log.verify_measures_perms_world_writable_dir world_writable "$(tok "$VW" record_perms)"
VR=$("$G" verify "${GO[@]}")
arm log.verify_measures_perms_ok_after_restore ok "$(tok "$VR" record_perms)"
# both verdicts on the GRADE, through the shipped sw-verify: an append-only log
# does not degrade, one without the attribute does. `enabled` cannot be
# produced here (setting the attribute needs real root on a supporting
# filesystem), so this arm drives the shipped grader with the token itself.
# The count is read only from a line that actually GRADED the row (it carries
# the append_only token). A crashed grader, or one that refused before grading
# (sw-verify's pinned self-test prints `SW-VERIFY verdict=FAIL selftest=...`
# and grades nothing), reads `incomplete`, never the 0 an absent degraded_by
# would read (log.enabled_does_not_degrade wants 0).
gr() { echo "{\"log\": {\"append_only\": \"$1\"}}" > "$FX/logf.json"
       local o; o=$(python3 -I "$SRC/sw-verify.py" --facts "$FX/logf.json" --log-dir "$LOGD" 2>&1 | tail -1)
       cnt0 "$o" " append_only=$1" -E 'degraded_by=[^ ]*append_only'; }
arm log.enabled_does_not_degrade 0 "$(gr enabled)"
arm log.unsupported_degrades 1 "$(gr unsupported)"
arm log.off_degrades 1 "$(gr off)"
# and the token vocabulary matches the row sw-verify grades (contract, not a copy)
arm log.token_vocabulary_matches_verify_row "log DEGRADED status enabled" \
    "$(python3 -I -B -c 'import importlib.machinery as M; m=M.SourceFileLoader("v","'"$SRC"'/sw-verify.py").load_module()
r=[x for x in m.ROWS if x[0]=="append_only"][0]; print(r[1], r[2], r[3], r[4])')"
# the pure token function: a chain whose attribute IS set reads enabled
arm log.enabled_when_attribute_really_set "enabled off unsupported unsupported" \
    "$(python3 -I -B -c 'import importlib.machinery as M; g=M.SourceFileLoader("g","'"$SRC"'/sw-guard").load_module()
print(g.attr_token(0, "-----a--------e------- /x"), g.attr_token(0, "--------------e------- /x"),
      g.attr_token(1, ""), g.attr_token(0, "--------------e------- /x", "unsupported"))')"

vv=FAIL; [ "$BAD" = 0 ] && vv=PASS
echo "C8-L3-SMOKE verdict=$vv arms=$ARMS mismatches=$BAD unbound=$UBMODE"
exit $(( BAD > 100 ? 100 : BAD ))

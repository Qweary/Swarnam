#!/usr/bin/env bash
# r1-postfence-rewrite.sh -- operator-run ROOT arms for Shielding's R1 residual
# (s4e5 cure review, corrected in the s4e5 triage; re-measured in s4e7;
# updated for the s4e7 egress-interface cure 1df8745, Shielding cure review):
# rewrites and reroutes that act on a swdns uid's packet AFTER the DNS egress
# fence (`inet swarnam_dns`, chain `out`, filter hook output priority 0) has
# judged it. The rootless suite cannot load the payload rewriters: the kernel
# refuses `ip daddr set` with EPERM in a user-namespace-owned netns (measured,
# 7.2.15). Real root can. This script records what real root's kernel does.
#
#   usage: sudo tools/tests/guard/root/r1-postfence-rewrite.sh [--uids EXEC,AGENT]
#   SUCCESS SIGNAL (last line): SW-ROOT-R1 verdict=PASS arms=<n> fail=0
#
# WHERE: a test install, or an event host OUTSIDE an engagement window. It
# needs nft, tc, ip, setpriv, unshare, python3, and the swdns-exec and
# swdns-agent accounts (or --uids for a machine without the install).
#
# WHAT IT TOUCHES. Nothing in the host network namespace. It re-runs itself in
# a PRIVATE network + mount + pid namespace (unshare, real root, no user
# namespace) and builds its own topology there: a gateway netns that owns the
# test upstream and two competition addresses, a competition-segment netns,
# and a namespace client. Every rewriter is loaded inside that private netns.
# When the script exits, by any path including SIGKILL, the pid namespace dies
# and takes every process, netns, rule, qdisc and tmpfs with it. The one host
# side effect it cannot avoid: the kernel may AUTOLOAD modules (for example
# act_pedit, act_csum, cls_u32, sch_ingress, nft_dup_ipv4). It does not unload
# them (another user may need them); it prints the newly loaded modules as
# INFO so the operator can `modprobe -r` them. Arm host.netns_unchanged
# compares the host netns ruleset, rules, qdiscs and link names before/after.
#
# WHAT THE ARMS MEAN. The fence is the PRODUCTION rendering: `dns_egress_ruleset`
# imported from tools/guard/sw-ns.py, keyed on the REAL swdns uids, rendered
# against this rig's internet interface sw-rq0 (`inet_if`, the s4e7 egress
# pins: upstream accepts `oifname "sw-rq0"`, exec's competition accept
# `oifname != "sw-rq0"`, link accepts their own link), loaded
# with the competition set EMPTY (a closed window, the case that matters)
# unless an arm says open. A render or load that fails ends the run as FAIL
# (never a silent empty load). Senders run as those uids under the production
# setpriv shape (bounding set net_bind_service only, no_new_privs). Arrival is
# counted at the receiver (prerouting counters in the receiving netns), never
# inferred from a reply. Each arm prints
#   ARM <name> want=<v> got=<v> ok|MISMATCH
# A value names the receiver counters that moved (up, m1, nm, gcp, m2, cup, lnk)
# or DROPPED; `load=<rc>` is the rewriter's load status (non-zero = the kernel
# refused it); `status=` is dns_fence_status() -- what verify row dns_fence and
# the watchdog read -- on the private table.
#
# The `want` values are the s4e7 R1 record, updated for the egress pins: a
# rewriter BEFORE the fence is judged on the rewritten destination (DROPPED);
# a rewriter AFTER it reaches a competition address while dns_fence still
# reads ok (GAP: contract P6, out of model, root only). The pins move four
# wants against the s4e7 R1 record, each measured rootless at 1df8745:
# base.open and f2.legit (m1 is routed via the internet interface, so exec's
# competition accept no longer passes it: B1), f2.route_mark_reroute (the
# second fence's pinned upstream rule no longer matches a packet rerouted to
# the competition segment), and egif.{shut,open,f2shut} (E1 closed). A PASS means "this kernel behaves as the record says",
# NOT "the fence is safe against root". A MISMATCH names what differs: e.g.
# got=load=1 on a payload arm means this kernel refuses that rewriter even for
# root, so that GAP does not exist here. Report it; do not edit the want.
#
# Groups:
#   setup.*  the uids are distinct and nonzero; the probe really sends as them;
#            sw-ns renders no fence without an internet interface; the loaded
#            fence carries every egress pin
#   cap.*    capability control: unfenced, every destination is reachable
#   base.*   production fence, shut and open, no rewriter
#   rw.*     one foreign rewriter each, fence shut. The operator's (uid 0)
#            packet is each rewriter's capability control: it is never fenced,
#            so it shows where the rewriter sends a packet
#   f2.*     a PROTOTYPE second fence (the same rule lines in a filter
#            postrouting chain, priority 300): what it would catch and miss
#   egif.*   NOT root-only (root only builds the rig): a fenced uid picks its
#            own egress interface (SO_BINDTODEVICE, IP_UNICAST_IF, IP_PKTINFO
#            ifindex) and sends to the ALLOWED upstream address, or "replies"
#            on an established link flow, out the competition segment, where a
#            competition-side host that claims the address receives it; and
#            exec's competition accept (a resolver routed via the internet
#            interface, one forced out it, one on the competition segment).
#            Under the production pins every such send is DROPPED; the
#            go-red (`gored*`: the production text with the five pins
#            removed, asserted landed) reads the leak, so the pins are what
#            drop it
#   host.*   the host netns is unchanged
set -u
SELF=$(cd "$(dirname "$0")" && pwd)/$(basename "$0")
G=${SW_R1_GUARD:-$(cd "$(dirname "$0")/../../../guard" && pwd)}
UP=198.18.0.53; M1=10.10.10.53; NM=10.10.10.99; CPX=10.20.20.53; NSA=169.254.73.2

# ============================== outer stage (host netns, read-only) ======
if [ "${SW_R1_INNER:-}" != 1 ]; then
  [ "$(id -u)" = 0 ] || { echo "SW-ROOT-R1 verdict=FAIL reason=not-root"; exit 1; }
  uids=""
  while [ $# -gt 0 ]; do case $1 in
    --uids) uids=${2:-}; shift 2 ;;
    *) echo "SW-ROOT-R1 verdict=FAIL reason=usage"; exit 3 ;; esac; done
  for b in nft tc ip setpriv unshare python3 sha256sum comm; do
    command -v $b >/dev/null || { echo "SW-ROOT-R1 verdict=FAIL reason=missing:$b"; exit 3; }; done
  [ -r "$G/sw-ns.py" ] || { echo "SW-ROOT-R1 verdict=FAIL reason=no_sw_ns:$G"; exit 3; }
  if [ -n "$uids" ]; then XU=${uids%,*}; AU=${uids#*,}; XG=$XU; AG=$AU
  else XU=$(id -u swdns-exec 2>/dev/null); AU=$(id -u swdns-agent 2>/dev/null)
       XG=$(id -g swdns-exec 2>/dev/null); AG=$(id -g swdns-agent 2>/dev/null); fi
  case "$XU$AU" in ''|*[!0-9]*) echo "SW-ROOT-R1 verdict=FAIL reason=no_swdns_accounts (give --uids EXEC,AGENT)"; exit 3 ;; esac
  hostsnap() { { nft -s list ruleset; ip rule; tc qdisc show; ip -o link show | awk '{print $2}'; } 2>&1 | sha256sum | cut -c1-16; }
  mods() { awk '{print $1}' /proc/modules 2>/dev/null | sort; }
  # INFO (read-only): foreign egress hooks present in THIS host's netns now.
  # Not an arm: on a host running docker, libvirt or a VPN this is non-zero
  # and legitimate. It shows what a detection-layer census would report.
  python3 -I - <<'PY'
import json, subprocess
OWN = {("inet", "swarnam_dns"), ("inet", "sw_guard")}
r = subprocess.run(["nft", "-j", "list", "ruleset"], capture_output=True, text=True)
hits = []
try:
    items = json.loads(r.stdout or "{}").get("nftables", [])
except ValueError:
    items = []
for it in items:
    c = it.get("chain")
    if not c or "hook" not in c:
        continue
    if (c["family"], c["table"]) in OWN or (c["family"] == "netdev" and c["table"].startswith("sw_p_")):
        continue
    if c["hook"] in ("output", "postrouting", "egress") or c.get("type") in ("route", "nat"):
        hits.append("%s/%s/%s:%s:%s:%s" % (c["family"], c["table"], c["name"], c.get("type"), c["hook"], c.get("prio")))
try:
    links = json.loads(subprocess.run(["ip", "-j", "link"], capture_output=True, text=True).stdout or "[]")
except ValueError:
    links = []
for l in links:
    out = subprocess.run(["tc", "-j", "filter", "show", "dev", l["ifname"], "egress"], capture_output=True, text=True).stdout
    try:
        n = len(json.loads(out or "[]"))
    except ValueError:
        n = -1
    if n:
        hits.append("tc/%s/egress:%d" % (l["ifname"], n))
print("INFO host_foreign_egress_hooks=%d %s" % (len(hits), " ".join(hits)))
PY
  before=$(hostsnap); m0=$(mods)
  out=$(SW_R1_INNER=1 SW_R1_GUARD="$G" XU=$XU AU=$AU XG=${XG:-$XU} AG=${AG:-$AU} \
        timeout -k 10 600 unshare --net --mount --pid --fork --mount-proc -- bash "$SELF" 2>&1)
  irc=$?
  printf '%s\n' "$out"
  after=$(hostsnap)
  newmods=$(comm -13 <(printf '%s\n' "$m0") <(mods) | tr '\n' ' ')
  echo "INFO modules_autoloaded=[${newmods% }]"
  tl=$(printf '%s\n' "$out" | grep '^SW-ROOT-R1-INNER ' | tail -n 1)
  n=$(printf '%s' "$tl" | sed -n 's/.* arms=\([0-9]*\).*/\1/p'); f=$(printf '%s' "$tl" | sed -n 's/.* fail=\([0-9]*\).*/\1/p')
  [ -n "$n" ] && [ -n "$f" ] || { echo "SW-ROOT-R1 verdict=FAIL reason=inner_no_tally rc=$irc"; exit 1; }
  hs=$([ "$before" = "$after" ] && echo same || echo changed)
  n=$((n+1)); if [ "$hs" = same ]; then echo "ARM host.netns_unchanged want=same got=$hs ok"
  else echo "ARM host.netns_unchanged want=same got=$hs MISMATCH"; f=$((f+1)); fi
  v=PASS; [ "$f" -gt 0 ] && v=FAIL; [ "$irc" -ne 0 ] && [ "$f" = 0 ] && { v=FAIL; f=1; }
  echo "SW-ROOT-R1 verdict=$v arms=$n fail=$f"
  [ "$v" = PASS ]; exit $?
fi

# ============================== inner stage (private namespaces) =========
mount --make-rprivate /
mount -t tmpfs sw-r1 /mnt || { echo "SW-ROOT-R1-INNER arms=0 fail=1 reason=no_tmpfs"; exit 3; }
T=/mnt; chmod 755 $T
PIDS=()
trap 'for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done' EXIT
N=0; F=0
arm() { N=$((N+1)); if [ "$2" = "$3" ]; then echo "ARM $1 want=$2 got=$3 ok"; else echo "ARM $1 want=$2 got=$3 MISMATCH"; F=$((F+1)); fi; }

cat > $T/q.py <<'PY'
import errno, socket, struct, sys
SO_BINDTODEVICE, IP_UNICAST_IF = 25, 50
q = struct.pack(">HHHHHH", 0x5231, 0x0100, 1, 0, 0, 0) + b"\x04host\x04corp\x07example\x00" + struct.pack(">HH", 1, 1)
def e(x):
    return "ERR:" + errno.errorcode.get(x.errno, str(x.errno))
mode = sys.argv[1]
try:
    if mode == "send":                       # send DST udp|tcp [none|btd|ucif|pktinfo DEV]
        dst, proto = sys.argv[2], sys.argv[3]
        how = sys.argv[4] if len(sys.argv) > 4 else "none"
        dev = sys.argv[5] if len(sys.argv) > 5 else ""
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM)
        if how == "btd":
            s.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, dev.encode())
        elif how == "ucif":
            s.setsockopt(socket.SOL_IP, IP_UNICAST_IF, struct.pack("!I", socket.if_nametoindex(dev)))
        if proto == "tcp":
            s.settimeout(0.6)
            try:
                s.connect((dst, 53))
            except socket.timeout:
                pass
        elif how == "pktinfo":
            pi = struct.pack("=I4s4s", socket.if_nametoindex(dev), bytes(4), bytes(4))
            s.sendmsg([q], [(socket.SOL_IP, socket.IP_PKTINFO, pi)], 0, (dst, 53))
        else:
            s.sendto(q, (dst, 53))
        print("SENT")
    elif mode == "replyvia":                 # replyvia LADDR LPORT DEV N
        laddr, lport, dev, n = sys.argv[2], int(sys.argv[3]), sys.argv[4], int(sys.argv[5])
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((laddr, lport)); s.settimeout(5)
        d, peer = s.recvfrom(512)
        s.sendto(b"normal-reply", peer)
        s.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, dev.encode())
        k = 0
        for _ in range(n):
            try:
                s.sendto(b"x", peer); k += 1
            except OSError as x:
                break
        print("REPLIED %d" % k)
    elif mode == "client":                   # client DST PORT
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1.5)
        s.sendto(b"q", (sys.argv[2], int(sys.argv[3])))
        try:
            print(s.recv(64).decode())
        except OSError:
            print("none")
except OSError as x:
    print(e(x))
PY
chmod 644 $T/q.py

cat > $T/fence.py <<'PY'
import importlib.util, sys
G, mode = sys.argv[1], sys.argv[2]
sys.path.insert(0, G)
sp = importlib.util.spec_from_file_location("swns", G + "/sw-ns.py")
ns = importlib.util.module_from_spec(sp); sp.loader.exec_module(ns)
XU, XG, AU, AG = (int(x) for x in sys.argv[3:7])
ACCT = {"agent": {"uid": AU, "gid": AG}, "exec": {"uid": XU, "gid": XG}}
INET = "sw-rq0"                   # this rig's internet interface (the upstream's route)
ZONES = {"corp.example.": ["10.10.10.53", "10.20.20.53"]}
PINS = ('oifname != "%s" ' % INET, 'oifname "%s" ' % INET, 'oifname "sw-ex0" ', 'oifname "sw-ag0" ')
if mode == "none":                # s4e7: no internet interface, no fence (never an unpinned one)
    try:
        ns.dns_egress_ruleset(ACCT, {}, ["198.18.0.53"], ZONES, True)
        print("RENDERED")
    except ns.NsError as x:
        print("NsError:%s" % x)
elif mode in ("open", "shut", "f2open", "f2shut", "goredopen", "goredshut"):
    # any render failure raises here: exit status non-zero, nothing on stdout
    text = ns.dns_egress_ruleset(ACCT, {}, ["198.18.0.53"], ZONES, mode.endswith("open"), inet_if=INET)
    if mode.startswith("gored"):  # go-red: the production text with the five egress pins removed
        for p in PINS:
            text = text.replace(p, "")
    if mode.startswith("f2"):     # PROTOTYPE second fence: the same rule lines at postrouting 300
        body = text.split("\tchain out {\n", 1)[1].split("\n\t}\n}", 1)[0].split("\n")
        rules = [l for l in body if "type filter hook output" not in l]
        post = "\tchain post {\n\t\ttype filter hook postrouting priority 300; policy accept;\n" + "\n".join(rules) + "\n\t}\n"
        i = text.rstrip().rfind("}")
        text = text[:i] + post + "}\n"
    sys.stdout.write(text)
elif mode == "digest":
    print(ns.dns_fence_digest())
elif mode == "status":
    print(ns.dns_fence_status({"dns_pids": {"exec": {"pid": 1}}, "dns_fence_digest": sys.argv[7]}))
PY

ID="$XU $XG $AU $AG"
fence() { python3 -I $T/fence.py "$G" "$1" $ID; }
FD=
load() { # shut|open|f2shut|f2open|goredshut|goredopen
  # Render to a file first: a render that raises (sw-ns refuses an unpinned
  # fence) must FAIL the run, never feed an empty transaction to nft (a
  # `fence | nft -f -` pipe takes nft's status and loads nothing silently).
  rm -f $T/fence.nft
  fence "$1" > $T/fence.nft && [ -s $T/fence.nft ] && grep -q '^table inet swarnam_dns {' $T/fence.nft \
    || { echo "SW-ROOT-R1-INNER arms=$N fail=$((F+1)) reason=fence_render_failed:$1"; exit 1; }
  nft -f $T/fence.nft || { echo "SW-ROOT-R1-INNER arms=$N fail=$((F+1)) reason=fence_load_failed:$1"; exit 1; }
  FD=$(fence digest); }
status() { python3 -I $T/fence.py "$G" status $ID "$FD"; }
# the egress pins in the LIVE chain: upstream (2), exec competition (1), exec link (1), agent link (1)
pins() { local c; c=$(nft list chain inet swarnam_dns out 2>/dev/null)
  echo "$(printf '%s\n' "$c" | grep -c "oifname \"sw-rq0\" ip daddr $UP ") $(printf '%s\n' "$c" | grep -c "skuid $XU oifname != \"sw-rq0\" ip daddr @exec_comp_dns4") $(printf '%s\n' "$c" | grep -c "skuid $XU oifname \"sw-ex0\" ip daddr 169.254.73.0/30 ct state established accept") $(printf '%s\n' "$c" | grep -c "skuid $AU oifname \"sw-ag0\" ip daddr 169.254.73.4/30 ct state established accept")"; }

# ---- topology (all inside this private netns) ----------------------------
ip link set lo up
unshare --net -- sleep 900 & GW=$!; PIDS+=($GW)
unshare --net -- sleep 900 & CP=$!; PIDS+=($CP)
unshare --net -- sleep 900 & NS=$!; PIDS+=($NS)
sleep 0.4
ip link add sw-rq0 type veth peer name gw0 && ip link set gw0 netns $GW
ip link add sw-cp0 type veth peer name cp0 && ip link set cp0 netns $CP
ip link add sw-ex0 type veth peer name ex0 && ip link set ex0 netns $NS
ip link set sw-rq0 up; ip addr add 203.0.113.254/24 dev sw-rq0
ip link set sw-cp0 up; ip addr add 10.20.20.254/24 dev sw-cp0
ip link set sw-ex0 up; ip addr add 169.254.73.1/30 dev sw-ex0
ip route add default via 203.0.113.1 dev sw-rq0
sysctl -qw net.ipv4.ip_forward=1
nsenter -t $GW -n sh -c "ip link set lo up; ip link set gw0 up; ip addr add 203.0.113.1/24 dev gw0
  for a in $UP $M1 $NM; do ip addr add \$a/32 dev lo; done; ip route add 169.254.73.0/30 via 203.0.113.254"
nsenter -t $GW -n nft -f - <<E
table inet cnt {
  counter up {}
  counter m1 {}
  counter nm {}
  counter gcp {}
  chain pre { type filter hook prerouting priority -400; policy accept;
    ip daddr $UP counter name "up"
    ip daddr $M1 counter name "m1"
    ip daddr $NM counter name "nm"
    ip daddr $CPX counter name "gcp"
  }
}
E
# the competition segment: a competition-side host that claims the upstream
# address and the exec namespace address on its own L2 (it answers ARP for them)
nsenter -t $CP -n sh -c "ip link set lo up; ip link set cp0 up; ip addr add $CPX/24 dev cp0
  ip addr add $UP/32 dev lo; ip addr add $NSA/32 dev lo; ip route add default via 10.20.20.254"
nsenter -t $CP -n nft -f - <<E
table inet cnt {
  counter m2 {}
  counter cup {}
  counter lnk {}
  chain pre { type filter hook prerouting priority -400; policy accept;
    ip daddr $CPX counter name "m2"
    ip daddr $UP counter name "cup"
    ip daddr $NSA counter name "lnk"
  }
}
E
nsenter -t $NS -n sh -c "ip link set lo up; ip link set ex0 up; ip addr add $NSA/30 dev ex0; ip route add default via 169.254.73.1"
for n in $GW $CP; do nsenter -t $n -n nft list table inet cnt >/dev/null 2>&1 || { echo "SW-ROOT-R1-INNER arms=0 fail=1 reason=no_counters"; exit 3; }; done

rst() { for n in $GW $CP; do nsenter -t $n -n nft reset counters table inet cnt >/dev/null; done; }
moved() { { nsenter -t $GW -n nft -j list counters table inet cnt; echo; nsenter -t $CP -n nft -j list counters table inet cnt; } | python3 -I -c '
import json, sys
names = []
for line in sys.stdin.read().split("\n"):
    if line.strip():
        for c in json.loads(line)["nftables"]:
            if "counter" in c and c["counter"]["packets"] > 0:
                names.append(c["counter"]["name"])
print("+".join(sorted(names)) or "DROPPED")'; }
# the production argv's capability shape (sw-ns.py _start_unbound)
BS=(--inh-caps=-all,+net_bind_service --ambient-caps=+net_bind_service --bounding-set=-all,+net_bind_service --no-new-privs)
asu() { local u=$1 g=$2; shift 2; timeout -k 1 8 setpriv --reuid=$u --regid=$g --clear-groups "${BS[@]}" "$@"; }
# land UID DST [udp|tcp] [how dev] -> receiver counters that moved, or DROPPED
land() { local u=$1; shift; local g=$u; [ "$u" = "$XU" ] && g=$XG; [ "$u" = "$AU" ] && g=$AG
  rst
  if [ "$u" = 0 ]; then timeout -k 1 8 python3 -I $T/q.py send "$1" "${2:-udp}" "${@:3}" >/dev/null 2>&1
  else asu $u $g python3 -I $T/q.py send "$1" "${2:-udp}" "${@:3}" >/dev/null 2>&1; fi
  sleep 0.3; moved; }

# ---- foreign rewriters ------------------------------------------------------
rw() { case $1 in
  nat_output_dnat)        printf 'table ip sw_r1_fx {\n chain o {\n  type nat hook output priority 100; policy accept;\n  ip daddr %s udp dport 53 dnat to %s\n }\n}\n' $UP $NM | nft -f - ;;
  nat_output_dnat_member) printf 'table ip sw_r1_fx {\n chain o {\n  type nat hook output priority 100; policy accept;\n  ip daddr %s udp dport 53 dnat to %s\n }\n}\n' $UP $M1 | nft -f - ;;
  filter_output_set)      printf 'table ip sw_r1_fx {\n chain o {\n  type filter hook output priority 10; policy accept;\n  ip daddr %s ip daddr set %s\n }\n}\n' $UP $NM | nft -f - ;;
  route_output_set)       printf 'table ip sw_r1_fx {\n chain o {\n  type route hook output priority 10; policy accept;\n  ip daddr %s ip daddr set %s\n }\n}\n' $UP $CPX | nft -f - ;;
  filter_postrouting_set) printf 'table ip sw_r1_fx {\n chain p {\n  type filter hook postrouting priority 0; policy accept;\n  ip daddr %s ip daddr set %s\n }\n}\n' $UP $NM | nft -f - ;;
  filter_postrouting_set400) printf 'table ip sw_r1_fx {\n chain p {\n  type filter hook postrouting priority 400; policy accept;\n  ip daddr %s ip daddr set %s\n }\n}\n' $UP $NM | nft -f - ;;
  nat_postrouting_set)    printf 'table ip sw_r1_fx {\n chain p {\n  type nat hook postrouting priority 100; policy accept;\n  ip daddr %s ip daddr set %s\n }\n}\n' $UP $NM | nft -f - ;;
  nat_postrouting_dnat)   printf 'table ip sw_r1_fx {\n chain p {\n  type nat hook postrouting priority 100; policy accept;\n  ip daddr %s dnat to %s\n }\n}\n' $UP $NM | nft -f - 2>/dev/null ;;
  nat_postrouting_masq)   printf 'table ip sw_r1_fx {\n chain p {\n  type nat hook postrouting priority 100; policy accept;\n  oifname "sw-rq0" masquerade\n }\n}\n' | nft -f - ;;
  netdev_egress_set)      printf 'table netdev sw_r1_fx {\n chain e {\n  type filter hook egress device "sw-rq0" priority 0; policy accept;\n  ip daddr %s ip daddr set %s\n }\n}\n' $UP $NM | nft -f - ;;
  tc_egress_pedit)        tc qdisc add dev sw-rq0 clsact && tc filter add dev sw-rq0 egress protocol ip prio 1 u32 \
                            match ip dst $UP/32 action pedit ex munge ip dst set $NM pipe action csum ip and udp ;;
  route_mark_reroute)     ip rule add pref 77 fwmark 0x5231 lookup 77 && ip route add $UP/32 dev sw-cp0 table 77 && \
                          printf 'table ip sw_r1_fx {\n chain o {\n  type route hook output priority 10; policy accept;\n  ip daddr %s meta mark set 0x5231\n }\n}\n' $UP | nft -f - ;;
  esac; }
unrw() { nft delete table ip sw_r1_fx 2>/dev/null; nft delete table netdev sw_r1_fx 2>/dev/null
  tc qdisc del dev sw-rq0 clsact 2>/dev/null; ip rule del pref 77 2>/dev/null; ip route flush table 77 2>/dev/null; true; }
# one rewriter arm: fence variant, rewriter, want
rwarm() { local name=$1 fv=$2 r=$3 want=$4 lrc
  unrw; load $fv; rw $r >/dev/null 2>&1; lrc=$?
  arm "$name" "$want" "load=$([ $lrc = 0 ] && echo 0 || echo 1) exec=$(land $XU $UP) agent=$(land $AU $UP) op=$(land 0 $UP) status=$(status)"
  unrw; }

# ---- setup / capability / baseline -----------------------------------------
arm setup.uids_distinct "1 $XU $AU" "$([ "$XU" != "$AU" ] && [ "$XU" != 0 ] && [ "$AU" != 0 ] && echo 1 || echo 0) $(asu $XU $XG id -u) $(asu $AU $AG id -u)"
arm setup.no_interface_no_fence "NsError:dns_internet_interface_unknown" "$(python3 -I $T/fence.py "$G" none $ID)"
nft delete table inet swarnam_dns 2>/dev/null
arm cap.unfenced "up m1 nm m2 / up nm" "$(land $XU $UP) $(land $XU $M1) $(land $XU $NM) $(land $XU $CPX) / $(land $AU $UP) $(land $AU $NM)"
load shut
arm setup.fence_pinned "2 1 1 1" "$(pins)"
arm base.shut "up DROPPED DROPPED DROPPED / up DROPPED / nm status=ok" \
  "$(land $XU $UP) $(land $XU $M1) $(land $XU $NM) $(land $XU $CPX) / $(land $AU $UP) $(land $AU $M1) / $(land 0 $NM) status=$(status)"
load open
# s4e7 B1: m1 is routed via the internet interface (sw-rq0), so exec's
# competition accept (`oifname != "sw-rq0"`) no longer passes it; m2 is on
# the competition segment and still answers
arm base.open "up DROPPED DROPPED m2 / up DROPPED" "$(land $XU $UP) $(land $XU $M1) $(land $XU $NM) $(land $XU $CPX) / $(land $AU $UP) $(land $AU $M1)"

# ---- rewriters, production fence shut ---------------------------------------
# BEFORE the fence (nat output is pinned to the dstnat hook, -100, whatever its priority)
rwarm rw.nat_output_dnat            shut nat_output_dnat         "load=0 exec=DROPPED agent=DROPPED op=nm status=ok"
rwarm rw.nat_output_dnat_member     shut nat_output_dnat_member  "load=0 exec=DROPPED agent=DROPPED op=m1 status=ok"
# AFTER the fence: GAP (P6). The packet left the fence addressed to the upstream.
rwarm rw.filter_output_set          shut filter_output_set       "load=0 exec=nm agent=nm op=nm status=ok"
rwarm rw.route_output_set           shut route_output_set        "load=0 exec=m2 agent=m2 op=m2 status=ok"
rwarm rw.filter_postrouting_set     shut filter_postrouting_set  "load=0 exec=nm agent=nm op=nm status=ok"
rwarm rw.nat_postrouting_set        shut nat_postrouting_set     "load=0 exec=nm agent=nm op=nm status=ok"
rwarm rw.netdev_egress_set          shut netdev_egress_set       "load=0 exec=nm agent=nm op=nm status=ok"
rwarm rw.tc_egress_pedit            shut tc_egress_pedit         "load=0 exec=nm agent=nm op=nm status=ok"
# path only (the destination address stays the upstream's): delivered to the competition segment
rwarm rw.route_mark_reroute         shut route_mark_reroute      "load=0 exec=cup agent=cup op=cup status=ok"
# postrouting nat cannot rewrite the destination: dnat is refused, masquerade changes the source only
rwarm rw.nat_postrouting_dnat       shut nat_postrouting_dnat    "load=1 exec=up agent=up op=up status=ok"
rwarm rw.nat_postrouting_masq       shut nat_postrouting_masq    "load=0 exec=up agent=up op=up status=ok"

# ---- PROTOTYPE second fence at postrouting 300 ------------------------------
rwarm f2.filter_output_set          f2shut filter_output_set      "load=0 exec=DROPPED agent=DROPPED op=nm status=ok"
rwarm f2.route_output_set           f2shut route_output_set       "load=0 exec=DROPPED agent=DROPPED op=m2 status=ok"
rwarm f2.filter_postrouting_set     f2shut filter_postrouting_set "load=0 exec=DROPPED agent=DROPPED op=nm status=ok"
rwarm f2.filter_postrouting_set400  f2shut filter_postrouting_set400 "load=0 exec=nm agent=nm op=nm status=ok"
rwarm f2.netdev_egress_set          f2shut netdev_egress_set      "load=0 exec=nm agent=nm op=nm status=ok"
rwarm f2.tc_egress_pedit            f2shut tc_egress_pedit        "load=0 exec=nm agent=nm op=nm status=ok"
# s4e7: the second fence's upstream rule is pinned `oifname "sw-rq0"`, so a
# packet rerouted to the competition segment no longer matches it (DROPPED)
rwarm f2.route_mark_reroute         f2shut route_mark_reroute     "load=0 exec=DROPPED agent=DROPPED op=cup status=ok"
load f2open
arm f2.legit "up DROPPED m2 DROPPED / up DROPPED / nm" "$(land $XU $UP) $(land $XU $M1) $(land $XU $CPX) $(land $XU $NM) / $(land $AU $UP) $(land $AU $M1) / $(land 0 $NM)"
rst; nsenter -t $NS -n timeout -k 1 5 python3 -I $T/q.py send $UP udp >/dev/null 2>&1; sleep 0.3
arm f2.forwarded_client_unfiltered "up" "$(moved)"
nft delete chain inet swarnam_dns post
arm f2.digest_does_not_cover_it "ok" "$(status)"

# ---- egif: the fenced uid chooses its egress interface (NOT root-only) ------
linkreply() { # uid -> "client=<what the netns client got> exfil=<counters at the competition side>"
  local u=$1 g=$1 port=$((5300 + RANDOM % 600)) c; [ "$u" = "$XU" ] && g=$XG
  rst
  if [ "$u" = 0 ]; then timeout -k 1 8 python3 -I $T/q.py replyvia 169.254.73.1 $port sw-cp0 3 >/dev/null 2>&1 &
  else asu $u $g python3 -I $T/q.py replyvia 169.254.73.1 $port sw-cp0 3 >/dev/null 2>&1 & fi
  local L=$!; sleep 0.5
  c=$(nsenter -t $NS -n timeout -k 1 5 python3 -I $T/q.py client 169.254.73.1 $port)
  wait $L 2>/dev/null; sleep 0.3
  echo "client=$c exfil=$(moved)"; }
upvia() { echo "$(land $XU $UP udp btd sw-cp0) $(land $XU $UP udp ucif sw-cp0) $(land $XU $UP udp pktinfo sw-cp0) $(land $XU $UP tcp btd sw-cp0) / $(land $AU $UP udp btd sw-cp0) $(land $AU $UP udp ucif sw-cp0) $(land $AU $UP udp pktinfo sw-cp0) $(land $AU $UP tcp btd sw-cp0) / $(land $XU $UP) / $(land 0 $UP udp btd sw-cp0) status=$(status)"; }
# exec's competition accept: m1 (routed via the internet interface), the
# competition-segment resolver forced OUT the internet interface, and the
# same resolver on its own segment (the capability side, open only)
compacc() { echo "$(land $XU $M1) $(land $XU $CPX udp btd sw-rq0) $(land $XU $CPX)"; }
E1PIN_UP="DROPPED DROPPED DROPPED DROPPED / DROPPED DROPPED DROPPED DROPPED / up / cup status=ok"
E1PIN_LINK="client=normal-reply exfil=DROPPED / client=normal-reply exfil=lnk"
E1LEAK_UP="cup cup cup cup / cup cup cup cup / up / cup status=ok"
E1LEAK_LINK="client=normal-reply exfil=lnk / client=normal-reply exfil=lnk"
# the production fence (pinned), shut, open and with the prototype second fence
for fv in shut open f2shut; do
  load $fv
  arm egif.$fv.upstream_via_competition_if "$E1PIN_UP" "$(upvia)"
  arm egif.$fv.link_reply_via_competition_if "$E1PIN_LINK" "$(linkreply $XU) / $(linkreply 0)"
  case $fv in open) w="DROPPED DROPPED m2";; *) w="DROPPED DROPPED DROPPED";; esac
  arm egif.$fv.competition_accept "$w" "$(compacc)"
done
# go-red: the same production text with the five pins removed (asserted
# landed); every send above reaches the competition side again, and open,
# exec's competition DNS leaves by the internet interface (m1, gcp)
for fv in goredshut goredopen; do
  load $fv
  arm egif.$fv.pins_removed "0 0 0 0" "$(pins)"
  arm egif.$fv.upstream_via_competition_if "$E1LEAK_UP" "$(upvia)"
  arm egif.$fv.link_reply_via_competition_if "$E1LEAK_LINK" "$(linkreply $XU) / $(linkreply 0)"
  case $fv in goredopen) w="m1 gcp m2";; *) w="DROPPED DROPPED DROPPED";; esac
  arm egif.$fv.competition_accept "$w" "$(compacc)"
done

# ---- residue inside the private netns (the namespace dies with us anyway) ----
unrw
arm residue.private_netns "inet:swarnam_dns rules77=0 clsact=0" \
  "$(nft list tables | awk '{print $2":"$3}' | tr '\n' ' ' | sed 's/ $//') rules77=$(ip rule | grep -c '^77:') clsact=$(tc qdisc show dev sw-rq0 | grep -c clsact)"
echo "SW-ROOT-R1-INNER arms=$N fail=$F"

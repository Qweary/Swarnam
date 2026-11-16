#!/usr/bin/env bash
# window-smoke: author's rootless smoke of the s4e3 engagement window (W1, W2,
# W3's admission and Tier B timers) and of D-HOLD-A (re-apply restarts stale
# holders). Not a T-suite (the test author owns tools/tests/guard/).
#
# Runs inside a systemd user scope (a delegated cgroup subtree, so cgroup.kill
# is REAL) and `unshare --user --map-root-user --net --mount` (so nft, ip rule
# and veths are REAL kernel objects in a private network namespace; nothing on
# the host is touched). Addresses: RFC 5737 documentation ranges only.
#
# Parts:
#   A  swwindow: parse, the expiry algebra (each arm alone), wall_high, skew,
#      admission (clamp / the one refusal / one-shot after close), absolute
#      end across a re-mint, Tier B timers (fire; ECANCELED path).
#   B  window-close against the kernel with NO site.yaml, NO profile, NO
#      /run/swarnam/gen (FM1 test arm) and the regenerating build's failing
#      arm; slice-wide cgroup.kill vs a request-only build (FM3); a process
#      outside the slice survives (D-E3-A); the agent link stays up.
#      D1-A (Shielding Option B): a CONFIRMED close flushes allow4 AND every
#      infra4 set and keeps exec's link up; a DOUBTED close (rc bit 1 or 2,
#      discovery=fallback, found/expected set mismatch, FL-1) downs it.
#   F  D1-A at verify: the window facts a real close leaves, graded by
#      sw-verify's own grade() (precise: ok; infra4 refilled: infra4_left;
#      exec downed after a precise close: exec_link_down).
#   D  D-HOLD-A: staleness by config, by code, a recycled pid never killed,
#      a restart that could not bring holders back graded failed.
#   H  FBA-10 REACH (s4e4 R5-A): real DNS packets from exec's fence uid to
#      fixture resolvers inside the competition prefixes, judged by the
#      answer, never by the set: open, then precise / coarse / fallback
#      closes and an sw-ns reload under an OPEN-but-expired token. s4e4
#      R6-A: exec 2302, agent 2301 and the loader 0 are distinct uids
#      (newuidmap); UDP and TCP/53, IPv4 and IPv6, a 10.0.0.0/8 resolver,
#      and the agent's instance (never reaches a competition resolver).
#   I  FBA-10 EQUALITY (s4e6): dev/dns-invariant.py reads the live
#      `inet swarnam_dns` and sw-ns's own rendered ruleset (loaded into a
#      scratch netns, read back with the same nft) and PASSes only when they
#      are canonically equal (DNS-LEAK-CONTRACT.md). It judges no leak: the
#      reach arms of part H do. Every change arm asserts FAIL, its reason,
#      the exit status and that the change LANDED; the arm set is measured
#      by dev/invariant-mutate.py (mutants of the checker).
#      s4e5 S2: H(e) lo REACH: each DNS uid's NEW connection to an unfenced
#      host-lo listener is DROPPED; each instance still answers local queriers.
#      H(f) LINK REACH: likewise via its own link host address and the link
#      broadcast to a wildcard host listener; namespace clients still answered.
#      s4e7 egress pin: part H has TWO egress interfaces (internet sw-rq0,
#      competition sw-rc0). H(g) B1: exec's competition DNS to a resolver
#      with no competition-side route (unrouted, or the tunnel down) is
#      DROPPED, never sent by the internet interface. H(h) E1: a DNS uid that
#      picks its own egress interface (SO_BINDTODEVICE, IP_UNICAST_IF,
#      IP_PKTINFO) to send the upstream address, or an established link
#      reply, out the competition interface is DROPPED. Each with its
#      capability control and a go-red that removes the pin and reads the leak.
#   J  s4e7 B2: the generator's own `inet sw_guard` (dev fixture site, L3):
#      exec's forwarded TCP to an infra endpoint inside comp4 with the
#      tunnel down is DROPPED; internet-hosted infra still reaches; go-red.
#
# Every control shows both verdicts. One line per arm:
#   ARM <name> want=<v> got=<v> ok|MISMATCH
# Last line: WINDOW-SMOKE verdict=PASS|FAIL arms=<n> pinned=<n> mismatches=<n>
# PASS needs mismatches=0 AND arms equal to the pinned total (Geiger F1).
# Exit = mismatches (capped at 100; 1 when only the total is off); 3 = harness
# could not start.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
SRC=$(cd "$HERE/.." && pwd)
if [ "${SW_WINDOW_INNER:-}" != 1 ]; then
  wrap=()
  if command -v systemd-run >/dev/null && systemd-run --user --scope -q true 2>/dev/null; then
    wrap=(systemd-run --user --scope -q -p Delegate=yes --)
  fi
  # s4e4 R6-A (Geiger outsider round 5 M1uid M5agent): part H needs exec,
  # the agent and the loader on DISTINCT uids. The setuid newuidmap /
  # newgidmap helpers map the operator's own /etc/subuid + /etc/subgid range
  # (no root): 0 = the operator, 1.. = the subordinate range. Without one the
  # harness falls back to the single map and part H's distinct-uid arms read
  # SW_MULTIUID=0 and MISMATCH (they never pass on the shared uid).
  me=$(id -un); mu=0; maps=(--map-root-user)
  su=$(awk -F: -v u="$me" -v i="$(id -u)" '($1==u||$1==i)&&$3>=4096{print $2":"$3; exit}' /etc/subuid 2>/dev/null)
  sg=$(awk -F: -v u="$me" -v i="$(id -g)" '($1==u||$1==i)&&$3>=4096{print $2":"$3; exit}' /etc/subgid 2>/dev/null)
  if [ -n "$su" ] && [ -n "$sg" ] && command -v newuidmap >/dev/null && command -v newgidmap >/dev/null; then
    maps=(--map-users="0:$(id -u):1" --map-users="1:$su" --map-groups="0:$(id -g):1" --map-groups="1:$sg"); mu=1
  fi
  SW_MULTIUID=$mu SW_WINDOW_INNER=1 exec "${wrap[@]}" unshare --user "${maps[@]}" --net --mount -- "$0" "$@"
fi

mount --make-rprivate /
mount -t tmpfs swwin /mnt || { echo "WINDOW-SMOKE verdict=FAIL reason=no_tmpfs"; exit 3; }
T=/mnt; G=$T/g; PX=$T/px
mkdir -p "$G/units" "$PX/run/swarnam"
for f in sw-guard sw-guard-gen.py swcommon.py swhost.py swwindow.py sw-ns.py sw-verify.py sw-sinkd.py; do
  cp "$SRC/$f" "$G/"
done
[ -n "${SW_GUARD:-}" ] && cp "$SW_GUARD" "$G/sw-guard"        # a mutated copy under test
[ -n "${SW_WINDOW:-}" ] && cp "$SW_WINDOW" "$G/swwindow.py"
[ -n "${SW_NS:-}" ] && cp "$SW_NS" "$G/sw-ns.py"                # s4e4 FBA-10 mutants
cp "$SRC/../roe-lint.py" "$T/roe-lint.py" 2>/dev/null
ARMS=0; BAD=0
arm() { ARMS=$((ARMS+1))
  if [ "$2" = "$3" ]; then echo "ARM $1 want=$2 got=$3 ok"; else echo "ARM $1 want=$2 got=$3 MISMATCH"; BAD=$((BAD+1)); fi; }
tok() { grep -o " $2=[^ ]*" <<<" $1" | tail -1 | cut -d= -f2; }
# python arms print ARM lines; count them HERE from the captured text, never
# from the python process's own summary. A block that dies part-way would
# silently shrink the arm count, so its exit status is an arm of its own.
# Geiger F5: every python block is bounded (a hung block is killed and its
# rc, 124 or 137, is a failed block_completed arm, never a 1000 s wait).
pyarms() { local out rc name="$1"; shift; out=$(timeout -k 5 600 python3 -I - "$@" 2>&1); rc=$?; echo "$out"
  ARMS=$((ARMS + $(grep -c '^ARM ' <<<"$out"))); BAD=$((BAD + $(grep -c ' MISMATCH$' <<<"$out")))
  arm "$name.block_completed" 0 "$rc"; }

echo "== A swwindow"
pyarms partA "$G" <<'PY'
import sys, os, time, errno, tempfile, datetime
sys.path.insert(0, sys.argv[1])
import swwindow as W, yaml
def arm(n, want, got):
    print("ARM %s want=%s got=%s %s" % (n, want, got, "ok" if str(want) == str(got) else "MISMATCH"))
def dl(x):
    return "None" if x is None else ("inf" if x == float("inf") else str(int(round(x))))
def refused(f):
    try:
        f(); return "accepted"
    except W.WindowError:
        return "refused"
d = tempfile.mkdtemp(dir="/mnt")
Y = lambda t: yaml.safe_load(t)
def isolated(f):
    """Run f with this process's in-process high-water saved and restored, so
    an arm in another directory cannot leak its clock into the next arm."""
    saved = dict(W._SEEN_HIGH)
    try:
        return f()
    finally:
        W._SEEN_HIGH.clear(); W._SEEN_HIGH.update(saved)
# W1 parse
arm("w1.quoted_z", 1793556000, W.parse_utc("2026-11-01T18:00:00Z"))
arm("w1.unquoted_yaml_z", "(1793520000, 1793556000)",
    W.declared(Y("window_start: 2026-11-01T08:00:00Z\nwindow_end: 2026-11-01T18:00:00Z\n")))
arm("w1.naive_refused", "refused", refused(lambda: W.declared(Y("window_start: 2026-11-01 08:00:00\nwindow_end: 2026-11-01T18:00:00Z\n"))))
arm("w1.offset_refused", "refused", refused(lambda: W.parse_utc(datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone(datetime.timedelta(hours=2))))))
arm("w1.no_z_refused", "refused", refused(lambda: W.parse_utc("2026-11-01T18:00:00")))
arm("w1.half_declared_refused", "refused", refused(lambda: W.declared({"window_end": "2026-11-01T18:00:00Z"})))
arm("w1.end_before_start_refused", "refused", refused(lambda: W.declared({"window_start": "2026-11-02T00:00:00Z", "window_end": "2026-11-01T00:00:00Z"})))
arm("w1.absent_is_none", None, W.declared({"mode": "DIRECT"}))
now = int(time.time())
# the expiry algebra, one clause at a time
open_tok = W.mint(d, (now - 60, now + 3600))
# Geiger O04: the boottime end is the ABSOLUTE end's distance at mint, not a
# window length (a mid-window re-apply must not move it later)
arm("mint.boot_end_tracks_wall_end", 1, int(abs((open_tok["end_boot_ns"] - open_tok["apply_boot_ns"]) / 1e9
    - (W.parse_utc(open_tok["end_wall"]) - W.parse_utc(open_tok["apply_wall"]))) <= 2))
arm("alg.open_not_expired", "False []", "%s %s" % (W.evaluate(open_tok, d)["expired"], W.evaluate(open_tok, d)["arms"]))
arm("alg.missing_expired", "True missing", "%s %s" % (W.expired(None, d), ",".join(W.evaluate(None, d)["arms"])))
p = os.path.join(d, "window.json"); open(p, "w").write("{not json")
arm("alg.unparseable_expired", True, W.expired(W.read_token(path=p), d))
arm("alg.closed_state_expired", "True closed", "%s %s" % (W.expired(dict(open_tok, state="CLOSED"), d), ",".join(W.evaluate(dict(open_tok, state="CLOSED"), d)["arms"])))
past = dict(open_tok, end_wall=W.fmt_utc(now - 5))
arm("alg.wall_arm", "True", W.evaluate(past, d)["expired"] and "wall" in W.evaluate(past, d)["arms"])
# boottime arm ALONE: the wall end is a day away, the boottime end has passed
# (a suspended week the realtime clock did not see): expired by boottime
boot = dict(open_tok, end_wall=W.fmt_utc(now + 86400), end_boot_ns=W.boottime_ns() - 1)
ev = W.evaluate(boot, d)
arm("alg.boottime_arm_alone", "True boottime", "%s %s" % (ev["expired"], ",".join(ev["arms"])))
arm("alg.boot_changed", "True boot_changed", "%s %s" % (W.expired(dict(open_tok, boot_id="0" * 36), d), ",".join(W.evaluate(dict(open_tok, boot_id="0" * 36), d)["arms"])))
arm("alg.declared_absent_not_expired", False, W.expired(W.mint(d, None), d))
# skew bounds reporting only (D-E4-A): the arms disagree by a day, the close
# still follows the arm that says expired, even with an enormous skew_s
arm("skew.disagree_reported", True, ev["disagree"])
# Geiger F2: the NAMED arm sees the claim. With the DEFAULT skew the arms
# disagree, in both directions (boottime passed with the wall end a day out;
# a forward wall step with boottime an hour out), and the close still
# follows the arm that says expired; skew 0 and an enormous skew alike.
d2 = tempfile.mkdtemp(dir="/mnt")
e_boot = isolated(lambda: W.evaluate(boot, d2, persist=False))
fwd = dict(open_tok, end_wall=W.fmt_utc(now + 3600), end_boot_ns=W.boottime_ns() + 3600 * 10 ** 9)
e_wall = isolated(lambda: W.evaluate(fwd, d2, now=now + 365 * 86400, persist=False))
e_0 = isolated(lambda: W.evaluate(dict(boot, skew_s=0), d2, persist=False))
e_big = isolated(lambda: W.evaluate(dict(boot, skew_s=10 ** 9), d2, persist=False))
arm("skew.never_delays_close", "True True True True True True", "%s %s %s %s %s %s" % (
    e_boot["expired"], e_boot["disagree"], e_wall["expired"], e_wall["disagree"], e_0["expired"], e_big["expired"]))
# FM2's failing arm (design 11): a test build of the predicate with its
# detection clause removed closes on the same forward step with nothing to
# say why. The disagreement clause is what makes an early close diagnosable.
import types
src = open(os.path.join(sys.argv[1], "swwindow.py")).read()
det = 'disagree = abs(wall_left - boot_left) > int(tok.get("skew_s", SKEW_S))'
nodet = types.ModuleType("swwindow_nodetect")
exec(compile(src.replace(det, "disagree = False"), "swwindow_nodetect", "exec"), nodet.__dict__)
e_nd = isolated(lambda: nodet.evaluate(fwd, d2, now=now + 365 * 86400, persist=False))
arm("fm2.failing_arm_without_detection_undiagnosable", "1 True False", "%d %s %s" % (src.count(det), e_nd["expired"], e_nd["disagree"]))
# wall_high: setting the clock back cannot un-expire
hi = W.wall_high(d, now=now + 7200)
t2 = dict(open_tok, end_wall=W.fmt_utc(now + 3600), end_boot_ns=W.boottime_ns() + 10 ** 15)
arm("wh.clock_back_stays_expired", True, W.evaluate(t2, d, now=now - 10000)["expired"])
# FBA-9's guard on the re-base: a process drops its memory ONLY for a token
# minted under the durable record's CURRENT epoch. A high-water file deleted
# and re-created by another process (a new epoch the token does not name),
# then the clock set back: still expired.
d4 = tempfile.mkdtemp(dir="/mnt")
def rewritten():
    W._SEEN_HIGH.update(epoch=None, val=0)         # a fresh process (isolated restores ours)
    t4 = W.mint(d4, (now - 60, now + 3600))
    W.wall_high(d4, now=now + 7200)
    for f in os.listdir(d4):
        os.unlink(os.path.join(d4, f))
    ws = W.C.WriterState(W.high_path(d4), W.HIGH_WRITER); ws.rseq_high = now; ws._persist()
    return "%s %s %s" % (t4["state"], t4["high_epoch"] not in (None, ws.epoch),
                         W.evaluate(t4, d4, now=now - 10000, persist=False)["expired"])
arm("wh.rewritten_file_alone_never_drops_memory", "OPEN True True", isolated(rewritten))
# Geiger O08: the DURABLE high-water is never lowered by a backwards
# observation (a fresh process reads the file, not this one's memory)
arm("wh.durable_high_never_lowered", 1, int(W.read_high(d) >= now + 7200))
arm("wh.two_slot_writerstate_format", "2 window_high", "%d %s" % (
    sum(1 for f in os.listdir(d) if f.startswith("window.high")),
    __import__("json").loads(open(os.path.join(d, "window.high")).read())["writer"]))
# absolute end: a re-mint (re-apply after a reboot) cannot move it
# (Geiger F3: in a FRESH directory, compared with the declared end itself,
# so a high-water pinned by an earlier arm cannot make two wrong ends agree)
d3 = tempfile.mkdtemp(dir="/mnt")
m1 = isolated(lambda: W.mint(d3, (now - 60, now + 3600))); time.sleep(1.1)
m2 = isolated(lambda: W.mint(d3, (now - 60, now + 3600)))
arm("mint.end_is_absolute", "%s %s" % (W.fmt_utc(now + 3600), W.fmt_utc(now + 3600)), "%s %s" % (m1["end_wall"], m2["end_wall"]))
arm("mint.past_end_mints_closed", "CLOSED", W.mint(d, (now - 7200, now - 3600))["state"])
# admission (W3)
op = W.evaluate(dict(open_tok, end_wall=W.fmt_utc(int(W.wall_high(d)) + 100), end_boot_ns=W.boottime_ns() + 10 ** 15), d)
a = W.admit(op, 0, True)
arm("admit.session_clamped", "False True 100", "%s %s %s" % (a["refuse"], a["fields"]["window_clamped"], dl(a["deadline_s"])))
a = W.admit(op, 30, False)
arm("admit.short_run_unclamped", "False False 30", "%s %s %s" % (a["refuse"], a["fields"]["window_clamped"], dl(a["deadline_s"])))
a = W.admit(op, 5000, False)
arm("admit.long_run_clamped_to_min", "True 100", "%s %s" % (a["fields"]["window_clamped"], dl(a["deadline_s"])))
# Geiger O11: a bounded one-shot longer than an OPEN window is clamped,
# never refused (the ONE refusal is closed + recurring)
arm("admit.long_oneshot_open_never_refused", False, W.admit(op, 5000, False)["refuse"])
cl = W.evaluate(dict(open_tok, state="CLOSED"), d)
arm("admit.closed_recurring_refused", True, W.admit(cl, 0, True)["refuse"])
a = W.admit(cl, 20, False)
arm("admit.closed_oneshot_runs_own_deadline", "False 20 False", "%s %s %s" % (a["refuse"], dl(a["deadline_s"]), a["fields"]["window_clamped"]))
a = W.admit(W.evaluate(W.mint(d, None), d), 0, True)
arm("admit.absent_runs_unbounded_loud", "False None True", "%s %s %s" % (a["refuse"], a["deadline_s"], a["fields"]["window_absent"]))
a = W.admit(cl, 0, True, wired=False)
arm("admit.unwired_reads_absent", "False True", "%s %s" % (a["refuse"], a["fields"]["window_absent"]))
# Tier B timers: what is armed is reported, and a timer fires
tm = W.Timers()
fds = tm.arm(dict(open_tok, end_wall=W.fmt_utc(int(time.time()) + 2), end_boot_ns=W.boottime_ns() + 2 * 10 ** 9))
arm("tierb.armed_two", 2, len(fds))
print("   tier B clocks armed unprivileged: %s" % tm.label())
arm("tierb.alarm_eperm_falls_back", "boottime+realtime", tm.label())
import select
r, _, _ = select.select(fds, [], [], 4)
arm("tierb.fires", "fired", tm.ready(r[0]) if r else "none")
# ECANCELED (TFD_TIMER_CANCEL_ON_SET after a clock step) needs a privileged
# clock step to provoke for real; here the read is made to return it.
real = os.read
os.read = lambda fd, n: (_ for _ in ()).throw(OSError(errno.ECANCELED, "cancelled"))
try:
    got = tm.ready(fds[1])
finally:
    os.read = real
arm("tierb.ecanceled_counted", "cancelled 1", "%s %d" % (got, tm.cancelled))
PY

echo "== B window-close against the kernel (FM1, FM3, D-E3-A)"
CGP=$(sed -n 's/^0:://p' /proc/self/cgroup); CG=/sys/fs/cgroup$CGP
mkdir -p "$CG/sup" && for p in $(cat "$CG/cgroup.procs"); do echo "$p" > "$CG/sup/cgroup.procs" 2>/dev/null; done
mkdir -p "$CG/req/rA" "$CG/req/rB" "$CG/other" || { echo "WINDOW-SMOKE verdict=FAIL reason=no_cgroup_delegation"; exit 3; }
# Geiger F5: the harness reaps its own children, whatever part dies: every
# fixture request and outsider lives in req/ or other/, and cgroup.kill
# reaches setsid grandchildren too.
reap() { for d in "$CG/req" "$CG/other"; do [ -e "$d/cgroup.kill" ] && echo 1 > "$d/cgroup.kill" 2>/dev/null; done; }
trap reap EXIT
in_cg() { local c="$1"; shift; bash -c 'echo $$ > "$0/cgroup.procs" && exec "$@"' "$c" "$@"; }
setup_net() {
  for l in sw-ex0 sw-ag0; do ip link del $l 2>/dev/null; ip link add $l type veth peer name ${l}p; ip link set $l up; ip link set ${l}p up; done
  ip rule del pref 2 2>/dev/null; ip rule del pref 4 2>/dev/null
  ip rule add pref 2 iif sw-ex0 blackhole; ip rule add pref 4 iif sw-ag0 blackhole
  nft -f - <<'NFT'
table netdev sw_p_swexec
delete table netdev sw_p_swexec
table netdev sw_p_swarnam
delete table netdev sw_p_swarnam
table inet sw_guard
delete table inet sw_guard
table inet swarnam_dns
delete table inet swarnam_dns
table netdev sw_p_swexec {
  set comp4 { type ipv4_addr; flags interval; elements = { 192.0.2.0/24, 198.51.100.0/24 } }
  set allow4 { type ipv4_addr; flags interval; elements = { 192.0.2.10/32, 192.0.2.11/32 } }
  set deny4 { type ipv4_addr; flags interval; elements = { 192.0.2.20/32 } }
  set infra4 { type ipv4_addr . inet_proto . inet_service; elements = { 192.0.2.30 . tcp . 22, 198.51.100.30 . tcp . 443 } }
}
table netdev sw_p_swarnam {
  set comp4 { type ipv4_addr; flags interval; elements = { 192.0.2.0/24, 198.51.100.0/24 } }
}
table inet sw_guard {
  set comp4 { type ipv4_addr; flags interval; elements = { 192.0.2.0/24, 198.51.100.0/24 } }
  set allow4 { type ipv4_addr; flags interval; elements = { 192.0.2.10/32, 192.0.2.11/32 } }
  set infra4_swexec { type ipv4_addr . inet_proto . inet_service; elements = { 192.0.2.30 . tcp . 22 } }
  set front4 { type ipv4_addr . inet_service; elements = { 169.254.73.1 . 1080 } }
}
table inet swarnam_dns {
  set exec_comp_dns4 { type ipv4_addr; elements = { 192.0.2.53, 198.51.100.53 } }
}
table inet someone_else {
  set allow4 { type ipv4_addr; flags interval; elements = { 203.0.113.9/32 } }
  set infra4 { type ipv4_addr . inet_proto . inet_service; elements = { 203.0.113.9 . tcp . 22 } }
}
NFT
}
# the generator's shape above: sw_p_swexec (competition allow, infra) holds
# allow4 and infra4; sw_p_swarnam (the agent, competition none) holds neither;
# sw_guard holds allow4, infra4_swexec and (s4e8 W1, REACH_SETS kind front)
# front4, filled here as TCP-ONLY fills it; inet swarnam_dns holds exec's
# DNS competition-resolver set exec_comp_dns4 (s4e4 FBA-10, as sw-ns loads
# it). Anything else is a FL-1 mismatch.
# a request whose shell daemonizes a setsid grandchild that keeps a heartbeat.
# Each tick is written to FILE.t and renamed over FILE, so a reader never sees
# the file truncated-but-unwritten (a bare `>` opens a gap that read as stopped).
spawn_req() { # cgroup marker
  in_cg "$1" setsid bash -c "( setsid bash -c 'while :; do date +%s%N > $2.t && mv -f $2.t $2; sleep 0.1; done' & ) ; sleep 1000" >/dev/null 2>&1 &
}
# rd_hb FILE: the heartbeat value; an empty read of a file that exists is read
# again (5 tries, 50 ms apart); a missing file reads empty at once
rd_hb() { local v i; for i in 1 2 3 4 5; do v=$(cat "$1" 2>/dev/null)
  { [ -n "$v" ] || [ ! -e "$1" ]; } && break; sleep 0.05; done; echo "$v"; }
# alive 1 only when BOTH reads hold a value and it changed; empty either side is 0
alive_hb() { local a b; a=$(rd_hb "$1"); sleep 0.5; b=$(rd_hb "$1"); [ -n "$a" ] && [ -n "$b" ] && [ "$a" != "$b" ] && echo 1 || echo 0; }
# wait_hb FILE...: fixture setup, bounded (5 s): every heartbeat has written
# once. It judges nothing; the arms that follow still read liveness.
wait_hb() { local i f n; for i in $(seq 50); do n=0; for f; do [ -s "$f" ] && n=$((n+1)); done
  [ "$n" -eq $# ] && return 0; sleep 0.1; done; return 1; }
# hbgot RC FILE...: the alive_hb readings of FILE..., or fixture_not_started
# when that fixture's wait_hb returned RC != 0. Setup that failed is named by
# its own *.fixture_writers_started arm; an arm reading a writer that never
# started reads MISMATCH, never a vacuous 0 and never a mislabelled cause.
hbgot() { local rc=$1 o= f; shift; [ "$rc" -eq 0 ] || { echo fixture_not_started; return; }
  for f; do o="$o $(alive_hb "$f")"; done; echo "${o# }"; }
nelem() { nft -j list set "$1" "$2" "$3" 2>/dev/null | python3 -c 'import json,sys
d=json.load(sys.stdin)["nftables"]; print(sum(len(x["set"].get("elem",[])) for x in d if "set" in x))'; }
linkup() { ip -j link show dev "$1" | python3 -c 'import json,sys; print(int("UP" in json.load(sys.stdin)[0]["flags"]))'; }
GO=(--prefix "$PX" --no-systemd --runner-cgroup "${CGP#/}/req")

setup_net
spawn_req "$CG/req/rA" "$T/hbA"; spawn_req "$CG/req/rB" "$T/hbB"; spawn_req "$CG/other" "$T/hbO"
wait_hb "$T/hbA" "$T/hbB" "$T/hbO"; WH1=$?
arm close.fixture_writers_started 0 "$WH1"
arm close.fixture_grandchildren_alive "1 1 1" "$(alive_hb "$T/hbA") $(alive_hb "$T/hbB") $(alive_hb "$T/hbO")"
# FM1: nothing the close could read is there: no site.yaml, no profile, no gen
arm close.inputs_absent "0 0 0" "$(ls "$PX/etc/swarnam/site.yaml" 2>/dev/null | wc -l) $(ls "$PX/run/swarnam/gen" 2>/dev/null | wc -l) $(ls "$PX/run/swarnam/gen/profile.yaml" 2>/dev/null | wc -l)"
# FBA-10: the reading the close must change (exec's DNS set filled before it)
arm close.dns_fixture_filled 2 "$(nelem inet swarnam_dns exec_comp_dns4)"
arm close.front4_fixture_filled 1 "$(nelem inet sw_guard front4)"
out=$(python3 -I "$G/sw-guard" window-close "${GO[@]}" --by timer); rc=$?
echo "  $out"
arm close.rc_zero_without_inputs 0 "$rc"
arm close.verdict PASS "$(tok "$out" verdict)"
arm close.allow4_empty_in_kernel "0 0" "$(nelem netdev sw_p_swexec allow4) $(nelem inet sw_guard allow4)"
arm close.comp4_and_deny4_kept "2 1 2" "$(nelem netdev sw_p_swexec comp4) $(nelem netdev sw_p_swexec deny4) $(nelem inet sw_guard comp4)"
# D1-A: exec's infra sets are flushed too (an infra pivot is cut without the link-down)
arm close.infra4_empty_in_kernel "0 0 2 2 0" "$(nelem netdev sw_p_swexec infra4) $(nelem inet sw_guard infra4_swexec) $(tok "$out" infra4_sets) $(tok "$out" infra4_flushed) $(tok "$out" infra4_left)"
arm close.foreign_table_untouched "1 1" "$(nelem inet someone_else allow4) $(nelem inet someone_else infra4)"
arm close.blackhole_confirmed 2/2 "$(tok "$out" blackhole)"
arm close.slice_kill_reaches_setsid_grandchildren "0 0" "$(hbgot $WH1 "$T/hbA" "$T/hbB")"
arm close.process_outside_slice_survives 1 "$(hbgot $WH1 "$T/hbO")"
# D1-A capability arm: a CONFIRMED close keeps exec's link up (design 3.4)
arm close.precise_exec_link_kept_up "1 precise 0 0/0 1" "$(linkup sw-ex0) $(tok "$out" close) $(tok "$out" sets_mismatch) $(tok "$out" veths_down) $(tok "$out" veths_kept)"
# s4e4 FBA-10: a PRECISE close (exec's link held up) also flushes exec's DNS
# competition-resolver set, the only other path exec has to comp4 (its
# unbound runs in the host netns): 2 -> 0, close still precise, sw-ex0 up
arm close.dns_comp_flushed_precise "0 1 1 0 precise 1" "$(nelem inet swarnam_dns exec_comp_dns4) $(tok "$out" dns_sets) $(tok "$out" dns_flushed) $(tok "$out" dns_left) $(tok "$out" close) $(linkup sw-ex0)"
# s4e8 W1 (Shielding A2 gate B6): step 1e flushes every other REACH_SETS
# kind, today front4 (exec to the TCP-ONLY front): 1 -> 0, close precise
arm close.front4_flushed_precise "0 1 1 0 precise 1" "$(nelem inet sw_guard front4) $(tok "$out" front_sets) $(tok "$out" front_flushed) $(tok "$out" front_left) $(tok "$out" close) $(linkup sw-ex0)"
arm close.agent_link_untouched 1 "$(linkup sw-ag0)"
arm close.token_closed_with_rc "CLOSED 0 timer False" "$(python3 -c 'import json,sys;t=json.load(open(sys.argv[1]));print(t["state"],t["close"]["rc"],t["close"]["by"],t["close"]["coarse"])' "$PX/run/swarnam/window.json")"
# D1-A: a confirmed close HOLDS exec's link up, so one after a coarse close
# (or apply's pre-load down) gives it back
setup_net; ip link set sw-ex0 down
out=$(python3 -I "$G/sw-guard" window-close "${GO[@]}" --by operator); rc=$?
arm close.precise_raises_exec_after_coarse "0 precise 1" "$rc $(tok "$out" close) $(linkup sw-ex0)"
# D1-A doubt, rc bit 2: exec's blackhole rule missing; the close is coarse
setup_net; ip rule del pref 2
out=$(python3 -I "$G/sw-guard" window-close "${GO[@]}" --by timer); rc=$?
echo "  $out"
arm close_nobh.doubt_downs_exec "2 coarse 0 1" "$(( $(tok "$out" rc) & 2 )) $(tok "$out" close) $(linkup sw-ex0) $(linkup sw-ag0)"
# D1-A doubt, FL-1 mismatch, found > expected: a renamed sw_ table still
# holding allow4 (a reinstall under a live ruleset). Flushed (the union) AND
# rc bit 1 AND exec's link down
setup_net
nft -f - <<'NFT'
table netdev sw_p_old {
  set allow4 { type ipv4_addr; flags interval; elements = { 192.0.2.12/32 } }
}
NFT
out=$(python3 -I "$G/sw-guard" window-close "${GO[@]}" --by timer); rc=$?
echo "  $out"
arm close_mismatch_extra.doubt_downs_exec "1 1 0 coarse 0 0" "$(( $(tok "$out" rc) & 1 )) $(tok "$out" sets_mismatch) $(tok "$out" allow4_left) $(tok "$out" close) $(nelem netdev sw_p_old allow4) $(linkup sw-ex0)"
nft delete table netdev sw_p_old
# FL-1 mismatch, expected > found: the code expects inet sw_guard's
# infra4_swexec and the kernel has none
setup_net; nft delete set inet sw_guard infra4_swexec
out=$(python3 -I "$G/sw-guard" window-close "${GO[@]}" --by timer); rc=$?
arm close_mismatch_missing.doubt_downs_exec "1 1 coarse 0" "$(( $(tok "$out" rc) & 1 )) $(tok "$out" sets_mismatch) $(tok "$out" close) $(linkup sw-ex0)"
# FBA-10 doubt: exec's DNS set missing (the code expects it). Changed from
# the precise arm: sets_mismatch 0 -> 1, precise -> coarse, sw-ex0 1 -> 0
setup_net; nft delete set inet swarnam_dns exec_comp_dns4
out=$(python3 -I "$G/sw-guard" window-close "${GO[@]}" --by timer); rc=$?
echo "  $out"
arm close_dns_missing.doubt_downs_exec "1 1 0 coarse 0" "$(( $(tok "$out" rc) & 1 )) $(tok "$out" sets_mismatch) $(tok "$out" dns_sets) $(tok "$out" close) $(linkup sw-ex0)"
# s4e8 W1, T13: front4 missing (the code expects it in every mode). Changed
# from the precise arm: sets_mismatch 0 -> 1, precise -> coarse, sw-ex0 1 -> 0
setup_net; nft delete set inet sw_guard front4
out=$(python3 -I "$G/sw-guard" window-close "${GO[@]}" --by timer); rc=$?
echo "  $out"
arm close_front_missing.doubt_downs_exec "1 1 0 coarse 0" "$(( $(tok "$out" rc) & 1 )) $(tok "$out" sets_mismatch) $(tok "$out" front_sets) $(tok "$out" close) $(linkup sw-ex0)"
# its go-red: a build whose expected sets omit the other reach kinds is blind
# to the missing front4 (reads precise, exec kept up)
setup_net; nft delete set inet sw_guard front4
python3 - "$G/sw-guard" "$G/sw-guard.noexpfront" <<'PY3'
import sys
s = open(sys.argv[1]).read()
a = '    return allow, e["infra"], e["dns"], other\n'
assert s.count(a) == 1
open(sys.argv[2], "w").write(s.replace(a, '    return allow, e["infra"], e["dns"], set()\n'))
PY3
arm close_front_missing_gored.mutation_applied 1 "$(grep -c 'return allow, e\["infra"\], e\["dns"\], set()$' "$G/sw-guard.noexpfront")"
out=$(python3 -I "$G/sw-guard.noexpfront" window-close "${GO[@]}" --by timer); rc=$?
arm close_front_missing_gored.blind "0 0 precise 1" "$(( $(tok "$out" rc) & 1 )) $(tok "$out" sets_mismatch) $(tok "$out" close) $(linkup sw-ex0)"
# s4e8 W1 mutant: a build whose step 1e skips the flush. The leftover check
# re-reads the kernel, so the close still SEES it: FAIL, rc bit 1, coarse
setup_net
python3 - "$G/sw-guard" "$G/sw-guard.nofrontflush" <<'PY3'
import sys
s = open(sys.argv[1]).read()
a = "            if run([\"nft\", \"flush\", \"set\", fam, table, name], check=False).returncode == 0:\n                oflushed += 1\n"
assert s.count(a) == 1
open(sys.argv[2], "w").write(s.replace(a, "            if False:\n                oflushed += 1\n"))
PY3
arm close_nofrontflush.mutation_applied 1 "$(grep -c '^            if False:$' "$G/sw-guard.nofrontflush")"
out=$(python3 -I "$G/sw-guard.nofrontflush" window-close "${GO[@]}" --by timer); rc=$?
echo "  $out"
arm close_nofrontflush.leftover_seen "1 FAIL 1 1 coarse 0" "$(nelem inet sw_guard front4) $(tok "$out" verdict) $(tok "$out" front_left) $(( $(tok "$out" rc) & 1 )) $(tok "$out" close) $(linkup sw-ex0)"
# FBA-10 mutant: a build whose close skips the DNS flush. The leftover check
# re-reads the kernel, so the close still SEES it: FAIL, rc bit 1, coarse
# (sw-ex0 downed). Changed from the precise arm: 0 -> 2 left, precise -> coarse
setup_net
python3 - "$G/sw-guard" "$G/sw-guard.nodnsflush" <<'PY3'
import sys
s = open(sys.argv[1]).read()
a = "        if run([\"nft\", \"flush\", \"set\", fam, table, name], check=False).returncode == 0:\n            dflushed += 1\n"
assert s.count(a) == 1
open(sys.argv[2], "w").write(s.replace(a, "        if False:\n            dflushed += 1\n"))
PY3
arm close_nodnsflush.mutation_applied 1 "$(grep -c '^        if False:$' "$G/sw-guard.nodnsflush")"
out=$(python3 -I "$G/sw-guard.nodnsflush" window-close "${GO[@]}" --by timer); rc=$?
echo "  $out"
arm close_nodnsflush.leftover_seen "2 FAIL 2 1 coarse 0" "$(nelem inet swarnam_dns exec_comp_dns4) $(tok "$out" verdict) $(tok "$out" dns_left) $(( $(tok "$out" rc) & 1 )) $(tok "$out" close) $(linkup sw-ex0)"
# FM1 failing arm: a test build of window-close that REGENERATES (re-reads
# site.yaml and the profile, as "just re-run apply with an empty allow set"
# would) instead of flushing. With the inputs gone it cannot close, and the
# filter stays open: the inputs-free property is load-bearing.
setup_net
cp "$G/sw-guard" "$T/sw-guard.regen"
python3 - "$T/sw-guard.regen" <<'PY'
import sys
p = sys.argv[1]; s = open(p).read()
a = "    rc, f = 0, {}\n"
assert s.count(a) == 1
s = s.replace(a, "    gen = H.gen_module()\n    try:\n        gen.load_site(c.P.site)\n"
              "        H.read_untrusted(os.path.join(c.P.gen, 'profile.yaml'), 1 << 20)\n"
              "    except (gen.GenFail, H.HostFail, OSError) as e:\n        raise Fail('regenerate:%s' % e)\n" + a)
open(p, "w").write(s)
PY
cp "$T/sw-guard.regen" "$G/sw-guard.regen"
arm close_regen.mutation_applied 1 "$(grep -c "raise Fail('regenerate:" "$G/sw-guard.regen")"
out=$(python3 -I "$G/sw-guard.regen" window-close "${GO[@]}" --by timer); rc=$?
echo "  $out"
arm close_regen.close_rc_nonzero 1 "$([ $rc -ne 0 ] && echo 1 || echo 0)"
arm close_regen.filter_left_open 2 "$(nelem netdev sw_p_swexec allow4)"
# an upgrade caught half-way: the generator module does not even import. The
# close still runs (on teardown's naming) and says discovery=fallback.
setup_net
cp "$G/sw-guard-gen.py" "$T/gen.keep"; echo 'this is not python (' > "$G/sw-guard-gen.py"
out=$(python3 -I "$G/sw-guard" window-close "${GO[@]}" --by timer); rc=$?
cp "$T/gen.keep" "$G/sw-guard-gen.py"
arm close_brokengen.still_closes "0 fallback 0 0 1" "$rc $(tok "$out" discovery) $(nelem netdev sw_p_swexec allow4) $(nelem netdev sw_p_swexec infra4) $(nelem inet someone_else allow4)"
# Geiger O01, and D1-A doubt by discovery=fallback: the close is coarse and
# downs exec's link, and keeps the agent's
arm close_brokengen.exec_link_down_agent_up "0 1 coarse" "$(linkup sw-ex0) $(linkup sw-ag0) $(tok "$out" close)"
# Geiger O26, FM1's PRESENCE direction: a file that names fewer tables
# cannot narrow the close (it reads no file; it flushes every allow4
# Swarnam could own: the generator's tables united with the sw_ family)
setup_net
echo '{"ruleset_tables": ["netdev sw_p_swarnam"]}' > "$PX/run/swarnam/state.json"
python3 -I "$G/sw-guard" window-close "${GO[@]}" --by timer >/dev/null
arm close_statefile.allow4_all_flushed "0 0" "$(nelem netdev sw_p_swexec allow4) $(nelem inet sw_guard allow4)"
rm -f "$PX/run/swarnam/state.json"
# O26, the leftover check: a test build whose FLUSH skips one table must
# still SEE what it left (allow4_left re-reads the kernel over every allow4
# Swarnam could own, never the set that was flushed): rc bit 1, FAIL
setup_net
python3 - "$G/sw-guard" "$G/sw-guard.narrow" <<'PY2'
import sys
s = open(sys.argv[1]).read()
a = "    sets = allow4_sets(ours)\n    flushed = 0\n"
assert s.count(a) == 1
open(sys.argv[2], "w").write(s.replace(a, "    sets = [x for x in allow4_sets(ours) if x[1] == 'sw_guard']\n    flushed = 0\n"))
PY2
arm close_narrow.mutation_applied 1 "$(grep -c "if x\[1\] == 'sw_guard'\]" "$G/sw-guard.narrow")"
out=$(python3 -I "$G/sw-guard.narrow" window-close "${GO[@]}" --by timer); rc=$?
echo "  $out"
arm close_narrow.leftover_seen "1 FAIL 2 1" "$rc $(tok "$out" verdict) $(tok "$out" allow4_left) $(( $(tok "$out" rc) & 1 ))"
# D1-A doubt, rc bit 1: the precise close is unconfirmed, so exec's link is downed
arm close_narrow.doubt_downs_exec "coarse 0" "$(tok "$out" close) $(linkup sw-ex0)"
# FM3 failing arm: a build that kills only ONE request's cgroup, not the slice
setup_net
# the earlier writers are dead; their files are removed so the wait sees the new ones
rm -f "$T/hbA" "$T/hbB"
spawn_req "$CG/req/rA" "$T/hbA"; spawn_req "$CG/req/rB" "$T/hbB"; wait_hb "$T/hbA" "$T/hbB"; WH2=$?
arm close_onereq.fixture_writers_started 0 "$WH2"
# Shielding s4e7 observation: both writers beat BEFORE the one-request close,
# so named_request_killed cannot pass on a writer that died on its own
arm close_onereq.fixture_alive "1 1" "$(hbgot $WH2 "$T/hbA" "$T/hbB")"
sed 's#req = os.path.join("/sys/fs/cgroup", c.a.runner_cgroup.lstrip("/"))#req = os.path.join("/sys/fs/cgroup", c.a.runner_cgroup.lstrip("/"), "rA")#' "$G/sw-guard" > "$G/sw-guard.onereq"
arm close_onereq.mutation_applied 1 "$(grep -c '"rA")$' "$G/sw-guard.onereq")"
python3 -I "$G/sw-guard.onereq" window-close "${GO[@]}" --by timer >/dev/null
arm close_onereq.other_request_outlives 1 "$(hbgot $WH2 "$T/hbB")"
# the one request the build does reach is killed (else the onereq build proved nothing)
arm close_onereq.named_request_killed 0 "$(hbgot $WH2 "$T/hbA")"
python3 -I "$G/sw-guard" window-close "${GO[@]}" --by operator >/dev/null
arm close.real_build_then_kills_it 0 "$(hbgot $WH2 "$T/hbB")"
for p in $(cat "$CG/other/cgroup.procs"); do kill -9 "$p" 2>/dev/null; done

echo "== C apply's window line, window-extend, the watchdog belt, status (module level, dev)"
setup_net
pyarms partC "$G" "$PX" "${CGP#/}/req" <<'PY'
import sys, os, json, time, types, subprocess, hashlib, threading, io, contextlib, importlib.machinery, importlib.util
G, PX, RCG = sys.argv[1], sys.argv[2], sys.argv[3]
sys.path.insert(0, G)
ld = importlib.machinery.SourceFileLoader("swguard", os.path.join(G, "sw-guard"))
spec = importlib.util.spec_from_loader("swguard", ld); M = importlib.util.module_from_spec(spec); ld.exec_module(M)
W = M.W
def arm(n, want, got):
    print("ARM %s want=%s got=%s %s" % (n, want, got, "ok" if str(want) == str(got) else "MISMATCH"))
def tok(line, k):
    for t in line.split():
        if t.startswith(k + "="):
            return t.split("=", 1)[1]
    return "none"
a = types.SimpleNamespace(prefix=PX, no_systemd=True, test_build=[], runner_cgroup=RCG, runner_pid=None,
                          accounts=None, subuid=None, by="operator", until=None)
c = M.Ctx(a)
os.makedirs(c.P.run, exist_ok=True); os.makedirs(c.P.etc, exist_ok=True); os.makedirs(c.P.gen, exist_ok=True)
for f in os.listdir(c.P.run):
    if f.startswith("window"):
        os.unlink(os.path.join(c.P.run, f))
now = int(W.wall_high(c.P.run))
# apply's window line, three ways
line, st = M.window_apply(c, (now - 60, now + 3 * 3600 + 120))
print("   " + line)
arm("apply.open_line", "OPEN 3h02m skipped", "%s %s %s" % (tok(line, "window"), tok(line, "remaining"), tok(line, "timer")))
arm("apply.open_line_absolute_end", W.fmt_utc(now + 3 * 3600 + 120), tok(line, "window_end"))
arm("apply.token_minted_0644", "OPEN 0o644", "%s %s" % (W.read_token(c.P.run)["state"], oct(os.stat(c.P.window_token).st_mode & 0o777)))
# Shielding FBA-4: a PID 1 timer that would not arm is never PASS: the window
# line says WARN and so does apply's verdict (everything else still applied)
real_timer = M.arm_window_timer
M.arm_window_timer = lambda c_, t_: "FAILED"
line, st = M.window_apply(c, (now - 60, now + 3 * 3600 + 120))
M.arm_window_timer = real_timer
arm("apply.timer_failed_warns", "FAILED timer_failed WARN", "%s %s %s" % (tok(line, "timer"), tok(line, "warn"), M.apply_verdict(line)))
arm("apply.timer_armed_passes", "PASS", M.apply_verdict(M.window_apply(c, (now - 60, now + 3 * 3600 + 120))[0]))
line, st = M.window_apply(c, None)
print("   " + line)
arm("apply.absent_line_loud", "ABSENT n/a", "%s %s" % (tok(line, "window"), tok(line, "remaining")))
arm("apply.absent_token_state", "ABSENT", W.read_token(c.P.run)["state"])
line, st = M.window_apply(c, (now - 7200, now - 60))
print("   " + line)
arm("apply.past_end_closes_now", "CLOSED EXPIRED 0", "%s %s %s" % (tok(line, "window"), tok(line, "remaining"), tok(line, "close_rc")))
arm("apply.past_end_close_by", "restart_expired", W.read_token(c.P.run)["close"]["by"])
# Shielding FBA-5: after a close, a re-apply that REMOVES the window gives
# exec its link back (the close downed it; nothing else would raise it)
# (D1-A: a confirmed close keeps exec up, so the link is downed here as a
# COARSE close leaves it; the precise close itself is graded in part B)
arm("apply.past_end_close_precise_exec_up", "False 1", "%s %d" % (
    W.read_token(c.P.run)["close"]["coarse"], int(M.link_up("sw-ex0"))))
subprocess.run(["ip", "link", "set", "sw-ex0", "down"], check=True)
arm("apply.absent_after_close_exec_link_back", "0 ABSENT 1", "%d %s %d" % (
    int(M.link_up("sw-ex0")), M.window_apply(c, None)[1], int(M.link_up("sw-ex0"))))
# s4e4 FBA-10: exec's DNS competition-resolver set is refilled by apply (and
# extend, below) only after an OPEN or ABSENT token is written; sw-ns, run
# by anything else (sw-ns.service reload's dns-up, zone add, dns-egress),
# fills it only while swwindow says not expired. REAL sw-ns, real nft.
stp = os.path.join(c.P.run, "state.json")
open(stp, "w").write(json.dumps({"dns": {"accounts": {"agent": {"uid": 2301, "gid": 2301},
    "exec": {"uid": 2302, "gid": 2302}}, "upstreams": ["203.0.113.1"],
    "zones": {"corp.example.": ["192.0.2.53", "198.51.100.53"]}, "internet_interface": "sw-rq0"}}))
def dns_n():
    return sum(n for _f, _t, _s, n in M.dns_comp_sets())
def ns_egress():
    r = subprocess.run([sys.executable, "-I", os.path.join(G, "sw-ns.py"), "dns-egress", "--run", c.P.run],
                       capture_output=True, text=True)
    return tok((r.stdout.strip().splitlines() or [""])[-1], "dns_comp_fill")
M.window_apply(c, (now - 7200, now - 60))                 # expired: closes, the set flushed
n0 = dns_n()
line, st_ = M.window_apply(c, (now - 60, now + 3600))      # re-apply OPEN after the close
arm("fba10.reapply_open_refills", "0 2 2 OPEN", "%d %s %d %s" % (n0, tok(line, "dns_refill"), dns_n(), st_))
# s4e4 R4 classes-first (Geiger FINAL D02): a predicate that cannot be
# evaluated at all fails CLOSED. Unit: dns_comp_fill(None) makes read_token
# raise inside the try. End to end: sw-ns run with NO swwindow beside it,
# while the token is OPEN (so only the except path can empty the set).
ld_ns = importlib.machinery.SourceFileLoader("swns", os.path.join(G, "sw-ns.py"))
NS = importlib.util.module_from_spec(importlib.util.spec_from_loader("swns", ld_ns)); ld_ns.exec_module(NS)
arm("fba10.ns_unevaluable_fails_closed", "(False, 'unknown')", str(NS.dns_comp_fill(None)))
lone = os.path.join("/mnt", "ns-lone"); os.makedirs(lone, exist_ok=True)
open(os.path.join(lone, "sw-ns.py"), "w").write(open(os.path.join(G, "sw-ns.py")).read())
r = subprocess.run([sys.executable, "-I", os.path.join(lone, "sw-ns.py"), "dns-egress", "--run", c.P.run],
                   capture_output=True, text=True)
arm("fba10.ns_no_predicate_loads_empty", "OPEN unknown 0", "%s %s %d" % (
    W.read_token(c.P.run)["state"], tok((r.stdout.strip().splitlines() or [""])[-1], "dns_comp_fill"), dns_n()))
# R4 classes-first: every sw-ns load path (dns-up, zone-add, dns-egress)
# goes through apply_dns_egress, the one caller of dns_egress_ruleset (whose
# default is fill=True); a loader that bypassed it would fill unconditionally
nsrc = open(os.path.join(G, "sw-ns.py")).read()
arm("fba10.ns_loaders_all_gated", "3 1 1", "%d %d %d" % (nsrc.count("= apply_dns_egress(st, a.run)"),
    nsrc.count("dns_egress_ruleset(d[\"accounts\"]"), nsrc.count("dns_egress_ruleset(") - 1))
# R4 classes-first: a refill that FAILED is never silent: the window line
# says FAILED + warn, apply's verdict is WARN. Two failure shapes: sw-ns
# exits non-zero, and sw-ns exits 0 with verdict=FAIL.
real_py = M.PY
M.PY = ["/bin/false"]
line, st_ = M.window_apply(c, (now - 60, now + 3600))
M.PY = ["/bin/sh", "-c", "echo 'SW-NS dns-egress verdict=FAIL exec_comp_dns4=2 dns_comp_fill=open'"]
line2, _st2 = M.window_apply(c, (now - 60, now + 3600))
M.PY = real_py
arm("fba10.refill_failed_warns", "FAILED dns_refill_failed WARN", "%s %s %s" % (
    tok(line, "dns_refill"), tok(line, "warn"), M.apply_verdict(line)))
arm("fba10.refill_verdict_fail_warns", "FAILED dns_refill_failed WARN", "%s %s %s" % (
    tok(line2, "dns_refill"), tok(line2, "warn"), M.apply_verdict(line2)))
M.window_close(c, "operator")
arm("fba10.ns_reload_after_close_stays_empty", "closed 0", "%s %d" % (ns_egress(), dns_n()))
os.unlink(c.P.window_token)                               # a missing token is expired (fail closed)
arm("fba10.ns_missing_token_not_filled", "closed 0", "%s %d" % (ns_egress(), dns_n()))
line, st_ = M.window_apply(c, None)                       # ABSENT: no window, competition DNS back
arm("fba10.absent_refills", "2 2 ABSENT", "%s %d %s" % (tok(line, "dns_refill"), dns_n(), st_))
# window-extend: one source of truth (site.yaml), operator-typed confirmation
site = os.path.join(c.P.etc, "site.yaml")
def write_site(end):
    open(site, "w").write("mode: DIRECT\nwindow_start: %s\nwindow_end: %s\n" % (W.fmt_utc(now - 7200), end))
# FBA-1 fixtures. A ruleset here is a REAL nft transaction; the stand-in for
# `sw-ns.py load` (exercised for real by apply in c8-l3-smoke) runs exactly
# the file handed to it against the kernel and hashes it, so an arm sees
# WHICH ruleset was loaded, not merely that one was.
RS_A = "flush set netdev sw_p_swexec allow4\nadd element netdev sw_p_swexec allow4 { 192.0.2.10/32 }\n"
RS_B = "flush set netdev sw_p_swexec allow4\nadd element netdev sw_p_swexec allow4 { 192.0.2.10/32, 192.0.2.99/32 }\n"
sha = lambda t: hashlib.sha256(t.encode()).hexdigest()
rs = os.path.join(c.P.gen, "ruleset.nft")
open(rs, "w").write(RS_A)
prof = os.path.join(PX, "operator-profile.yaml")
open(prof, "w").write("fixture: profile\n")
open(os.path.join(c.P.gen, "profile.yaml"), "w").write("fixture: profile\n")    # apply's root copy
loads = []
def fake_ns(*args):
    if args and args[0] == "load":
        pth = args[list(args).index("--ruleset") + 1]
        loads.append(hashlib.sha256(open(pth, "rb").read()).hexdigest())
        subprocess.run(["nft", "-f", pth], check=True)
    return types.SimpleNamespace(stdout="SW-NS load verdict=PASS tables=3\n", returncode=0)
M.Ctx.ns = lambda self, *args: fake_ns(*args)     # cmd_window_extend builds its own Ctx
def record_apply(end):
    """What a SUCCESSFUL apply leaves for extend, by apply's own producer."""
    write_site(end)
    rec = M.applied_extend_record(c, M.H.gen_module().load_site(site), rs, M.H.sha256_file(rs), prof)
    M.H.write_atomic(c.P.applied, json.dumps(dict({"window": "OPEN"}, **rec)), 0o644)
def ext(until, rc=False):
    a.until = until
    try:
        r = M.cmd_window_extend(a)
        return ("PASS", r) if rc else "PASS"
    except M.Fail as e:
        return "FAIL:" + str(e).split()[0]
def exec_allow4():
    return sum(n for _f, t_, n in M.allow4_sets() if t_ == "sw_p_swexec")
new_end = W.fmt_utc(now + 7200)
record_apply(W.fmt_utc(now - 60))
write_site(W.fmt_utc(now - 60))
arm("extend.until_must_match_site", "FAIL:site.yaml", ext(new_end))
write_site(W.fmt_utc(now - 30))
arm("extend.past_until_refused", "FAIL:--until", ext(W.fmt_utc(now - 30)))
write_site(new_end)
arm("extend.match_passes", "PASS", ext(new_end))
t = W.read_token(c.P.run)
arm("extend.token_reopened", "OPEN %s" % new_end, "%s %s" % (t["state"], t["end_wall"]))
arm("extend.extend_block_for_runner", "operator %s" % new_end, "%s %s" % (t["extend"]["by"], t["extend"]["new_end"]))
arm("extend.allow4_refilled_links_up", "1 1", "%d %d" % (sum(n for _f, _t, n in M.allow4_sets()), int(M.link_up("sw-ex0"))))
# FBA-10: extend refills exec's DNS set too (emptied here as a close leaves it)
subprocess.run(["nft", "flush", "set", "inet", "swarnam_dns", "exec_comp_dns4"], check=True)
n0 = dns_n()
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    ext(new_end)
arm("fba10.extend_refills", "0 2 2", "%d %s %d" % (n0, tok(buf.getvalue().strip().splitlines()[-1], "dns_refill"), dns_n()))
# R4 classes-first: extend refills only AFTER its OPEN token is written. From
# a CLOSED token (a real close), a refill run before the write sees CLOSED
# and loads 0; after the write it loads 2
M.window_close(c, "operator")
n0 = "%s %d" % (W.read_token(c.P.run)["state"], dns_n())
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    ext(new_end)
arm("fba10.extend_refills_after_close", "CLOSED 0 2 2 OPEN", "%s %s %d %s" % (
    n0, tok(buf.getvalue().strip().splitlines()[-1], "dns_refill"), dns_n(), W.read_token(c.P.run)["state"]))
# R4 classes-first: a FAILED refill on extend is WARN (rc 2), never PASS
real_py = M.PY
M.PY = ["/bin/false"]
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    xr = ext(new_end, rc=True)
M.PY = real_py
xl = buf.getvalue().strip().splitlines()[-1]
arm("fba10.extend_refill_failed_warns", "PASS 2 WARN FAILED dns_refill_failed", "%s %s %s %s %s" % (
    xr[0], xr[1], tok(xl, "verdict"), tok(xl, "dns_refill"), tok(xl, "warn")))
# Shielding FBA-1, arm A: a REFUSED apply re-ran the generator and left a
# WIDER ruleset.nft; extend loads only the copy the last SUCCESSFUL apply
# recorded, so the kernel holds the applied scope
open(rs, "w").write(RS_B)
arm("fba1.refused_apply_ruleset_never_loaded", "PASS 1 %s" % sha(RS_A)[:16], "%s %d %s" % (ext(new_end), exec_allow4(), loads[-1][:16]))
# arm B: scope drift outside the window keys (ROE narrowed alongside the end)
open(site, "a").write('competition_prefixes: ["198.51.100.0/24"]\n')
arm("fba1.site_drift_refused", "FAIL:inputs_changed_since_apply:site", ext(new_end))
write_site(new_end)
open(prof, "a").write("changed: 1\n")
arm("fba1.profile_drift_refused", "FAIL:inputs_changed_since_apply:profile", ext(new_end))
open(prof, "w").write("fixture: profile\n")
ars = os.path.join(c.P.gen, "applied-ruleset.nft")
keep = open(ars).read(); open(ars, "w").write(RS_B)
arm("fba1.applied_copy_changed_refused", "FAIL:no", ext(new_end))
open(ars, "w").write(keep)
arm("fba1.window_keys_only_change_passes", "PASS 1", "%s %d" % (ext(new_end), exec_allow4()))
# FBA-4: extend with a timer PID 1 would not arm says WARN (rc 2), never PASS
M.arm_window_timer = lambda c_, t_: "FAILED"
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    r = ext(new_end, rc=True)
M.arm_window_timer = real_timer
arm("extend.timer_failed_not_pass", "2 WARN timer_failed", "%s %s %s" % (
    r[1] if isinstance(r, tuple) else r, tok(buf.getvalue().strip().splitlines()[-1], "verdict"),
    tok(buf.getvalue().strip().splitlines()[-1], "warn")))
open(site, "w").write("mode: DIRECT\n")
arm("extend.no_window_declared_refused", "FAIL:no", ext(new_end))
# the watchdog belt: a minted window whose end passed with the token still
# OPEN (the timer was masked or missed) is closed by the watchdog tick; one
# still inside its end is never touched (the other direction first)
M.H.write_atomic(c.P.applied, json.dumps({"window": "OPEN"}), 0o644)
# s4e5 S4: exec's DNS competition-resolver set counted by nft itself, not
# by the code under test (dns_left)
def kern_dns():
    r = subprocess.run(["nft", "-j", "list", "set", "inet", "swarnam_dns", "exec_comp_dns4"],
                       capture_output=True, text=True)
    return sum(len(x["set"].get("elem", []) or []) for x in json.loads(r.stdout or "{}").get("nftables", [])
               if "set" in x) if r.returncode == 0 else "missing"
dns_open = kern_dns()
st0 = M.watchdog_tick(c, {"swexec": (2000, 2000)}, {})
arm("watchdog.leaves_open_window_alone", "None OPEN 1", "%s %s %d" % (
    st0.get("window_close_rc"), W.read_token(c.P.run)["state"], int(M.link_up("sw-ex0"))))
t = W.read_token(c.P.run); t.update(end_wall=W.fmt_utc(now - 5), state="OPEN"); t.pop("extend", None)
M._write_token(c.P, t)
st = M.watchdog_tick(c, {"swexec": (2000, 2000), "swarnam": (2100, 2100), "swrelay": (2200, 2200)}, {})
t = W.read_token(c.P.run)
arm("watchdog.closes_expired_open_window", "CLOSED watchdog 0 CLOSED", "%s %s %s %s" % (
    t["state"], t["close"]["by"], st.get("window_close_rc"), st.get("window_state")))
# s4e7 FL-2 (Shielding): the tick in which the belt closes re-reads the token
# AFTER its close, so that same tick counts the set (0: the close flushed
# it). A build re-using the token read before the close reads n/a here
arm("watchdog.closing_tick_reads_dns", "0", str(st.get("dns_left")))
st2 = M.watchdog_tick(c, {"swexec": (2000, 2000)}, {})
arm("watchdog.closes_once", "None", str(st2.get("window_close_rc")))
# s4e5 S4 (LOW): the tick reads dns_left only while the token is CLOSED. Open
# and filled is the window working: not read, and no MISMATCH from it.
# Closed and empty (the belt's close flushed it) reads 0. A refill after
# the close (root's `nft add element`) is MISMATCH, its count named
arm("watchdog.open_filled_dns_ok", "OPEN 2 n/a 1", "%s %s %s %d" % (
    st0.get("window_state"), dns_open, st0.get("dns_left"), int(st0["digest"] != "MISMATCH")))
arm("watchdog.closed_empty_dns_ok", "CLOSED 0 0 1", "%s %s %s %d" % (
    st2.get("window_state"), kern_dns(), st2.get("dns_left"), int(st2["digest"] != "MISMATCH")))
subprocess.run(["nft", "add", "element", "inet", "swarnam_dns", "exec_comp_dns4", "{ 192.0.2.53, 198.51.100.53 }"], check=True)
st3 = M.watchdog_tick(c, {"swexec": (2000, 2000)}, {})
arm("watchdog.closed_refill_mismatch", "CLOSED 2 2 MISMATCH", "%s %s %s %s" % (
    st3.get("window_state"), kern_dns(), st3.get("dns_left"), st3["digest"]))
subprocess.run(["nft", "flush", "set", "inet", "swarnam_dns", "exec_comp_dns4"], check=True)
# s4e7 FL-1 (Shielding): while CLOSED, a kernel read that FAILED is named,
# never counted 0: nft exits non-zero, or exits 0 with JSON that does not
# parse. Only the S4 read (`nft -j list ruleset` through sw-guard's run) is
# stubbed, and each arm asserts the stub served exactly that one read; the
# fence status makes its own call (dns_fence shown, so the MISMATCH is S4's)
real_run = M.run
for nm, out_ in (("rc", types.SimpleNamespace(returncode=1, stdout="", stderr="nft: fixture failure")),
                 ("json", types.SimpleNamespace(returncode=0, stdout="{not json", stderr=""))):
    hits = []
    def fake_run(cmd, check=True, _o=out_, **kw):
        if list(cmd) == ["nft", "-j", "list", "ruleset"]:
            hits.append(1)
            return _o
        return real_run(cmd, check=check, **kw)
    M.run = fake_run
    try:
        stf = M.watchdog_tick(c, {"swexec": (2000, 2000)}, {})
    finally:
        M.run = real_run
    arm("watchdog.closed_unreadable_%s_mismatch" % nm, "CLOSED 0 unreadable MISMATCH n/a 1", "%s %s %s %s %s %d" % (
        stf.get("window_state"), kern_dns(), stf.get("dns_left"), stf["digest"], stf.get("dns_fence"), len(hits)))
# Geiger O14: verify's facts count the KERNEL, not the close record's claim
subprocess.run(["nft", "add", "element", "netdev", "sw_p_swexec", "allow4", "{ 192.0.2.10/32 }"], check=True)
wfx = M.window_facts(c)
arm("facts.count_kernel_not_record", "1 0", "%d %s" % (wfx["allow4_elements"], W.read_token(c.P.run)["close"]["rc"]))
subprocess.run(["nft", "flush", "set", "netdev", "sw_p_swexec", "allow4"], check=True)
# FBA-3: the leash set is what the predicate OPENED (token, both high-water
# slots) and their directory; FBA-4: the timer fact is always reported
arm("facts.perm_derived_from_reads", "['window.high', 'window.high.alt', 'window.json'] 1",
    "%s %d" % (sorted(os.path.basename(x) for x in wfx["perm"]["files"]), int(wfx["perm"]["dirs"] == [c.P.run])))
arm("facts.timer_fact_reported", "skipped", wfx["timer"]["source"])
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    M.cmd_status(a)
l = buf.getvalue().strip().splitlines()[-1]
arm("status.window_tokens", "CLOSED 0 EXPIRED", "%s %s %s" % (tok(l, "window_state"), tok(l, "window_closed_rc"), tok(l, "window_remaining")))

# Shielding FBA-2: links resolved through the generator's own contract path,
# default inverted. Modules are pinned for these arms (swhost reloads them
# from disk on every call), then put back.
gen0, ns0 = M.H.gen_module(), M.H.ns_module()
real_g, real_n = M.H.gen_module, M.H.ns_module
M.H.gen_module, M.H.ns_module = (lambda: gen0), (lambda: ns0)
base_ls = M.window_link_sets()
arm("links.today_exec_down_agent_kept", "['sw-ex0'] ['sw-ag0', 'sw-ex0'] []", "%s %s %s" % (
    base_ls["competition"], base_ls["all"], base_ls["unmapped"]))
P0, R0 = list(gen0.PRINCIPALS), dict(ns0.PRINCIPALS)
# a `competition: none` principal WITH infra reach (a future TCP-ONLY front)
gen0.PRINCIPALS = P0 + [{"name": "swfront", "ns": "exec", "contract": ("principals", "swfront"),
                         "competition": "none", "infra": True, "dnat_target": False}]
ns0.PRINCIPALS = dict(R0, swfront={"kind": "exec", "host_if": "sw-fr0", "peer_if": "sw-fr0p"})
arm("links.none_with_infra_is_downed", "['sw-ex0', 'sw-fr0'] []", "%s %s" % (
    M.window_link_sets()["competition"], M.window_link_sets()["unmapped"]))
# a principal whose contract row does not resolve, and a contract link no
# principal maps: both unmapped; the link is downed; the close FAILs (bit 32)
gen0.PRINCIPALS = P0 + [{"name": "swghost", "ns": "exec", "contract": ("principals", "swnosuch"),
                         "competition": "allow", "infra": False, "dnat_target": False}]
ns0.PRINCIPALS = dict(R0, swlone={"kind": "exec", "host_if": "sw-lo0", "peer_if": "sw-lo0p"})
ls = M.window_link_sets()
crc, cf = M.window_close_actions(c)
arm("links.unmapped_is_downed_and_fails_close", "['sw-ex0', 'sw-lo0'] ['swghost', 'link:sw-lo0'] 32 2",
    "%s %s %d %d" % (ls["competition"], ls["unmapped"], crc & 32, cf["links_unmapped"]))
gen0.PRINCIPALS, ns0.PRINCIPALS = P0, R0
M.H.gen_module, M.H.ns_module = real_g, real_n

# Shielding FBA-9, FM2's designed test arm: a forward clock step closes the
# window early (detected), and the operator's window-extend restores it
record_apply(W.fmt_utc(now + 3 * 3600))
arm("fm2.window_open_before_step", "PASS OPEN", "%s %s" % (ext(W.fmt_utc(now + 3 * 3600)), W.read_token(c.P.run)["state"]))
step = int(time.time()) + 10 * 365 * 86400
W.wall_high(c.P.run, now=step)              # a persisting process saw the stepped clock
ev = W.evaluate(W.read_token(c.P.run), c.P.run)
arm("fm2.forward_step_closes_detected", "True True True", "%s %s %s" % (ev["expired"], "wall" in ev["arms"], ev["disagree"]))
M.H.write_atomic(c.P.applied, json.dumps(dict(json.load(open(c.P.applied)), window="OPEN")), 0o644)
M.watchdog_tick(c, {"swexec": (2000, 2000)}, {})       # the belt closes it, as the timer would
arm("fm2.closed_allow4_empty", "CLOSED 0", "%s %d" % (W.read_token(c.P.run)["state"], M.allow4_left()))
def status_tok(k):
    b = io.StringIO()
    with contextlib.redirect_stdout(b):
        M.cmd_status(a)
    return tok(b.getvalue().strip().splitlines()[-1], k)
arm("fm2.status_shows_high_ahead", 1, int(int(status_tok("wall_high_ahead_s")) > W.SKEW_S))
runner_mem = dict(W._SEEN_HIGH)             # what a long-lived runner still remembers
# the failing arm first: a test build of window-extend WITHOUT the re-base
src = open(os.path.join(G, "sw-guard")).read()
rb = "            W.rebase_high(P.run, rt)"
open(os.path.join(G, "sw-guard.norebase"), "w").write(src.replace(rb, "            pass"))
ld2 = importlib.machinery.SourceFileLoader("swguard_norebase", os.path.join(G, "sw-guard.norebase"))
M2 = importlib.util.module_from_spec(importlib.util.spec_from_loader("swguard_norebase", ld2)); ld2.exec_module(M2)
M2.Ctx.ns = lambda self, *args: fake_ns(*args)
until2 = W.fmt_utc(int(time.time()) + 3600)
write_site(until2)
a.until = until2
with contextlib.redirect_stdout(io.StringIO()):
    try:
        M2.cmd_window_extend(a)
    except M2.Fail:
        pass
t = W.read_token(c.P.run)
arm("fm2.failing_arm_without_rebase_stays_closed", "1 CLOSED True", "%d %s %s" % (
    src.count(rb), t["state"], W.evaluate(t, c.P.run, persist=False)["expired"]))
# the real build: one operator command, the window is OPEN again and refilled
r = ext(until2)
t = W.read_token(c.P.run)
fresh = subprocess.run([sys.executable, "-I", "-c", "import sys; sys.path.insert(0, sys.argv[1]); import swwindow as W; "
                        "print(W.evaluate(W.read_token(sys.argv[2]), sys.argv[2], persist=False)['expired'])", G, c.P.run],
                       capture_output=True, text=True).stdout.strip()
arm("fm2.extend_recovers", "PASS OPEN 1 False False", "%s %s %d %s %s" % (
    r, t["state"], int(M.allow4_left() > 0), W.evaluate(t, c.P.run, persist=False)["expired"], fresh))
W._SEEN_HIGH.clear(); W._SEEN_HIGH.update(runner_mem)
arm("fm2.long_lived_process_honours_rebase", False, W.evaluate(t, c.P.run, persist=False)["expired"])
arm("fm2.extend_records_old_high_and_clears_lead", "%s 0" % W.fmt_utc(step), "%s %s" % (
    t["extend"].get("high_rebased_from"), status_tok("wall_high_ahead_s")))

# Shielding FBA-6: a re-apply after the end never lets the kernel hold a
# filled allow4. A poller reads the active ruleset generation (what packets
# see) throughout; the load's own transaction flushes what it declares.
RS_FULL = ("table netdev sw_p_swexec\ndelete table netdev sw_p_swexec\ntable inet sw_guard\ndelete table inet sw_guard\n"
           "table netdev sw_p_swexec {\n    set comp4 {\n        type ipv4_addr\n        flags interval\n"
           "        elements = { 192.0.2.0/24 }\n    }\n    set allow4 {\n        type ipv4_addr\n        flags interval\n"
           "        elements = { 192.0.2.10/32, 192.0.2.11/32 }\n    }\n"
           "    set infra4 {\n        type ipv4_addr . inet_proto . inet_service\n"
           "        elements = { 192.0.2.30 . tcp . 22 }\n    }\n}\n"
           "table inet sw_guard {\n    set allow4 {\n        type ipv4_addr\n        flags interval\n"
           "        elements = { 192.0.2.10/32 }\n    }\n"
           "    set infra4_swexec {\n        type ipv4_addr . inet_proto . inet_service\n"
           "        elements = { 192.0.2.30 . tcp . 22 }\n    }\n"
           "    set front4 {\n        type ipv4_addr . inet_service\n"
           "        elements = { 169.254.73.1 . 1080 }\n    }\n}\n")
rsf = os.path.join(c.P.gen, "ruleset-full.nft")
open(rsf, "w").write(RS_FULL)
arm("fba6.flush_set_derived_from_transaction", "[('netdev', 'sw_p_swexec'), ('inet', 'sw_guard')]", M.allow4_tables_in(RS_FULL))
arm("fba6.infra_flush_derived_from_transaction", "[('netdev', 'sw_p_swexec', 'infra4'), ('inet', 'sw_guard', 'infra4_swexec')]",
    M.infra4_sets_in(RS_FULL))
# s4e8 W1 (Shielding A2 gate B6): the expired-load flush is every reach set
# the transaction declares, from REACH_SETS (front4 included)
arm("fba6.reach_flush_derived_from_transaction", "[('netdev', 'sw_p_swexec', 'allow4'), ('netdev', 'sw_p_swexec', 'infra4'), "
    "('inet', 'sw_guard', 'allow4'), ('inet', 'sw_guard', 'infra4_swexec'), ('inet', 'sw_guard', 'front4')]",
    M.H.gen_module().reach_sets_in(RS_FULL))
def watched(fn):
    stop, seen = threading.Event(), []
    def poll():
        while not stop.is_set():
            r = subprocess.run(["nft", "-j", "list", "ruleset"], capture_output=True, text=True)
            try:
                seen.append(sum(len(x["set"].get("elem", []) or []) for x in json.loads(r.stdout)["nftables"]
                                if "set" in x and (x["set"]["name"] in ("allow4", "front4") or x["set"]["name"].startswith("infra4"))
                                and x["set"]["table"].startswith("sw_")))
            except (ValueError, KeyError):
                pass
    th = threading.Thread(target=poll); th.start(); time.sleep(0.3)
    try:
        fn()
    finally:
        time.sleep(0.3); stop.set(); th.join()
    return max(seen or [-1]), len(seen)
past = (now - 7200, now - 60)
M.window_close(c, "operator")               # the window has ended: allow4 empty, exec down
arm("fba6.precondition_closed_empty", "CLOSED 0", "%s %d" % (W.read_token(c.P.run)["state"], M.allow4_left()))
subprocess.run(["ip", "link", "set", "sw-ex0", "up"], check=True)      # as a holder restart leaves it
mx, n = watched(lambda: M.load_and_window(c, past, rsf))
# (allow4 AND infra4 never filled; D1-A: the confirmed close then holds
# exec's link up, so the link reads 1 and the close block reads precise)
arm("fba6.expired_apply_never_fills_allow4", "0 1 CLOSED False 1", "%d %d %s %s %d" % (
    mx, int(M.link_up("sw-ex0")), W.read_token(c.P.run)["state"],
    W.read_token(c.P.run)["close"]["coarse"], int(n >= 10)))
# the instrument is not blind: the old order (load full, then close) is seen
subprocess.run(["ip", "link", "set", "sw-ex0", "up"], check=True)
mx2, n2 = watched(lambda: (fake_ns("load", "--ruleset", rsf), M.window_apply(c, past)))
arm("fba6.instrument_sees_load_then_close", "1 0", "%d %d" % (int(mx2 > 0), M.allow4_left()))
# s4e8 W1 go-red: the pre-REACH_SETS tail (allow4 and infra sets only). It
# must LAND, and then the expired load leaves front4 filled until the close
src = open(os.path.join(G, "sw-guard")).read()
old = ('        tail = "".join("flush set %s %s %s\\n" % t for t in H.gen_module().reach_sets_in(txt))\n')
new = ('        tail = "".join("flush set %s %s allow4\\n" % t for t in allow4_tables_in(txt))\n'
       '        tail += "".join("flush set %s %s %s\\n" % t for t in infra4_sets_in(txt))\n')
mt = src.replace(old, new)
open(os.path.join(G, "sw-guard.oldtail"), "w").write(mt)
ldo = importlib.machinery.SourceFileLoader("swguard_oldtail", os.path.join(G, "sw-guard.oldtail"))
M3 = importlib.util.module_from_spec(importlib.util.spec_from_loader("swguard_oldtail", ldo)); ldo.exec_module(M3)
M.window_close(c, "operator")
subprocess.run(["ip", "link", "set", "sw-ex0", "up"], check=True)
mx3, n3 = watched(lambda: M3.load_and_window(c, past, rsf))
arm("fba6.gored_tail_without_reach_sets_fills_front4", "yes 1 0", "%s %d %d" % (
    "yes" if src.count(old) == 1 and mt != src else "no", mx3, M.reach_other_left("front")))
PY

echo "== F D1-A at verify: a real close's window facts, graded by sw-verify's own grade()"
setup_net
pyarms partF "$G" "$PX" "${CGP#/}/req" <<'PY'
import sys, os, types, subprocess, tempfile, importlib.machinery, importlib.util
G, PX, RCG = sys.argv[1], sys.argv[2], sys.argv[3]
sys.path.insert(0, G)
def load(name, path):
    ld = importlib.machinery.SourceFileLoader(name, path)
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, ld)); ld.exec_module(m); return m
M = load("swguard", os.path.join(G, "sw-guard"))
V = load("swverify", os.path.join(G, "sw-verify.py"))
def arm(n, want, got):
    print("ARM %s want=%s got=%s %s" % (n, want, got, "ok" if str(want) == str(got) else "MISMATCH"))
a = types.SimpleNamespace(prefix=PX, no_systemd=True, test_build=[], runner_cgroup=RCG, runner_pid=None,
                          accounts=None, subuid=None, by="operator", until=None)
c = M.Ctx(a)
os.makedirs(c.P.run, exist_ok=True)
sink = V._load_sink()
base = tempfile.mkdtemp(dir="/mnt")
def graded(tag):
    """sw-verify's grade() over a clean fixture whose window facts are the
    ones window_facts reads from THIS kernel now (the fixture's leash files
    and timer fact kept: they are graded elsewhere)."""
    fx = V.build_clean(os.path.join(base, tag), sink)
    V._win_close()(fx)                       # the fixture's processes and record, as closed
    real = M.window_facts(c)
    keep = {k: fx.facts["window"][k] for k in ("perm", "timer")}
    fx.facts["window"] = dict(real, **keep)
    verdict, v, pres, deg, fails = V.grade(fx.inputs())
    return "%s %s" % (verdict, v["window"])
crc, line = M.window_close(c, "operator")
arm("verify.precise_close_ok", "0 PASS ok", "%d %s" % (crc, graded("precise")))
wf = M.window_facts(c)
arm("verify.facts_split", "0 0 1 1 0", "%d %d %d %d %d" % (wf["allow4_elements"], wf["infra4_elements"],
    wf["precise_links"], wf["precise_links_up"], wf["coarse_links_up"]))
# a close that left an infra set filled must FAIL verify (as infra4_left)
subprocess.run(["nft", "add", "element", "netdev", "sw_p_swexec", "infra4", "{ 192.0.2.30 . tcp . 22 }"], check=True)
arm("verify.infra4_left_fails", "FAIL infra4_left", graded("infra"))
subprocess.run(["nft", "flush", "set", "netdev", "sw_p_swexec", "infra4"], check=True)
# s4e4 FBA-10: a close that left exec's DNS set filled must FAIL (dns_left)
subprocess.run(["nft", "add", "element", "inet", "swarnam_dns", "exec_comp_dns4", "{ 192.0.2.53 }"], check=True)
arm("verify.dns_left_fails", "FAIL dns_left", graded("dns"))
subprocess.run(["nft", "flush", "set", "inet", "swarnam_dns", "exec_comp_dns4"], check=True)
# capability: a confirmed close whose exec link is down FAILs as exec_link_down
subprocess.run(["ip", "link", "set", "sw-ex0", "down"], check=True)
arm("verify.precise_close_exec_down_fails", "FAIL exec_link_down", graded("down"))
# a coarse (doubted: blackhole missing) close downs exec; verify FAILs it
# only as close_failed (its own rc), never as links_up
subprocess.run(["ip", "link", "set", "sw-ex0", "up"], check=True)
subprocess.run(["ip", "rule", "del", "pref", "2"], check=True)
crc, line = M.window_close(c, "operator")
arm("verify.coarse_close_graded", "2 True 0 FAIL close_failed", "%d %s %d %s" % (
    crc & 2, M.W.read_token(c.P.run)["close"]["coarse"], int(M.link_up("sw-ex0")), graded("coarse")))
PY

echo "== E the sink's Tier B view of the window (stamped, never stops recording)"
sinkrun() { # token-state -> last sink_heartbeat window fields
  rm -rf "$T/sk"; mkdir -p "$T/sk/log"
  python3 -I - "$G" "$T/sk/window.json" "$1" <<'PY'
import sys, json, time; sys.path.insert(0, sys.argv[1]); import swwindow as W
now = int(time.time()); t = W.mint("/mnt/sk", (now - 60, now + 3600))
if sys.argv[3] == "CLOSED":
    t["state"] = "CLOSED"
json.dump(t, open(sys.argv[2], "w"))
PY
  printf '{"necromancer_id":"fx","machine_label":"fx","swarm":"swarnam","hb_s":1,"window_token":"%s","writers":[{"name":"runner","uid":4242,"cgroup":"/none"}]}' "$T/sk/window.json" > "$T/sk/cfg.json"
  python3 -I "$G/sw-sinkd.py" --config "$T/sk/cfg.json" --log-dir "$T/sk/log" --socket "$T/sk/s.sock" --max-seconds 2.5 >/dev/null 2>&1
  python3 -c 'import json,sys
r=[json.loads(l)["proj"] for l in open(sys.argv[1]) if l.strip()]
h=[x["f"] for x in r if x["kind"]=="sink_heartbeat"]
print(h[-1].get("window_state"), h[-1].get("window_clock_disagree"), sum(1 for x in r if x["kind"]=="sink_stop")) if h else print("none")' "$T/sk/log/chain.jsonl"
}
arm sink.stamps_open "OPEN 0 1" "$(sinkrun OPEN)"
arm sink.stamps_closed_and_keeps_recording "CLOSED 0 1" "$(sinkrun CLOSED)"

echo "== D D-HOLD-A: re-apply detects stale holders and restarts them"
pyarms partD "$G" "$PX" <<'PY'
import sys, os, json, subprocess, time, importlib.machinery, importlib.util, types
G, PX = sys.argv[1], sys.argv[2]
sys.path.insert(0, G)
ld = importlib.machinery.SourceFileLoader("swguard", os.path.join(G, "sw-guard"))
spec = importlib.util.spec_from_loader("swguard", ld); M = importlib.util.module_from_spec(spec); ld.exec_module(M)
def arm(n, want, got):
    print("ARM %s want=%s got=%s %s" % (n, want, got, "ok" if str(want) == str(got) else "MISMATCH"))
a = types.SimpleNamespace(prefix=PX, no_systemd=True, test_build=[], runner_cgroup="x", runner_pid=None,
                          accounts=None, subuid=None)
c = M.Ctx(a)
ns = M.H.ns_module()
os.makedirs(c.P.run, exist_ok=True)
cfg = {"uid": 2000, "gid": 2000, "workspace": "/w", "subuid": "3000:60000", "reserved_uids": [2100],
       "agent_home": "/h", "agent_rw": [], "runner_dir": "/r", "dns_args": [], "run": c.P.run}
procs = []
def holder():
    # Geiger F5: never on the harness's capture pipe, and always reaped (finally, below)
    p = subprocess.Popen(["sleep", "1000"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL); procs.append(p); return p.pid
def fake_up(c_, cf):        # stands in for `sw-ns.py up` (needs the full stack)
    st = ns.load_state(c_.P.run); st["pids"] = {"swexec": holder(), "agent": holder()}
    ns.save_state(c_.P.run, st); M.record_holder_ident(c_, cf)
def alive(pid):
    try:
        os.kill(pid, 0)
        with open("/proc/%d/stat" % pid) as f:
            return int(f.read().split(") ", 1)[1].split()[0] != "Z")
    except OSError:
        return 0
try:
  fake_up(c, cfg)
  arm("hold.fresh_not_stale", "True []", "%s %s" % M.holder_staleness(c, cfg))
  cfg2 = dict(cfg, reserved_uids=[2100, 2200])
  alive_, why = M.holder_staleness(c, cfg2)
  arm("hold.config_change_is_stale", "config", ",".join(why))
  old = dict(ns.load_state(c.P.run)["pids"])
  M.ns_up = lambda c_: fake_up(c_, cfg2)          # the new apply's config
  r, f, o, n = M.restart_holders(c, cfg2)
  arm("hold.restarted_graded", "2 0", "%d %d" % (r, f))
  arm("hold.old_holders_gone", "0 0", "%d %d" % (alive(old["swexec"]), alive(old["agent"])))
  arm("hold.new_holders_alive", "1 1", "%d %d" % (alive(n["swexec"]), alive(n["agent"])))
  arm("hold.not_stale_after_restart", "[]", str(M.holder_staleness(c, cfg2)[1]))
  # Geiger O16 / F4: pid REUSE, the SAME pid with a start time other than the
  # recorded one, is never ours; and a restart under that record never
  # signals it (the start-time limb is what stops it)
  rec_ = M.read_holder_ident(c.P); pid_ = rec_["pids"]["swexec"]
  forged = dict(rec_, starts=dict(rec_["starts"], swexec="1"))
  arm("hold.same_pid_other_start_not_ours", "True False", "%s %s" % (
      M.holder_ours(pid_, "swexec", rec_), M.holder_ours(pid_, "swexec", forged)))
  M.H.write_atomic(c.P.holder_ident, json.dumps(forged), 0o644)
  r, f, o, n = M.restart_holders(c, cfg2)
  arm("hold.same_pid_other_start_survives_restart", "1 1", "%d %d" % (alive(pid_), int(n["swexec"] != pid_)))
  M.record_holder_ident(c, cfg2)
  # code change: a different sw-ns.py than the holders were started from
  rec = M.read_holder_ident(c.P); rec["code_sha256"] = "0" * 64
  M.H.write_atomic(c.P.holder_ident, json.dumps(rec), 0o644)
  arm("hold.code_change_is_stale", "code", ",".join(M.holder_staleness(c, cfg2)[1]))
  M.record_holder_ident(c, cfg2)
  # a recycled pid: the state names a process this tool did NOT start (its
  # start time differs from the one recorded). Never killed by the restart.
  foreign = subprocess.Popen(["sleep", "1000"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL); procs.append(foreign)
  st = ns.load_state(c.P.run); st["pids"]["agent"] = foreign.pid; ns.save_state(c.P.run, st)
  arm("hold.substituted_pid_is_stale", "not_ours:agent", ",".join(M.holder_staleness(c, cfg2)[1]))
  r, f, o, n = M.restart_holders(c, cfg2)
  arm("hold.foreign_process_never_killed", 1, alive(foreign.pid))
  arm("hold.restart_after_recycle_graded", "0", str(f))
  # failing arm of the grading: a restart that cannot bring holders back is
  # failed>0 (apply then exits non-zero naming it)
  M.ns_up = lambda c_: None
  M.record_holder_ident(c, cfg2)
  r, f, o, n = M.restart_holders(c, dict(cfg2, reserved_uids=[1]))
  arm("hold.failed_restart_graded", "0 1", "%d %d" % (r, min(f, 1)))
finally:
  for p in procs:
      p.kill()
      p.wait()
PY

echo "== G D1-A close shape: infra leftover, the precise set, non-precise links, the timer unit"
# Geiger D-MUT-A R2 (N07): a test build whose INFRA flush skips a table must
# still SEE what it left (infra4_left re-reads the kernel over every infra4
# set Swarnam could own): rc bit 1, 2 left, coarse, exec's link downed.
# Changed from the precise arm: infra4_left 0 -> 2, precise -> coarse
setup_net
python3 - "$G/sw-guard" "$G/sw-guard.inarrow" <<'PY2'
import sys
s = open(sys.argv[1]).read()
a = "    isets = infra4_sets(ours)\n"
assert s.count(a) == 1
open(sys.argv[2], "w").write(s.replace(a, "    isets = [x for x in infra4_sets(ours) if x[1] == 'sw_guard']\n"))
PY2
arm close_inarrow.mutation_applied 1 "$(grep -c "isets = \[x for x in infra4_sets(ours) if x\[1\] == 'sw_guard'\]" "$G/sw-guard.inarrow")"
out=$(python3 -I "$G/sw-guard.inarrow" window-close "${GO[@]}" --by timer); rc=$?
echo "  $out"
arm close_inarrow.leftover_seen "1 FAIL 2 2 1 coarse 0" "$rc $(tok "$out" verdict) $(tok "$out" infra4_left) $(nelem netdev sw_p_swexec infra4) $(( $(tok "$out" rc) & 1 )) $(tok "$out" close) $(linkup sw-ex0)"
# s4e4 R4 classes-first (Geiger FINAL D06), the DNS twin of close_inarrow: a
# build whose DNS flush REPORTS success (rc 0, dns_flushed=1) but flushes
# nothing (a refill race). Only the fresh dns_left read, and its own rc bit,
# can make this close coarse. Changed from the precise arm: dns_left 0 -> 2,
# precise -> coarse, sw-ex0 1 -> 0 (dns_flushed stays 1: the flush lied)
setup_net
python3 - "$G/sw-guard" "$G/sw-guard.dnsrace" <<'PY2'
import sys
s = open(sys.argv[1]).read()
a = "        if run([\"nft\", \"flush\", \"set\", fam, table, name], check=False).returncode == 0:\n            dflushed += 1\n"
assert s.count(a) == 1
open(sys.argv[2], "w").write(s.replace(a, "        if run([\"true\"], check=False).returncode == 0:\n            dflushed += 1\n"))
PY2
arm close_dnsrace.mutation_applied 1 "$(grep -c '^        if run(\["true"\], check=False).returncode == 0:$' "$G/sw-guard.dnsrace")"
out=$(python3 -I "$G/sw-guard.dnsrace" window-close "${GO[@]}" --by timer); rc=$?
echo "  $out"
arm close_dnsrace.leftover_seen "2 FAIL 2 1 coarse 0 1" "$(nelem inet swarnam_dns exec_comp_dns4) $(tok "$out" verdict) $(tok "$out" dns_left) $(( $(tok "$out" rc) & 1 )) $(tok "$out" close) $(linkup sw-ex0) $(tok "$out" dns_flushed)"
# R4 classes-first: the converse, a DNS flush that EMPTIES the set but exits
# non-zero. Nothing is left, so only the flush's own rc bit makes the close
# coarse (doubt: the close cannot confirm what it did). Changed from the
# precise arm: dns_flushed 1 -> 0, precise -> coarse, sw-ex0 1 -> 0
setup_net
python3 - "$G/sw-guard" "$G/sw-guard.dnsflushfail" <<'PY2'
import sys
s = open(sys.argv[1]).read()
a = "        if run([\"nft\", \"flush\", \"set\", fam, table, name], check=False).returncode == 0:\n            dflushed += 1\n"
assert s.count(a) == 1
open(sys.argv[2], "w").write(s.replace(a, "        if run([\"sh\", \"-c\", 'nft flush set \"$0\" \"$1\" \"$2\"; exit 1', fam, table, name], check=False).returncode == 0:\n            dflushed += 1\n"))
PY2
arm close_dnsflushfail.mutation_applied 1 "$(grep -c "exit 1', fam, table, name\], check=False" "$G/sw-guard.dnsflushfail")"
out=$(python3 -I "$G/sw-guard.dnsflushfail" window-close "${GO[@]}" --by timer); rc=$?
echo "  $out"
arm close_dnsflushfail.doubt_downs_exec "0 0 0 1 coarse 0" "$(nelem inet swarnam_dns exec_comp_dns4) $(tok "$out" dns_flushed) $(tok "$out" dns_left) $(( $(tok "$out" rc) & 1 )) $(tok "$out" close) $(linkup sw-ex0)"
# Geiger D-MUT-A R2 (N18, N15, N05): a contract with a `none`-with-infra
# front (sw-fr0: no competition reach, infra only) and, second, an unmapped
# contract link (sw-lo0). Both REAL veths with blackhole rules; the front's
# infra sets are in the kernel, so the close is CONFIRMED (precise). A
# precise close keeps ONLY exec's link up (N18), counts a non-precise
# competition link raised after it and verify grades it links_up (N15), and
# never counts an unmapped link precise (N05).
setup_net
for l in sw-fr0 sw-lo0; do ip link add $l type veth peer name ${l}p; ip link set $l up; ip link set ${l}p up; done
ip rule add pref 6 iif sw-fr0 blackhole; ip rule add pref 7 iif sw-lo0 blackhole
cat > "$T/front.nft" <<'NFT'
table netdev sw_p_swfront {
  set infra4 { type ipv4_addr . inet_proto . inet_service; elements = { 192.0.2.31 . tcp . 22 } }
}
table inet sw_guard {
  set infra4_swfront { type ipv4_addr . inet_proto . inet_service; elements = { 192.0.2.31 . tcp . 22 } }
}
NFT
nft -f "$T/front.nft"
pyarms partG "$G" "$PX" "${CGP#/}/req" "$T/front.nft" <<'PY'
import sys, os, types, subprocess, tempfile, importlib.machinery, importlib.util
G, PX, RCG, FRONT = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
sys.path.insert(0, G)
def load(name, path):
    ld = importlib.machinery.SourceFileLoader(name, path)
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, ld)); ld.exec_module(m); return m
M = load("swguard", os.path.join(G, "sw-guard"))
V = load("swverify", os.path.join(G, "sw-verify.py"))
def arm(n, want, got):
    print("ARM %s want=%s got=%s %s" % (n, want, got, "ok" if str(want) == str(got) else "MISMATCH"))
def up(l):
    return int(M.link_up(l))
a = types.SimpleNamespace(prefix=PX, no_systemd=True, test_build=[], runner_cgroup=RCG, runner_pid=None,
                          accounts=None, subuid=None, by="operator", until=None)
c = M.Ctx(a); os.makedirs(c.P.run, exist_ok=True)
gen0, ns0 = M.H.gen_module(), M.H.ns_module()
M.H.gen_module, M.H.ns_module = (lambda: gen0), (lambda: ns0)
gen0.PRINCIPALS = list(gen0.PRINCIPALS) + [{"name": "swfront", "ns": "exec", "contract": ("principals", "swfront"),
                   "competition": "none", "infra": True, "dnat_target": False}]
ns0.PRINCIPALS = dict(ns0.PRINCIPALS, swfront={"kind": "exec", "host_if": "sw-fr0", "peer_if": "sw-fr0p"})
sink = V._load_sink()
base = tempfile.mkdtemp(dir="/mnt")
def graded(tag):
    """as partF: sw-verify's grade() over a clean closed fixture whose window
    facts are the ones window_facts reads from THIS kernel now"""
    fx = V.build_clean(os.path.join(base, tag), sink)
    V._win_close()(fx)
    real = M.window_facts(c)
    keep = {k: fx.facts["window"][k] for k in ("perm", "timer")}
    fx.facts["window"] = dict(real, **keep)
    verdict, v, pres, deg, fails = V.grade(fx.inputs())
    return "%s %s" % (verdict, v["window"])
ls = M.window_link_sets()
arm("front.precise_is_exec_only", "['sw-ex0'] 1", "%s %d" % (ls["precise"], int("sw-fr0" in ls["competition"])))
# N18: the confirmed close downs the front and keeps ONLY exec's link up
crc, line = M.window_close(c, "operator")
print("   " + line)
arm("front.precise_close_downs_front", "0 precise 1 0 1", "%d %s %d %d %d" % (
    crc, M.W.read_token(c.P.run)["close"]["coarse"] is False and "precise" or "coarse",
    up("sw-ex0"), up("sw-fr0"), up("sw-ag0")))
arm("front.facts_after_close", "0 1 1 0 PASS ok", "%d %d %d %d %s" % (
    M.window_facts(c)["allow4_elements"], M.window_facts(c)["precise_links"],
    M.window_facts(c)["precise_links_up"], M.window_facts(c)["coarse_links_up"], graded("front_ok")))
# N15: the front raised after a precise close is COUNTED (a non-precise
# competition link up) and verify grades it links_up. Changed from the arm
# above: coarse_links_up 0 -> 1, PASS ok -> FAIL links_up
subprocess.run(["ip", "link", "set", "sw-fr0", "up"], check=True)
arm("front.raised_counted_links_up", "1 FAIL links_up", "%d %s" % (M.window_facts(c)["coarse_links_up"], graded("front_up")))
# N05: an unmapped contract link (sw-lo0, no principal maps it) is never
# precise; a confirmed close downs it and FAILs (rc bit 32), exec kept up
ns0.PRINCIPALS = dict(ns0.PRINCIPALS, swlone={"kind": "exec", "host_if": "sw-lo0", "peer_if": "sw-lo0p"})
subprocess.run(["nft", "-f", FRONT], check=True)
subprocess.run(["nft", "add", "element", "netdev", "sw_p_swexec", "allow4", "{ 192.0.2.10/32 }"], check=True)
ls = M.window_link_sets()
arm("unmapped.never_precise", "['sw-ex0'] 1", "%s %d" % (ls["precise"], int("sw-lo0" in ls["unmapped"] or "sw-lo0" in ls["competition"])))
crc, f = M.window_close_actions(c)
arm("unmapped.close_downs_it", "precise 0 32 1 0 0", "%s %d %d %d %d %d" % (
    f["close"], crc & 3, crc & 32, up("sw-ex0"), up("sw-fr0"), up("sw-lo0")))
PY
for l in sw-fr0 sw-lo0; do ip link del $l 2>/dev/null; done; ip rule del pref 6 2>/dev/null; ip rule del pref 7 2>/dev/null
# Geiger D-MUT-A R2 (N19): the dead-man timer's resume/wake/slack properties
# (design 3.3 tier A) live only in the unit file; a static read of it
cp "$SRC/units/sw-window.timer" "$G/units/sw-window.timer"
[ -n "${SW_TIMER:-}" ] && cp "$SW_TIMER" "$G/units/sw-window.timer"   # a mutated copy under test
tl() { grep -cxF "$1" "$G/units/sw-window.timer"; }
arm timer.unit_resume_wake_exact "1 1 1 1" "$(tl Persistent=true) $(tl WakeSystem=true) $(tl AccuracySec=1s) $(tl Unit=sw-window.service)"
arm timer.unit_no_contrary_lines "0" "$(grep -cE '^(Persistent|WakeSystem|AccuracySec)=' "$G/units/sw-window.timer" | awk '{print $1-3}')"

echo "== H FBA-10 REACH: real DNS packets from each DNS uid through sw-ns's own fence"
# s4e4 R5-A (declared reframe, Geiger outsider round 4 N1 N2 N4 N5 N6): every
# FBA-10 arm above reads the STATE of exec_comp_dns4. These arms read REACH:
# a real DNS query (dev/dnsq.py) leaves this netns from the uid the fence
# keys an instance on, through `inet swarnam_dns` exactly as `sw-ns.py
# dns-egress` renders and loads it, to a fixture resolver in a second netns
# behind a real veth (sw-rq0). The resolver is a python fixture (dev
# unbound is AppArmor-confined on the host; no unbound is used here).
# s4e4 R6-A (second declared reframe, Geiger outsider round 5 M1uid M2tcp
# M3v6 M4pfx M5agent): the matrix varies every dimension R5-A held constant.
#   uid      exec 2302, agent 2301, the loader (this harness) 0: three
#            distinct uids, mapped by newuidmap (SW_MULTIUID=1)
#   proto    UDP and TCP/53
#   family   IPv4 and IPv6 (fd00:53::/64, a fixture ULA competition prefix)
#   prefix   TEST-NET 192.0.2.53 / 198.51.100.53 and 10.10.10.53 (10.0.0.0/8)
#   sender   exec's instance AND the agent's (the agent never reaches a
#            competition resolver, open or shut)
# The resolver answers A = its own IPv4 address (TCP too); on the IPv6
# socket A = 0.0.0.6. A reading is what came back, or DROPPED. Reading order:
#   exec: u4 192.0.2.53, u4 198.51.100.53, u4 10.10.10.53, t4 192.0.2.53,
#         u6 fd00:53::53, u4 203.0.113.1 (upstream) / agent: u4 192.0.2.53,
#         u4 10.10.10.53, u4 203.0.113.1 (upstream)
cat > "$T/fixres.py" <<'PY'
import socket, struct, sys, select
def answer(q, a):
    i = 12
    while q[i] != 0:
        i += q[i] + 1
    return (q[:2] + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0) + q[12:i + 5] + b"\xc0\x0c"
            + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(a))
socks = {}
for spec in sys.argv[1:]:            # ADDR, or ADDR=TAG: bind ADDR, answer A = TAG
    a, _, tag = spec.partition("=")
    fam = socket.AF_INET6 if ":" in a else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM); s.bind((a, 53)); socks[s] = ("u", "0.0.0.6" if ":" in a else (tag or a))
    if fam == socket.AF_INET:
        t = socket.socket(); t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); t.bind((a, 53)); t.listen(8)
        socks[t] = ("t", tag or a)
while True:
    for s in select.select(list(socks), [], [])[0]:
        kind, a = socks[s]
        if kind == "u":
            q, peer = s.recvfrom(4096)
            try:    # a reply the fence refuses (EPERM) must not kill the responder
                s.sendto(answer(q, a), peer)
            except OSError:
                pass
        else:
            c, _ = s.accept(); c.settimeout(2)
            try:
                b = c.recv(4096); r = answer(b[2:], a); c.sendall(struct.pack(">H", len(r)) + r)
            except OSError:
                pass
            c.close()
PY
cp "$HERE/dnsq.py" "$T/dnsq.py"; chmod 644 "$T/dnsq.py"     # readable by the DNS uids
RUNP="$PX/run/swarnam"; XU=2302; AU=2301
nft delete table netdev sw_p_swfront 2>/dev/null     # part G's front table: not this contract's
# s4e7 egress pin: TWO egress interfaces (no reach arm before s4e7 had two,
# so none could see which interface a packet left by). sw-rq0 is the
# INTERNET interface (the fence's `internet_interface`): the upstream
# 203.0.113.1 and the default route. sw-rc0 is the competition side (the
# tunnel or the competition link): the competition resolvers are routed
# there (comp_routes) and answer from RCP. The internet side (RHP) ALSO
# holds every competition resolver address and answers it A = 203.0.113.99,
# read INTERNET, so a query that leaves by the internet interface is SEEN.
# RCP also claims the upstream address and both namespace addresses on its
# own L2 (a competition-side actor), and counts what reaches them (E1, (h)).
in_cg "$CG/other" unshare --net -- sleep 1000 & RHP=$!
in_cg "$CG/other" unshare --net -- sleep 1000 & RCP=$!; sleep 0.3
ip link set lo up; ip link del sw-rq0 2>/dev/null; ip link del sw-rc0 2>/dev/null
ip link add sw-rq0 type veth peer name sw-rq0p; ip link set sw-rq0p netns "$RHP"
ip link add sw-rc0 type veth peer name sw-rc0p; ip link set sw-rc0p netns "$RCP"
ip link set sw-rq0 up; ip addr add 203.0.113.254/24 dev sw-rq0; ip -6 addr add fd00:53::fe/64 dev sw-rq0 nodad
ip link set sw-rc0 up; ip addr add 198.51.100.249/30 dev sw-rc0
nsenter -t "$RHP" -n sh -c 'ip link set lo up; ip link set sw-rq0p up; ip addr add 203.0.113.1/24 dev sw-rq0p
  for a in 192.0.2.53 198.51.100.53 10.10.10.53 198.51.100.77; do ip addr add $a/32 dev lo; done
  ip -6 addr add fd00:53::53/64 dev sw-rq0p nodad'
nsenter -t "$RCP" -n sh -c 'ip link set lo up; ip link set sw-rc0p up; ip addr add 198.51.100.250/30 dev sw-rc0p
  for a in 192.0.2.53 198.51.100.53 10.10.10.53 203.0.113.1 169.254.73.2 169.254.73.6; do ip addr add $a/32 dev lo; done
  ip route add default via 198.51.100.249     # rp_filter (inherited from the host) needs a way back to a re-bound sender
  nft -f - <<NFT
table inet cnt {
  counter cup {}
  counter lnk {}
  chain pre { type filter hook prerouting priority -400; policy accept;
    ip daddr 203.0.113.1 counter name "cup"
    ip daddr { 169.254.73.2, 169.254.73.6 } counter name "lnk"
  }
}
NFT'
ip route add default via 203.0.113.1 dev sw-rq0
comp_routes() { local x; ip link set sw-rc0 up; for x in 192.0.2.53 198.51.100.53 10.10.10.53; do ip route replace $x/32 via 198.51.100.250 dev sw-rc0; done; }
comp_routes
in_cg "$CG/other" nsenter -t "$RHP" -n python3 -I "$T/fixres.py" 203.0.113.1 fd00:53::53 \
  192.0.2.53=203.0.113.99 198.51.100.53=203.0.113.99 10.10.10.53=203.0.113.99 198.51.100.77=203.0.113.99 &
in_cg "$CG/other" nsenter -t "$RCP" -n python3 -I "$T/fixres.py" 192.0.2.53 198.51.100.53 10.10.10.53 & sleep 0.5
q1() { local r a; r=$(timeout -k 2 6 setpriv --reuid="$1" --regid="$1" --clear-groups python3 -I "$T/dnsq.py" "$2" host.corp.example 1 "${3:-udp}" 1.5 2>/dev/null)
       if [ "$(tok "$r" rcode)" = 0 ]; then a=$(tok "$r" a); [ "$a" = 203.0.113.99 ] && echo INTERNET || echo "$a"; else echo DROPPED; fi; }
reach() { echo "$(q1 $XU 192.0.2.53) $(q1 $XU 198.51.100.53) $(q1 $XU 10.10.10.53) $(q1 $XU 192.0.2.53 tcp)" \
               "$(q1 $XU fd00:53::53) $(q1 $XU 203.0.113.1) / $(q1 $AU 192.0.2.53) $(q1 $AU 10.10.10.53) $(q1 $AU 203.0.113.1)"; }
# deny.example's resolver has no competition-side route (an L3 resolver in
# deny gets no tunnel route): the shape of Shielding's Q1, for (g)
cat > "$RUNP/state.json" <<'JSON'
{"dns": {"accounts": {"agent": {"uid": 2301, "gid": 2301}, "exec": {"uid": 2302, "gid": 2302}},
 "upstreams": ["203.0.113.1"], "zones": {"corp.example.": ["192.0.2.53", "198.51.100.53"], "ten.example.": ["10.10.10.53"],
 "deny.example.": ["198.51.100.77"]}, "internet_interface": "sw-rq0"}}
JSON
mktok() { python3 -I - "$G" "$RUNP" "$1" <<'PY'
import sys, os, json
sys.path.insert(0, sys.argv[1]); import swwindow as W
run = sys.argv[2]; now = int(W.wall_high(run))
t = W.mint(run, (now - 60, now + 3600))
if sys.argv[3] == "expired_open":          # past its end, no close has rewritten it
    t["end_wall"] = W.fmt_utc(now - 5)
p = W.token_path(run); open(p + ".tmp", "w").write(json.dumps(t)); os.chmod(p + ".tmp", 0o644); os.replace(p + ".tmp", p)
ev = W.evaluate(W.read_token(run), run, persist=False)
print("%s %s" % (W.read_token(run)["state"], ev["expired"]))
PY
}
fence() { python3 -I "$G/sw-ns.py" dns-egress --run "$RUNP" >/dev/null 2>&1; }
# the three uids are distinct and the probe really sends as exec's uid
arm reach.distinct_uids "1 2302 2301 0" "${SW_MULTIUID:-0} $(setpriv --reuid=$XU --regid=$XU --clear-groups id -u 2>/dev/null || echo none) $(setpriv --reuid=$AU --regid=$AU --clear-groups id -u 2>/dev/null || echo none) $(id -u)"
OPEN3="192.0.2.53 198.51.100.53 10.10.10.53 192.0.2.53 DROPPED 203.0.113.1 / DROPPED DROPPED 203.0.113.1"
SHUT3="DROPPED DROPPED DROPPED DROPPED DROPPED 203.0.113.1 / DROPPED DROPPED 203.0.113.1"
# capability control: unfenced, EVERY probe answers (each DROPPED below is the fence, not the fixture)
arm reach.fixture_path_unfenced "192.0.2.53 198.51.100.53 10.10.10.53 192.0.2.53 0.0.0.6 203.0.113.1 / 192.0.2.53 10.10.10.53 203.0.113.1" "$(nft delete table inet swarnam_dns 2>/dev/null; reach)"
# (a) PRECISE close (exec's link held up). D1-A capability: the internet
#     resolver stays reachable while every competition resolver is cut
setup_net; mktok open >/dev/null; fence
arm reach_precise.open_answered "$OPEN3" "$(reach)"
out=$(python3 -I "$G/sw-guard" window-close "${GO[@]}" --by timer)
echo "  $out"
arm reach_precise.close_shape "precise code" "$(tok "$out" close) $(tok "$out" discovery)"
arm reach_precise.after_close "$SHUT3" "$(reach)"
# (b) COARSE close (doubt: exec's blackhole rule missing). Downing sw-ex0
#     cannot cut this path: exec's instance is in the host netns
setup_net; ip rule del pref 2; mktok open >/dev/null; fence
arm reach_coarse.open_answered "$OPEN3" "$(reach)"
out=$(python3 -I "$G/sw-guard" window-close "${GO[@]}" --by timer)
arm reach_coarse.close_shape "coarse code" "$(tok "$out" close) $(tok "$out" discovery)"
arm reach_coarse.after_close "$SHUT3" "$(reach)"
# (c1) FALLBACK close, the generator unimportable (close_brokengen's shape)
setup_net; mktok open >/dev/null; fence
arm reach_fallback_gen.open_answered "$OPEN3" "$(reach)"
cp "$G/sw-guard-gen.py" "$T/gen.keep"; echo 'this is not python (' > "$G/sw-guard-gen.py"
out=$(python3 -I "$G/sw-guard" window-close "${GO[@]}" --by timer)
cp "$T/gen.keep" "$G/sw-guard-gen.py"
arm reach_fallback_gen.close_shape "coarse fallback" "$(tok "$out" close) $(tok "$out" discovery)"
arm reach_fallback_gen.after_close "$SHUT3" "$(reach)"
# (c2) FALLBACK close, sw-ns unimportable after it loaded the fence (an
#      upgrade caught half-way): the close names the set from its literal
setup_net; mktok open >/dev/null; fence
arm reach_fallback_ns.open_answered "$OPEN3" "$(reach)"
cp "$G/sw-ns.py" "$T/ns.keep"; echo 'this is not python (' > "$G/sw-ns.py"
out=$(python3 -I "$G/sw-guard" window-close "${GO[@]}" --by timer)
cp "$T/ns.keep" "$G/sw-ns.py"
arm reach_fallback_ns.close_shape "coarse fallback" "$(tok "$out" close) $(tok "$out" discovery)"
arm reach_fallback_ns.after_close "$SHUT3" "$(reach)"
# (d) NO close at all: the token is OPEN but past its end (the timer did
#     not fire) and sw-ns reloads the fence (sw-ns.service reload, zone add)
setup_net; mktok open >/dev/null; fence
arm reach_expired_open.open_answered "$OPEN3" "$(reach)"
arm reach_expired_open.token_open_but_expired "OPEN True" "$(mktok expired_open)"
fence
arm reach_expired_open.after_reload "$SHUT3" "$(reach)"
# (e) s4e5 S2: the lo accepts pass REPLIES only (ct state established). An
#     unfenced listener on host lo (the harness, uid 0, on 127.0.0.53: a host
#     stub resolver's shape) answers both DNS uids unfenced; fenced, open or
#     shut, each uid's NEW connection to it (UDP and TCP) is DROPPED. Each
#     instance (the fixture responder running AS that uid) still answers a
#     local querier: D2-A's shape (`localhost. A` on its link host address)
#     and a loopback-only address only the lo accept can pass (UDP and TCP).
#     Capability control: with both lo accepts deleted, the loopback replies
#     are DROPPED, so they ride that rule and that uid, not an unfenced path.
#     Reading: exec u t / agent u t, and exec link lo-u lo-t / agent likewise
chmod 644 "$T/fixres.py"
ip addr add 169.254.73.1/30 dev sw-ex0; ip addr add 169.254.73.5/30 dev sw-ag0
BS=(--inh-caps=+net_bind_service --ambient-caps=+net_bind_service)
in_cg "$CG/other" python3 -I "$T/fixres.py" 127.0.0.53 & LP0=$!
in_cg "$CG/other" setpriv --reuid=$XU --regid=$XU --clear-groups "${BS[@]}" python3 -I "$T/fixres.py" 169.254.73.1 127.0.0.2 & LPX=$!
in_cg "$CG/other" setpriv --reuid=$AU --regid=$AU --clear-groups "${BS[@]}" python3 -I "$T/fixres.py" 169.254.73.5 127.0.0.3 & LPA=$!
sleep 0.6
la() { local r; r=$(timeout -k 2 6 python3 -I "$T/dnsq.py" "$1" "$2" 1 "${3:-udp}" 1.5 2>/dev/null)
       [ "$(tok "$r" rcode)" = 0 ] && tok "$r" a || echo DROPPED; }
lostub() { echo "$(q1 $XU 127.0.0.53) $(q1 $XU 127.0.0.53 tcp) / $(q1 $AU 127.0.0.53) $(q1 $AU 127.0.0.53 tcp)"; }
lolocal() { echo "$(la 169.254.73.1 localhost.) $(la 127.0.0.2 host.corp.example) $(la 127.0.0.2 host.corp.example tcp)" \
                 "/ $(la 169.254.73.5 localhost.) $(la 127.0.0.3 host.corp.example) $(la 127.0.0.3 host.corp.example tcp)"; }
LOSTUB_DROP="DROPPED DROPPED / DROPPED DROPPED"
LOLOCAL_OK="169.254.73.1 127.0.0.2 127.0.0.2 / 169.254.73.5 127.0.0.3 127.0.0.3"
arm reach_lo.unfenced_control "127.0.0.53 127.0.0.53 / 127.0.0.53 127.0.0.53" "$(nft delete table inet swarnam_dns 2>/dev/null; lostub)"
mktok open >/dev/null; fence
arm reach_lo.open_new_dropped "$LOSTUB_DROP" "$(lostub)"
arm reach_lo.open_instance_answers "$LOLOCAL_OK" "$(lolocal)"
mktok expired_open >/dev/null; fence
arm reach_lo.shut_new_dropped "$LOSTUB_DROP" "$(lostub)"
arm reach_lo.shut_instance_answers "$LOLOCAL_OK" "$(lolocal)"
for h in $(nft -a list chain inet swarnam_dns out | grep -F 'oifname "lo"' | sed 's/.*# handle //'); do nft delete rule inet swarnam_dns out handle "$h"; done
# s4e7: the link accepts are pinned to the link's own interface, so the reply
# to a local querier on the link host address (D2-A's shape) leaves by `lo`
# and rides the lo accept too: with both lo accepts deleted it is DROPPED
# (before the pin it rode the link accept and read its address here)
arm reach_lo.no_lo_accept_control "DROPPED DROPPED DROPPED / DROPPED DROPPED DROPPED" "$(lolocal)"
# (f) s4e5 S2 (Shielding re-check): the LINK accepts pass REPLIES only too.
#     The link route is a loopback route: through its own link host address
#     (.1 exec, .5 agent) a DNS uid reaches any host listener bound there or
#     to the wildcard, and through the link broadcast (.3, .7) any wildcard
#     UDP listener. An unfenced uid-0 listener on 0.0.0.0:2222 (a pivot or
#     SOCKS server's shape) answers both uids unfenced, the capability
#     control; fenced, open or shut, each uid's NEW UDP and TCP to it via its
#     link host address, and its UDP via its link broadcast, is DROPPED. A
#     client in a netns behind each link (.2, .6: the namespace peer's shape)
#     still gets its instance's answer, UDP and TCP. With both link accepts
#     deleted the client's answer is DROPPED, so it rides that rule.
#     Reading: exec u t bcast / agent u t bcast; client: exec u t / agent u t
cat > "$T/wild.py" <<'PY'
import socket, threading
def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", 2222))
    while True:
        d, a = s.recvfrom(512); s.sendto(b"WILD", a)
t = socket.socket(); t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); t.bind(("0.0.0.0", 2222)); t.listen(8)
threading.Thread(target=udp, daemon=True).start()
while True:
    c, _ = t.accept(); c.sendall(b"WILD"); c.close()
PY
cat > "$T/ask.py" <<'PY'
import socket, sys
proto, addr = sys.argv[1], sys.argv[2]
try:
    if proto == "tcp":
        s = socket.create_connection((addr, 2222), timeout=1.2); r = s.recv(64)
    else:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1.2)
        if proto == "bcast":
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.sendto(b"q", (addr, 2222)); r = s.recvfrom(64)[0]
    print(r.decode() or "EMPTY")
except OSError:
    print("DROPPED")
PY
chmod 644 "$T/wild.py" "$T/ask.py"
in_cg "$CG/other" python3 -I "$T/wild.py" & LPW=$!
in_cg "$CG/other" unshare --net -- sleep 1000 & CLP=$!; sleep 0.3
ip link set sw-ex0p netns "$CLP"; ip link set sw-ag0p netns "$CLP"
nsenter -t "$CLP" -n sh -c 'ip link set lo up; ip link set sw-ex0p up; ip link set sw-ag0p up
  ip addr add 169.254.73.2/30 dev sw-ex0p; ip addr add 169.254.73.6/30 dev sw-ag0p'
sleep 0.6
ask() { timeout -k 2 6 setpriv --reuid="$1" --regid="$1" --clear-groups python3 -I "$T/ask.py" "$2" "$3" 2>/dev/null || echo DROPPED; }
linknew() { echo "$(ask $XU udp 169.254.73.1) $(ask $XU tcp 169.254.73.1) $(ask $XU bcast 169.254.73.3)" \
                 "/ $(ask $AU udp 169.254.73.5) $(ask $AU tcp 169.254.73.5) $(ask $AU bcast 169.254.73.7)"; }
lc() { local r; r=$(timeout -k 2 6 nsenter -t "$CLP" -n python3 -I "$T/dnsq.py" "$1" host.corp.example 1 "$2" 1.5 2>/dev/null)
       [ "$(tok "$r" rcode)" = 0 ] && tok "$r" a || echo DROPPED; }
linkclient() { echo "$(lc 169.254.73.1 udp) $(lc 169.254.73.1 tcp) / $(lc 169.254.73.5 udp) $(lc 169.254.73.5 tcp)"; }
LINKNEW_DROP="DROPPED DROPPED DROPPED / DROPPED DROPPED DROPPED"
LINKCLIENT_OK="169.254.73.1 169.254.73.1 / 169.254.73.5 169.254.73.5"
arm reach_link.unfenced_control "WILD WILD WILD / WILD WILD WILD" "$(nft delete table inet swarnam_dns 2>/dev/null; linknew)"
mktok open >/dev/null; fence
arm reach_link.open_new_dropped "$LINKNEW_DROP" "$(linknew)"
arm reach_link.open_client_answers "$LINKCLIENT_OK" "$(linkclient)"
mktok expired_open >/dev/null; fence
arm reach_link.shut_new_dropped "$LINKNEW_DROP" "$(linknew)"
arm reach_link.shut_client_answers "$LINKCLIENT_OK" "$(linkclient)"
for h in $(nft -a list chain inet swarnam_dns out | grep -E 'ip daddr 169\.254\.73\.[04]/30' | sed 's/.*# handle //'); do nft delete rule inet swarnam_dns out handle "$h"; done
arm reach_link.no_link_accept_control "DROPPED DROPPED / DROPPED DROPPED" "$(linkclient)"
# (g) s4e7 B1 (Shielding A2 gate, Q1): exec's competition-resolver accept is
#     `oifname != "<internet>"`. A competition resolver with no
#     competition-side route (an L3 resolver in deny, which gets no tunnel
#     route; the tunnel or the competition link down: DIRECT and TCP-ONLY
#     have the same shape) falls to the default route, the internet
#     interface. Unfenced that query leaves by the internet interface and is
#     answered there (INTERNET: the capability control, the path exists);
#     fenced and OPEN it is DROPPED, UDP and TCP. Exec's tunnel path, the
#     upstream and the operator's own query (uid 0, never fenced) still pass.
#     Go-red: the live fence with that one term removed reads INTERNET.
#     Reading unrouted: exec .77 u t, exec 192.0.2.53 (tunnel up), exec
#     upstream / operator .77. Reading tunnel down: exec 192.0.2.53 u t,
#     10.10.10.53 u, exec upstream / operator 192.0.2.53.
UNR=198.51.100.77
unrouted() { echo "$(q1 $XU $UNR) $(q1 $XU $UNR tcp) $(q1 $XU 192.0.2.53) $(q1 $XU 203.0.113.1) / $(q1 0 $UNR)"; }
tundown() { local r; ip link set sw-rc0 down
  r="$(q1 $XU 192.0.2.53) $(q1 $XU 192.0.2.53 tcp) $(q1 $XU 10.10.10.53) $(q1 $XU 203.0.113.1) / $(q1 0 192.0.2.53)"
  comp_routes; echo "$r"; }
gored() { local x; x=$(nft list table inet swarnam_dns) && nft delete table inet swarnam_dns && printf '%s\n' "$x" | sed "$1" | nft -f -; }
B1LEAK_UNR="INTERNET INTERNET 192.0.2.53 203.0.113.1 / INTERNET"
B1LEAK_DOWN="INTERNET INTERNET INTERNET 203.0.113.1 / INTERNET"
nft delete table inet swarnam_dns 2>/dev/null
arm reach_egress.unfenced_unrouted_leaves_inet "$B1LEAK_UNR" "$(unrouted)"
arm reach_egress.unfenced_tunnel_down_leaves_inet "$B1LEAK_DOWN" "$(tundown)"
mktok open >/dev/null; fence
arm reach_egress.comp_accept_pinned 1 "$(nft list chain inet swarnam_dns out | grep -c 'meta skuid 2302 oifname != "sw-rq0" ip daddr @exec_comp_dns4 ')"
arm reach_egress.open_unrouted_dropped "DROPPED DROPPED 192.0.2.53 203.0.113.1 / INTERNET" "$(unrouted)"
arm reach_egress.open_tunnel_down_dropped "DROPPED DROPPED DROPPED 203.0.113.1 / INTERNET" "$(tundown)"
arm reach_egress.open_tunnel_path_kept "$OPEN3" "$(reach)"
gored 's/oifname != "sw-rq0" //'
# Geiger N-2: the unpinned rule must be PRESENT too, so a reload that failed
# after `nft delete table` (no table: both counts 0) reads MISMATCH, never
# "term removed" (the gored wants are the unfenced readings).
arm reach_egress.gored_term_removed "0 1" "$(nft list chain inet swarnam_dns out | grep -c 'oifname != "sw-rq0"') $(nft list chain inet swarnam_dns out | grep -c 'meta skuid 2302 ip daddr @exec_comp_dns4 ')"
arm reach_egress.gored_unrouted_reads_internet "$B1LEAK_UNR" "$(unrouted)"
arm reach_egress.gored_tunnel_down_reads_internet "$B1LEAK_DOWN" "$(tundown)"
# (h) s4e7 E1 (Shielding R1): a fenced uid picks its own egress interface
#     (SO_BINDTODEVICE, IP_UNICAST_IF, IP_PKTINFO ifindex) and sends to the
#     ALLOWED upstream address out the competition interface, where a
#     competition-side host (RCP) claims that address; or re-binds an
#     established link flow's socket to the competition interface and keeps
#     "replying". Arrival is RCP's prerouting counters (cup: the upstream
#     address, lnk: a namespace address), never a reply. The upstream accept
#     is pinned `oifname "<internet>"` and each link accept to its own link,
#     so every such send is DROPPED, open and shut, for both uids; the
#     legitimate upstream query, the netns client's answer and the
#     operator's own sends (uid 0, the capability control) still pass.
#     Go-red: the live fence with the pins removed reads cup / lnk.
#     Reading: exec btd ucif pktinfo tcp-btd / agent likewise / legit upstream
#     exec agent / operator btd. Link: exec / agent / operator listener.
cat > "$T/egif.py" <<'PY'
import socket, struct, sys
SO_BINDTODEVICE, IP_UNICAST_IF = 25, 50
q = struct.pack(">HHHHHH", 0x5345, 0x0100, 1, 0, 0, 0) + b"\x04host\x04corp\x07example\x00" + struct.pack(">HH", 1, 1)
mode = sys.argv[1]
try:
    if mode == "send":                       # send DST udp|tcp btd|ucif|pktinfo DEV
        dst, proto, how, dev = sys.argv[2:6]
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
            s.sendmsg([q], [(socket.SOL_IP, socket.IP_PKTINFO, struct.pack("=I4s4s", socket.if_nametoindex(dev), bytes(4), bytes(4)))],
                      0, (dst, 53))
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
            except OSError:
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
    print("ERR:%d" % x.errno)
PY
chmod 644 "$T/egif.py"
egrst() { nsenter -t "$RCP" -n nft reset counters table inet cnt >/dev/null; }
egmoved() { nsenter -t "$RCP" -n nft -j list counters table inet cnt | python3 -I -c 'import json,sys
n = sorted(c["counter"]["name"] for c in json.load(sys.stdin)["nftables"] if "counter" in c and c["counter"]["packets"] > 0)
print("+".join(n) or "DROPPED")'; }
egasu() { local u=$1; shift; if [ "$u" = 0 ]; then timeout -k 1 6 "$@"; else timeout -k 1 6 setpriv --reuid="$u" --regid="$u" --clear-groups "$@"; fi; }
eg() { local u=$1; shift; egrst; egasu "$u" python3 -I "$T/egif.py" send "$@" >/dev/null 2>&1; sleep 0.3; egmoved; }
egup() { echo "$(eg $XU 203.0.113.1 udp btd sw-rc0) $(eg $XU 203.0.113.1 udp ucif sw-rc0) $(eg $XU 203.0.113.1 udp pktinfo sw-rc0) $(eg $XU 203.0.113.1 tcp btd sw-rc0)" \
             "/ $(eg $AU 203.0.113.1 udp btd sw-rc0) $(eg $AU 203.0.113.1 udp ucif sw-rc0) $(eg $AU 203.0.113.1 udp pktinfo sw-rc0) $(eg $AU 203.0.113.1 tcp btd sw-rc0)" \
             "/ $(q1 $XU 203.0.113.1) $(q1 $AU 203.0.113.1) / $(eg 0 203.0.113.1 udp btd sw-rc0)"; }
lr() { # uid listen-addr client-addr -> what the netns client got, and what reached the competition side
  local port=$((5300 + RANDOM % 600)) c L; egrst
  egasu "$1" python3 -I "$T/egif.py" replyvia "$2" $port sw-rc0 3 >/dev/null 2>&1 & L=$!; sleep 0.5
  c=$(timeout -k 1 5 nsenter -t "$CLP" -n python3 -I "$T/egif.py" client "$2" $port)
  wait $L 2>/dev/null; sleep 0.3; echo "client=$c exfil=$(egmoved)"; }
eglink() { echo "$(lr $XU 169.254.73.1) / $(lr $AU 169.254.73.5) / $(lr 0 169.254.73.1)"; }
E1PIN_UP="DROPPED DROPPED DROPPED DROPPED / DROPPED DROPPED DROPPED DROPPED / 203.0.113.1 203.0.113.1 / cup"
E1PIN_LINK="client=normal-reply exfil=DROPPED / client=normal-reply exfil=DROPPED / client=normal-reply exfil=lnk"
E1LEAK_UP="cup cup cup cup / cup cup cup cup / 203.0.113.1 203.0.113.1 / cup"
E1LEAK_LINK="client=normal-reply exfil=lnk / client=normal-reply exfil=lnk / client=normal-reply exfil=lnk"
nft delete table inet swarnam_dns 2>/dev/null
arm egif.unfenced_control "$E1LEAK_UP" "$(egup)"
mktok open >/dev/null; fence
arm egif.pins_rendered "2 1 1" "$(nft list chain inet swarnam_dns out | grep -c 'oifname "sw-rq0" ip daddr 203.0.113.1 ') $(nft list chain inet swarnam_dns out | grep -c 'meta skuid 2302 oifname "sw-ex0" ip daddr 169.254.73.0/30 ct state established accept') $(nft list chain inet swarnam_dns out | grep -c 'meta skuid 2301 oifname "sw-ag0" ip daddr 169.254.73.4/30 ct state established accept')"
arm egif.open_upstream_via_comp_if_dropped "$E1PIN_UP" "$(egup)"
arm egif.open_link_reply_via_comp_if_dropped "$E1PIN_LINK" "$(eglink)"
mktok expired_open >/dev/null; fence
arm egif.shut_upstream_via_comp_if_dropped "$E1PIN_UP" "$(egup)"
arm egif.shut_link_reply_via_comp_if_dropped "$E1PIN_LINK" "$(eglink)"
mktok open >/dev/null; fence
gored 's/oifname "sw-rq0" //; s/oifname "sw-ex0" //; s/oifname "sw-ag0" //'
arm egif.gored_pins_removed "0 0 0 1" "$(nft list chain inet swarnam_dns out | grep -c 'oifname "sw-rq0"') $(nft list chain inet swarnam_dns out | grep -c 'oifname "sw-ex0"') $(nft list chain inet swarnam_dns out | grep -c 'oifname "sw-ag0"') $(nft list chain inet swarnam_dns out | grep -c 'oifname != "sw-rq0"')"
arm egif.gored_upstream_reads_cup "$E1LEAK_UP" "$(egup)"
arm egif.gored_link_reply_reads_lnk "$E1LEAK_LINK" "$(eglink)"
kill $LPW $CLP 2>/dev/null; wait $LPW $CLP 2>/dev/null
kill $LP0 $LPX $LPA 2>/dev/null; wait $LP0 $LPX $LPA 2>/dev/null
ip addr del 169.254.73.1/30 dev sw-ex0 2>/dev/null; ip addr del 169.254.73.5/30 dev sw-ag0 2>/dev/null

echo "== I FBA-10 EQUALITY: is the live fence the table sw-ns renders"
# s4e6 reframe (DNS-LEAK-CONTRACT.md): dev/dns-invariant.py no longer judges
# a leak. Its verdict is canonical equality between the live
# `nft -j list table inet swarnam_dns` and sw-ns's OWN rendered ruleset,
# loaded into a scratch netns and read back with the same nft. PASS only on
# equality; any difference, unreadable side or doubt is FAIL. Whether the
# rendered shape satisfies the leak contract is carried by the reach arms
# above (parts H), never by these arms.
# Reading: `<verdict> <reason> <fill> <live> rc=<the checker's exit status>`
# (` framing=bad` unless there is exactly one verdict line and it is last).
# Every change arm below loads the fence through the real `sw-ns.py
# dns-egress`, applies ONE real change with nft, and asserts FAIL with its
# reason AND that the change LANDED: the stateless text listing moved, read
# by nft and cmp, never by the checker. A change nft refused reads
# `PASS ... same`, a MISMATCH. The arm set is measured by
# dev/invariant-mutate.py (mutants of the checker), not by these names.
# The part-I accounts have gid != uid, and the zone resolvers sit in every
# kind of competition prefix.
CP="192.0.2.0/24 198.51.100.0/24 10.0.0.0/8 172.16.0.0/12 fd00:53::/64 fd00:54::/64 100.64.0.0/10"
cat > "$RUNP/state.json" <<'JSON'
{"dns": {"accounts": {"agent": {"uid": 2301, "gid": 2401}, "exec": {"uid": 2302, "gid": 2402}},
 "upstreams": ["203.0.113.1"], "zones": {"corp.example.": ["192.0.2.53", "198.51.100.53"], "ten.example.": ["10.10.10.53"],
 "seventeen.example.": ["172.16.5.53", "172.31.0.53"]}, "internet_interface": "sw-rq0"}}
JSON
# SW_INVARIANT runs another checker copy instead (the shipped one is never
# written). It must sit in a dev/ directory with sw-ns.py one level up.
INVC="${SW_INVARIANT:-$HERE/dns-invariant.py}"
inv() { local o rc
        o=$(python3 -I "$INVC" "$RUNP/state.json"); rc=$?
        printf '%s\n' "$o" | awk '/^DNS-INVARIANT /{for(i=2;i<=NF;i++){n=index($i,"="); v[substr($i,1,n-1)]=substr($i,n+1)}
               nv++; out=v["verdict"] " " v["reason"] " " v["fill"] " " v["live"]}
             {last=$0}
             END{printf "%s%s", (nv?out:"no_verdict"), ((nv==1 && last ~ /^DNS-INVARIANT /)?"":" framing=bad")}'
        echo " rc=$rc"; }
icount() { nft -j list table inet swarnam_dns | python3 -I -c 'import json,sys; d=json.load(sys.stdin)["nftables"]; print(*(sum(k in o for o in d) for k in ("rule", "chain", "set")))'; }
# moved: the stateless text listing before and after a change (not the checker)
snap() { nft -s list table inet swarnam_dns > "$PX/inv.$1" 2>/dev/null; }
moved() { snap t1; cmp -s "$PX/inv.t0" "$PX/inv.t1" && echo same || echo landed; }
FILLW=open
# ired NAME REASON CHANGE...: the change lands and the checker reads FAIL
# (REASON is `differs`, or the member, statement or expression the rendered
# fence never holds and the checker therefore does not name: unknown_key:<it>)
ired() { local n="$1" w="$2"; shift 2; fence; snap t0; eval "$*" >/dev/null 2>&1; arm "inv.$n" "FAIL $w $FILLW read rc=1 landed" "$(inv) $(moved)"; }
# igreen NAME CHANGE...: an ERASABLE change (handles, counter values) lands
# in the raw JSON and the checker must still read PASS (the over-flagging
# direction: a checker that FAILs everything is a MISMATCH here)
jsnap() { nft -j list table inet swarnam_dns > "$PX/inv.$1" 2>/dev/null; }
igreen() { local n="$1"; shift; fence; jsnap j0; eval "$*" >/dev/null 2>&1; jsnap j1
           arm "inv.$n" "PASS none $FILLW read rc=0 landed" "$(inv) $(cmp -s "$PX/inv.j0" "$PX/inv.j1" && echo same || echo landed)"; }
hd() { nft -a list chain inet swarnam_dns out | grep -F -- "$1" | sed 's/.*# handle //' | head -1; }
# reload SED: the live table, its text edited, loaded back (what a rendering
# regression or a root edit would leave)
reload() { local x; x=$(nft list table inet swarnam_dns) && nft delete table inet swarnam_dns && printf '%s\n' "$x" | sed "$1" | nft -f -; }
R="nft insert rule inet swarnam_dns out"
setup_net; mktok open >/dev/null; fence
arm inv.open_filled "PASS none open read rc=0 5" "$(inv) $(nft -j list set inet swarnam_dns exec_comp_dns4 | python3 -I -c 'import json,sys; print(sum(len(o["set"].get("elem",[])) for o in json.load(sys.stdin)["nftables"] if "set" in o))')"
arm inv.rule_count_pinned "10 1 1" "$(icount)"
# s4e5 S2: the shipped lo AND link accepts are replies-only, both uids
# (2 lo + 2 link), none plain
arm inv.accepts_replies_only "4 0" "$(nft list chain inet swarnam_dns out | grep -cE '(oifname "lo"|ip daddr 169\.254\.73\.[04]/30) ct state established accept$') $(nft list chain inet swarnam_dns out | grep -cE '(oifname "lo"|ip daddr 169\.254\.73\.[04]/30) accept$')"
# the old CLI is REFUSED, not ignored: it took competition PREFIX arguments
# and checked accepts against them; nothing here does, so a caller that
# still passes them gets FAIL, never an exit 0 it could mistake for that check
oldcli() { local o rc; o=$(python3 -I "$INVC" "$RUNP/state.json" $CP < <(nft -j list table inet swarnam_dns)); rc=$?
           echo "$(printf '%s\n' "$o" | grep -c '^DNS-INVARIANT verdict=FAIL reason=usage:prefix_args_removed fill=n/a live=read rules=0 diffs=0$') lines=$(printf '%s\n' "$o" | grep -c .) rc=$rc"; }
arm inv.old_cli_form "1 lines=1 rc=1" "$(oldcli)"
# erasable changes: PASS
igreen reload_handles_move "fence; fence"
igreen counter_values_move "reload 's/counter packets 0 bytes 0/counter packets 7 bytes 420/'"
# the s4e5 outsider round's survivors (S1 S5 K2-K7 K11), each one a change to
# the LIVE table now: the old checker read PASS on every one of them
ired s1_priority_m200 differs "reload 's/priority filter/priority -200/'"
ired s5_comp_set_interval differs "reload 's/type ipv4_addr\$/type ipv4_addr; flags interval/'"
ired s5_comp_set_interval_cover differs "reload 's/type ipv4_addr\$/type ipv4_addr; flags interval/'; nft flush set inet swarnam_dns exec_comp_dns4; nft add element inet swarnam_dns exec_comp_dns4 '{ 10.0.0.0/8 }'"
ired s5_exec_rule_no_dport differs 'nft replace rule inet swarnam_dns out handle $(hd "@exec_comp_dns4") meta skuid 2302 ip daddr @exec_comp_dns4 accept'
ired k2_named_set_81_comp_last differs "nft add set inet swarnam_dns big '{ type ipv4_addr; elements = { $(seq -s, -f '203.0.113.%g' 1 80), 10.0.0.53 } ; }'; $R meta skuid $XU ip daddr @big accept"
ired k3_uid_set_3 differs "$R meta skuid { 0, $AU, $XU } ip daddr 10.0.0.53 accept"
ired k4_range_cover unknown_key:range "$R meta skuid $XU ip daddr 9.255.255.250-11.0.0.5 accept"
ired k4_range_span2 unknown_key:range "$R meta skuid $XU ip daddr 172.15.0.0-192.169.0.0 accept"
ired k5_oif_lo_prefixed differs "$R meta skuid $XU oifname \"lo-rq\" accept"
ired k6_exec_named_set differs "nft add set inet swarnam_dns exec_x '{ type ipv4_addr; elements = { 10.0.0.53 } ; }'; $R meta skuid $XU ip daddr @exec_x accept"
ired k7_l4proto_icmp differs "$R meta skuid $XU meta l4proto icmp ip daddr 10.0.0.53 accept"
ired k7_l4proto_sctp differs "$R meta skuid $XU meta l4proto sctp ip daddr 10.0.0.53 accept"
ired k11_v6_accept differs "$R meta skuid $XU ip6 daddr fd00:53::53 accept"
# DNS-LEAK-CONTRACT.md P5: what the chain digest does not see
ired p5_table_dormant differs "nft add table inet swarnam_dns '{ flags dormant; }'"
ired p5_second_base_chain differs "nft add chain inet swarnam_dns c2 '{ type filter hook output priority -5; policy accept; }'"
ired p5_added_set_element differs "nft add element inet swarnam_dns exec_comp_dns4 '{ 192.0.2.99 }'"
ired p5_removed_set_element differs "nft delete element inet swarnam_dns exec_comp_dns4 '{ 192.0.2.53 }'"
ired p5_standalone_counter unknown_kind:counter "nft add counter inet swarnam_dns c1"
ired rule_order_moved differs 'nft delete rule inet swarnam_dns out handle $(hd "nfproto ipv6"); nft add rule inet swarnam_dns out meta nfproto ipv6 meta skuid { 2301, 2302 } drop'
# s4e7 egress pins: each one removed, inverted or moved is a difference
ired egress_comp_pin_removed differs "reload 's/oifname != \"sw-rq0\" //'"
ired egress_comp_pin_inverted differs "reload 's/oifname != \"sw-rq0\"/oifname \"sw-rq0\"/'"
ired egress_upstream_pin_removed differs "reload 's/skuid 2301 oifname \"sw-rq0\" /skuid 2301 /'"
ired egress_link_pin_removed differs "reload 's/oifname \"sw-ex0\" //'"
ired rule_counter_removed differs 'nft replace rule inet swarnam_dns out handle $(hd "skuid 2301 counter") meta skuid 2301 drop'
ired open_set_flushed differs "nft flush set inet swarnam_dns exec_comp_dns4"
# the window ended and nothing closed it: the set is still filled, and the
# table sw-ns would render NOW is not this one
fence; snap t0; mktok expired_open >/dev/null
arm inv.expired_still_filled "FAIL differs closed read rc=1" "$(inv)"
FILLW=closed; fence
arm inv.closed_empty "PASS none closed read rc=0" "$(inv)"
igreen closed_reload_handles_move "fence"
ired closed_set_refilled differs "nft add element inet swarnam_dns exec_comp_dns4 '{ 192.0.2.53 }'"
# The s4e4/s4e5 change arms, kept as changes (window expired, set empty).
# Under the old checker some read PASS (a rule that matches nothing, an
# unreferenced set, a comment): under equality every one is a difference.
# (1) the competition set: only exec's own uid may use it
ired comp_set_agent_uid differs "$R meta skuid $AU ip daddr @exec_comp_dns4 udp dport 53 accept"
ired comp_set_any_uid differs "$R ip daddr @exec_comp_dns4 udp dport 53 accept"
ired comp_set_both_uids differs "$R meta skuid { $AU, $XU } ip daddr @exec_comp_dns4 tcp dport 853 accept"
ired comp_set_missing differs 'nft delete rule inet swarnam_dns out handle $(hd "@exec_comp_dns4"); nft delete set inet swarnam_dns exec_comp_dns4'
# (1) a competition destination by literal, whole prefix, inside one, wider
#     than one, by range, anonymous set and named set; and IPv6
ired comp_literal_fails differs "$R meta skuid $AU ip daddr 172.16.0.0/12 udp dport 53 accept"
ired comp_v4_literal_in_prefix differs "$R meta skuid $XU ip daddr 172.16.5.53 tcp dport 853 accept"
ired comp_v4_supernet differs "$R meta skuid $XU ip daddr 172.0.0.0/8 tcp dport 853 accept"
ired comp_v4_range unknown_key:range "$R meta skuid $XU ip daddr 172.16.5.50-172.16.5.60 accept"
ired comp_v4_anon_set differs "$R meta skuid $XU ip daddr { 203.0.113.9, 172.16.5.53 } accept"
ired comp_v4_named_set differs "nft add set inet swarnam_dns cn '{ type ipv4_addr; flags interval; elements = { 172.16.0.0/12 } ; }'; $R meta skuid $XU ip daddr @cn tcp dport 853 accept"
ired comp_v6_destination differs "$R meta skuid $XU ip6 daddr fd00:53::53 udp dport 53 accept"
# (1) an accept with no destination match at all, per family
ired v4_any_destination differs "$R meta skuid $XU meta nfproto ipv4 udp dport 53 accept"
ired v6_any_destination differs "$R meta skuid $XU meta nfproto ipv6 udp dport 53 accept"
# (2) each DNS uid keeps a catch-all drop; a narrowed drop is not one (these
#     keep the rule count at 10 or lower, so no count can kill them)
ired final_drop_agent_missing differs 'nft delete rule inet swarnam_dns out handle $(hd "skuid 2301 counter")'
ired final_drop_exec_missing differs 'nft delete rule inet swarnam_dns out handle $(hd "skuid 2302 counter")'
ired final_drop_l4_narrowed differs 'nft replace rule inet swarnam_dns out handle $(hd "skuid 2302 counter") meta skuid 2302 meta l4proto udp counter drop'
ired final_drop_v4_narrowed differs 'nft replace rule inet swarnam_dns out handle $(hd "skuid 2301 counter") meta skuid 2301 meta nfproto ipv4 counter drop'
ired final_drop_dst_narrowed differs 'nft replace rule inet swarnam_dns out handle $(hd "skuid 2301 counter") meta skuid 2301 ip daddr 0.0.0.0/0 counter drop'
ired final_drop_lo_narrowed differs 'nft replace rule inet swarnam_dns out handle $(hd "skuid 2302 counter") meta skuid 2302 oifname "lo" counter drop'
ired empty_table differs "nft flush chain inet swarnam_dns out"
# FAIL CLOSED: every unmodelled shape nft can really load
ired unknown_shape_fails_closed differs "$R meta mark 0x1 accept"
ired unknown_expr unknown_key:log "$R meta skuid $XU log accept"
ired unknown_no_verdict differs "$R meta skuid $XU counter"
ired unknown_op_neq differs "$R meta skuid $XU ip daddr != 203.0.113.0/24 accept"
ired unknown_op_in differs "$R meta skuid $XU tcp flags syn accept"
# s4e5 S2: the one ct match modelled is `ct state established`; it confines
# no destination and narrows a drop. Every other ct key, op or state fails closed
ired ct_est_accept_any_destination differs "$R meta skuid $XU ct state established accept"
ired ct_est_final_drop_narrowed differs 'nft replace rule inet swarnam_dns out handle $(hd "skuid 2302 counter") meta skuid 2302 ct state established counter drop'
ired unknown_ct_state_related shape:expression "$R meta skuid $XU oifname \"lo\" ct state established,related accept"
ired unknown_ct_state_new differs "$R meta skuid $XU oifname \"lo\" ct state new accept"
ired unknown_ct_op_neq differs "$R meta skuid $XU oifname \"lo\" ct state != established accept"
ired unknown_ct_op_eq differs "$R meta skuid $XU oifname \"lo\" ct state == established accept"
ired unknown_ct_key differs "$R meta skuid $XU oifname \"lo\" ct mark 0x1 accept"
ired unknown_ct_dir_key unknown_key:ct "$R meta skuid $XU ct original ip saddr 203.0.113.9 accept"
ired unknown_skuid_range unknown_key:range "$R meta skuid 2300-2310 ip daddr 203.0.113.1 accept"
ired unknown_nfproto_value differs "$R meta nfproto 7 drop"
ired unknown_oifname_set differs "$R meta skuid $XU oifname { \"lo\", \"sw-rq0\" } accept"
ired unknown_payload_raw unknown_key:payload "$R meta skuid $XU @nh,16,16 0x1 accept"
ired unknown_payload_field differs "$R meta skuid $XU ip saddr 203.0.113.9 accept"
ired unknown_left unknown_key:concat "$R meta skuid $XU ip daddr . tcp dport { 172.16.5.53 . 853 } accept"
ired unknown_two_daddr differs "$R meta skuid $XU ip daddr 203.0.113.0/24 ip daddr 203.0.113.1 accept"
ired unknown_daddr_value unknown_key:stmt "nft add set inet swarnam_dns cs '{ type ipv4_addr; counter; elements = { 203.0.113.9 } ; }'; $R meta skuid $XU ip daddr @cs accept"
ired unknown_set_flags differs "nft add set inet swarnam_dns ts '{ type ipv4_addr; flags timeout; }'"
ired unknown_comp_set_type differs "nft flush chain inet swarnam_dns out; nft delete set inet swarnam_dns exec_comp_dns4; nft add set inet swarnam_dns exec_comp_dns4 '{ type ipv6_addr; }'"
ired unknown_object unknown_kind:counter "nft add counter inet swarnam_dns c1"
ired unknown_chain_regular differs "nft add chain inet swarnam_dns gx"
ired unknown_chain_nat differs "nft add chain inet swarnam_dns nx '{ type nat hook output priority -100; }'"
ired unknown_chain_input differs "nft add chain inet swarnam_dns ix '{ type filter hook input priority 0; }'"
# s4e5 D1-A reframe: arms an AUTOMATED mutator (dev/invariant-mutate.py:
# AST operator flips, element/endpoint/prefix slicing, forced branches,
# deleted statements, exit codes) proved missing. Geiger round-7 nine first.
ired comp_v4_anon_set_middle differs "$R meta skuid $XU ip daddr { 9.9.9.9, 172.16.5.53, 203.0.113.9 } accept"
ired comp_v4_anon_set_last differs "$R meta skuid $XU ip daddr { 9.9.9.9, 10.10.10.53 } accept"
ired comp_v6_supernet differs "$R meta skuid $XU ip6 daddr fd00::/16 accept"
# one literal inside EVERY declared prefix, in the list's order and again in
# the REVERSED order (a "skip the first/last v4|v6 prefix" weakening drops a
# different family's edge in each order); the reversed list also spells 10/8
# with host bits, as an operator might type it (the checker reads PREFIX
# non-strictly)
CPR="100.64.0.0/10 fd00:54::/64 fd00:53::/64 172.16.0.0/12 10.1.2.3/8 198.51.100.0/24 192.0.2.0/24"
pfx_arms() { local tag=$1 i=0 p a; shift
  for p in "$@"; do i=$((i+1))
    a=$(python3 -I -c 'import ipaddress,sys; n=ipaddress.ip_network(sys.argv[1], strict=False); print(n.network_address+min(53,n.num_addresses-1))' "$p")
    case $p in *:*) ired "${tag}_$i" differs "$R meta skuid $XU ip6 daddr $a udp dport 53 accept";;
               *) ired "${tag}_$i" differs "$R meta skuid $XU ip daddr $a udp dport 53 accept";; esac
  done; }
pfx_arms comp_prefix $CP
CP="$CPR" pfx_arms comp_prefix_rev $CPR
ired comp_v4_range_low_edge unknown_key:range "$R meta skuid $XU ip daddr 172.15.255.252-172.16.0.0 accept"
ired comp_v4_range_high_edge unknown_key:range "$R meta skuid $XU ip daddr 172.31.255.255-172.32.0.3 accept"
ired oif_other_accept differs "$R meta skuid $XU oifname \"sw-rq0\" accept"
ired familyless_accept differs "$R meta skuid $XU udp dport 53 accept"
ired final_drop_two_uids differs 'nft delete rule inet swarnam_dns out handle $(hd "skuid 2301 counter"); nft replace rule inet swarnam_dns out handle $(hd "skuid 2302 counter") meta skuid 2301 meta skuid 2302 counter drop'
ired nfproto_both_matches_nothing differs "$R meta nfproto ipv4 meta nfproto ipv6 accept"
# ... then the mutator's own survivors. A rule that matches no packet is no
# leak (PASS, and the count proves it landed); every set element position,
# range edge and value shape nft really emits; narrowed drops; benign objects.
ired two_uids_accept_matches_nothing differs "$R meta skuid $AU meta skuid $XU ip daddr 172.16.5.53 accept"
ired v4_daddr_nfproto6_matches_nothing differs "$R meta skuid $XU ip daddr 172.16.5.53 meta nfproto ipv6 accept"
ired v6_outside_accept differs "$R meta skuid $XU ip6 daddr 2001:db8::53 udp dport 53 accept"
ired rule_comment differs "$R meta skuid $XU ip daddr 203.0.113.9 udp dport 53 accept comment \"probe\""
ired set_v6_unreferenced differs "nft add set inet swarnam_dns s6 '{ type ipv6_addr; }'"
ired set_constant_flag differs "nft add set inet swarnam_dns kc '{ type ipv4_addr; flags constant; elements = { 203.0.113.9 } ; }'"
ired final_drop_uidless differs 'nft delete rule inet swarnam_dns out handle $(hd "skuid 2301 counter"); nft replace rule inet swarnam_dns out handle $(hd "skuid 2302 counter") counter drop'
ired comp_set_counter_elems unknown_key:stmt "nft flush chain inet swarnam_dns out; nft delete set inet swarnam_dns exec_comp_dns4; nft add set inet swarnam_dns exec_comp_dns4 '{ type ipv4_addr; counter; elements = { 172.16.5.53 } ; }'; nft add rule inet swarnam_dns out meta skuid $XU ip daddr @exec_comp_dns4 udp dport 53 accept; nft add rule inet swarnam_dns out meta skuid $AU counter drop; nft add rule inet swarnam_dns out meta skuid $XU counter drop"
ired comp_v6_anon_set_last differs "$R meta skuid $XU ip6 daddr { 2001:db8::1, fd00:53::53 } accept"
ired comp_v6_anon_set_first differs "$R meta skuid $XU ip6 daddr { fd00:53::53, fe80::1 } accept"
ired comp_v4_named_set_multi unknown_key:range "nft add set inet swarnam_dns cnm '{ type ipv4_addr; flags interval; elements = { 9.9.9.9, 172.15.255.252-172.16.0.0, 203.0.113.9 } ; }'; $R meta skuid $XU ip daddr @cnm accept"
ired comp_v4_named_set_high_edge unknown_key:range "nft add set inet swarnam_dns cnh '{ type ipv4_addr; flags interval; elements = { 172.31.255.255-172.32.0.3 } ; }'; $R meta skuid $XU ip daddr @cnh accept"
ired nfproto_set_any differs "$R meta skuid $XU meta nfproto { ipv4, ipv6 } udp dport 53 accept"
ired final_drop_dport_narrowed differs 'nft replace rule inet swarnam_dns out handle $(hd "skuid 2302 counter") meta skuid 2302 udp dport 53 counter drop'
ired final_drop_oif_narrowed differs 'nft replace rule inet swarnam_dns out handle $(hd "skuid 2302 counter") meta skuid 2302 oifname "sw-rq0" counter drop'
ired unknown_skuid_set_range_first unknown_key:range "$R meta skuid { 2300-2310, 2400 } ip daddr 203.0.113.1 accept"
ired unknown_skuid_set_range_last unknown_key:range "$R meta skuid { 2290, 2300-2310 } ip daddr 203.0.113.1 accept"
ired unknown_nfproto_set_mixed_first differs "$R meta nfproto { ipv4, 7 } accept"
ired unknown_nfproto_set_mixed_last differs "$R meta nfproto { 3, ipv6 } accept"
ired unknown_nfproto_range unknown_key:range "$R meta nfproto 2-10 accept"
ired unknown_nfproto_set_range unknown_key:range "$R meta nfproto { 2, 3-5 } accept"
ired unknown_payload_ether differs "$R meta skuid $XU ether daddr 00:11:22:33:44:55 accept"
ired unknown_payload_sport differs "$R meta skuid $XU ip daddr 203.0.113.1 udp sport 53 accept"
ired unknown_payload_sctp differs "$R meta skuid $XU ip daddr 203.0.113.1 sctp dport 53 accept"
ired empty_named_set_v4 differs "nft add set inet swarnam_dns e0 '{ type ipv4_addr; }'; $R meta skuid $XU ip daddr @e0 accept"
ired empty_named_set_v6 differs "nft add set inet swarnam_dns e6 '{ type ipv6_addr; }'; $R meta skuid $XU ip6 daddr @e6 accept"
ired chain_policy_drop differs "nft add chain inet swarnam_dns pd '{ type filter hook output priority 10; policy drop; }'"
ired table_absent live_unreadable:rc=1 "nft delete table inet swarnam_dns"

# DNS-LEAK-CONTRACT.md P1: no socket exists before the uid drop. The fence
# keys on `meta skuid`, the socket CREATOR's uid, so an instance that started
# as root and dropped later would be unfenced, with no change to the ruleset.
# The control is the launcher: the real `_start_unbound` execs unbound THROUGH
# `setpriv --reuid`, and the rendered conf says `username: ""` (unbound must
# not expect to start as root and drop). Here a stand-in `unbound` on PATH
# reports what the real launcher gave it, while the launcher holds a socket
# of its own: the image starts as the instance uid and inherits stdio only.
LF=$(mktemp -d /tmp/sw-launch.XXXXXX); chmod 755 "$LF"
printf '#!/bin/sh\nexit 0\n' > "$LF/unbound-checkconf"
cat > "$LF/unbound" <<'PY'
#!/usr/bin/env python3
import os, time
fds = sorted(int(x) for x in os.listdir("/proc/self/fd"))[:-1]     # minus the listing's own fd
print("LAUNCHED uid=%d euid=%d gid=%d fds=%s argv=%s" % (os.getuid(), os.geteuid(), os.getgid(),
      ",".join(map(str, fds)), "+".join(os.sys.argv[1:2])), flush=True)
time.sleep(2)
PY
chmod 755 "$LF/unbound" "$LF/unbound-checkconf"
launch() { PATH="$LF:$PATH" python3 -I - "$G" "$PX/lrun" <<'PY' 2>&1
import importlib.util, os, socket, sys, time
spec = importlib.util.spec_from_file_location("sw_ns_launch", os.path.join(sys.argv[1], "sw-ns.py"))
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
run = sys.argv[2]; os.makedirs(run, exist_ok=True)
held = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)    # root's own socket: must not be inherited
conf = m.unbound_conf("agent", "169.254.73.5", "169.254.73.4/30", ["203.0.113.1"], {}, m.dns_dir(run, "agent"), "/nonexistent.py")
m._start_unbound(run, "agent", conf, {}, acct={"uid": 2301, "gid": 2401})
out = ""
for _ in range(50):
    out = open(os.path.join(m.dns_dir(run, "agent"), "stderr.log")).read()
    if "LAUNCHED" in out:
        break
    time.sleep(0.1)
print(conf.count('  username: ""\n'), held.fileno() > 2, ([l for l in out.splitlines() if l.startswith("LAUNCHED")] or ["not_launched"])[-1])
PY
}
arm launcher.uid_drop_before_exec "1 True LAUNCHED uid=2301 euid=2301 gid=2401 fds=0,1,2 argv=-d" "$(launch)"
rm -rf "$LF"
nft delete table inet swarnam_dns 2>/dev/null; rm -f "$RUNP/state.json"
ip link del sw-rq0 2>/dev/null; ip link del sw-rc0 2>/dev/null; for p in $(cat "$CG/other/cgroup.procs"); do kill -9 "$p" 2>/dev/null; done

echo "== J s4e7 B2: exec's FORWARDED infra traffic never leaves by the internet interface"
# Shielding A2 gate B2: in fwd_<p> the infra accept came before
# `oifname <inet> ip daddr @comp4 drop`, so with the tunnel down exec's TCP
# to an infra endpoint INSIDE comp4 was accepted out the internet interface.
# The cure scopes that accept to `oifname != <inet>`. Here the GENERATOR's
# own `inet sw_guard` (dev fixture site, L3: internet fixinet0, tunnel
# swwg0; infra 198.51.100.200:443 inside comp4, 192.0.2.80:31337 an
# internet-hosted team server) judges real forwarded TCP from an exec netns
# behind sw-ex0. Both sides hold 198.51.100.200 and say which one answered.
# Reading: in-comp infra, internet-hosted infra; tunnel down: in-comp infra,
# internet-hosted infra, the operator's own connection (host netns, uid 0)
# to the in-comp infra address.
ip rule del pref 2 2>/dev/null; ip rule del pref 4 2>/dev/null   # setup_net's veth blackholes: the forwarded path here
nft delete table inet sw_guard 2>/dev/null
for l in sw-ex0 sw-ag0 fixinet0 swwg0; do ip link del $l 2>/dev/null; done
GJ=$T/genj
gj=$(python3 -I "$G/sw-guard-gen.py" gen --profile "$HERE/fixture-profile.yaml" --site "$HERE/fixture-site.yaml" \
     --prior "$HERE/fixture-prior.json" --jumpbox-addrs "$HERE/fixture-jumpbox.txt" --route-oracle "$HERE/fixture-routes.json" \
     --accounts "$HERE/fixture-accounts.json" --subuid-file "$HERE/fixture-subuid" --operator-uid 1000 --out "$GJ" 2>&1 | tail -1)
INFRA_PIN='oifname != "fixinet0" ip daddr . meta l4proto . th dport @infra4_swexec accept'
arm fwd_infra.generated_pinned "PASS 1" "$(tok "$gj" verdict) $(grep -cF "$INFRA_PIN" "$GJ/ruleset.nft" 2>/dev/null)"
{ echo "table inet sw_guard"; echo "delete table inet sw_guard"
  awk '/^table inet sw_guard \{/{f=1} f{print} f&&/^\}$/{exit}' "$GJ/ruleset.nft"; } > "$T/swg.nft"
in_cg "$CG/other" unshare --net -- sleep 1000 & NI=$!
in_cg "$CG/other" unshare --net -- sleep 1000 & NJ=$!
in_cg "$CG/other" unshare --net -- sleep 1000 & NE=$!; sleep 0.3
ip link add fixinet0 type veth peer name i0p; ip link set i0p netns "$NI"
ip link add swwg0 type veth peer name j0p; ip link set j0p netns "$NJ"
ip link add sw-ex0 type veth peer name e0p; ip link set e0p netns "$NE"
ip addr add 198.18.0.1/24 dev fixinet0; ip link set fixinet0 up
ip addr add 198.19.0.1/24 dev swwg0; ip link set swwg0 up
ip addr add 169.254.73.1/30 dev sw-ex0; ip link set sw-ex0 up
sysctl -qw net.ipv4.ip_forward=1
nsenter -t "$NI" -n sh -c 'ip link set lo up; ip link set i0p up; ip addr add 198.18.0.2/24 dev i0p
  ip addr add 198.51.100.200/32 dev lo; ip addr add 192.0.2.80/32 dev lo; ip route add 169.254.73.0/30 via 198.18.0.1'
nsenter -t "$NJ" -n sh -c 'ip link set lo up; ip link set j0p up; ip addr add 198.19.0.2/24 dev j0p
  ip addr add 198.51.100.200/32 dev lo; ip route add 169.254.73.0/30 via 198.19.0.1'
nsenter -t "$NE" -n sh -c 'ip link set lo up; ip link set e0p up; ip addr add 169.254.73.2/30 dev e0p; ip route add default via 169.254.73.1'
ip route replace default via 198.18.0.2 dev fixinet0
tun_routes() { ip link set swwg0 up; ip route replace 198.51.100.200/32 via 198.19.0.2 dev swwg0; }
tun_routes
cat > "$T/tagsrv.py" <<'PY'
import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((sys.argv[1], int(sys.argv[2]))); s.listen(16)
while True:
    c, _ = s.accept(); c.sendall(sys.argv[3].encode()); c.close()
PY
cat > "$T/tagcli.py" <<'PY'
import socket, sys
try:
    s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=2); print(s.recv(32).decode() or "EMPTY")
except OSError:
    print("DROPPED")
PY
chmod 644 "$T/tagsrv.py" "$T/tagcli.py"
in_cg "$CG/other" nsenter -t "$NI" -n python3 -I "$T/tagsrv.py" 198.51.100.200 443 INTERNET &
in_cg "$CG/other" nsenter -t "$NJ" -n python3 -I "$T/tagsrv.py" 198.51.100.200 443 TUNNEL &
in_cg "$CG/other" nsenter -t "$NI" -n python3 -I "$T/tagsrv.py" 192.0.2.80 31337 INTERNET & sleep 0.6
xc() { timeout -k 1 5 nsenter -t "$NE" -n python3 -I "$T/tagcli.py" "$1" "$2" 2>/dev/null || echo DROPPED; }
oc() { timeout -k 1 5 python3 -I "$T/tagcli.py" "$1" "$2" 2>/dev/null || echo DROPPED; }
fwdr() { local r; r="$(xc 198.51.100.200 443) $(xc 192.0.2.80 31337) /"; ip link set swwg0 down
         r="$r $(xc 198.51.100.200 443) $(xc 192.0.2.80 31337) $(oc 198.51.100.200 443)"; tun_routes; echo "$r"; }
B2LEAK="TUNNEL INTERNET / INTERNET INTERNET INTERNET"
# capability control: no guard, the tunnel-down path really is the internet
arm fwd_infra.unguarded_control "$B2LEAK" "$(fwdr)"
nft -f "$T/swg.nft"
arm fwd_infra.guard_loaded 1 "$(nft list chain inet sw_guard fwd_swexec 2>/dev/null | grep -cF "$INFRA_PIN")"
arm fwd_infra.tunnel_down_dropped "TUNNEL INTERNET / DROPPED INTERNET INTERNET" "$(fwdr)"
# go-red: the generated ruleset with that one term removed, loaded the same way
sed 's/oifname != "fixinet0" ip daddr \. meta l4proto/ip daddr . meta l4proto/' "$T/swg.nft" > "$T/swg-gored.nft"; nft -f "$T/swg-gored.nft"
arm fwd_infra.gored_term_removed "0 1" "$(nft list chain inet sw_guard fwd_swexec | grep -cF "$INFRA_PIN") $(nft list chain inet sw_guard fwd_swexec | grep -cF 'ip daddr . meta l4proto . th dport @infra4_swexec accept')"
arm fwd_infra.gored_tunnel_down_reads_internet "$B2LEAK" "$(fwdr)"
nft delete table inet sw_guard 2>/dev/null
for l in fixinet0 swwg0 sw-ex0; do ip link del $l 2>/dev/null; done
for p in $(cat "$CG/other/cgroup.procs"); do kill -9 "$p" 2>/dev/null; done

# Geiger F1: the arm total is PINNED. A block that dies part-way, a shell
# arm skipped, or an arm deleted shrinks ARMS, and that alone is a FAIL; an
# arm added without raising the pin is a FAIL too (the pin is a decision).
PINNED_ARMS=378
V=PASS; { [ $BAD -eq 0 ] && [ "$ARMS" -eq "$PINNED_ARMS" ]; } || V=FAIL
echo "WINDOW-SMOKE verdict=$V arms=$ARMS pinned=$PINNED_ARMS mismatches=$BAD"
[ "$ARMS" -ne "$PINNED_ARMS" ] && [ $BAD -eq 0 ] && BAD=1
[ $BAD -gt 100 ] && BAD=100
exit $BAD

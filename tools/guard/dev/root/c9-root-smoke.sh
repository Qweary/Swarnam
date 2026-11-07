#!/usr/bin/env bash
# c9-root-smoke.sh: OPERATOR-RUN live arms for C9 that need real root and the
# real systemd (they cannot run rootless). Run after install.sh and
# `sudo sw-guard apply`, on the laptop, never on a jumpbox:
#
#   sudo <install dir>/guard/dev/root/c9-root-smoke.sh
#     success: SW-C9-ROOT verdict=PASS arms=<n> mismatches=0
#
# Read-only on the guard: it inspects units, processes and attributes, and its
# only writes are a probe file it creates and removes under the log directory
# and two transient probe units. It never writes the chain, never runs agent
# work, never touches ssh or the jumpbox. Every arm shows both verdicts: the
# check applied to the guard, and the same check applied to an object built
# to fail it. Not run by its author (no sudo in the build session): its first
# run is the s5 checklist item for C9.
#
# sw-ns round 4 (generator s4e2-3) binds declared paths ON TOP of the views'
# private mounts, so /run/swarnam/rn is visible to the agent: every arm here,
# view.default_set_pass and launch.stage_runner_socket_visible included, is
# expected ok. A mismatch on either is a regression of that ordering.
set -u
[ "$(id -u)" = 0 ] || { echo "SW-C9-ROOT verdict=FAIL reason=not_root"; exit 1; }
ARMS=0; BAD=0
arm() { ARMS=$((ARMS+1))
  if [ "$2" = "$3" ]; then echo "ARM $1 want=$2 got=$3 ok"; else echo "ARM $1 want=$2 got=$3 MISMATCH"; BAD=$((BAD+1)); fi; }
AU=$(id -u swarnam); OPU=${SUDO_UID:-0}
AGNET=/run/swarnam/ns/agent/net
pid_of() { systemctl show -p MainPID --value "$1"; }
field() { awk -v k="$2:" '$1==k{print $2}' "/proc/$1/status"; }

echo "== units"
for u in sw-ns sw-sinkd sw-runner sw-relay sw-watchdog; do
  arm "unit.$u" active "$(systemctl is-active $u.service)"
done
arm unit.opposite_unknown_unit_inactive inactive "$(systemctl is-active sw-no-such-unit.service 2>/dev/null)"

echo "== S-FIB-8: the agent sees no operator process (ProtectProc=invisible)"
probe() { # extra -p properties...
  systemd-run --quiet --wait --pipe --collect --uid=swarnam --gid=swarnam \
    -p NetworkNamespacePath=$AGNET "$@" -- \
    /usr/bin/python3 -I -c 'import os
me=os.getuid(); n=0
for p in os.listdir("/proc"):
    if p.isdigit():
        try: n += os.stat("/proc/"+p).st_uid != me
        except OSError: pass
print(n)'
}
arm launch.protectproc_hides_others 0 "$(probe -p ProtectProc=invisible)"
got=$(probe); arm launch.without_protectproc_sees_others ">0" "$( [ "${got:-0}" -gt 0 ] && echo '>0' || echo "$got")"

echo "== C3 round-3 binding: DNS accounts, explicit clients, views (s4e2 C9 round 2)"
DA=$(id -u swdns-agent 2>/dev/null); DX=$(id -u swdns-exec 2>/dev/null)
arm acct.dns_accounts_distinct_nonzero 1 "$( [ -n "$DA" ] && [ -n "$DX" ] && [ "$DA" != 0 ] && [ "$DX" != 0 ] && [ "$DA" != "$DX" ] && echo 1 || echo 0)"
arm acct.opposite_uid0_refused account_uid_zero:swdns-agent "$(python3 -I -B -c 'import sys; sys.path.insert(0, "/opt/swarnam/guard"); import swhost as H
try: H.account("swdns-agent", [("swdns-agent", 0, 5)]); print("accepted")
except H.HostFail as e: print(e)')"
arm dns.instances_run_as_own_uids "1 1" "$(pgrep -c -u swdns-agent unbound) $(pgrep -c -u swdns-exec unbound)"
arm dns.opposite_none_as_root 0 "$(pgrep -c -u 0 -x unbound)"
CL=$(python3 -I -c 'import json; r=json.load(open("/run/swarnam/runner.json"))["principals"]; print(sum("clients" in x for x in r.values()), len(r))')
arm runner.every_principal_row_explicit "1 1" "$CL"
V=$(/usr/local/sbin/sw-guard view-check | tail -1); echo "  $V"
arm view.default_set_pass PASS "$(grep -o 'verdict=[A-Z]*' <<<"$V" | cut -d= -f2)"
V=$(/usr/local/sbin/sw-guard verify | tail -1)
arm verify.test_knobs_live 0 "$(grep -o 'test_knobs=[^ ]*' <<<"$V" | cut -d= -f2)"
arm gen.host_unresolved_installed 0 "$(python3 -I -c 'import json; print(len(json.load(open("/run/swarnam/gen/plan.json"))["host_netns_absent"]["unresolved"]))' 2>/dev/null)"
V=$(/usr/local/sbin/sw-guard view-check --agent-path /run/swarnam/sink --exec-path /var/lib/swarnam/swexec/work | tail -1)
arm view.opposite_host_run_path_hidden "FAIL agent:/run/swarnam/sink" "$(grep -o 'verdict=[A-Z]*' <<<"$V" | cut -d= -f2) $(grep -o 'first=[^ ]*' <<<"$V" | cut -d= -f2)"
AHOME=$(getent passwd swarnam | cut -d: -f6)
AGMNT=/run/swarnam/ns/agent/mnt
# Shielding R4-1 and R4-3a: the stage under test is the one sw-launch SHIPS,
# taken from its own --dry-run and never transcribed here, so a re-added
# --wd / --wdns / --working-directory fails these arms instead of passing them.
# `cwd` and `climb` are what the defect showed: with nsenter --wd the cwd stayed
# in the HOST tree, so ../ climbing reached host root. /run/systemd is the
# host-/run witness (on the host, absent in the agent view). The probe travels
# base64-encoded in ONE argv token, so splitting the dry-run line cannot mangle
# it and nothing is written anywhere (this block stays read-only on the guard).
LPROBE='import os, sys
home = sys.argv[1]
st = {l.split(":")[0]: l.split()[1] for l in open("/proc/self/status")
      if l.split(":")[0] in ("Uid", "CapBnd", "NoNewPrivs")}
try:
    cwd = os.getcwd()
except OSError:
    cwd = "ERR"
up = "../" * 12
try:
    names = sorted(os.listdir(up)); climb = "HOST" if ("boot" in names or "home" in names) else "view"
except OSError:
    climb = "ERR"
print(st["Uid"], st["CapBnd"], st["NoNewPrivs"], int(os.path.isdir("/run/swarnam/sink")),
      int(os.path.exists("/run/swarnam/rn/runner.sock")), int(cwd == home), climb,
      int(os.path.exists("/run/systemd")), int(os.path.exists(up + "run/systemd")))'
B64=$(printf '%s' "$LPROBE" | base64 -w0)
DRY=$(/usr/local/sbin/sw-launch --dry-run -- /usr/bin/python3 -I \
        -c "exec(__import__('base64').b64decode('$B64'))" "$AHOME" 2>&1 | grep '^DRY ' | head -1)
# everything after systemd-run's own "--": the shipped post-systemd stage
STAGE=$(sed 's/^DRY .* -- \(\/[^ ]*nsenter .*\)$/\1/' <<<"$DRY")
# same stage with the mount entry removed (opposite arm), and with the form
# this cure replaced restored: --wd back in AND the env --chdir step stripped,
# so the mutant is clean and no later chdir masks the earlier one
NOMNT=$(sed "s#^/[^ ]*nsenter --mount=$AGMNT -- ##" <<<"$STAGE")
WDFORM=$(sed -e "s#--mount=$AGMNT --#--mount=$AGMNT --wd=$AHOME --#" \
             -e "s# /[^ ]*env --chdir=$AHOME##" <<<"$STAGE")
B5="CAP_SYS_ADMIN CAP_SYS_CHROOT CAP_SETUID CAP_SETGID CAP_SETPCAP"
# static, on the shipped line itself (one line in, so grep -c is 0 or 1)
arm launch.shipped_argv_has_no_wd 0 "$(grep -cE -- '--wd[= ]|--wdns[= ]' <<<"$DRY")"
arm launch.shipped_argv_has_no_unit_working_directory 0 "$(grep -c -- '--working-directory' <<<"$DRY")"
arm launch.shipped_argv_chdir_is_after_the_drop 1 "$(grep -c -- "--no-new-privs -- /[^ ]*env --chdir=$AHOME " <<<"$DRY")"
arm launch.shipped_bounding_set_matches_this_smoke "$B5" "$(sed -n 's/.*-p CapabilityBoundingSet=\([^-]*\) -p.*/\1/p' <<<"$DRY" | sed 's/ *$//')"
arm launch.stage_derived_from_shipped_argv 1 "$(grep -c '^/[^ ]*nsenter ' <<<"$STAGE")"
run_stage() { # $1 = the stage argv to execute, word-split on purpose
  # NO pipeline here: the caller reads $? for the unit's own exit status, and a
  # pipe would hand it the last filter's status instead (the CR strip is done
  # by expansion for exactly that reason)
  local o r
  o=$(systemd-run --quiet --wait --pipe --collect -p NetworkNamespacePath=$AGNET \
        -p ProtectProc=invisible -p NoNewPrivileges=yes -p "CapabilityBoundingSet=$B5" -- $1 2>&1); r=$?
  printf '%s' "${o//$'\r'/}"
  return $r
}
if [ "$(grep -c '^/[^ ]*nsenter ' <<<"$STAGE")" != 1 ]; then
  echo "  (no stage from sw-launch --dry-run: is the agent namespace up? arms not run)"
  echo "  DRY=$(cut -c1-160 <<<"$DRY")"
  arm launch.stage_available 1 0
else
got=$(run_stage "$STAGE"); echo "  launch stage: $got"
arm launch.stage_agent_uid_empty_bounding_nnp "$AU 0000000000000000 1" "$(cut -d' ' -f1-3 <<<"$got")"
arm launch.stage_host_run_hidden 0 "$(cut -d' ' -f4 <<<"$got")"
arm launch.stage_runner_socket_visible 1 "$(cut -d' ' -f5 <<<"$got")"
arm launch.stage_cwd_is_home_in_view 1 "$(cut -d' ' -f6 <<<"$got")"
arm launch.stage_climb_sees_view_only view "$(cut -d' ' -f7 <<<"$got")"
arm launch.stage_host_run_absent_both_ways "0 0" "$(cut -d' ' -f8-9 <<<"$got")"
got=$(run_stage "$NOMNT"); echo "  without the mount entry: $got"
arm launch.opposite_without_mount_sees_host_run 1 "$(cut -d' ' -f4 <<<"$got")"
arm launch.opposite_without_mount_climbs_to_host HOST "$(cut -d' ' -f7 <<<"$got")"
arm launch.opposite_without_mount_sees_host_systemd "1 1" "$(cut -d' ' -f8-9 <<<"$got")"
# the form this cure replaced: nsenter opens --wd in the CALLER's namespace, so
# at the installed home mode (0700, swarnam-owned) the root stage, which holds
# no DAC_OVERRIDE, cannot open it and the agent never starts. Opposite verdict
# AND the capability cost. rc is kept OUT of the grepped text: one pattern,
# one line, so the count is 1 when the guard is right (R4-3b).
got=$(run_stage "$WDFORM"); rc=$?
echo "  wd form: rc=$rc $(cut -c1-150 <<<"$got")"
arm launch.opposite_wd_form_cannot_start 1 "$(grep -c 'nsenter: cannot open' <<<"$got")"
arm launch.opposite_wd_form_exit_nonzero nonzero "$([ "$rc" -ne 0 ] && echo nonzero || echo zero)"
fi
arm launch.home_mode_is_0700 700 "$(stat -c %a "$AHOME")"

echo "== runner pinned capabilities, leaf, swap, OOM (AF1, A1.2, P4-5, S-FIB-3)"
RP=$(pid_of sw-runner.service)
arm runner.cap_eff 00000000000000c0 "$(field $RP CapEff)"
arm runner.cap_bnd 00000000000000c0 "$(field $RP CapBnd)"
OP=$(systemd-run --quiet --wait --pipe --collect -p "CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_SYS_ADMIN" \
     -- /bin/sh -c "awk '\$1==\"CapBnd:\"{print \$2}' /proc/self/status")
arm runner.cap_check_opposite_wider_set 00000000002000c0 "$OP"
arm runner.leaf rn "$(basename "$(sed -n 's/^0:://p' /proc/$RP/cgroup)")"
REQ=/sys/fs/cgroup/system.slice/sw-runner.service/req
arm runner.req_swap_max 0 "$(cat $REQ/memory.swap.max 2>/dev/null)"
arm runner.unit_swap_max 0 "$(systemctl show -p MemorySwapMax --value sw-runner.service)"
arm runner.opposite_unit_swap_unset infinity "$(systemctl show -p MemorySwapMax --value sw-watchdog.service)"
arm runner.oom_adj -950 "$(cat /proc/$RP/oom_score_adj)"
arm sink.oom_adj -950 "$(cat /proc/$(pid_of sw-sinkd.service)/oom_score_adj)"
arm opposite.oom_adj_default 0 "$(cat /proc/$$/oom_score_adj)"

echo "== GEIGER G16/G17: the installed record directory and file"
# The claim is that the agent cannot ALTER the record. Geiger's mutants (log
# directory world writable, chain.jsonl 0666) passed every arm, so these
# measure the INSTALLED tree. Capability first: group- and world-READ are not
# graded, so an operator may keep 0750 or 0755 and read, copy and archive
# their own log; only write access by another uid, or agent ownership, is
# graded. The opposite arm runs the shipped predicate over a throwaway copy
# under mktemp, so the real log directory is never loosened even briefly.
arm log.installed_dir_is_sink_owned_no_group_other "700 swsink" "$(stat -c '%a %U' /var/log/swarnam)"
arm log.installed_chain_is_sink_owned_group_read "640 swsink" "$(stat -c '%a %U' /var/log/swarnam/chain.jsonl)"
# r7 replaced check_log_perms(dir, uids) with check_record_perms(reads, uids):
# the graded set is every path a reader READ a writer's record from (PROTOCOL
# 9a), so each directory is first READ by the shipped read_chain into a
# swcommon.Reads and only that derived set is graded. Any exception prints
# lperm=EXC and no tokens, so every arm below reads empty and goes MISMATCH.
LPERM='import importlib.machinery, os, sys
try:
    m = importlib.machinery.SourceFileLoader("swv", "/opt/swarnam/guard/sw-verify.py").load_module()
    def grade(d, uids):
        reads = m.C.Reads()
        m.read_chain(d, reads)
        return m.check_record_perms(reads, uids)
    au = int(sys.argv[2])
    print("real=%s" % grade(sys.argv[1], [(au, au)]))
    d = sys.argv[3]
    open(os.path.join(d, "chain.jsonl"), "a").close()
    os.chmod(os.path.join(d, "chain.jsonl"), 0o666); os.chmod(d, 0o700)
    print("loosened_copy=%s" % grade(d, [(au, au)]))
    os.chmod(os.path.join(d, "chain.jsonl"), 0o640)
    print("restored_copy=%s" % grade(d, [(au, au)]))
    print("agent_owned_if_agent_owned=%s" % grade(sys.argv[1], [(os.stat(sys.argv[1]).st_uid,) * 2]))
except BaseException as e:
    print("lperm=EXC:%s" % type(e).__name__)'
TD=$(mktemp -d); LP=$(python3 -I -B -c "$LPERM" /var/log/swarnam "$AU" "$TD" 2>&1); rm -rf "$TD"
echo "  predicate: $(tr '\n' ' ' <<<"$LP")"
arm log.installed_predicate_ok ok "$(grep -o 'real=[a-z_]*' <<<"$LP" | cut -d= -f2)"
arm log.opposite_loosened_copy_caught world_writable "$(grep -o 'loosened_copy=[a-z_]*' <<<"$LP" | cut -d= -f2)"
arm log.opposite_restored_copy_ok ok "$(grep -o 'restored_copy=[a-z_]*' <<<"$LP" | cut -d= -f2)"
arm log.opposite_owner_limb_bites agent_owned "$(grep -o 'agent_owned_if_agent_owned=[a-z_]*' <<<"$LP" | cut -d= -f2)"
# the live token, and that it agrees with what install.sh recorded. The
# agreement arm holds on ANY filesystem; the `enabled` arm is the one that
# reads `unsupported` on a filesystem without the feature, which is DEGRADED
# by design (install warns, verify grades) and not a regression.
LIVE=$(/usr/local/sbin/sw-guard facts | python3 -I -c 'import json,sys; print(json.load(sys.stdin).get("log",{}).get("append_only"))')
REC=$(python3 -I -c 'import json; print(json.load(open("/etc/swarnam/install.json")).get("append_only"))')
echo "  append_only live=$LIVE recorded=$REC"
arm log.live_token_agrees_with_install_record 1 "$([ "$LIVE" = "$REC" ] && echo 1 || echo 0)"
arm log.append_only_enabled_on_this_filesystem enabled "$LIVE"
arm log.verify_line_carries_the_token 1 "$(/usr/local/sbin/sw-guard verify | tail -1 | grep -c 'append_only=[a-z]')"

echo "== append-only chain"
arm chain.attr_a 1 "$(lsattr /var/log/swarnam/chain.jsonl 2>/dev/null | cut -c1-22 | grep -c a)"
PR=/var/log/swarnam/.ao-probe; rm -f "$PR"; echo one > "$PR"
if chattr +a "$PR" 2>/dev/null; then
  echo two >> "$PR"; arm chain.append_allowed 2 "$(wc -l < "$PR")"
  : > "$PR" 2>/dev/null; arm chain.truncate_refused 2 "$(wc -l < "$PR")"
  chattr -a "$PR"; : > "$PR"; arm chain.opposite_truncate_without_attr 0 "$(wc -l < "$PR")"
else
  echo "  (filesystem refuses chattr +a: append_only=unsupported; arms not run)"
fi
rm -f "$PR"

echo "== B4: no user manager for the agent uids"
arm b4.user_manager_masked masked "$(systemctl is-enabled user@$AU.service 2>/dev/null)"
arm b4.opposite_operator_not_masked 1 "$(systemctl is-enabled user@$OPU.service 2>/dev/null | grep -vc masked)"

echo "== verify facts (probe, invariant, maps) through the real runner"
V=$(/usr/local/sbin/sw-guard verify | tail -1)
for t in ns_join exec_caps runner_caps uidmap invariant; do
  arm "verify.$t" ok "$(grep -o "$t=[^ ]*" <<<"$V" | cut -d= -f2)"
done
arm verify.out_of_subtree 0 "$(grep -o 'out_of_subtree=[^ ]*' <<<"$V" | cut -d= -f2)"
arm verify.slice1_degraded_by_design DEGRADED "$(grep -o 'verdict=[A-Z]*' <<<"$V" | cut -d= -f2)"

v=FAIL; [ "$BAD" = 0 ] && v=PASS
echo "SW-C9-ROOT verdict=$v arms=$ARMS mismatches=$BAD"
exit $(( BAD > 100 ? 100 : BAD ))

#!/usr/bin/env bash
# t6-tracer.sh -- operator-run ROOT arms for the C6 exec tracer (addendum A4,
# T6) and the PROTOCOL 4b join. Supersedes the slice-1 stub t6-recorders.sh
# (removed). The flow-logger arms of the old stub are not here: the flow
# logger is not built in s4e3.
#
#   usage: sudo tools/tests/guard/root/t6-tracer.sh
#   SUCCESS SIGNAL (last line): SW-T6 verdict=PASS arms=31
#
# RUN ON A TEST INSTALL, NEVER DURING AN ENGAGEMENT. After `install.sh` and
# `sw-guard apply`, with sw-sinkd, sw-tracer and sw-runner active. The FAIL
# arms deliberately leave FAIL records in the chain (a flood with a tiny ring
# buffer, an omitted request), so this chain grades FAIL afterwards by design.
# Each FAIL arm therefore checks that ITS token is in failed_by, not that
# failed_by is exact. The script restores the tracer and runner units it
# overrode (drop-ins removed, units restarted) on every exit path.
#
# Arms (A4 T6, plus the selective-omission arm the join exists for):
#   T6.1 bpftrace loads this program on this kernel (the BPF verifier accepts
#        the ancestry walk; rootless proof stops at codegen)
#   T6.2 a run looping `id` N times: N exec records of `id` in its cgroup,
#        events_dropped 0
#   T6.3 a program that rewrites its own argv after exec is recorded with the
#        ORIGINAL argv
#   T6.4 `runuser -u swexec -- id` from this (operator) shell: 0 exec records
#   T6.5 clean so far: verify names no join row, tracer=EBPF
#   T6.6 the tracer store is root-owned 0700 (PROTOCOL 4b (c) residual)
#   T6.7 tracer stopped mid-run: coverage_gap_s > 0 and the request run in the
#        gap is join_unmeasured (DEGRADED), not a FAIL
#   T6.8 forced flood against an 8-page ring buffer and 16 KiB argv events
#        (about two events fit): events_dropped > 0
#   T6.9 ... and it equals emitted - received for that tracer life
#   T6.10 ... and verify FAILs naming events_dropped
#   T6.11 a TEST BUILD runner (tools/tests/guard/root/runner-omit-test.py)
#        omits every record of its 2nd request: lost=0 and tail=ok (every
#        slice-1 instrument agrees) ...
#   T6.12 ... and verify FAILs naming exec_unclaimed
# The runner's credential fence (PROTOCOL 4b, R-TR-1 cure), on the INSTALLED
# runner and on this kernel:
#   T6.13 the live runner (MainPID) holds no capability, no_new_privs=1,
#         seccomp filter mode; verify's runner_caps reads ok
#   T6.14 the live spawner (the runner's child running the fence) holds
#         SETUID|SETGID and NO seccomp filter (so exec commands inherit none)
#   T6.15 a fenced swrun (fence-probe-root.py through sw-runner-fence.py, in a
#         delegated transient unit with the runner unit's grant) cannot
#         setresuid(0): EPERM
#   T6.16 ... cannot open system.slice/cgroup.procs for writing: EACCES
#   T6.17 ... and its spawner still drops a child to the swexec uid
#   T6.18 the omission arm's test-build runner also ran fenced (no capability)
# The detection-review cures (S4E3-REVIEW-DETECTION-TRACER F2, F3, F5, F7):
#   T6.19 F5: a START whose argument area is ~12 KB (past the old 1020-byte
#         buffer and the old 8192 cap) has ONE placement record holding the
#         whole area, untruncated, and the life's events_dropped stays 0
#   T6.20 F2: a process placed into a request cgroup WITHOUT an exec, whose
#         child execs: that exec carries the placed process as its placement
#         (entry False, origin outside, place_pid = the placed pid), never a
#         self-placement of origin `unknown`
#   T6.21 F3: ... and verify counts that exec in an unnamed req/* as exactly
#         one more exec_unclaimed, although its origin is `outside`
#   T6.22 F7: the tracer run with a 64-key lineage map and 200 processes
#         forked in the subtree: tracer_counts reports bpf_errors > 0
#   T6.23 ... and verify FAILs naming tracer_bpf_errors
# The kernel hop's selective omission (s4e4 D-MUT-A T21; the rootless half is
# tracer-smoke's program.exec_guard_matches_fork_guard):
#   T6.31 the exec root placed into the runner's own `rn` leaf (T6.25) and the
#         exec in the unnamed request cgroup (T6.20) each have an exec record
#         in the chain, in `rn` and in `req/<id>` respectively, as the KERNEL
#         reported them: a probe guard narrowed to drop either leaf reads
#         `none` here (and T6.25 / T6.21 read 0 where the join should FAIL)
# T6.20 to T6.23 run LAST: they leave FAIL records that would otherwise make
# T6.12's exec_unclaimed check vacuous.
# The detection-review cures F1, F4, F8 (the start chain DERIVED from the
# shipped unit, every placement REBUILT from its record, the spawner's mark):
#   T6.24 F4: `systemctl restart sw-runner` under the SHIPPED unit adds no
#         exec_unclaimed and no join_unmeasured (the fenced start chain the
#         kernel saw is the one derived from the unit), and `sw-guard facts`
#         carries the unit's ExecStart
#   T6.29 F8: an honest run's placement exec carries the spawner's mark
#         (SETUID|SETGID effective, initial user namespace) and the
#         environment swcommon builds from runner.json, as the KERNEL read it
#   T6.30 F1: ... and its argument area is byte for byte the one swcommon
#         rebuilds from its START record and runner.json
#   T6.25 F4: a process root places into the runner leaf from outside that
#         execs anything but the derived chain: exactly one more
#         exec_unclaimed (its one exec)
#   T6.26 F1: a TEST BUILD runner (runner-decoy-test.py fetch_disguise) that
#         writes a START as a one-byte fetch: one more exec_mismatch
#   T6.27 F1: ... (prefix_payload) whose child runs a prefix ahead of the
#         recorded cmd, final argument unchanged: one more exec_mismatch
#   T6.28 F8: ... (self_place) that clones a child into a claimed cgroup
#         itself, without the spawner: its placement exec reads cap_eff 0,
#         and one more exec_mismatch
#
# Adjustable: SW_CLIENT (how the agent client is started; default runs `sw`
# through sw-launch, inside the agent view, so the B4 invariant holds), N.
# NOT EXECUTED by its author (no root in the authoring session).
set -u
[ "$(id -u)" = 0 ] || { echo "SW-T6 verdict=FAIL reason=not-root"; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../../.." && pwd)
G="$REPO/tools/guard"
CHAIN=/var/log/swarnam/chain.jsonl
TSTORE=/var/lib/swarnam/tracer
N=${N:-25}
SW_CLIENT=${SW_CLIENT:-"sw-launch -- python3 -I $G/sw"}
T=$(mktemp -d /tmp/sw-t6.XXXXXX)
ARMS=0; FAILS=0
a() {  # a NAME WANT GOT
  ARMS=$((ARMS + 1))
  if [ "$2" = "$3" ]; then echo "  ok   $1 want=$2 got=$3"; else echo "  FAIL $1 want=$2 got=$3"; FAILS=$((FAILS + 1)); fi
}
restore() {
  rm -f /run/systemd/system/sw-tracer.service.d/t6.conf /run/systemd/system/sw-runner.service.d/t6.conf
  systemctl daemon-reload
  systemctl restart sw-tracer.service sw-runner.service >/dev/null 2>&1
  rm -rf "$T"
}
trap restore EXIT
for u in sw-sinkd sw-tracer sw-runner; do
  systemctl is-active -q "$u.service" || { echo "SW-T6 verdict=FAIL reason=$u-not-active"; exit 1; }
done

# chain queries, by request marker (the START whose cmd carries it)
q() { python3 -I - "$CHAIN" "$@" <<'PY'
import base64, json, sys
chain, what = sys.argv[1], sys.argv[2]
recs = [json.loads(l) for l in open(chain, "rb").read().split(b"\n") if l.strip()]
def f(r, k):
    return r["proj"].get("f", {}).get(k, r["rest"].get("f", {}).get(k))
def rid_of(marker):
    for r in recs:
        p = r["proj"]
        if p.get("writer") == "runner" and p.get("kind") == "start" and marker.encode() in base64.b64decode(f(r, "cmd")):
            return p["req_id"]
    return None
execs = [r for r in recs if r["proj"].get("writer") == "tracer" and r["proj"].get("kind") == "exec"]
if what == "count_argv0_in_req":            # marker argv0
    rid = rid_of(sys.argv[3])
    n = 0
    for r in execs:
        if f(r, "cg_rel") == "req/%s" % rid:
            a = base64.b64decode(f(r, "argv")).split(b"\0")[0]
            if a.rsplit(b"/", 1)[-1] == sys.argv[4].encode():
                n += f(r, "count")
    print(n)
elif what == "argv_last_in_req":            # marker needle: execs whose LAST argument is needle
    rid = rid_of(sys.argv[3])
    print(sum(1 for r in execs if f(r, "cg_rel") == "req/%s" % rid
              and base64.b64decode(f(r, "argv")).rstrip(b"\0").split(b"\0")[-1] == sys.argv[4].encode()))
elif what == "exec_records":
    print(len(execs))
elif what == "placement_check":             # marker guard_dir: mark, env, area against swcommon over runner.json
    sys.path.insert(0, sys.argv[4])
    import hashlib
    import swcommon as C
    cfg = json.load(open("/run/swarnam/runner.json"))
    rid = rid_of(sys.argv[3])
    st = [r for r in recs if r["proj"].get("req_id") == rid and r["proj"].get("kind") == "start"][0]
    fl = dict(st["rest"].get("f", {}), **st["proj"].get("f", {}))
    ent = [r for r in execs if f(r, "cg_rel") == "req/%s" % rid and f(r, "entry")]
    if not ent:
        print("none")
    else:
        e = ent[0]
        want_env = C.env_area(C.spawn_env(cfg, fl["principal"]))
        print("%d %s %d %d" % (int((f(e, "cap_eff") or 0) & 0xc0 == 0xc0), f(e, "userns_level"),
                               int(f(e, "env_digest") == hashlib.sha256(want_env).hexdigest()),
                               int(base64.b64decode(f(e, "argv")) == C.argv_area(C.placement_argv(cfg, "start", fl)))))
elif what == "entry_cap":                   # marker: cap_eff of the placement exec of that START
    rid = rid_of(sys.argv[3])
    ent = [r for r in execs if f(r, "cg_rel") == "req/%s" % rid and f(r, "entry")]
    print(f(ent[0], "cap_eff") if ent else "none")
elif what == "long_placement":              # marker: whole-area placements, truncated execs, in its req
    rid = rid_of(sys.argv[3])
    mine = [r for r in execs if f(r, "cg_rel") == "req/%s" % rid]
    whole = sum(1 for r in mine if f(r, "entry") and not f(r, "argv_truncated")
                and f(r, "argv_len") == len(base64.b64decode(f(r, "argv")))
                and sys.argv[3].encode() in base64.b64decode(f(r, "argv")))
    print("%d %d" % (whole, sum(1 for r in mine if f(r, "argv_truncated"))))
elif what == "fork_placement":              # needle placed-pid: entry origin place_pid==placed
    for r in execs:
        if base64.b64decode(f(r, "argv")).rstrip(b"\0").split(b"\0")[-1] == sys.argv[3].encode():
            print("%s %s %d" % (f(r, "entry"), f(r, "origin"), int(f(r, "place_pid") == int(sys.argv[4]))))
            break
    else:
        print("none")
elif what == "cg_of_last_arg":              # needle: cg_rel of the first exec whose LAST argument is needle
    for r in execs:
        if base64.b64decode(f(r, "argv")).rstrip(b"\0").split(b"\0")[-1] == sys.argv[3].encode():
            print(f(r, "cg_rel"))
            break
    else:
        print("none")
elif what == "last_life_counter":           # key: max of that tracer_counts field in the last life
    start = max(i for i, r in enumerate(recs) if r["proj"].get("writer") == "tracer" and r["proj"].get("kind") == "tracer_start")
    cnt = [r for r in recs[start:] if r["proj"].get("writer") == "tracer" and r["proj"]["kind"] == "tracer_counts"]
    print(max([f(r, sys.argv[3]) or 0 for r in cnt] or [-1]))
elif what == "last_life_drops":             # events_dropped, emitted - received, for the last tracer life
    start = max(i for i, r in enumerate(recs) if r["proj"].get("writer") == "tracer" and r["proj"].get("kind") == "tracer_start")
    life = [r for r in recs[start:] if r["proj"].get("writer") == "tracer"]
    cnt = [r for r in life if r["proj"]["kind"] == "tracer_counts"]
    d = max(f(r, "events_dropped") for r in cnt) if cnt else -1
    e = max((f(r, "emitted") or 0) for r in cnt) if cnt else -1
    got = sum(f(r, "count") for r in life if r["proj"]["kind"] == "exec")
    print("%d %d" % (d, e - got))
PY
}
vline() { sw-guard verify 2>/dev/null | tail -n 1; }
vtok() { printf '%s\n' "$2" | tr ' ' '\n' | awk -F= -v k="$1" '$1==k{print $2}'; }
has() { printf '%s' "$2" | tr ',' '\n' | grep -cx "$1"; }
run() { $SW_CLIENT run -- "$1" >"$T/run.out" 2>&1; }

# T6.1: the program loads (BPF verifier) on this kernel. bpftrace --dry-run
# attaches every probe and exits.
prog="$T/prog.bt"
python3 -I "$G/sw-tracer.py" --print-program > "$prog"
timeout 120 bpftrace --dry-run "$prog" >"$T/dry.out" 2>&1
a "T6.1 program_loads_on_this_kernel" 0 "$?"

# T6.2: N execs of `id` in one request, none dropped
M="T6LOOP$$"
run ": $M; for i in \$(seq $N); do id >/dev/null; done"
sleep 15                                     # one heartbeat plus a snapshot
a "T6.2 loop_id_exec_count" "$N" "$(q count_argv0_in_req "$M" id)"

# T6.3: argv rewritten after exec; the record keeps the original
M="T6ARGV$$"
run ": $M; python3 -c 'import os,re,time
s=open(\"/proc/self/stat\").read().rsplit(\")\",1)[1].split()
a,e=int(s[45]),int(s[46])
m=os.open(\"/proc/self/mem\",os.O_RDWR); os.pwrite(m,b\"X\"*(e-a-1),a); os.close(m)
time.sleep(0.2); print(open(\"/proc/self/cmdline\",\"rb\").read()[:8])' ORIGMARK$$"
sleep 15
a "T6.3 argv_rewrite_recorded_original" "1 1" "$(q argv_last_in_req "$M" "ORIGMARK$$") $(grep -c "XXXX" "$T/run.out")"

# T6.4: an operator's own `runuser -u swexec` is outside the runner subtree
before=$(q exec_records); runuser -u swexec -- id >/dev/null 2>&1; sleep 12
a "T6.4 operator_runuser_swexec_not_recorded" 0 "$(( $(q exec_records) - before ))"

v=$(vline)
a "T6.5 clean_join_rows_and_presence" "EBPF 0 0 0 0 0" "$(vtok tracer "$v") $(vtok exec_unclaimed "$v") $(vtok exec_extra_entry "$v") $(vtok exec_mismatch "$v") $(vtok exec_after_end "$v") $(vtok exec_unseen "$v")"
a "T6.6 tracer_store_root_0700" "0:700" "$(stat -c '%u:%a' "$TSTORE")"

# T6.29-30 (F8, F1): the honest placement as the kernel read it
M="T6MARK$$"
run ": $M; id"
sleep 15
read -r mk ns ev av <<<"$(q placement_check "$M" "$G")"
a "T6.29 honest_placement_spawner_mark_and_env" "1 0 1" "$mk $ns $ev"
a "T6.30 honest_placement_area_equals_rebuild" 1 "${av:-0}"

# T6.24 (F4): an honest fenced restart under the shipped unit
v=$(vline); u0=$(vtok exec_unclaimed "$v"); m0=$(vtok join_unmeasured "$v")
systemctl restart sw-runner.service; sleep 15
v=$(vline)
es=$(sw-guard facts 2>/dev/null | python3 -I -c "import json,sys; print(int(bool(json.load(sys.stdin).get('spawn', {}).get('execstart'))))" 2>/dev/null)
a "T6.24 fenced_restart_chain_derived_from_unit" "0 0 1" "$(( $(vtok exec_unclaimed "$v") - u0 )) $(( $(vtok join_unmeasured "$v") - m0 )) ${es:-0}"

# T6.19 (F5): an argument area past both old caps is one whole placement record
M="T6LONG$$"
run ": $M $(head -c 12000 /dev/zero | tr '\0' a)"
sleep 15
a "T6.19 long_argv_placement_recorded_whole" "1 0 0" "$(q long_placement "$M") $(q last_life_counter events_dropped)"

# T6.13-17: the credential fence
st() { awk -v k="$2" -F':[ \t]*' '$1==k{print $2}' "/proc/$1/status" 2>/dev/null; }
RP=$(systemctl show -p MainPID --value sw-runner.service)
a "T6.13 live_runner_fenced" "0 1 2 ok" "$(( 16#$(st "$RP" CapEff) )) $(st "$RP" NoNewPrivs) $(st "$RP" Seccomp) $(vtok runner_caps "$(vline)")"
SP=$(for k in $(cat /proc/"$RP"/task/*/children 2>/dev/null); do grep -qa sw-runner-fence /proc/"$k"/cmdline 2>/dev/null && echo "$k"; done | head -n 1)
a "T6.14 live_spawner_caps_no_filter" "c0 0" "$(printf '%x' "$(( 16#$(st "${SP:-0}" CapEff || echo 0) ))") $(st "${SP:-0}" Seccomp)"
EXU=$(id -u swexec)
cat > "$T/standin-ns.py" <<'PY'
import os, sys
u = int(sys.argv[sys.argv.index("--uid") + 1]); g = int(sys.argv[sys.argv.index("--gid") + 1])
os.setgroups([]); os.setresgid(g, g, g); os.setresuid(u, u, u); print(os.getuid(), flush=True)
PY
python3 -I - /run/swarnam/runner.json "$T/fence-cfg.json" "$T/standin-ns.py" <<'PY'
import json, sys
c = json.load(open(sys.argv[1])); c["ns_tool"] = sys.argv[3]; c["req_parent"] = "@REQ@"
json.dump(c, open(sys.argv[2], "w"))
PY
chmod 755 "$T"; chmod 644 "$T/fence-cfg.json" "$T/standin-ns.py"
UNIT=sw-t6-fence-$$
# the transient unit's own (delegated) cgroup holds the request parent; the
# config is finalised inside it, once its cgroup path is known
out=$(systemd-run --quiet --pipe --wait --unit="$UNIT" --uid=swrun --gid=swrun -p Delegate=yes \
  -p AmbientCapabilities="CAP_SETUID CAP_SETGID" -p CapabilityBoundingSet="CAP_SETUID CAP_SETGID" \
  -p NoNewPrivileges=yes -p SecureBits="noroot noroot-locked" \
  /bin/sh -c 'cg=/sys/fs/cgroup$(sed -n "s/^0:://p" /proc/self/cgroup); mkdir -p "$cg/rn" "$cg/req";
    echo $$ > "$cg/rn/cgroup.procs"; sed "s#@REQ@#$cg/req#" "$1" > "$2";
    FENCE_PROBE_REQ="$cg/req" exec /usr/bin/python3 -I "$3/sw-runner-fence.py" --config "$2" -- "$4/fence-probe-root.py" "$3" x' \
  sh "$T/fence-cfg.json" "/tmp/sw-t6-fence-$$.json" "$G" "$HERE" 2>&1 | grep '^FENCE-PROBE ' | tail -n 1)
rm -f "/tmp/sw-t6-fence-$$.json"
pj() { printf '%s' "${out#FENCE-PROBE }" | python3 -I -c "import json,sys; print(json.load(sys.stdin).get('$1'))" 2>/dev/null; }
a "T6.15 fenced_swrun_setresuid0_eperm" 1 "$(pj setresuid0)"
a "T6.16 fenced_swrun_system_slice_procs_eacces" 13 "$(pj cgprocs)"
a "T6.17 fenced_spawner_drops_to_swexec" "$EXU" "$(pj spawn_uid)"

# T6.7: tracer stopped mid-run
systemctl stop sw-tracer.service
run ": T6GAP$$; id"
sleep 3; systemctl start sw-tracer.service; sleep 15
v=$(vline)
a "T6.7 stopped_gap_degraded_not_fail" "1 1 0" "$( [ "$(vtok coverage_gap_s "$v")" -gt 0 ] && echo 1 || echo 0) $( [ "$(vtok join_unmeasured "$v")" -gt 0 ] && echo 1 || echo 0) $(has exec_unseen "$(vtok failed_by "$v")")"

# T6.8-10: flood against a deliberately tiny ring buffer
mkdir -p /run/systemd/system/sw-tracer.service.d
cat > /run/systemd/system/sw-tracer.service.d/t6.conf <<EOF
[Service]
ExecStart=
ExecStart=/usr/bin/python3 -I $G/sw-tracer.py --sink /run/swarnam/sink/sink.sock --store $TSTORE --unit-cgroup /system.slice/sw-runner.service --rb-pages 8 --argv-max 16380
EOF
systemctl daemon-reload; systemctl restart sw-tracer.service; sleep 8
run ": T6FLOOD$$; for i in \$(seq 20000); do /bin/true; done"
sleep 15
systemctl stop sw-tracer.service; sleep 2       # final snapshot, tracer_counts, tracer_stop
read -r dropped diff <<<"$(q last_life_drops)"
a "T6.8 flood_events_dropped_positive" 1 "$( [ "${dropped:-0}" -gt 0 ] && echo 1 || echo 0)"
a "T6.9 dropped_equals_emitted_minus_received" "$dropped" "$diff"
rm -f /run/systemd/system/sw-tracer.service.d/t6.conf; systemctl daemon-reload; systemctl start sw-tracer.service; sleep 8
a "T6.10 flood_verify_fails_events_dropped" 1 "$(has events_dropped "$(vtok failed_by "$(vline)")")"

# T6.11-12: the selective omission, by a TEST BUILD runner
mkdir -p /run/systemd/system/sw-runner.service.d
cat > /run/systemd/system/sw-runner.service.d/t6.conf <<EOF
[Service]
Environment=SW_TEST_OMIT_NTH=2
ExecStart=
ExecStart=/usr/bin/python3 -I $G/sw-runner-fence.py --config /run/swarnam/runner.json -- $HERE/runner-omit-test.py $G --config /run/swarnam/runner.json
EOF
systemctl daemon-reload; systemctl restart sw-runner.service; sleep 3
RP=$(systemctl show -p MainPID --value sw-runner.service)
a "T6.18 test_build_runner_also_fenced" "0 2" "$(( 16#$(st "$RP" CapEff) )) $(st "$RP" Seccomp)"
run ": T6OMIT1$$; id"; run ": T6OMIT2$$; id"; sleep 15
v=$(vline)
a "T6.11 omission_slice1_instruments_agree" "0 ok" "$(vtok lost "$v") $(vtok tail "$v")"
a "T6.12 omission_fails_exec_unclaimed" 1 "$(has exec_unclaimed "$(vtok failed_by "$v")")"

# T6.26-28 (F1, F8): the decoy TEST BUILD, one mode per restart
decoy() {  # decoy MODE MARKER: restart the runner as the test build, run MARKER as the 1st START
  cat > /run/systemd/system/sw-runner.service.d/t6.conf <<EOF
[Service]
Environment=SW_TEST_DECOY=$1 SW_TEST_DECOY_NTH=1
ExecStart=
ExecStart=/usr/bin/python3 -I $G/sw-runner-fence.py --config /run/swarnam/runner.json -- $HERE/runner-decoy-test.py $G --config /run/swarnam/runner.json
EOF
  systemctl daemon-reload; systemctl restart sw-runner.service; sleep 3
  run ": $2; id"; sleep 15
}
mm() { vtok exec_mismatch "$(vline)"; }
x0=$(mm); decoy fetch_disguise "T6DECOY1$$"
a "T6.26 decoy_fetch_disguise_exec_mismatch" 1 "$(( $(mm) - x0 ))"
x0=$(mm); decoy prefix_payload "T6DECOY2$$"
a "T6.27 decoy_prefix_payload_exec_mismatch" 1 "$(( $(mm) - x0 ))"
x0=$(mm); decoy self_place "T6DECOY3$$"
a "T6.28 runner_made_placement_no_mark_exec_mismatch" "0 1" "$(q entry_cap "T6DECOY3$$") $(( $(mm) - x0 ))"
rm -f /run/systemd/system/sw-runner.service.d/t6.conf; systemctl daemon-reload; systemctl restart sw-runner.service; sleep 3

# T6.25 (F4): root places a process into the runner leaf from outside; it
# execs something that is not the derived chain
RN=/sys/fs/cgroup/system.slice/sw-runner.service/rn
u0=$(vtok exec_unclaimed "$(vline)")
python3 -I -c 'import os, sys
c = os.fork()
if c == 0:
    open(os.path.join(sys.argv[1], "cgroup.procs"), "w").write(str(os.getpid()))
    os.execv("/bin/true", ["/bin/true", sys.argv[2]])
os.waitpid(c, 0)' "$RN" "T6RNMARK$$"
sleep 15
a "T6.25 foreign_exec_in_runner_leaf_unclaimed" 1 "$(( $(vtok exec_unclaimed "$(vline)") - u0 ))"

# T6.20-21 (F2, F3): a placement made without an exec, by root from outside,
# into an unnamed request cgroup; its child execs
RQ=/sys/fs/cgroup/system.slice/sw-runner.service/req
CG="$RQ/t6fork$$"
before=$(vtok exec_unclaimed "$(vline)")
mkdir "$CG"
cat > "$T/forkplace.py" <<'FP'
import os, sys, time
r, w = os.pipe()
c = os.fork()
if c == 0:
    os.close(r)
    with open(os.path.join(sys.argv[1], "cgroup.procs"), "w") as f:
        f.write(str(os.getpid()))
    os.write(w, str(os.getpid()).encode()); os.close(w)
    g = os.fork()
    if g == 0:
        os.execv("/bin/true", ["/bin/true", sys.argv[2]])
    os.waitpid(g, 0)
    time.sleep(0.5)
    os._exit(0)
os.close(w)
print(os.read(r, 32).decode()); os.waitpid(c, 0)
FP
placed=$(python3 -I "$T/forkplace.py" "$CG" "T6FORKMARK$$")
sleep 15
a "T6.20 placement_without_exec_is_a_placement" "False outside 1" "$(q fork_placement "T6FORKMARK$$" "$placed")"
rmdir "$CG" 2>/dev/null
a "T6.21 unnamed_req_outside_is_unclaimed" 1 "$(( $(vtok exec_unclaimed "$(vline)") - before ))"

# T6.31 (s4e4 D-MUT-A T21): the kernel hop saw both leaves' execs
a "T6.31 kernel_hop_records_rn_and_req_execs" "rn req/t6fork$$" "$(q cg_of_last_arg "T6RNMARK$$") $(q cg_of_last_arg "T6FORKMARK$$")"

# T6.22-23 (F7): a lineage map too small for the subtree's processes
cat > /run/systemd/system/sw-tracer.service.d/t6.conf <<EOF
[Service]
ExecStart=
ExecStart=/usr/bin/python3 -I $G/sw-tracer.py --sink /run/swarnam/sink/sink.sock --store $TSTORE --unit-cgroup /system.slice/sw-runner.service --map-keys 64
EOF
systemctl daemon-reload; systemctl restart sw-tracer.service; sleep 8
CG="$RQ/t6maps$$"
mkdir "$CG"
cat > "$T/mapfill.py" <<'MF'
import os, sys, time
with open(os.path.join(sys.argv[1], "cgroup.procs"), "w") as f:
    f.write(str(os.getpid()))
kids = []
for _ in range(200):
    k = os.fork()
    if k == 0:
        time.sleep(3)
        os._exit(0)
    kids.append(k)
for k in kids:
    os.waitpid(k, 0)
MF
python3 -I "$T/mapfill.py" "$CG"
sleep 2
systemctl stop sw-tracer.service; sleep 2
rmdir "$CG" 2>/dev/null
a "T6.22 lineage_map_full_counted" 1 "$( [ "$(q last_life_counter bpf_errors)" -gt 0 ] && echo 1 || echo 0)"
rm -f /run/systemd/system/sw-tracer.service.d/t6.conf; systemctl daemon-reload; systemctl start sw-tracer.service; sleep 8
a "T6.23 map_full_verify_fails_tracer_bpf_errors" 1 "$(has tracer_bpf_errors "$(vtok failed_by "$(vline)")")"

V=PASS; [ "$FAILS" -gt 0 ] && V=FAIL
[ "$ARMS" -ne 31 ] && V=FAIL
echo "SW-T6 verdict=$V arms=$ARMS fail=$FAILS"
[ "$V" = PASS ]

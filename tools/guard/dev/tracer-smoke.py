#!/usr/bin/env python3
"""
tracer-smoke.py -- arms for dev/tracer-smoke.sh (C6 tracer, PROTOCOL 4b).

Rootless. The wrapper sw-tracer.py runs with a stand-in child (`cat` of a
scenario file written here, in bpftrace's JSON output form) instead of
bpftrace, so its parsing, drop accounting, coalescing, record shapes and
spool are exercised exactly; the kernel side is exercised by compiling the
generated program against this kernel's BTF (bpftrace --mode codegen inside
an unprivileged user and mount namespace with a stand-in tracefs), which
proves the cgroup-ancestry walk is expressible here and nothing more (the
BPF verifier runs only at load, under root: tools/tests/guard/root/t6-tracer.sh).
End-to-end arms feed the wrapper's frames into a chain beside runner records
built from scratch and grade it with sw-verify.

Prints one line per arm:  ARM <name> want=<v> got=<v>
(values have no spaces). dev/tracer-smoke.sh compares want and got exactly
and pins the arm total. TRACER_SMOKE_PERTURB=<arm> corrupts that arm's
expectation and TRACER_SMOKE_SKIP=<arm> drops it, so the comparator and the
pin can each be watched failing. Fixtures are synthetic and value-free.
"""

import importlib.util
import json
import re
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.realpath(__file__))
G = os.path.dirname(HERE)
sys.path.insert(0, G)
import swcommon as C  # noqa: E402

# TRACER_SMOKE_TRACER=<mutated copy of sw-tracer.py> runs every wrapper arm against it
TRACER = os.environ.get("TRACER_SMOKE_TRACER") or os.path.join(G, "sw-tracer.py")
UNIT = "/system.slice/sw-runner.service"
UL = 2                                   # unit level for --anchor 1:<id>
PERTURB = os.environ.get("TRACER_SMOKE_PERTURB", "")
SKIP = os.environ.get("TRACER_SMOKE_SKIP", "")


def arm(name, want, got):
    if name == SKIP:
        return
    if name == PERTURB:
        want = "perturbed:" + str(want)
    w, g = str(want).replace(" ", "_"), str(got).replace(" ", "_")
    print("ARM %s want=%s got=%s" % (name, w, g))
    sys.stdout.flush()


# ───────────────────────────── stand-in bpftrace ───────────────────────────

def hx(b):
    return "".join("\\x%02x" % c for c in b)


def pf(data):
    return json.dumps({"type": "printf", "data": data})


def snap(ns, counts):
    return [pf("S\t%d\n" % ns), json.dumps({"type": "map", "data": {"@seq": {str(k): v for k, v in counts.items()}}}),
            pf("T\n")]


def ev(cpu, seq, ns, tg, cgid, lvl, org, pp, pn, area, names=(b"req", b"q1", b""), fk=0, tr=0,
       exe=b"/usr/bin/python3", tid=None, nfields=None, full=None, cred=(2000, 2000, 2000, 2000),
       cap=0, nsl=0, env=b""):
    """One E line as the program prints it; `full` is the argument area's full
    length (arg_end - arg_start), which exceeds len(area) only when the kernel
    side truncated the read. Review F8: the task's uid, euid, gid, egid,
    effective capabilities and user-namespace level, and for a placed
    process's own exec its environment, read in the same buffer directly
    after the argument area (env_start == arg_end)."""
    rd = area + env
    f = ["E", cpu, seq, ns, tg, tg if tid is None else tid, cgid, lvl, org, pp, pn, fk, tr, len(rd),
         len(area) if full is None else full,
         64769, 1234] + list(cred) + [cap, nsl, len(env),
         hx(exe + b"\0"), hx(names[0] + b"\0"), hx(names[1] + b"\0"), hx(names[2] + b"\0"),
         hx(rd)]
    if nfields is not None:
        f = f[:nfields]
    return pf("\t".join(str(x) for x in f) + "\n")


def end(ns, counts):
    return snap(ns, counts) + [pf("X\n")]


def run_tracer(td, lines, frames=True, sink=None, extra=(), child=None):
    os.makedirs(td, exist_ok=True)
    scen = os.path.join(td, "scenario.jsonl")
    with open(scen, "w") as f:
        f.write("\n".join(lines) + ("\n" if lines else ""))
    store = os.path.join(td, "store")
    out = os.path.join(td, "frames")
    args = [sys.executable, "-I", TRACER, "--anchor", "1:4242", "--unit-cgroup", UNIT,
            "--store", store, "--hb-s", "3600", "--coalesce-s", "30",
            "--sink", sink or os.path.join(td, "no-sink.sock"),
            "--status-file", os.path.join(td, "tracer.status")] + list(extra)
    if frames:
        args += ["--frames-out", out]
    args += ["--child-cmd"] + (child(scen) if child else ["cat", scen])
    r = subprocess.run(args, capture_output=True, text=True, timeout=60)
    fr = []
    if frames and os.path.exists(out):
        with open(out, "rb") as f:
            fr = [json.loads(x) for x in f.read().split(b"\n") if x]
    return fr, r.stdout.strip().splitlines()[-1] if r.stdout.strip() else "", store


def tok(line, k):
    for t in line.split():
        if t.startswith(k + "="):
            return t.split("=", 1)[1]
    return "absent"


def kinds(fr):
    return " ".join(x["kind"] for x in fr)


def execs(fr):
    return [x["f"] for x in fr if x["kind"] == "exec"]


AREA = C.argv_area([b"/usr/bin/python3", b"-I", b"sw-ns.py", b"exec-join", b"--", b"bash", b"-c",
                    b"nmap -sT 198.51.100.7"])
CHILD = C.argv_area([b"nmap", b"-sT", b"198.51.100.7"])


def arms_wrapper(td):
    t0 = 10 ** 12
    # basic: first snapshot, a placement, three identical children, final snapshot
    lines = snap(t0, {}) + [ev(0, 1, t0 + 10, 501, 77, 4, 1, 501, 9001, AREA)]
    lines += [ev(1, i, t0 + 20 + i, 600 + i, 77, 4, 1, 501, 9001, CHILD) for i in (1, 2, 3)]
    lines += end(t0 + 100, {0: 1, 1: 3})
    fr, line, _ = run_tracer(os.path.join(td, "basic"), lines)
    arm("basic.kinds", "tracer_start exec exec tracer_counts tracer_stop", kinds(fr))
    ex = execs(fr)
    arm("basic.placement_fields", "req/q1 inside True False 1 4",
        " ".join(str(ex[0].get(k)) for k in ("cg_rel", "origin", "entry", "forked", "count", "cg_level"))
        if ex else "none")
    arm("basic.children_coalesced", "False 3 req", " ".join(
        [str(ex[1]["entry"]), str(ex[1]["count"]), ex[1]["attr"][:3]]) if len(ex) > 1 else "none")
    arm("basic.argv_area_exact", C.argv_area_digest([b"/usr/bin/python3", b"-I", b"sw-ns.py",
                                                     b"exec-join", b"--", b"bash", b"-c",
                                                     b"nmap -sT 198.51.100.7"]),
        C.sha256_hex(C.unb64(ex[0]["argv"])) if ex else "none")
    cnt = [x["f"] for x in fr if x["kind"] == "tracer_counts"]
    arm("basic.counts_exact", "0 4 set", "%s %s %s" % (cnt[-1]["events_dropped"], cnt[-1]["emitted"],
                                                       "set" if cnt[-1]["through_ts"] else "unset")
        if cnt else "none")
    arm("basic.verdict_line", "PASS 4 4 0", "%s %s %s %s" % (
        tok(line, "verdict"), tok(line, "received"), tok(line, "emitted"),
        tok(line, "events_dropped")))
    # every frame the wrapper wrote is one the sink admits for writer `tracer`
    arm("basic.frames_validate", "0", sum(1 for x in fr if C.validate_fields("tracer", x["kind"], x["f"])))
    arm("status.file_removed_at_stop", "absent",
        "present" if os.path.exists(os.path.join(td, "basic", "tracer.status")) else "absent")

    # a per-CPU gap is a drop, at once
    lines = snap(t0, {}) + [ev(0, 1, t0 + 1, 501, 77, 4, 1, 501, 9001, AREA),
                            ev(0, 3, t0 + 2, 502, 77, 4, 1, 502, 9002, AREA)] + end(t0 + 9, {0: 3})
    fr, line, _ = run_tracer(os.path.join(td, "gap"), lines)
    arm("drops.gap_counted", "1", tok(line, "events_dropped"))
    # a tail drop (no later event on that CPU) is caught by the snapshot
    lines = snap(t0, {}) + [ev(1, 1, t0 + 1, 501, 77, 4, 1, 501, 9001, AREA)] + snap(t0 + 5, {1: 3}) \
        + end(t0 + 9, {1: 3})
    fr, line, _ = run_tracer(os.path.join(td, "tail"), lines)
    arm("drops.tail_counted", "2", tok(line, "events_dropped"))
    # an event numbered before a snapshot but arriving after it is NOT a drop
    lines = snap(t0, {}) + [ev(0, 1, t0 + 1, 501, 77, 4, 1, 501, 9001, AREA)] + snap(t0 + 5, {0: 2}) \
        + [ev(0, 2, t0 + 4, 502, 77, 4, 1, 502, 9002, AREA)] + end(t0 + 9, {0: 2})
    fr, line, _ = run_tracer(os.path.join(td, "inflight"), lines)
    arm("drops.in_flight_not_counted", "0 2", "%s %s" % (tok(line, "events_dropped"), tok(line, "received")))
    # flood: emitted 1000, received 10 -> 990, exact
    lines = snap(t0, {}) + [ev(0, i * 100, t0 + i, 500 + i, 77, 4, 1, 500 + i, 9000 + i, AREA)
                            for i in range(1, 11)] + end(t0 + 99, {0: 1000})
    fr, line, _ = run_tracer(os.path.join(td, "flood"), lines)
    arm("drops.flood_emitted_minus_received", "990 1000 10", "%s %s %s" % (
        tok(line, "events_dropped"), tok(line, "emitted"), tok(line, "received")))

    # untrusted bytes: a cgroup name carrying a newline and a forged event line
    evil = b"q1\n" + pf("E\t0\t9\t1\t1\t1\t1\t4\t1\t1\t1\t0\t0\t0\t0\t0\t\\x00\t\\x00\t\\x00\t\\x00\t").encode()
    lines = snap(t0, {}) + [ev(0, 1, t0 + 1, 501, 77, 4, 1, 501, 9001, AREA, names=(b"req", evil, b""))]
    lines += ['E\t0\t2\tnot json at all'] + end(t0 + 9, {0: 1})
    fr, line, _ = run_tracer(os.path.join(td, "inject"), lines)
    ex = execs(fr)
    arm("untrusted.no_forged_exec", "1 True", "%d %s" % (len(ex), ex[0]["cg_rel"].endswith("+unprintable")
                                                         if ex else "none"))
    arm("untrusted.bad_line_counted", "1", tok(line, "bad_lines"))
    # an E line that does not parse is not an event: its number becomes a counted gap
    lines = snap(t0, {}) + [ev(0, 1, t0 + 1, 501, 77, 4, 1, 501, 9001, AREA),
                            ev(0, 2, t0 + 2, 502, 77, 4, 1, 502, 9002, AREA, nfields=21),
                            ev(0, 3, t0 + 3, 503, 77, 4, 1, 503, 9003, AREA)] + end(t0 + 9, {0: 3})
    fr, line, _ = run_tracer(os.path.join(td, "malformed"), lines)
    arm("untrusted.malformed_event_is_a_drop", "1 2", "%s %d" % (tok(line, "events_dropped"), len(execs(fr))))

    # a placement is never coalesced, even when identical (a re-exec of the placed process)
    lines = snap(t0, {}) + [ev(0, 1, t0 + 1, 501, 77, 4, 1, 501, 9001, AREA),
                            ev(0, 2, t0 + 2, 501, 77, 4, 1, 501, 9001, AREA)] + end(t0 + 9, {0: 2})
    fr, _l, _ = run_tracer(os.path.join(td, "entry"), lines)
    arm("coalesce.placement_never_coalesced", "2", len(execs(fr)))
    # deeper than three names below the unit: marked, so it can never read as req/<id>
    lines = snap(t0, {}) + [ev(0, 1, t0 + 1, 501, 78, UL + 4, 1, 501, 9001, AREA,
                               names=(b"req", b"q1", b"x"))] + end(t0 + 9, {0: 1})
    fr, _l, _ = run_tracer(os.path.join(td, "deep"), lines)
    ex = execs(fr)
    arm("attribution.deep_marked", "req/q1/x/+deep", ex[0]["cg_rel"] if ex else "none")
    # origin codes 2 and 3
    lines = snap(t0, {}) + [ev(0, 1, t0 + 1, 501, 79, 3, 2, 501, 9001, AREA, names=(b"rn", b"", b"")),
                            ev(0, 2, t0 + 2, 502, 77, 4, 3, 502, 9002, AREA)] + end(t0 + 9, {0: 2})
    fr, _l, _ = run_tracer(os.path.join(td, "origin"), lines)
    ex = execs(fr)
    arm("attribution.origin_codes", "rn:outside req/q1:unknown",
        " ".join("%s:%s" % (x["cg_rel"], x["origin"]) for x in ex))

    # the sink unreachable: every record goes to the store's spool, as verify-readable frames
    lines = snap(t0, {}) + [ev(0, 1, t0 + 10, 501, 77, 4, 1, 501, 9001, AREA)] + end(t0 + 99, {0: 1})
    sd = os.path.join(td, "spool")
    _fr, line, store = run_tracer(sd, lines, frames=False)
    names = sorted(os.listdir(os.path.join(store, "spool")))
    ok = 0
    for n in names:
        m = C.SPOOL_RE.match(n)
        with open(os.path.join(store, "spool", n), "rb") as f:
            fr1 = json.loads(f.read())
        if m and m.group(1) == "tracer" and fr1["rseq"] == int(m.group(3)) \
                and C.validate_fields("tracer", fr1["kind"], fr1["f"]) is None:
            ok += 1
    arm("spool.records_spooled_valid", "4 4", "%d %d" % (len(names), ok))
    st = os.stat(os.path.join(store, "spool"))
    arm("spool.store_mode_0700", "700", "%o" % (st.st_mode & 0o777))

    # a child that never delivered a snapshot never attached: no tracer_start, ABSENT
    fr, line, _ = run_tracer(os.path.join(td, "never"), [])
    arm("start.never_attached_stays_absent", "0 FAIL", "%d %s" % (len(fr), tok(line, "verdict")))


def arms_program(td):
    r = subprocess.run([sys.executable, "-I", TRACER, "--anchor", "1:4242", "--unit-cgroup", UNIT,
                        "--print-program"], capture_output=True, text=True)
    prog = r.stdout
    # id at the anchor level in all three probes; the unit name where lineage
    # is created or read (fork, exec); exit only deletes
    arm("program.anchor_id_and_unit_name", "3 2",
        "%d %d" % (prog.count("ancestors[1]->kn->id == 4242"),
                   prog.count('str($cg->ancestors[2]->kn->name, 130) == "sw-runner.service"')))
    arm("program.no_user_space_filter", "0", prog.count("cgroup_path"))
    r = subprocess.run([sys.executable, "-I", TRACER, "--anchor", "1:4242", "--unit-cgroup",
                        '/system.slice/x"y', "--print-program"], capture_output=True, text=True)
    arm("program.bad_unit_name_refused", "FAIL", tok(r.stdout.strip(), "verdict"))
    # s4e4 D-MUT-A T21: the kernel hop's selective omission. No rootless arm
    # loads the program, so a narrowed exec guard (a level, ancestry or unit
    # test that drops the runner's own `rn` leaf) compiles and passes every
    # wrapper arm. Structural: the exec probe's guard is textually the fork
    # probe's, and the per-CPU event counter and the record's printf sit at
    # the guard's own depth (no further condition encloses them) with no
    # early exit ahead of the counter
    arm("program.exec_guard_matches_fork_guard", "same seq@3 emit@3 exits=0",
        exec_guard_vs_fork(prog))
    # compile against THIS kernel's BTF (struct cgroup level/ancestors, kernfs id)
    rc_ok = codegen(td, prog)
    arm("program.compiles_against_kernel_btf", "0", rc_ok)
    arm("program.broken_ancestry_field_fails", "1", codegen(td, prog.replace("ancestors[", "ancestorz[")))


def probe_body(prog, probe):
    """The lines of one probe's body, between its opening and closing brace."""
    lines = prog.splitlines()
    try:
        i = lines.index(probe)
    except ValueError:
        return None
    if lines[i + 1] != "{":
        return None
    out, depth = [], 1
    for ln in lines[i + 2:]:
        depth += ln.count("{") - ln.count("}")
        if depth == 0:
            return out
        out.append(ln)
    return None


def guard_of(body):
    """The probe's leading `$cg =` line and the consecutive `if (...) {`
    lines that open the guard."""
    g = [body[0].strip()] if body and body[0].strip().startswith("$cg =") else []
    for ln in body[len(g):]:
        if ln.strip().startswith("if (") and ln.rstrip().endswith("{"):
            g.append(ln.strip())
        else:
            break
    return g


def exec_guard_vs_fork(prog):
    fork = probe_body(prog, "tracepoint:sched:sched_process_fork")
    exe = probe_body(prog, "tracepoint:sched:sched_process_exec")
    if fork is None or exe is None:
        return "probe_missing"
    gf, ge = guard_of(fork), guard_of(exe)
    depth, seq, emit, exits = 0, None, None, 0
    for ln in exe[len(ge):]:
        t = ln.strip()
        if seq is None and re.search(r"\b(return|exit\s*\()", t):
            exits += 1
        if seq is None and t.startswith("@seq[cpu] = @seq[cpu] + 1;"):
            seq = depth
        if emit is None and t.startswith('printf("E\\t'):
            emit = depth
        depth += t.count("{") - t.count("}")
    nd = len(gf) - 1                         # the guard's `if` count
    return "%s seq@%s emit@%s exits=%d" % ("same" if gf == ge and nd > 0 else "differs",
                                           "none" if seq is None else seq + nd,
                                           "none" if emit is None else emit + nd, exits)


TP_FORMATS = {
    "sched_process_exec": (300, ["__data_loc char[] filename;\toffset:8;\tsize:4;\tsigned:0;",
                                 "pid_t pid;\toffset:12;\tsize:4;\tsigned:1;",
                                 "pid_t old_pid;\toffset:16;\tsize:4;\tsigned:1;"]),
    "sched_process_fork": (301, ["__data_loc char[] parent_comm;\toffset:8;\tsize:4;\tsigned:0;",
                                 "pid_t parent_pid;\toffset:12;\tsize:4;\tsigned:1;",
                                 "__data_loc char[] child_comm;\toffset:16;\tsize:4;\tsigned:0;",
                                 "pid_t child_pid;\toffset:20;\tsize:4;\tsigned:1;"]),
    "sched_process_exit": (302, ["__data_loc char[] comm;\toffset:8;\tsize:4;\tsigned:0;",
                                 "pid_t pid;\toffset:12;\tsize:4;\tsigned:1;",
                                 "int prio;\toffset:16;\tsize:4;\tsigned:1;"]),
}


def codegen(td, prog, emit=None):
    """bpftrace --mode codegen in a user+mount namespace with a stand-in
    tracefs (the real one is root-only). Returns bpftrace's exit status, or a
    word saying why it could not run. emit: also write the LLVM IR to
    <emit>.original.ll (bpftrace's --emit-llvm)."""
    bt = shutil.which("bpftrace")
    if not bt or not shutil.which("unshare"):
        return "unavailable"
    ft = tempfile.mkdtemp(dir=td, prefix="tracefs-")
    with open(os.path.join(ft, "available_events"), "w") as f:
        f.write("".join("sched:%s\n" % n for n in TP_FORMATS))
    open(os.path.join(ft, "available_filter_functions"), "w").close()
    for n, (i, fields) in TP_FORMATS.items():
        d = os.path.join(ft, "events", "sched", n)
        os.makedirs(d)
        common = ["unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;",
                  "unsigned char common_flags;\toffset:2;\tsize:1;\tsigned:0;",
                  "unsigned char common_preempt_count;\toffset:3;\tsize:1;\tsigned:0;",
                  "int common_pid;\toffset:4;\tsize:4;\tsigned:1;"]
        with open(os.path.join(d, "format"), "w") as f:
            f.write("name: %s\nID: %d\nformat:\n" % (n, i))
            f.write("".join("\tfield:%s\n" % x for x in common) + "\n")
            f.write("".join("\tfield:%s\n" % x for x in fields) + "\nprint fmt: \"\"\n")
        with open(os.path.join(d, "id"), "w") as f:
            f.write("%d\n" % i)
    pfile = os.path.join(ft, "prog.bt")
    with open(pfile, "w") as f:
        f.write(prog)
    inner = 'mount -t tmpfs none /sys/kernel/tracing && cp -r "$1"/. /sys/kernel/tracing/ && exec "$2" --mode codegen "$3"'
    extra = []
    if emit:
        inner = 'mount -t tmpfs none /sys/kernel/tracing && cp -r "$1"/. /sys/kernel/tracing/ && exec "$2" --mode codegen --emit-llvm "$4" "$3"'
        extra = [emit]
    r = subprocess.run(["unshare", "-rm", "sh", "-c", inner, "sh", ft, bt, pfile] + extra,
                       capture_output=True, text=True, timeout=120)
    if "MOUNTFAIL" in r.stdout or "Operation not permitted" in r.stderr and r.returncode != 0 \
            and "ERROR" not in r.stderr:
        return "no_userns"
    return r.returncode


def load_verify():
    spec = importlib.util.spec_from_file_location("sw_verify_smoke", os.path.join(G, "sw-verify.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def arms_e2e(td):
    """The wrapper's frames, through the real sink Chain, beside runner
    records built from scratch, graded by sw-verify (PROTOCOL 4b)."""
    V = load_verify()
    sink = V._load_sink()

    def scenario(name, omit_second=False, mirror=False, mark=None):
        root = os.path.join(td, "e2e-" + name)
        fx = V.Fixture(os.path.join(root, "fx"), sink)
        fx.facts = {"spawn": V.FIXTURE_SPAWN}         # PROTOCOL 4b F1: root-written config
        fx.put("runner", "runner_start", {"prev_rseq_high": 0, "ended_on_restart": 0,
                                          "version": "smoke", "hb_s": 30})
        cmds = {"qa000000000000001": b"nmap -sT 198.51.100.7", "qa000000000000002": b"id"}
        argvs = {rid: V.FIXTURE_JOIN + ["bash", "--norc", "--noprofile", "-c", c]
                 for rid, c in cmds.items()}
        now = time.monotonic_ns()
        lines = snap(now, {})
        seq, k = 0, 0
        for rid in cmds:
            if mirror and rid == "qa000000000000002":
                continue                     # the kernel never saw this one run
            seq += 1
            k += 1
            area = C.argv_area(argvs[rid])
            # review F8: the spawner's mark and the constructor's environment
            lines.append(ev(0, seq, now + k * 1000, 700 + k, 900 + k, 4, 1, 700 + k, 5000 + k, area,
                            names=(b"req", rid.encode(), b""),
                            cap=V.SPAWNER_MARK if mark is None else mark, env=V.FIXTURE_ENV))
            seq += 1
            lines.append(ev(0, seq, now + k * 1000 + 500, 800 + k, 900 + k, 4, 1, 700 + k, 5000 + k,
                            C.argv_area([b"nmap"]), names=(b"req", rid.encode(), b"")))
        lines += end(now + 10 ** 9, {0: seq})
        fr, _line, store = run_tracer(root, lines)
        put = lambda f: fx.chain.append("tracer", f["epoch"], f["rseq"], f["kind"],  # noqa: E731
                                        f.get("req_id"), f["f"], False)
        put(fr[0])                            # tracer_start, before any request
        for rid, c in cmds.items():
            if omit_second and rid == "qa000000000000002":
                continue                      # the runner wrote nothing for it
            fx.put("runner", "start", V._run_start(c), req_id=rid, trace=False)
        for f in fr[1:]:
            if f["kind"] == "exec":
                put(f)
        for rid in cmds:
            if omit_second and rid == "qa000000000000002":
                continue
            V._run_end(fx, rid)
        for f in fr[1:]:
            if f["kind"] != "exec":
                put(f)
        inp = dict(fx.inputs(), state_dir=[fx.state, os.path.join(store, "state")])
        return V.grade(inp)

    v, val, pres, deg, fails = scenario("honest")
    arm("e2e.honest_join_clean", "EBPF none 0 4",
        "%s %s %d %d" % (pres["tracer"], ",".join(fails) or "none",
                         sum(val[k] for k in V.JOIN_ROWS), val["exec"]))
    v, val, pres, deg, fails = scenario("omit", omit_second=True)
    arm("e2e.selective_omission_fails_named", "FAIL exec_unclaimed 2 0 ok",    # its placement and its child
        "%s %s %d %d %s" % (v, ",".join(fails) or "none", val["exec_unclaimed"], val["lost"], val["tail"]))
    v, val, pres, deg, fails = scenario("mirror", mirror=True)
    arm("e2e.mirror_recorded_not_executed", "FAIL exec_unseen 1",
        "%s %s %d" % (v, ",".join(fails) or "none", val["exec_unseen"]))
    # review F8: the same honest requests, placed by a process with no
    # capability (the runner itself, not the spawner): through the wrapper's
    # parse of the kernel side's fields, each placement FAILs
    v, val, pres, deg, fails = scenario("nomark", mark=0)
    arm("e2e.runner_made_placements_fail_named", "FAIL exec_mismatch 2",
        "%s %s %d" % (v, ",".join(fails) or "none", val["exec_mismatch"]))


def arms_status_and_install(td):
    """`sw status` reads the tracer's status file live (runner._tracer_status);
    install.sh's R-TR-2 deny step, the shipped function, in a sandbox."""
    spec = importlib.util.spec_from_file_location("sw_runner_smoke", os.path.join(G, "sw-runner.py"))
    R = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(R)
    sf = os.path.join(td, "status.json")
    stub = type("S", (), {})()
    stub.cfg = {"tracer": sf}
    with open(sf, "w") as f:
        json.dump({"method": "EBPF", "hb_s": 10, "wall": time.time()}, f)
    fresh = R.Runner._tracer_status(stub)
    with open(sf, "w") as f:
        json.dump({"method": "EBPF", "hb_s": 10, "wall": time.time() - 3600}, f)
    stale = R.Runner._tracer_status(stub)
    os.unlink(sf)
    gone = R.Runner._tracer_status(stub)
    arm("status.runner_reads_live_file", "EBPF ABSENT ABSENT", "%s %s %s" % (fresh, stale, gone))
    with open(os.path.join(G, "install.sh")) as f:
        src = f.read()
    body = src[src.index("deny_exec() {"):]
    body = body[:body.index("\n}\n") + 3]
    etc = os.path.join(td, "etc")
    os.makedirs(etc)
    with open(os.path.join(etc, "at.allow"), "w") as f:
        f.write("swexec\n")
    # `install -o root` needs root: the stub creates the file 0640, nothing else
    script = ("die() { echo DIE $*; exit 9; }\ninstall() { : > \"${@: -1}\"; chmod 640 \"${@: -1}\"; }\n"
              "ACCOUNTS='swrun swexec'\n" + body.replace("/etc/", etc + "/")
              + "\ndeny_exec cron; deny_exec at; deny_exec cron; deny_exec at\n")
    r = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
    lines = lambda n: open(os.path.join(etc, n)).read().split()
    arm("rtr2.deny_files_derived_once", "swrun,swexec swrun,swexec",
        "%s %s" % (",".join(lines("cron.deny")), ",".join(lines("at.deny"))))
    arm("rtr2.allow_file_override_reported", "2", sum(1 for x in r.stdout.splitlines()
                                                      if "listed in" in x and "at.allow" in x))


def arms_fs_fence(td):
    """PROTOCOL 4b (f), FBA-8: the runner's mount view as apply derives it
    (sw-guard runner_fs_dropin over swhost.Paths with a prefix), put through
    systemd's OWN implementation by a transient user unit carrying exactly
    those properties, and probed from inside it. Measures the property set,
    not the installed runner (t6-tracer.sh, NOT EXECUTED)."""
    import importlib.machinery
    sys.path.insert(0, G)
    import swhost as H
    sg = importlib.machinery.SourceFileLoader("sw_guard_smoke", os.path.join(G, "sw-guard")).load_module()
    root = os.path.join(td, "fsroot")
    P = H.Paths(root)
    for d in (P.store, P.runner_dir, P.run, P.log, P.tracer_store, os.path.dirname(P.window_dropin)):
        os.makedirs(d, exist_ok=True)
    for f, body in ((P.window_token, "{}"), (P.window_high, "x"), (P.chain, "line"),
                    (os.path.join(P.tracer_store, "tracer.state"), "x")):
        with open(f, "w") as fh:
            fh.write(body)
    cfg = {"store": P.store, "req_parent": os.path.join(root, "cg", "sw-runner.service", "req")}
    text = sg.runner_fs_dropin(P, cfg)
    props = [ln for ln in text.splitlines() if "=" in ln and not ln.startswith("#")]
    # the bus/PID 1 paths are host constants: on the host they are real; here
    # they are hidden in this unit too (measured on /run/systemd itself)
    probe = ('w() { ( : > "$1" ) 2>/dev/null && echo ok || echo no; }; '
             'r() { cat "$1" >/dev/null 2>&1 && echo ok || echo no; }; '
             'echo "store=$(w %s/x) rn=$(w %s/x) token_w=$(w %s) token_r=$(r %s) high_r=$(r %s) '
             'run_w=$(w %s/other) log_r=$(r %s) tstore_r=$(r %s/tracer.state) pid1=$(ls /run/systemd >/dev/null 2>&1 && echo ok || echo no)"; '
             'echo "pids_max=$(cat /sys/fs/cgroup$(sed -n "s/^0:://p" /proc/self/cgroup)/pids.max)"'
             % (P.store, P.runner_dir, P.window_token, P.window_token, P.window_high, P.run, P.chain,
                P.tracer_store))
    args = ["systemd-run", "--user", "--wait", "--pipe", "-q"]
    for pr in props:
        args += ["-p", pr]
    try:
        r = subprocess.run(args + ["sh", "-c", probe], capture_output=True, text=True, timeout=60)
        outl = r.stdout.strip().splitlines()
        got = (outl[:-1] or ["rc=%d" % r.returncode])[-1]
        pids = (outl[-1:] or ["none"])[-1]
    except (OSError, subprocess.TimeoutExpired) as e:
        got = pids = "unavailable:" + type(e).__name__
    # Detection F7: TasksMax is half the tracer's lineage-map capacity, read
    # from sw-tracer.py's MAP_KEYS, and systemd applies it to the unit's cgroup
    tmod = importlib.machinery.SourceFileLoader("sw_tracer_mk", os.path.join(G, "sw-tracer.py")).load_module()
    arm("fsfence.tasks_max_from_map_keys", "pids_max=%d <=%d" % (tmod.MAP_KEYS // 2, tmod.MAP_KEYS),
        "%s <=%d" % (pids, tmod.MAP_KEYS))
    arm("fsfence.runner_view_as_derived",
        "store=ok rn=ok token_w=no token_r=ok high_r=ok run_w=no log_r=no tstore_r=no pid1=no", got)
    arm("fsfence.derived_from_paths", "1 1 1 1",
        "%d %d %d %d" % (P.store in text, P.runner_dir in text, P.log in text, P.tracer_store in text))

def argv_capacity(td, prog):
    """The argv buffer's capacity as the installed bpftrace lays it out: the
    largest `buffer_N_t` in the emitted IR (argv is the program's one
    variable-length buf; the others are 256 and 72 bytes)."""
    emit = os.path.join(tempfile.mkdtemp(dir=td, prefix="ir-"), "prog")
    rc = codegen(td, prog, emit)
    if rc != 0:
        return "codegen:%s" % rc
    try:
        with open(emit + ".original.ll") as f:
            ir = f.read()
    except OSError:
        return "no_ir"
    caps = [int(x) for x in re.findall(r"%buffer_\d+_t = type <\{ i32, \[(\d+) x i8\] \}>", ir)]
    return max(caps) if caps else "no_buffer"


def honest_placement_max():
    """Review F5, F8: the largest buffer an honest placement fills (its
    argument area at the schema's own caps, START cmd and cwd at their caps,
    ids at their widest, PLUS its environment, which the kernel side reads in
    the same buffer), through swcommon's one constructor (review F1: the one
    the runner, the spawner and verify use) over a config of the installed
    shape (swhost.Paths, sw-guard's runner config keys)."""
    import swhost as H
    P = H.Paths()
    cfg = {"python": "/usr/bin/python3", "ns_tool": "/opt/swarnam/tools/guard/sw-ns.py",
           "ns_run": P.run, "workspace": P.ws, "callback_addr": "f" * 45,
           "principals": {"swexec": {"uid": 4294967294, "gid": 4294967294}}}
    st = C.RUNNER_KINDS["start"]["f"]
    rec = {"principal": "swexec", "cmd": C.b64(b"x" * st["cmd"][1]), "cwd": C.b64(b"d" * st["cwd"][1])}
    return len(C.argv_area(C.placement_argv(cfg, "start", rec))) + len(
        C.env_area(C.spawn_env(cfg, "swexec")))


def frames_of_spool(store):
    sd = os.path.join(store, "spool")
    out = []
    for n in sorted(os.listdir(sd), key=lambda n: int(C.SPOOL_RE.match(n).group(3))):
        with open(os.path.join(sd, n), "rb") as f:
            out.append(json.loads(f.read()))
    return out


def grade_frames(td, name, frames):
    """Tracer frames, delivered in rseq order into a real sink Chain beside a
    runner_start, graded by sw-verify."""
    V = load_verify()
    fx = V.Fixture(os.path.join(td, "e2e-" + name, "fx"), V._load_sink())
    fx.facts = {}
    fx.put("runner", "runner_start", {"prev_rseq_high": 0, "ended_on_restart": 0,
                                      "version": "smoke", "hb_s": 30})
    for f in frames:
        fx.chain.append("tracer", f["epoch"], f["rseq"], f["kind"], f.get("req_id"), f["f"], False)
    st = os.path.join(td, "e2e-" + name, "store", "state")
    inp = dict(fx.inputs(), state_dir=[fx.state] + ([st] if os.path.isdir(st) else []))
    return V.grade(inp)


def arms_review_cures(td):
    """S4E3-REVIEW-DETECTION-TRACER F3, F5, F6, F7 (F2's kernel half is a root
    arm, t6-tracer.sh T6.20; its verify half is in the selftest)."""
    t0 = 10 ** 12
    T = importlib.util.spec_from_file_location("sw_tracer_smoke", TRACER)
    TM = importlib.util.module_from_spec(T)
    T.loader.exec_module(TM)
    # F5: the argv buffer the installed bpftrace lays out holds argv_max ...
    prog = subprocess.run([sys.executable, "-I", TRACER, "--anchor", "1:4242", "--unit-cgroup", UNIT,
                           "--print-program"], capture_output=True, text=True).stdout
    cap = argv_capacity(td, prog)
    arm("program.argv_buffer_holds_argv_max", "holds",
        "holds" if isinstance(cap, int) and cap >= TM.ARGV_MAX else "short:%s" % cap)
    # ... and the same instrument sees the defect it replaces (no max_strlen: 1020)
    noml = "\n".join(x for x in prog.split("\n") if "max_strlen" not in x)
    cap0 = argv_capacity(td, noml)
    arm("program.argv_buffer_without_max_strlen_is_short", "short:1020",
        "holds" if isinstance(cap0, int) and cap0 >= TM.ARGV_MAX else "short:%s" % cap0)
    # the read cap covers every placement an honest runner can build
    try:
        hm = honest_placement_max()
        print("# honest placement max=%d read cap=%d" % (hm, TM.ARGV_MAX))
        got = "fits" if hm <= TM.ARGV_MAX else "over:%d" % hm
    except Exception as e:                    # noqa: BLE001 (a refactor that moved a constructor shows here)
        got = "error:%s" % type(e).__name__
    arm("argv.cap_covers_honest_placement", "fits", got)
    # an argument area longer than the old 1020-byte cap is recorded whole
    sizes = (1479, 9000, 30000)
    areas = [C.argv_area([b"bash", b"-c", b"y" * (n - 11)]) for n in sizes]
    lines = snap(t0, {}) + [ev(0, i + 1, t0 + i + 1, 501 + i, 77, 4, 1, 501 + i, 9001 + i, a)
                            for i, a in enumerate(areas)] + end(t0 + 99, {0: len(areas)})
    fr, line, _ = run_tracer(os.path.join(td, "longargv"), lines)
    ex = execs(fr)
    arm("argv.long_area_recorded_whole", "3 0 %s False,False,False" % ",".join(str(len(a)) for a in areas),
        "%d %s %s %s" % (len(ex), tok(line, "events_dropped"),
                         ",".join(str(x.get("argv_len")) for x in ex),
                         ",".join(str(x["argv_truncated"]) for x in ex)) if ex else "none")
    # beyond the read cap: recorded truncated, with the full length and the bytes read
    big = C.argv_area([b"bash", b"-c", b"z" * 300])
    lines = snap(t0, {}) + [ev(0, 1, t0 + 1, 501, 77, 4, 1, 501, 9001, big[:64], tr=1, full=len(big))] \
        + end(t0 + 9, {0: 1})
    fr, line, _ = run_tracer(os.path.join(td, "trunc"), lines)
    ex = execs(fr)
    arm("argv.truncated_recorded_with_length", "True %d 64 %s" % (len(big), C.sha256_hex(big[:64])),
        "%s %s %d %s" % (ex[0]["argv_truncated"], ex[0].get("argv_len"), len(C.unb64(ex[0]["argv"])),
                         C.sha256_hex(C.unb64(ex[0]["argv"]))) if ex else "none")

    # F6: the sink unreachable and the spool full: exec records that land
    # nowhere are exec_lost (FAIL), the wrapper prints FAIL, and the counts
    # that say so still land (the counter reserve)
    # (the service manager's control lineage, placed from outside, so the
    # graded chain isolates the row under test)
    ctl = dict(names=(b".control", b"", b""))
    lines = snap(t0, {}) + [ev(0, i, t0 + i, 500 + i, 78, 3, 2, 500 + i, 9000 + i, AREA, **ctl)
                            for i in (1, 2, 3)] + end(t0 + 99, {0: 3})
    rd = os.path.join(td, "e2e-recdrop")
    _fr, line, store = run_tracer(rd, lines, frames=False, extra=["--spool-max", "2"])
    arm("drops.recorder_exec_loss_is_fail", "FAIL 2 exec_lost", "%s %s %s" % (
        tok(line, "verdict"), tok(line, "exec_lost"), tok(line, "reason")))
    sp = frames_of_spool(store)
    cnt = [x["f"] for x in sp if x["kind"] == "tracer_counts"]
    arm("drops.counts_land_past_full_spool", "3 2 1", "%s %s %d" % (
        cnt[-1].get("received"), cnt[-1].get("exec_lost"), sum(1 for x in sp if x["kind"] == "exec"))
        if cnt else "none")
    v, val, _pres, _deg, fails = grade_frames(td, "recdrop", sp)
    arm("e2e.exec_records_lost_fails_named", "FAIL exec_records_lost 2 0", "%s %s %s %s" % (
        v, ",".join(fails) or "none", val["exec_records_lost"], val["lost"]))
    # a spool write that fails after the rseq is durable is counted, not a crash
    w = TM.Writer(os.path.join(td, "wstore"), os.path.join(td, "no-sink.sock"), 100)
    os.chmod(w.spool_dir, 0o500)
    try:
        r1 = w.record("exec", {"count": 4})
    except OSError as e:
        r1 = "raised:%s" % type(e).__name__
    os.chmod(w.spool_dir, 0o700)
    arm("drops.spool_write_failure_counted", "dropped 4", "%s %d" % (r1, w.exec_lost))

    # F7: a helper error from the kernel side (a full lineage map), on
    # stdout or on stderr, is counted and FAILs the wrapper and verify
    herr = json.dumps({"type": "helper_error", "msg": "Map full; can't update element.",
                       "helper": "map_update_elem", "retcode": -7})
    lines = snap(t0, {}) + [ev(0, 1, t0 + 1, 501, 78, 3, 2, 501, 9001, AREA, **ctl), herr] \
        + end(t0 + 9, {0: 1})
    fr, line, _ = run_tracer(os.path.join(td, "e2e-bpferr", "w"), lines)
    cnt = [x["f"] for x in fr if x["kind"] == "tracer_counts"]
    arm("bpf.helper_error_stdout_fails", "FAIL 1 1", "%s %s %s" % (
        tok(line, "verdict"), tok(line, "bpf_errors"), cnt[-1].get("bpf_errors") if cnt else "none"))
    v, val, _pres, _deg, fails = grade_frames(td, "bpferr", fr)
    arm("e2e.tracer_bpf_errors_fails_named", "FAIL tracer_bpf_errors 1",
        "%s %s %s" % (v, ",".join(fails) or "none", val["tracer_bpf_errors"]))
    lines = snap(t0, {}) + [ev(0, 1, t0 + 1, 501, 77, 4, 1, 501, 9001, AREA)] + end(t0 + 9, {0: 1})
    fr, line, _ = run_tracer(os.path.join(td, "bpferr2"), lines, child=lambda scen: [
        "sh", "-c", 'cat "$1"; printf "%s\\n" "$2" >&2', "sh", scen, herr])
    arm("bpf.helper_error_stderr_fails", "FAIL 1", "%s %s" % (tok(line, "verdict"), tok(line, "bpf_errors")))

    # F3: an unprintable request name keeps its printable `req` parent, so
    # verify's req/* rule sees it (and it can never read as req/<id>)
    lines = snap(t0, {}) + [ev(0, 1, t0 + 1, 501, 77, 4, 1, 501, 9001, AREA,
                               names=(b"req", b"q\x01x", b""))] + end(t0 + 9, {0: 1})
    fr, _l, _ = run_tracer(os.path.join(td, "unprint"), lines)
    ex = execs(fr)
    arm("attribution.unprintable_request_keeps_req", "req/ +unprintable 3",
        "%s %s %d" % (ex[0]["cg_rel"][:4], ex[0]["cg_rel"].rsplit("/", 1)[-1],
                      len(ex[0]["cg_rel"].split("/"))) if ex else "none")


def arms_review_f148(td):
    """S4E3-REVIEW-DETECTION-TRACER F1, F4, F8, through the wrapper's real
    parse of the kernel side's line and graded by sw-verify."""
    t0 = 10 ** 12
    # F8: the credential and environment fields land exactly; the environment
    # is split off the argument area at the argument area's full length
    env = b"A=1\0B=22\0"
    lines = snap(t0, {}) + [ev(0, 1, t0 + 1, 501, 77, 4, 1, 501, 9001, AREA, cred=(1501, 1502, 1503, 1504),
                               cap=0xc0, nsl=0, env=env)] + end(t0 + 9, {0: 1})
    fr, line, _ = run_tracer(os.path.join(td, "cred"), lines)
    ex = execs(fr)
    arm("cred.fields_recorded", "1501 1502 1503 1504 192 0 %d %s %s %d" % (
        len(env), C.sha256_hex(env), C.sha256_hex(AREA), len(AREA)),
        " ".join(str(ex[0].get(k)) for k in ("uid", "euid", "gid", "egid", "cap_eff", "userns_level",
                                             "env_len", "env_digest"))
        + " %s %s" % (C.sha256_hex(C.unb64(ex[0]["argv"])), ex[0]["argv_len"]) if ex else "none")
    # an environment on a process that is not the placed one is not a line
    # the kernel side writes: not an event, its number a counted gap
    lines = snap(t0, {}) + [ev(0, 1, t0 + 1, 601, 77, 4, 1, 501, 9001, CHILD, env=env),
                            ev(0, 2, t0 + 2, 502, 77, 4, 1, 502, 9002, AREA)] + end(t0 + 9, {0: 2})
    fr, line, _ = run_tracer(os.path.join(td, "cred-child"), lines)
    arm("cred.env_on_a_child_is_a_drop", "1 1", "%s %d" % (tok(line, "events_dropped"), len(execs(fr))))
    # the compile check sees the credential read (a misnamed field fails it)
    prog = subprocess.run([sys.executable, "-I", TRACER, "--anchor", "1:4242", "--unit-cgroup", UNIT,
                           "--print-program"], capture_output=True, text=True).stdout
    arm("program.cred_field_misnamed_fails", "1", codegen(td, prog.replace("cap_effective.val",
                                                                         "cap_effectivz.val")))
    # F4: the runner's start chain in its leaf, through the wrapper, graded:
    # the executor, the SHIPPED unit's ExecStart, the fence's fork, the
    # DERIVED runner exec, then runner_start: clean; a payload in the chain:
    # FAIL exec_unclaimed (only the shipped unit decides what may exec there)
    V = load_verify()
    chain = [C.argv_area(a) for a in C.runner_start_chain(V.FIXTURE_SPAWN["execstart"])]
    rn = dict(names=(b"rn", b"", b""))

    def rn_scenario(name, areas):
        lines = snap(t0, {}) + [ev(0, j + 1, t0 + j + 1, 801, 79, UL + 1, 2, 801, 9801, a,
                                   fk=1 if j == len(areas) - 1 else 0, **rn)
                                for j, a in enumerate(areas)] + end(t0 + 99, {0: len(areas)})
        fr, _l, _ = run_tracer(os.path.join(td, "rn-" + name), lines)
        fx = V.Fixture(os.path.join(td, "rn-" + name, "fx"), V._load_sink())
        fx.facts = {"spawn": V.FIXTURE_SPAWN}
        put = lambda f: fx.chain.append("tracer", f["epoch"], f["rseq"], f["kind"],  # noqa: E731
                                        f.get("req_id"), f["f"], False)
        put(fr[0])
        for f in fr[1:]:
            if f["kind"] == "exec":
                put(f)
        fx.put("runner", "runner_start", {"prev_rseq_high": 0, "ended_on_restart": 0,
                                          "version": "smoke", "hb_s": 30})
        for f in fr[1:]:
            if f["kind"] != "exec":
                put(f)
        st = os.path.join(td, "rn-" + name, "store", "state")
        return V.grade(dict(fx.inputs(), state_dir=[fx.state, st]))
    # the shipped unit, through the parser sw-guard's facts use: a fence
    # chain, and the selftest's literal fixture IS it (no silent drift)
    with open(os.path.join(G, "units", "sw-runner.service")) as f:
        shipped = C.execstart_argv(f.read().replace("@GUARD@", V.FIXTURE_GUARD))
    arm("unit.fixture_execstart_is_shipped", "equal 2",
        "%s %d" % ("equal" if shipped == V.FIXTURE_EXECSTART else "differs", len(
            C.runner_start_chain(shipped or []))))
    executor = C.argv_area([b"/usr/lib/systemd/systemd-executor", b"--deserialize", b"3"])
    v, val, _p, _d, fails = rn_scenario("honest", [executor] + chain)
    # (no FAIL row at all; the fixture's absent recorders make it DEGRADED by
    # presence only, so the verdict word is not the comparand)
    arm("e2e.fenced_start_chain_clean", "fence none 0 0",
        "%s %s %d %d" % ("fence" if len(chain) == 2 else "no_fence", ",".join(fails) or "none",
                         val["exec_unclaimed"], val["join_unmeasured"]))
    v, val, _p, _d, fails = rn_scenario("payload", [executor, chain[0], C.argv_area([b"bash", b"-c", b"x"])]
                                        + chain[1:])
    arm("e2e.payload_in_start_chain_fails_named", "FAIL exec_unclaimed 4",
        "%s %s %d" % (v, ",".join(fails) or "none", val["exec_unclaimed"]))


def main():
    td = tempfile.mkdtemp(prefix="tracer-smoke-")
    try:
        arms_wrapper(td)
        arms_program(td)
        arms_e2e(td)
        arms_review_cures(td)
        arms_review_f148(td)
        arms_status_and_install(td)
        arms_fs_fence(td)
    finally:
        shutil.rmtree(td, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())

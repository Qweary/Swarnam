#!/usr/bin/env python3
"""
fence-smoke.py -- arms for dev/fence-smoke.sh: the runner's credential fence
(sw-runner-fence.py, PROTOCOL 4b, cure of R-TR-1). Rootless.

Runs INSIDE the harness dev/fence-smoke.sh builds: an unprivileged user and
mount namespace with the subordinate range mapped (ns uid 0 = the invoking
user, 1.. = subordinate ids), in a delegated systemd user scope. ns uid 0
holds CAP_SETUID inside that namespace, so a uid change the KERNEL would
allow can be put through the filter: an EPERM there is the filter's, which
is how "the filter refused" is told apart from "the kernel refused" (a
setfsuid that returns -1 is likewise only the filter: the kernel's setfsuid
never fails, it returns the previous fsuid).

  --inner         run every arm (prints ARM lines)
  --probe NAME    one probe in this process (used under fork)
Value-free; ids are harness-local.
"""

import ctypes
import errno
import hashlib
import importlib.util
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile

PERTURB = os.environ.get("FENCE_SMOKE_PERTURB", "")
SKIP = os.environ.get("FENCE_SMOKE_SKIP", "")
G = os.environ.get("FENCE_SMOKE_GUARD") or os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
FENCE = os.environ.get("FENCE_SMOKE_FENCE") or os.path.join(G, "sw-runner-fence.py")
sys.path.insert(0, G)
import swcommon as C  # noqa: E402  (PROTOCOL 4b F1/F4/F8: the constructors the fence must agree with)
PRIN = (2000, 2000)            # the stand-in principal (swexec)
OUT = 5                        # an id outside the set, mapped in the harness
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
NR = {"setuid": 105, "setgid": 106, "setreuid": 113, "setregid": 114, "setgroups": 116,
      "setresuid": 117, "setresgid": 119, "setfsuid": 122, "prctl": 157}
X32 = 0x40000000
M1 = 0xFFFFFFFF
# s4e4 D-MUT-A F09: the i386 ABI, reached from this 64-bit process through
# `int $0x80` (IA32 emulation), so the fence's i386 table is measured: the
# 16-bit legacy form (setuid, nr 23, kind `deny`) and setresuid32 (nr 208)
NR32 = {"setuid16": 23, "setresuid32": 208}
# x86_64 stub: (nr, a, b, c) in rdi, rsi, rdx, rcx -> eax, ebx, ecx, edx;
# int $0x80; the result (or -errno) in eax
INT80 = bytes.fromhex("53" "89f8" "89f3" "4189c8" "89d1" "4489c2" "cd80" "5b" "c3")


def arm(name, want, got):
    if name == SKIP:
        return
    if name == PERTURB:
        want = "perturbed:" + str(want)
    print("ARM %s want=%s got=%s" % (name, str(want).replace(" ", "_"), str(got).replace(" ", "_")),
          flush=True)


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def sc(nr, *a):
    ctypes.set_errno(0)
    r = libc.syscall(ctypes.c_long(nr), *[ctypes.c_long(x) for x in a])
    return "ok" if r != -1 else errno.errorcode.get(ctypes.get_errno(), str(ctypes.get_errno()))


def sc32(nr, a=0, b=0, c=0):
    """An i386 syscall through int $0x80 (audit arch i386 under seccomp)."""
    import mmap
    if os.uname().machine != "x86_64":
        return "not_x86_64"
    m = mmap.mmap(-1, mmap.PAGESIZE, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
    m.write(INT80)
    fn = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int)(
        ctypes.addressof(ctypes.c_char.from_buffer(m)))
    r = fn(nr, a, b, c)
    return "ok" if r >= 0 else errno.errorcode.get(-r, str(-r))


PROBES = {
    "setresuid_in_set": lambda: sc(NR["setresuid"], PRIN[0], PRIN[0], PRIN[0]),
    "setresuid_out": lambda: sc(NR["setresuid"], OUT, OUT, OUT),
    "setresuid_out_middle": lambda: sc(NR["setresuid"], PRIN[0], OUT, PRIN[0]),
    "setresuid_out_third": lambda: sc(NR["setresuid"], M1, M1, OUT),
    "setresuid_zero": lambda: sc(NR["setresuid"], 0, 0, 0),
    "setuid_in_set": lambda: sc(NR["setuid"], PRIN[0]),
    "setuid_out": lambda: sc(NR["setuid"], OUT),
    "setreuid_out_second": lambda: sc(NR["setreuid"], M1, OUT),
    "setfsuid_out": lambda: sc(NR["setfsuid"], OUT),
    "setfsuid_in_set": lambda: sc(NR["setfsuid"], PRIN[0]),
    "setresgid_in_set": lambda: sc(NR["setresgid"], PRIN[1], PRIN[1], PRIN[1]),
    "setresgid_out": lambda: sc(NR["setresgid"], OUT, OUT, OUT),
    "setregid_out_first": lambda: sc(NR["setregid"], OUT, M1),
    "setgroups_one": lambda: sc(NR["setgroups"], 1, ctypes.addressof((ctypes.c_uint32 * 1)(OUT))),
    "setgroups_empty": lambda: sc(NR["setgroups"], 0, 0),
    "securebits": lambda: sc(NR["prctl"], 28, 0, 0, 0, 0),
    "x32_setresuid_out": lambda: sc(X32 | NR["setresuid"], OUT, OUT, OUT),
    "i386_setuid16_out": lambda: sc32(NR32["setuid16"], OUT),
    "i386_setresuid32_out": lambda: sc32(NR32["setresuid32"], OUT, OUT, OUT),
    # F11: ids of the stand-in principal row PRIN2 (uid 2000, gid 2001)
    "setresgid_2000": lambda: sc(NR["setresgid"], 2000, 2000, 2000),
    "setresgid_2001": lambda: sc(NR["setresgid"], 2001, 2001, 2001),
    "setresuid_2001": lambda: sc(NR["setresuid"], 2001, 2001, 2001),
}


def probe_child(fence_mod, uids, name, gids=None):
    """Fork; in the child: no_new_privs, the fence filter for (uids, gids),
    gids defaulting to uids, one probe. Returns the probe's result word
    (no filter when uids=None); a child killed by a signal reads sig:<n>."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        try:
            if uids is not None:
                fence_mod.N.prctl(fence_mod.N.PR_SET_NO_NEW_PRIVS, 1)
                fence_mod.N.load_filter(fence_mod.fence_program(uids, uids if gids is None else gids))
            res = PROBES[name]()
        except Exception as e:  # noqa: BLE001
            res = "exc:" + type(e).__name__
        os.write(w, res.encode())
        os._exit(0)
    os.close(w)
    out = os.read(r, 64).decode()
    os.close(r)
    _, st = os.waitpid(pid, 0)
    return out or ("sig:%d" % os.WTERMSIG(st) if os.WIFSIGNALED(st) else "noresult")


def arms_filter(F):
    bound = {PRIN[0]}
    want = {"setresuid_in_set": "ok", "setresuid_out": "EPERM", "setresuid_out_middle": "EPERM",
            "setresuid_out_third": "EPERM", "setresuid_zero": "EPERM", "setuid_in_set": "ok",
            "setuid_out": "EPERM", "setreuid_out_second": "EPERM", "setfsuid_out": "EPERM",
            "setfsuid_in_set": "ok", "setresgid_in_set": "ok", "setresgid_out": "EPERM",
            "setregid_out_first": "EPERM", "setgroups_one": "EPERM", "setgroups_empty": "ok",
            "securebits": "EPERM", "x32_setresuid_out": "EPERM",
            "i386_setuid16_out": "EPERM", "i386_setresuid32_out": "EPERM"}
    for name, w in want.items():
        arm("filter." + name, w, probe_child(F, bound, name))
    # the opposite arms: the kernel ALLOWS each of these (ns root, CAP_SETUID
    # in the namespace), so the EPERMs above are the filter's
    for name in ("setresuid_out", "setresuid_out_middle", "setresuid_zero", "setuid_out",
                 "setfsuid_out", "setgroups_one", "securebits", "i386_setuid16_out",
                 "i386_setresuid32_out"):
        arm("nofilter." + name, "ok", probe_child(F, None, name))
    # the bound widened to the out-of-set id: that call now passes the filter
    arm("widened.setresuid_out_passes", "ok", probe_child(F, {PRIN[0], OUT}, "setresuid_out"))
    arm("widened.setresuid_zero_passes", "ok", probe_child(F, {PRIN[0], 0}, "setresuid_zero"))
    # s4e4 D-MUT-A F11: uid and gid sets DISTINCT (PRIN has uid == gid, so the
    # arms above cannot tell which set a family is checked against). An id
    # only in the other family's set is refused; the opposite: the family's
    # own set passes under the same filter
    arm("filter.setresgid_uid_only_id", "EPERM", probe_child(F, {2000}, "setresgid_2000", {2001}))
    arm("filter.setresuid_gid_only_id", "EPERM", probe_child(F, {2000}, "setresuid_2001", {2001}))
    arm("widened.setresgid_own_gid_set_passes", "ok", probe_child(F, {2000}, "setresgid_2001", {2001}))


def arms_derivation(F):
    # s4e4 D-MUT-A F12: a FULL runner config (the shape sw-guard apply writes:
    # client accounts, a channel, a principal's clients list), so a bound
    # widened to any non-principal uid-bearing row (a client, the
    # "pose as a sink writer" direction) shows in the derived sets
    cfg = {"socket": "/x/sock", "sink_socket": "/x/sink", "store": "/x/store", "ns_run": "/x/run",
           "workspace": "/x/ws", "req_parent": "/x/req", "mode": "DIRECT",
           "principals": {"swexec": {"uid": 2000, "gid": 2001, "clients": ["swarnam"]},
                          "other": {"uid": 2500, "gid": 2501}},
           "clients": {"swarnam": 2100, "swrelay": 2200},
           "channels": {"mcp": {"principal": "swexec", "host": "127.0.0.1", "port": 8765,
                                "clients": ["swrelay"], "timeout_s": 3600}}}
    u, g = F.principal_set(cfg, 1500, 1501)
    arm("derive.from_config_rows", "1500,2000,2500 1501,2001,2501",
        "%s %s" % (",".join(map(str, sorted(u))), ",".join(map(str, sorted(g)))))
    try:
        F.principal_set({"principals": {"swexec": {"uid": 0, "gid": 2001}}}, 1500, 1501)
        z = "accepted"
    except ValueError as e:
        z = str(e)
    arm("derive.zero_principal_refused", "zero_id_in_principal_set", z)
    # D13-A unchanged by the shared assembler (bytes against the committed file)
    head = subprocess.run(["git", "-C", os.path.dirname(os.path.dirname(os.path.realpath(__file__))),
                           "show", "HEAD:tools/guard/sw-ns.py"], capture_output=True)
    if head.returncode == 0:
        td = tempfile.mkdtemp()
        p = os.path.join(td, "ns_head.py")
        with open(p, "wb") as f:
            f.write(head.stdout)
        old = load(p, "ns_head").build_seccomp_program()
        shutil.rmtree(td)
        pk = lambda prog: hashlib.sha256(b"".join(struct.pack("=HBBI", *x) for x in prog)).hexdigest()
        arm("d13a.byte_identical_to_head", pk(old), pk(F.N.build_seccomp_program()))
    else:
        arm("d13a.byte_identical_to_head", "git", "unavailable")


# ─────────────────────────────── the whole fence ───────────────────────────

STANDIN_RUNNER = r'''
import json, os, socket, sys, ctypes, array, base64
sys.path.insert(0, sys.argv[1])
st = {}
for l in open("/proc/self/status"):
    k, _, v = l.partition(":")
    if k in ("NoNewPrivs", "Seccomp", "CapEff", "CapPrm", "CapAmb"):
        st[k] = v.strip()
kids = open("/proc/self/task/%d/children" % os.getpid()).read().split()
sp = {}
for l in open("/proc/%s/status" % kids[0]) if kids else []:
    k, _, v = l.partition(":")
    if k in ("NoNewPrivs", "Seccomp", "CapEff"):
        sp[k] = v.strip()
libc = ctypes.CDLL(None, use_errno=True)
def sc(nr, *a):
    ctypes.set_errno(0)
    r = libc.syscall(ctypes.c_long(nr), *[ctypes.c_long(x) for x in a])
    return "ok" if r != -1 else str(ctypes.get_errno())
res = {"self": st, "spawner": sp, "fd": "SW_SPAWN_FD" in os.environ,
       "cmdline": [x.decode("utf-8", "surrogateescape") for x in
                   open("/proc/self/cmdline", "rb").read().split(b"\0")[:-1]],
       "setresuid_zero": sc(117, 0, 0, 0), "setresuid_principal": sc(117, 2000, 2000, 2000)}
# s4e4 D-MUT-A F16: the spawner is non-dumpable, so its /proc entries are not
# owned by the runner's uid (1) and the runner cannot attach to it. The
# /proc/<pid> DIRECTORY always carries the task's euid (task_dump_owner skips
# it); the files under it carry the dump owner, so status is read
res["spawner_proc_uid"] = os.stat("/proc/%s/status" % kids[0]).st_uid if kids else -1
res["spawner_attach"] = sc(101, 16, int(kids[0]), 0, 0) if kids else "nokid"
if res["spawner_attach"] == "ok":
    import time; time.sleep(0.1); sc(101, 17, int(kids[0]), 0, 0)
import importlib.util
spec = importlib.util.spec_from_file_location("fence", os.path.join(sys.argv[1], "sw-runner-fence.py"))
F = importlib.util.module_from_spec(spec); spec.loader.exec_module(F)
cli = F.SpawnClient(int(os.environ["SW_SPAWN_FD"]))
r, w = os.pipe()
nul = os.open(os.devnull, os.O_RDONLY)
def spawn(principal, cg):
    try:
        pid, pidfd, how = cli.spawn(principal, ["tail-argument"], os.path.join(sys.argv[2], cg), (nul, w, w))
    except OSError as e:
        return "refused:" + str(e).split(": ", 1)[-1]
    _, status = os.waitpid(pid, 0)          # CLONE_PARENT: the requester's own child
    return "pid_waited:%d" % os.WEXITSTATUS(status)
res["spawn_ok"] = spawn("swexec", "q0000000000000001")
res["spawn_bad_principal"] = spawn("nope", "q0000000000000001")
res["spawn_bad_cgroup"] = spawn("swexec", "..")
os.close(w)
res["child"] = os.read(r, 65536).decode()
print("FENCE-STANDIN " + json.dumps(res, sort_keys=True), flush=True)
'''

STANDIN_NS = r'''
import ctypes, json, os, sys
a = sys.argv
st = {}
for l in open("/proc/self/status"):
    k, _, v = l.partition(":")
    if k in ("Seccomp", "CapEff", "NoNewPrivs"):
        st[k] = v.strip()
cg = open("/proc/self/cgroup").read().strip().rsplit("/", 1)[-1]
uid = a[a.index("--uid") + 1]
import hashlib
env_sha = hashlib.sha256(open("/proc/self/environ", "rb").read()).hexdigest()   # at exec, before the drop
libc = ctypes.CDLL(None, use_errno=True)
r = libc.syscall(117, int(uid), int(uid), int(uid))
print(json.dumps({"verb": a[1], "uid_arg": uid, "tail": a[a.index("--") + 1:], "status": st, "env_sha": env_sha,
                  "cg": cg, "drop": "ok" if r == 0 else ctypes.get_errno(),
                  "now": os.getuid(), "env_path": os.environ.get("PATH", "")[:9]}), flush=True)
'''


def arms_fence(F):
    """The fence end to end: ns uid 1 with ambient SETUID/SETGID (the unit's
    grant), a stand-in runner, and a stand-in ns tool for the spawned child."""
    T = os.environ["FENCE_SMOKE_T"]
    CG = os.environ["FENCE_SMOKE_CG"]
    g2 = os.path.join(T, "g2")
    os.makedirs(g2, exist_ok=True)
    for fn in ("sw-runner-fence.py", "sw-ns.py", "swcommon.py", "sw-runner.py", "swwindow.py"):
        shutil.copy(os.path.join(G, fn), g2)
    if FENCE != os.path.join(G, "sw-runner-fence.py"):
        shutil.copy(FENCE, os.path.join(g2, "sw-runner-fence.py"))
    with open(os.path.join(g2, "standin-runner.py"), "w") as f:
        f.write(STANDIN_RUNNER)
    with open(os.path.join(g2, "standin-ns.py"), "w") as f:
        f.write(STANDIN_NS)
    req = os.path.join(CG, "fx", "req")
    os.makedirs(os.path.join(req, "q0000000000000001"), exist_ok=True)
    os.makedirs(os.path.join(CG, "fx", "rn"), exist_ok=True)

    def cfg_with(prin, req_parent=None):
        c = {"socket": "/x/sock", "sink_socket": "/x/sink", "store": "/x/store", "ns_run": "/x/run",
             "workspace": "/x/ws", "req_parent": req_parent or req, "ns_tool": os.path.join(g2, "standin-ns.py"),
             "principals": prin, "clients": {"swarnam": 2100}}
        p = os.path.join(T, "cfg-%d.json" % len(os.listdir(T)))
        with open(p, "w") as f:
            json.dump(c, f)
        os.chmod(p, 0o644)
        return p
    cfg = cfg_with({"swexec": {"uid": PRIN[0], "gid": PRIN[1]}})
    for dp, dns, fns in os.walk(os.path.join(CG, "fx")):
        for n in [dp] + [os.path.join(dp, x) for x in fns if x in ("cgroup.procs", "cgroup.subtree_control",
                                                                   "cgroup.threads")]:
            os.chown(n, 1, 1)
    os.chmod(T, 0o755)
    for fn in os.listdir(g2):
        os.chmod(os.path.join(g2, fn), 0o644)
    os.chmod(g2, 0o755)
    inner = ("echo $$ > %s/fx/rn/cgroup.procs && exec setpriv --reuid=1 --regid=1 --clear-groups "
             "--inh-caps=+setuid,+setgid --ambient-caps=+setuid,+setgid "
             "python3 -I %s/sw-runner-fence.py --config %s -- %s/standin-runner.py %s %s"
             % (CG, g2, cfg, g2, g2, req))
    r = subprocess.run(["sh", "-c", inner], capture_output=True, text=True, timeout=60)
    line = [x for x in r.stdout.splitlines() if x.startswith(("FENCE-STANDIN ", "SW-RUNNER-FENCE"))]
    if not line or not line[-1].startswith("FENCE-STANDIN "):
        got = (line[-1] if line else ("rc=%d:%s" % (r.returncode, r.stderr.strip()[-80:]))).replace(" ", "_")
        for n in ("fence.runner_status", "fence.runner_cannot_become_root", "fence.spawner_keeps_caps",
                  "fence.spawn_through_spawner", "fence.child_unfiltered_and_dropped",
                  "fence.child_argv_built_by_spawner", "fence.spawner_refuses_unknown_principal",
                  "fence.spawner_refuses_bad_cgroup", "fence.runner_exec_derived_from_start_area",
                  "fence.child_exec_carries_spawner_mark", "fence.child_env_is_constructor_env",
                  "fence.spawner_not_dumpable"):
            arm(n, "standin_ran", got)
    else:
        res = json.loads(line[-1].split(" ", 1)[1])
        s = res["self"]
        arm("fence.runner_status", "nnp=1 seccomp=2 eff=0 prm=0 amb=0 fd=True",
            "nnp=%s seccomp=%s eff=%d prm=%d amb=%d fd=%s" % (
                s.get("NoNewPrivs"), s.get("Seccomp"), int(s.get("CapEff", "1"), 16),
                int(s.get("CapPrm", "1"), 16), int(s.get("CapAmb", "1"), 16), res["fd"]))
        arm("fence.runner_cannot_become_root", "%d %d" % (errno.EPERM, errno.EPERM),
            "%s %s" % (res["setresuid_zero"], res["setresuid_principal"]))
        sp = res["spawner"]
        arm("fence.spawner_keeps_caps", "seccomp=0 eff=c0",
            "seccomp=%s eff=%x" % (sp.get("Seccomp"), int(sp.get("CapEff", "0"), 16)))
        arm("fence.spawn_through_spawner", "pid_waited:0", res["spawn_ok"])
        try:
            child = json.loads(res["child"].strip().splitlines()[0])
        except (ValueError, IndexError):
            child = {}
        arm("fence.child_unfiltered_and_dropped", "seccomp=0 drop=ok now=2000 cg=q0000000000000001",
            "seccomp=%s drop=%s now=%s cg=%s" % (child.get("status", {}).get("Seccomp"), child.get("drop"),
                                                 child.get("now"), child.get("cg")))
        arm("fence.child_argv_built_by_spawner", "exec-join 2000 tail-argument /usr/loca",
            "%s %s %s %s" % (child.get("verb"), child.get("uid_arg"), ",".join(child.get("tail", [])),
                             child.get("env_path")))
        arm("fence.spawner_refuses_unknown_principal", "refused:principal_not_configured",
            res["spawn_bad_principal"])
        # PROTOCOL 4b F4: the runner exec is DERIVED from the fence's own start
        # area by swcommon.fence_runner_argv, the function verify applies to
        # the shipped unit's ExecStart
        start = ["python3", "-I", os.path.join(g2, "sw-runner-fence.py"), "--config", cfg, "--",
                 os.path.join(g2, "standin-runner.py"), g2, req]
        arm("fence.runner_exec_derived_from_start_area", "equal",
            "equal" if res.get("cmdline") == C.fence_runner_argv(start) else "differs:%s" % (
                ",".join(res.get("cmdline") or [])[:80]))
        # F8: the spawned child is exec'd holding the spawner's mark (the
        # capabilities a fenced runner's own child cannot have) and with the
        # environment swcommon's constructor builds from the config
        arm("fence.child_exec_carries_spawner_mark", "c0",
            "%x" % int(child.get("status", {}).get("CapEff", "0"), 16))
        with open(cfg) as f:
            ccfg = json.load(f)
        arm("fence.child_env_is_constructor_env", C.sha256_hex(C.env_area(C.spawn_env(ccfg, "swexec"))),
            child.get("env_sha"))
        arm("fence.spawner_refuses_bad_cgroup", "refused:cgroup_name", res["spawn_bad_cgroup"])
        arm("fence.spawner_not_dumpable", "proc_uid=0 attach=%d" % errno.EPERM,
            "proc_uid=%s attach=%s" % (res.get("spawner_proc_uid"), res.get("spawner_attach")))
    # F4: the fence execs only what its OWN argument area derives to. Handed a
    # runner argv its area does not carry (here a sys.argv rewritten in
    # process), it refuses instead of exec'ing what it was handed
    r = subprocess.run(["setpriv", "--reuid=1", "--regid=1", "--clear-groups", "python3", "-I", "-c",
                        "import runpy, sys; sys.argv = [sys.argv[1], '--config', sys.argv[3], '--', "
                        "'/nonexistent']; runpy.run_path(sys.argv[0], run_name='__main__')",
                        os.path.join(g2, "sw-runner-fence.py"), "--config", cfg,
                        "--", os.path.join(g2, "standin-runner.py")], capture_output=True, text=True,
                       timeout=30)
    arm("fence.runner_argv_not_in_start_area_refused", "SW-RUNNER-FENCE_verdict=FAIL_reason=start_area",
        (r.stdout.strip().splitlines() or ["none"])[-1].replace(" ", "_"))
    # a principal row with uid 0 is refused before anything runs
    zcfg = cfg_with({"swexec": {"uid": 0, "gid": PRIN[1]}})
    r = subprocess.run(["setpriv", "--reuid=1", "--regid=1", "--clear-groups", "python3", "-I",
                        os.path.join(g2, "sw-runner-fence.py"), "--config", zcfg, "--",
                        os.path.join(g2, "standin-runner.py")], capture_output=True, text=True, timeout=30)
    arm("fence.zero_principal_refused", "SW-RUNNER-FENCE_verdict=FAIL_reason=config:zero_id_in_principal_set",
        (r.stdout.strip().splitlines() or ["none"])[-1].replace(" ", "_"))
    # s4e4 D-MUT-A F15: the spawner's OWN zero-principal check (serve re-reads
    # the config, so main's refusal at start does not cover a rewrite after
    # it). serve() driven directly over a socketpair with a uid-0 row; the
    # request parent does not exist, so a spawner without the check refuses
    # later (lstat) and never spawns
    zcfg2 = cfg_with({"swexec": {"uid": 0, "gid": PRIN[1]}}, req_parent="/nonexistent-fence-smoke/req")
    a_end, b_end = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    sp = os.fork()
    if sp == 0:
        a_end.close()
        try:
            F.serve(b_end, zcfg2)
        finally:
            os._exit(1)
    b_end.close()
    nul = os.open(os.devnull, os.O_RDONLY)
    try:
        F.SpawnClient(a_end.detach()).spawn("swexec", ["tail-argument"],
                                            "/nonexistent-fence-smoke/req/q0000000000000001", (nul, nul, nul))
        zs = "spawned"
    except OSError as e:
        zs = "refused:" + str(e).split(": ", 1)[-1]
    finally:
        os.close(nul)
    os.kill(sp, 9)
    os.waitpid(sp, 0)
    arm("fence.spawner_refuses_zero_principal", "refused:zero_principal", zs)


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--inner":
        global FENCE
        if FENCE != os.path.join(G, "sw-runner-fence.py"):
            # a mutated copy imports its siblings from its own directory:
            # stage it beside exactly the files it loads
            st = os.path.join(os.environ["FENCE_SMOKE_T"], "mut")
            os.makedirs(st, exist_ok=True)
            for fn in ("sw-ns.py", "swcommon.py", "sw-runner.py", "swwindow.py"):
                shutil.copy(os.path.join(G, fn), st)
            shutil.copy(FENCE, os.path.join(st, "sw-runner-fence.py"))
            FENCE = os.path.join(st, "sw-runner-fence.py")
        F = load(FENCE, "fence_under_test")
        arms_filter(F)
        arms_derivation(F)
        arms_fence(F)
        return 0
    print("usage: fence-smoke.py --inner (run by dev/fence-smoke.sh)")
    return 2


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""
sw-runner-fence.py -- the runner's credential fence (PROTOCOL.md 4b, cure of
R-TR-1). Root-owned code that systemd starts as the runner unit's main
process (User=swrun, ambient CAP_SETUID and CAP_SETGID); no runner code has
run yet. In this order:

  1. Reads the runner config apply wrote (root-owned, 0644) and derives the
     PRINCIPAL set from it: the runner's own uid/gid and every principal
     row's uid/gid. No second list exists: the rows apply writes from the
     account registry (swhost) are the set. A principal with uid or gid 0 is
     refused here, structurally.
  2. Forks the SPAWNER. It keeps CAP_SETUID/CAP_SETGID, makes itself
     non-dumpable, dies with its parent, and serves one request type over a
     SOCK_SEQPACKET pair: spawn <principal> <argv tail> into <request
     cgroup>. It builds the exec-join argv and the environment ITSELF, with
     swcommon's one constructor over the same config (the one the runner
     records through and verify rebuilds from: PROTOCOL 4b F1, F8), checks
     the principal against the
     config and the cgroup name against the request-id grammar under the
     request parent, and clones the child with CLONE_PARENT: the child is the
     RUNNER's child (it waits on it exactly as before) but carries the
     spawner's credentials and NO seccomp filter, so the agent's commands,
     which switch uids inside their own user namespace (AF2, tcpdump's drop),
     lose nothing.
  3. In the process that becomes the runner: drops every capability
     (effective, permitted, inheritable, ambient), sets no_new_privs, then
     installs the FENCE seccomp filter, and only then execs sw-runner.py.
     That exec is DERIVED (PROTOCOL 4b F4): swcommon.fence_runner_argv over
     this process's own argument area (the unit's ExecStart), the same
     function verify applies to the shipped unit's ExecStart, so the start
     chain the tracer sees is the chain verify expects, byte for byte.

The fence filter (assembled by sw-ns.py's shared assembler, the same one
D13-A uses): the setuid family (setuid, setreuid, setresuid, setfsuid and the
32-bit forms) passes only when EVERY uid argument is in the principal set or
is -1 ("unchanged"); the gid family likewise with the gid set; setgroups only
with size 0; prctl(PR_SET_SECUREBITS) is refused; the 16-bit legacy forms are
refused outright; everything refused returns EPERM; an unknown audit arch is
killed. It is defence in depth: the runner already holds no capability, so
the kernel refuses any uid change but a no-op. capset is not filtered: with
nothing permitted it can only lower.

Why the setuid moved out instead of only being argument-checked: a seccomp
filter is inherited by every descendant. Left on the runner's spawning path
it would bind the agent's commands too, and inside the exec user namespace a
uid argument of 0 means the namespace's own root, not kernel root, so the
filter could not tell them apart and would break tools that switch uid there.

    sw-runner-fence.py --config RUNNER_JSON -- RUNNER_SCRIPT ARGS...
      success: the runner runs; on refusal one `SW-RUNNER-FENCE verdict=FAIL`
      line and exit 1.

Value-free.
"""

import array
import base64
import importlib.util
import json
import os
import signal
import socket
import sys

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, HERE)
import swcommon as C  # noqa: E402


def _load(name, fn):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, fn))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


N = _load("sw_ns_fence", "sw-ns.py")

PR_SET_SECUREBITS = 28
UNCHANGED = 0xFFFFFFFF          # (uid_t)-1; the kernel reads the low 32 bits only
# Per audit arch: [(syscall number, check kind)]. Kinds: u1/u2/u3 = that many
# uid arguments, g1/g2/g3 gid arguments, groups = setgroups (size must be 0),
# prctl = refuse PR_SET_SECUREBITS, deny = 16-bit legacy form, refused.
# x86_64 and aarch64 are from the kernel syscall tables; only x86_64 (native
# and x32) is measured here (dev/fence-smoke.sh).
_X86 = [(105, "u1"), (106, "g1"), (113, "u2"), (114, "g2"), (116, "groups"), (117, "u3"),
        (119, "g3"), (122, "u1"), (123, "g1"), (157, "prctl")]
_I386 = [(23, "deny"), (46, "deny"), (70, "deny"), (71, "deny"), (81, "deny"), (164, "deny"),
         (170, "deny"), (138, "deny"), (139, "deny"), (203, "u2"), (204, "g2"), (206, "groups"),
         (208, "u3"), (210, "g3"), (213, "u1"), (214, "g1"), (215, "u1"), (216, "g1"),
         (172, "prctl")]
_A64 = [(146, "u1"), (144, "g1"), (145, "u2"), (143, "g2"), (159, "groups"), (147, "u3"),
        (149, "g3"), (151, "u1"), (152, "g1"), (167, "prctl")]
FENCE_ABIS = {
    "x86_64": [(N.AUDIT["x86_64"], _X86 + [(N.X32_BIT | nr, k) for nr, k in _X86]),
               (N.AUDIT["i386"], _I386)],
    "aarch64": [(N.AUDIT["aarch64"], _A64), (N.AUDIT["arm"], _I386)],
}


def principal_set(cfg, own_uid, own_gid):
    """(uids, gids) the runner may name, derived from the config apply wrote
    from the account registry, plus its own ids. Raises ValueError on a zero
    id: a principal that is root is refused structurally, not by a list."""
    uids, gids = {own_uid}, {own_gid}
    for name, row in sorted((cfg.get("principals") or {}).items()):
        uids.add(int(row["uid"]))
        gids.add(int(row["gid"]))
    if 0 in uids or 0 in gids:
        raise ValueError("zero_id_in_principal_set")
    return uids, gids


def fence_program(uids, gids, arch=None):
    """The fence as a label program, assembled by sw-ns.py's assembler."""
    arch = arch or N.ARCH
    if arch not in FENCE_ABIS:
        raise ValueError("fence_arch_unsupported:" + arch)
    vals = {"u": sorted(uids) + [UNCHANGED], "g": sorted(gids) + [UNCHANGED]}
    prog = [("LD", 4)]
    abis = FENCE_ABIS[arch]
    for i, (aud, _) in enumerate(abis):
        prog.append(("JEQ", aud, "abi%d" % i, "next"))
    prog.append(("RET", N.RET_KILL_PROCESS))
    kinds = []
    for i, (_aud, rows) in enumerate(abis):
        prog.append(("LABEL", "abi%d" % i))
        prog.append(("LD", 0))
        for nr, kind in rows:
            prog.append(("JEQ", nr, "k_" + kind, "next"))
            if kind not in kinds:
                kinds.append(kind)
        prog.append(("RET", N.RET_ALLOW))
    for kind in kinds:
        prog.append(("LABEL", "k_" + kind))
        if kind == "deny":
            prog.append(("RET", N.RET_EPERM))
        elif kind == "groups":
            prog.append(("LD", 16))                      # size, low 32 bits
            prog.append(("JEQ", 0, "allow", "deny"))
        elif kind == "prctl":
            prog.append(("LD", 16))                      # option
            prog.append(("JEQ", PR_SET_SECUREBITS, "deny", "allow"))
        else:
            vs, nargs = vals[kind[0]], int(kind[1])
            for a in range(nargs):                       # EVERY argument must be in the set
                ok = "k_%s_a%d" % (kind, a)
                prog.append(("LD", 16 + 8 * a))          # args[a], low 32 bits (uid_t)
                for j, v in enumerate(vs):
                    prog.append(("JEQ", v, ok, "deny" if j == len(vs) - 1 else "next"))
                prog.append(("LABEL", ok))
            prog.append(("RET", N.RET_ALLOW))
    prog.append(("LABEL", "allow"))
    prog.append(("RET", N.RET_ALLOW))
    prog.append(("LABEL", "deny"))
    prog.append(("RET", N.RET_EPERM))
    return N.assemble(prog)


def drop_all_caps():
    """Effective, permitted, inheritable to nothing; ambient cleared."""
    import ctypes

    class Hdr(ctypes.Structure):
        _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]

    class Data(ctypes.Structure):
        _fields_ = [("eff", ctypes.c_uint32), ("perm", ctypes.c_uint32), ("inh", ctypes.c_uint32)]
    N.prctl(N.PR_CAP_AMBIENT, N.PR_CAP_AMBIENT_CLEAR_ALL)
    hdr, data = Hdr(0x20080522, 0), (Data * 2)()
    if N.libc.capset(ctypes.byref(hdr), data) != 0:
        N._err("capset")


# ─────────────────────────────────── spawner ───────────────────────────────

def _send(sock, obj, fds=()):
    msg = json.dumps(obj, sort_keys=True).encode()
    anc = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", fds))] if fds else []
    sock.sendmsg([msg], anc)


def _recv(sock, maxfds):
    msg, anc, _flags, _addr = sock.recvmsg(C.FRAME_MAX, socket.CMSG_SPACE(maxfds * 4),
                                           getattr(socket, "MSG_CMSG_CLOEXEC", 0x40000000))
    fds = array.array("i")
    for lvl, typ, data in anc:
        if lvl == socket.SOL_SOCKET and typ == socket.SCM_RIGHTS:
            fds.frombytes(data[:len(data) - len(data) % fds.itemsize])
    return msg, list(fds)


def serve(sock, cfg_path):
    """The spawner loop. Never runs runner-supplied code with its
    credentials: the argv tail runs only after exec-join has dropped to the
    principal (sw-ns.py, root-owned)."""
    N.prctl(N.PR_SET_PDEATHSIG, signal.SIGKILL)
    N.prctl(N.PR_SET_DUMPABLE, 0)
    R = _load("sw_runner_fence", "sw-runner.py")
    cfg = R.load_config(cfg_path)          # the runner's own normalisation (defaults included)
    while True:
        try:
            msg, fds = _recv(sock, 3)
        except OSError:
            os._exit(1)
        if not msg:
            os._exit(0)
        try:
            req = json.loads(msg.decode("ascii"))
            p, cg = req.get("principal"), req.get("cg")
            row = cfg["principals"].get(p) if isinstance(p, str) else None
            if req.get("t") != "spawn/1" or row is None:
                raise ValueError("principal_not_configured")
            if int(row["uid"]) == 0 or int(row["gid"]) == 0:
                raise ValueError("zero_principal")
            if not (isinstance(cg, str) and C.REQ_ID_RE.match(cg)):
                raise ValueError("cgroup_name")
            path = os.path.join(cfg["req_parent"], cg)
            st = os.lstat(path)
            if not (st.st_mode & 0o170000 == 0o040000):
                raise ValueError("cgroup_not_a_directory")
            if len(fds) != 3:
                raise ValueError("stdio")
            tail = [os.fsdecode(base64.b64decode(x, validate=True)) for x in req.get("argv") or []]
            if not tail:
                raise ValueError("argv")
            pid, pidfd, how = N.spawn_into_cgroup(C.join_argv(cfg, p, tail), path,
                                                  env=C.spawn_env(cfg, p), stdio=tuple(fds),
                                                  parent=True)
            try:
                _send(sock, {"ok": True, "pid": pid, "how": how}, [pidfd] if pidfd >= 0 else [])
            finally:
                if pidfd >= 0:
                    os.close(pidfd)
        except Exception as e:  # noqa: BLE001 -- every refusal is a reply, never a crash
            try:
                _send(sock, {"ok": False, "why": str(e)[:120] if isinstance(e, ValueError)
                             else "%s:%s" % (type(e).__name__, getattr(e, "errno", ""))})
            except OSError:
                os._exit(1)
        finally:
            for fd in fds:
                try:
                    os.close(fd)
                except OSError:
                    pass


class SpawnClient:
    """The runner's side (sw-runner.py uses it when SW_SPAWN_FD is set)."""

    def __init__(self, fd):
        self.s = socket.socket(fileno=fd)

    def spawn(self, principal, argv_tail, cgroup_dir, stdio):
        """(pid, pidfd, how), like sw-ns.spawn_into_cgroup; OSError on refusal."""
        _send(self.s, {"t": "spawn/1", "principal": principal, "cg": os.path.basename(cgroup_dir),
                       "argv": [base64.b64encode(os.fsencode(a)).decode("ascii") for a in argv_tail]},
              list(stdio))
        msg, fds = _recv(self.s, 1)
        rep = json.loads(msg.decode("ascii")) if msg else {"ok": False, "why": "spawner_gone"}
        if not rep.get("ok"):
            for fd in fds:
                os.close(fd)
            raise OSError(1, "spawner refused: %s" % rep.get("why"))
        return rep["pid"], (fds[0] if fds else -1), rep.get("how", "clone3")


# ──────────────────────────────────── main ─────────────────────────────────

def fail(why):
    print("SW-RUNNER-FENCE verdict=FAIL reason=%s" % why, flush=True)
    return 1


def own_start_argv():
    """This process's argument area as the kernel holds it (the unit's
    ExecStart as systemd exec'd it)."""
    with open("/proc/self/cmdline", "rb") as f:
        return [os.fsdecode(x) for x in C.argv_split(f.read())]


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) < 4 or argv[0] != "--config" or argv[2] != "--":
        return fail("usage")
    cfg_path, runner_argv = argv[1], argv[3:]
    # PROTOCOL 4b F4: the runner exec, derived from the start area by the one
    # function verify applies to the shipped unit; it must carry exactly the
    # runner argv this process was given (else the area is not ours: refuse)
    try:
        nxt = C.fence_runner_argv(own_start_argv())
    except OSError:
        nxt = None
    if not nxt or nxt[len(nxt) - len(runner_argv):] != runner_argv:
        return fail("start_area")
    try:
        with open(cfg_path, "rb") as f:
            cfg = json.loads(f.read().decode("utf-8"))
        uids, gids = principal_set(cfg, os.getuid(), os.getgid())
        prog = fence_program(uids, gids)
    except (OSError, ValueError, KeyError, TypeError) as e:
        return fail("config:%s" % (str(e)[:60] if isinstance(e, ValueError) else type(e).__name__))
    parent_end, spawner_end = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    pid = os.fork()
    if pid == 0:
        parent_end.close()
        try:
            serve(spawner_end, cfg_path)
        finally:
            os._exit(1)
    spawner_end.close()
    try:
        drop_all_caps()
        N.prctl(N.PR_SET_NO_NEW_PRIVS, 1)
        N.load_filter(prog)
    except OSError as e:
        os.kill(pid, signal.SIGKILL)
        return fail("fence:%s" % (e.strerror or type(e).__name__).replace(" ", "_"))
    fd = parent_end.detach()
    os.set_inheritable(fd, True)
    os.environ["SW_SPAWN_FD"] = str(fd)
    os.execv(nxt[0] if "/" in nxt[0] else sys.executable, nxt)


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""sw-ns: Swarnam namespaces and ruleset loader (build unit C3, s4e2 slice 1).

Value-free: no addresses, hostnames or tokens beyond the internal link plan
constants below (link-local, never a target), which are tunable.

What this file builds (design S4E-DESIGN.md r3 section 3 and 4.2, addendum A1):

  exec holder   started as root (or as the principal uid with newuidmap).
                Forks a map writer, drops to the principal uid, then creates in
                ONE unshare: user, mount, network, PID, IPC and UTS namespaces,
                all owned by the new user namespace. The map writer installs a
                uid/gid map of `principal -> 0` plus a subordinate range (AF2),
                so tools that switch to a service uid (tcpdump's default drop)
                keep working. Fallback: single-line map, stated as a loss.
                The holder forks the reaper (PID 1 of the new PID namespace).
                The reaper makes the copied mount tree recursively private
                (AF3), builds the exec view from an EXPLICIT BASE (read-only
                system tree, the workspace, private /tmp /var/tmp /dev/shm,
                minimal /dev, own /proc and /sys, own resolv.conf), pivots into
                it, installs the D13-A seccomp filter (AF5), stays non-dumpable
                and never execs. The holder is non-dumpable (FIB-R3-4).
  pin           root bind-mounts the reaper's namespace files under
                <run>/ns/<principal>/ so joiners need no ptrace access to a
                non-dumpable holder. The directory is keyed by principal (P4-2):
                a second principal (the s4f C2 adapter account) is one more row
                in PRINCIPALS and one more directory, no rework.
  exec-join     the runner child path, fixed order (A1.4): drop to the
                principal uid, close_range, setns user -> mount -> network ->
                PID, chdir("/"), fork once (FIB-9); in the grandchild: clear
                ambient, drop the bounding set to the exec set (AF1), set
                no_new_privs, install seccomp (D13-A, AF4), exec.
  spawn         clone3(CLONE_INTO_CGROUP | CLONE_PIDFD) straight into a request
                cgroup, then exec of `exec-join` (A1.2). Fallback when the
                kernel refuses the flag: fork + cgroup.procs write, reported.
  agent-holder  a plain network namespace owned by the init (or harness) user
                namespace: the agent holds no capability in it, plus an
                explicit-base mount view (private /tmp /var/tmp /run /dev,
                declared paths bound ON TOP of them, so a runner directory
                under /run is reachable). Host-netns reach by the agent, relay
                and exec uids is closed by the generator's host output drop
                (Shielding F1 cure a, keyed on contract host_netns_absent).
  net-up        veths, addresses, IPv6 off inside, default routes, the
                fail-closed policy rules (blackhole for unmarked veth traffic,
                ordered BEFORE the local-table lookup: S-FIB-4), forwarding
                switch on with its prior value recorded (F18).
  load/unload   loads a ruleset FILE produced by the C1 generator (or the dev
                synthetic one): read once no-follow, `nft -c` then `nft -f` on
                the same bytes, digest recorded with the table list (N-5).
                Refuses a ruleset that never sets the permit mark (it would
                blackhole everything). The ruleset is opaque to this loader
                beyond that, so exec-only sets the generator emits (for example
                the E4-A `infra_endpoints` set for C2 team servers) are loaded
                and routed like any other exec traffic: L3 via the tunnel route,
                DIRECT via the competition interface. Changed-verdict conntrack
                flush across a reload (FIX-6, FI-5).
  dns-up        two unbound instances, each as its OWN dedicated non-zero
                uid (swdns-agent, swdns-exec) with only NET_BIND_SERVICE,
                egress fenced by a host-netns nft output chain keyed on that
                uid (table inet swarnam_dns), forward-only (forward-first: no, no
                recursion fallback, AF12). Every fence accept is pinned to an
                output interface (s4e7): upstreams to --internet-interface
                (required; refused when unknown), exec's competition
                resolvers to any other interface, link replies to the link's
                own. Agent instance: internet upstreams
                only, no competition resolver exists in its config (F16).
                Exec instance: competition zones to competition resolvers with
                a query-type ALLOWLIST (unbound python module), everything else
                to the upstreams. `dns-zone-add` reloads the exec instance only
                (FI-6). After start each instance is VERIFIED (D2-A): its
                process alive and a query answered on its own listen address;
                a dead or non-serving instance is verdict=FAIL with a named
                reason (dns_instance_dead / dns_instance_not_serving), never
                DEGRADED with its pids.
  limits        task and memory limits sized from the host, tunable; end-cause
                classification `oom_kill` / `tasks_max` from cgroup event
                counters (P4-5), never a low fixed TasksMax.
  down          teardown: unload, rules removed, prior forwarding restored.

Everything runs rootless inside `unshare --user --map-users ... --net --mount`
(see dev/ns-smoke.sh), where the harness root plays the host root.
Supported seccomp ABIs: x86_64 (native, x32, i386) and aarch64 (native, arm
compat). Any other arch is refused at holder start, never per command.

Residuals stated, not cured here: i386 `socketcall` cannot be argument-checked
by seccomp; io_uring IORING_OP_SOCKET is outside seccomp's view (measured by
dev/abi-probe.py; carried to the operator beside N17, filter NOT grown).
"""

import argparse
import ctypes
import errno
import fcntl
import hashlib
import ipaddress
import json
import os
import platform
import re
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time

# ----------------------------------------------------------------------------
# Contract (what the C1 generator, the C4 runner and C9 apply must agree on).
# `sw-ns.py contract` prints it as JSON.
# ----------------------------------------------------------------------------
PERMIT_MARK = 0x5357          # set by the ruleset's netdev ingress on permitted packets
PERMIT_MASK = 0xFFFF
RULE_PREF_FIRST = 1           # prefs 1..LOCAL_PREF-1 are ours; refuse if taken
LOCAL_PREF = 10               # the local-table lookup is moved here (S-FIB-4)

# P4-2: principal table. One row today. A later principal adds a row (own
# veth, own link, own namespace directory) and a per-namespace rule in C1.
PRINCIPALS = {
    "swexec": {
        "kind": "exec",
        "host_if": "sw-ex0",
        "peer_if": "sw-ex0p",
        "link": "169.254.73.0/30",   # host .1, namespace .2
    },
}
AGENT = {"kind": "agent", "host_if": "sw-ag0", "peer_if": "sw-ag0p", "link": "169.254.73.4/30"}
# Accounts that live only in the agent netns (design B4). With the exec
# principals and their subordinate ranges they are the accounts that own NO
# legitimate socket in the host netns: the C1 generator keys its host output
# drop on these (Shielding F1 cure a), resolving uids from the account database.
AGENT_ACCOUNTS = ("swarnam", "swrelay")
# s4e8 W1 (A2 plan section 1, the contract row): the TCP-ONLY SOCKS front.
# It is NOT a namespace principal (Shielding Q3): `account` runs in the HOST
# netns and listens on exec's host-side link address (dns.exec_listen) at
# `socks_port`, and at `transparent_port` when the site opts into the
# transparent path (Pentest A2 gate B1: off by default). The generator renders
# the front's kernel rules from this row (front4, the F22 input drop, the
# account's output chain); nothing here is loaded unless the mode is TCP-ONLY.
# Not in host_netns_absent: the front owns a legitimate host-netns socket.
FRONT = {"account": "swtcp", "socks_port": 1080, "transparent_port": 1081}

# Mount points the explicit-base views (exec and agent) replace with their
# own private filesystem, so a host path under one is not that path inside a
# view. dev/ns-smoke.sh checks this tuple against both views' mountinfo.
VIEW_PRIVATE_ROOTS = ("/tmp", "/var/tmp", "/run", "/dev", "/proc", "/sys")
# The pseudo filesystems among them: no host directory under these can be
# bound into a view, so up refuses a workspace or agent path there. Every
# declared path (exec workspace; agent home, agent paths, runner directory)
# is bound ON TOP of the view's private /tmp, /var/tmp and /run (F1(b) binds
# the runner socket directory INTO the private /run), so a path there stays
# the host directory inside the view: nothing declared is hidden.
VIEW_PSEUDO_ROOTS = ("/dev", "/proc", "/sys")

# Exec capability set (addendum A1.5); SYS_ADMIN is NOT in it.
CAP = {"CHOWN": 0, "DAC_OVERRIDE": 1, "FOWNER": 3, "KILL": 5, "SETGID": 6,
       "SETUID": 7, "SETPCAP": 8, "NET_BIND_SERVICE": 10, "NET_ADMIN": 12,
       "NET_RAW": 13, "SYS_PTRACE": 19, "SYS_ADMIN": 21, "SETFCAP": 31}
# SETFCAP is added to the A1.5 set (measured, s4e2 build): the kernel refuses
# to map uid 0 in a NESTED user namespace unless its creator held SETFCAP at
# unshare time (verify_root_map / parent_could_setfcap), so without it
# `unshare -U -r` and rootless-container tools fail inside exec.
# Why a file capability exec writes with it is safe (Shielding SF2):
#   inside exec: every writable mount is nosuid, plus no_new_privs, plus the
#     dropped bounding set;
#   outside exec: the kernel writes it as a v3 xattr scoped to the exec
#     namespace's root uid, i.e. the PRINCIPAL's host uid, so no host process
#     honours it. That holds only because the principal uid is non-zero (a
#     uid-0 principal gets an UNSCOPED v2 xattr and a host uid then gains the
#     cap, measured), so the holder refuses a zero uid or gid (SF1), and the
#     principal must be a dedicated account no other actor runs as. A v3 cap
#     stays honoured in user namespaces rooted at the principal uid (nested
#     ones in exec included), which grants nothing the principal cannot
#     already get by creating such a namespace.
#   defence in depth (SN1): `up` remounts the host-side workspace nosuid.
EXEC_CAPS = ["NET_ADMIN", "NET_RAW", "NET_BIND_SERVICE", "CHOWN", "DAC_OVERRIDE",
             "FOWNER", "KILL", "SETUID", "SETGID", "SETFCAP"]
EXEC_CAP_MASK = sum(1 << CAP[c] for c in EXEC_CAPS)

# Explicit base of the exec mount view: read-only system tree only. Anything
# not listed (homes, /var, /srv, /mnt, /media, the log filesystem) is absent.
RO_BASE = ["/usr", "/etc", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/opt"]
DEV_NODES = ["null", "zero", "full", "random", "urandom", "tty", "net/tun"]

# Test-build knobs. Honoured only through the explicit --test-build flag, which
# the runner never passes; each prints a loud stderr line. They exist so every
# control can be shown producing its FAIL verdict (brief: both verdicts).
TEST_KNOBS = {"skip_bset_drop", "skip_seccomp", "skip_mnt_join", "skip_rprivate",
              "reaper_dumpable", "reaper_no_seccomp", "single_map", "holder_dumpable",
              "exec_set_without_setfcap", "agent_host_mounts", "dns_down_no_kill",
              "agent_rw_before_private", "exec_ws_before_private"}

CLONE_NEWNS = 0x00020000
CLONE_NEWUTS = 0x04000000
CLONE_NEWIPC = 0x08000000
CLONE_NEWUSER = 0x10000000
CLONE_NEWPID = 0x20000000
CLONE_NEWNET = 0x40000000
CLONE_PIDFD = 0x00001000
CLONE_INTO_CGROUP = 0x200000000
CLONE_PARENT = 0x00008000

MS_RDONLY, MS_NOSUID, MS_NODEV, MS_NOEXEC = 1, 2, 4, 8
MS_REMOUNT, MS_BIND, MS_REC = 32, 4096, 16384
MS_PRIVATE = 1 << 18
MNT_DETACH = 2

PR_SET_PDEATHSIG = 1
PR_SET_DUMPABLE = 4
PR_CAPBSET_READ = 23
PR_CAPBSET_DROP = 24
PR_SET_NO_NEW_PRIVS = 38
PR_CAP_AMBIENT = 47
PR_CAP_AMBIENT_CLEAR_ALL = 4
PR_SET_SECCOMP = 22
SECCOMP_MODE_FILTER = 2

ARCH = platform.machine()
SYSNR = {
    "x86_64": {"clone3": 435, "close_range": 436, "pivot_root": 155, "capset": 126},
    "aarch64": {"clone3": 435, "close_range": 436, "pivot_root": 41, "capset": 91},
}

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
libc.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p]
libc.umount2.argtypes = [ctypes.c_char_p, ctypes.c_int]
libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]


class NsError(Exception):
    pass


def die(msg, code=1):
    print(f"SW-NS verdict=FAIL reason={msg}", flush=True)
    sys.exit(code)


def _err(what):
    e = ctypes.get_errno()
    raise OSError(e, f"{what}: {os.strerror(e)}")


def prctl(opt, a=0, b=0, c=0, d=0):
    if libc.prctl(opt, a, b, c, d) != 0:
        _err(f"prctl({opt})")


def sysnr(name):
    try:
        return SYSNR[ARCH][name]
    except KeyError:
        raise NsError(f"arch_unsupported:{ARCH}")


def mount(src, tgt, fstype=None, flags=0, data=None):
    enc = lambda s: s.encode() if isinstance(s, str) else s
    if libc.mount(enc(src), enc(tgt), enc(fstype), flags, enc(data)) != 0:
        _err(f"mount {src} -> {tgt}")


def testbuild(knobs):
    bad = set(knobs) - TEST_KNOBS
    if bad:
        raise NsError("unknown_test_knob:" + ",".join(sorted(bad)))
    if knobs:
        print(f"SW-NS TESTBUILD knobs={','.join(sorted(knobs))} (controls deliberately weakened)",
              file=sys.stderr, flush=True)
    return set(knobs)


# ----------------------------------------------------------------------------
# seccomp (D13-A): refuse socket(AF_NETLINK, *, NETLINK_NETFILTER) with EPERM
# on every ABI that can argument-check it. Default-deny shape is about the
# ARCH (unknown arch is killed, it cannot occur); the syscall surface is not
# a list: exactly one family is named by the ruling and nothing is added.
# ----------------------------------------------------------------------------
AF_NETLINK = 16
NETLINK_NETFILTER = 12
RET_ALLOW = 0x7FFF0000
RET_EPERM = 0x00050000 | errno.EPERM
RET_KILL_PROCESS = 0x80000000
AUDIT = {"x86_64": 0xC000003E, "i386": 0x40000003, "aarch64": 0xC00000B7, "arm": 0x40000028}
X32_BIT = 0x40000000
# (arch audit value, [socket syscall numbers argument-checked under it])
SECCOMP_ABIS = {
    "x86_64": [(AUDIT["x86_64"], [41, X32_BIT | 41]), (AUDIT["i386"], [359])],
    "aarch64": [(AUDIT["aarch64"], [198]), (AUDIT["arm"], [281])],
}


def build_seccomp_program():
    """Tiny label assembler -> list of (code, jt, jf, k)."""
    if ARCH not in SECCOMP_ABIS:
        raise NsError(f"seccomp_arch_unsupported:{ARCH}")
    LD, JEQ, RET = 0x20, 0x15, 0x06
    prog = []  # entries: [code, jt_label, jf_label, k] or label markers
    prog.append(("LD", 4))                    # arch
    abis = SECCOMP_ABIS[ARCH]
    for i, (aud, _) in enumerate(abis):
        prog.append(("JEQ", aud, f"abi{i}", "next"))
    prog.append(("RET", RET_KILL_PROCESS))   # unknown arch: impossible on this machine
    for i, (_, nrs) in enumerate(abis):
        prog.append(("LABEL", f"abi{i}"))
        prog.append(("LD", 0))                # nr
        for j, nr in enumerate(nrs):
            last = j == len(nrs) - 1
            prog.append(("JEQ", nr, "args", "allow" if last else "next"))
    prog.append(("LABEL", "args"))
    prog.append(("LD", 16))                   # args[0] low 32 bits (int domain)
    prog.append(("JEQ", AF_NETLINK, "next", "allow"))
    prog.append(("LD", 32))                   # args[2] low 32 bits (int protocol)
    prog.append(("JEQ", NETLINK_NETFILTER, "deny", "allow"))
    prog.append(("LABEL", "allow"))
    prog.append(("RET", RET_ALLOW))
    prog.append(("LABEL", "deny"))
    prog.append(("RET", RET_EPERM))
    return assemble(prog)


def assemble(prog):
    """Resolve a label program (LD k / JEQ k, true, false / RET k / LABEL
    name; "next" falls through) into classic-BPF (code, jt, jf, k). Shared by
    D13-A above and the runner's setuid fence (sw-runner-fence.py), so there
    is one assembler; D13-A's bytes are unchanged by the split."""
    LD, JEQ, RET = 0x20, 0x15, 0x06
    labels, idx = {}, 0
    for ins in prog:
        if ins[0] == "LABEL":
            labels[ins[1]] = idx
        else:
            idx += 1
    out, idx = [], 0
    for ins in prog:
        if ins[0] == "LABEL":
            continue
        if ins[0] == "LD":
            out.append((LD, 0, 0, ins[1]))
        elif ins[0] == "RET":
            out.append((RET, 0, 0, ins[1]))
        else:
            _, k, t, f = ins
            rel = lambda lab: 0 if lab == "next" else labels[lab] - idx - 1
            jt, jf = rel(t), rel(f)
            if not (0 <= jt < 256 and 0 <= jf < 256):
                raise NsError("seccomp_jump_range")
            out.append((JEQ, jt, jf, k))
        idx += 1
    return out


def install_seccomp():
    load_filter(build_seccomp_program())


def load_filter(prog):
    """Install an assembled filter on the calling thread (no_new_privs, or
    CAP_SYS_ADMIN, must already hold)."""
    buf = b"".join(struct.pack("=HBBI", c, jt, jf, k) for c, jt, jf, k in prog)
    filt = ctypes.create_string_buffer(buf, len(buf))

    class SockFprog(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]

    fp = SockFprog(len(prog), ctypes.cast(filt, ctypes.c_void_p))
    if libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.addressof(fp), 0, 0) != 0:
        _err("seccomp install")


# ----------------------------------------------------------------------------
# capabilities
# ----------------------------------------------------------------------------
def cap_last():
    with open("/proc/sys/kernel/cap_last_cap") as f:
        return int(f.read())


def drop_bounding_to_exec_set(without=()):
    """AF1: joining the user namespace restored a FULL bounding set (measured
    m1), so the drop happens here, in the grandchild, after the joins."""
    keep = {CAP[c] for c in EXEC_CAPS} - {CAP[c] for c in without}
    for c in range(cap_last() + 1):
        if c in keep or c == CAP["SETPCAP"]:
            continue
        if libc.prctl(PR_CAPBSET_READ, c, 0, 0, 0) == 1:
            prctl(PR_CAPBSET_DROP, c)
    if CAP["SETPCAP"] not in keep:
        prctl(PR_CAPBSET_DROP, CAP["SETPCAP"])   # last: it is what allows dropping


def clear_inheritable():
    class Hdr(ctypes.Structure):
        _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]

    class Data(ctypes.Structure):
        _fields_ = [("eff", ctypes.c_uint32), ("perm", ctypes.c_uint32), ("inh", ctypes.c_uint32)]

    hdr = Hdr(0x20080522, 0)
    data = (Data * 2)()
    if libc.capget(ctypes.byref(hdr), data) != 0:
        _err("capget")
    for d in data:
        d.inh = 0
    if libc.capset(ctypes.byref(hdr), data) != 0:
        _err("capset")


def cap_status(pid="self"):
    out = {}
    with open(f"/proc/{pid}/status") as f:
        for line in f:
            if line.startswith(("CapEff", "CapPrm", "CapBnd", "CapInh", "CapAmb")):
                k, v = line.split(":")
                out[k] = int(v.strip(), 16)
    return out


# ----------------------------------------------------------------------------
# uid/gid maps (AF2)
# ----------------------------------------------------------------------------
def subid_range(name, path):
    try:
        with open(path) as f:
            for line in f:
                p = line.strip().split(":")
                if len(p) == 3 and p[0] == name:
                    return int(p[1]), int(p[2])
    except OSError:
        pass
    return None


def map_lines(outer_id, sub):
    lines = [f"0 {outer_id} 1"]
    if sub:
        lines.append(f"1 {sub[0]} {sub[1]}")
    return lines


def write_maps_direct(pid, uid_lines, gid_lines):
    with open(f"/proc/{pid}/gid_map", "w") as f:
        f.write("\n".join(gid_lines) + "\n")
    with open(f"/proc/{pid}/uid_map", "w") as f:
        f.write("\n".join(uid_lines) + "\n")


def write_maps_helper(pid, uid_lines, gid_lines):
    flat = lambda ls: [x for l in ls for x in l.split()]
    for tool, lines in (("newgidmap", gid_lines), ("newuidmap", uid_lines)):
        r = subprocess.run([tool, str(pid)] + flat(lines), capture_output=True, text=True)
        if r.returncode != 0:
            raise OSError(f"{tool}: {r.stderr.strip()}")


def write_own_single_map(outer_uid, outer_gid):
    with open("/proc/self/setgroups", "w") as f:
        f.write("deny")
    with open("/proc/self/gid_map", "w") as f:
        f.write(f"0 {outer_gid} 1\n")
    with open("/proc/self/uid_map", "w") as f:
        f.write(f"0 {outer_uid} 1\n")


# ----------------------------------------------------------------------------
# exec mount view (built by the reaper, which is PID 1 of the new PID ns)
# ----------------------------------------------------------------------------
def _remount_ro_bind(path):
    st = os.statvfs(path)
    flags = MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID
    if st.f_flag & os.ST_NODEV:
        flags |= MS_NODEV
    if st.f_flag & os.ST_NOEXEC:
        flags |= MS_NOEXEC
    if st.f_flag & getattr(os, "ST_NOATIME", 1024):
        flags |= 1024
    if st.f_flag & getattr(os, "ST_RELATIME", 4096):
        flags |= 1 << 21
    mount(None, path, None, flags)


def build_exec_view(cfg, knobs):
    if "skip_rprivate" not in knobs:
        mount(None, "/", None, MS_REC | MS_PRIVATE)              # AF3
    # Open every source as an O_PATH fd BEFORE staging, so the staging mount
    # can never shadow a source (a workspace under the staging point included).
    src = {}
    for p in cfg["ro_base"]:
        if os.path.isdir(p) and not os.path.islink(p):
            src[p] = os.open(p, os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    ws = cfg["workspace"]
    for p in cfg["ro_base"]:
        if ws == p or ws.startswith(p.rstrip("/") + "/"):
            raise NsError("workspace_under_readonly_base")
    wsfd = os.open(ws, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    devfd = {}
    for n in DEV_NODES:
        if os.path.exists("/dev/" + n):
            devfd[n] = os.open("/dev/" + n, os.O_PATH | os.O_CLOEXEC)
    fdp = lambda fd: f"/proc/self/fd/{fd}"
    base = cfg.get("stage", "/mnt") if os.path.isdir(cfg.get("stage", "/mnt")) else "/tmp"
    mount("swview", base, "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755")
    root = os.path.join(base, "root")
    os.mkdir(root)
    mount("swroot", root, "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755")

    def mk(p, mode=0o755):
        os.makedirs(root + p, mode=mode, exist_ok=True)

    for p in cfg["ro_base"]:
        if os.path.islink(p):
            os.symlink(os.readlink(p), root + p)
        elif p in src:
            mk(p)
            mount(fdp(src[p]), root + p, None, MS_BIND | MS_REC)
            _remount_ro_bind(root + p)
            os.close(src[p])
    def bind_ws():
        mk(ws, 0o700)
        mount(fdp(wsfd), root + ws, None, MS_BIND)
        mount(None, root + ws, None, MS_BIND | MS_REMOUNT | MS_NOSUID | MS_NODEV)
        os.close(wsfd)
    if "exec_ws_before_private" in knobs:
        bind_ws()       # test build: the old order, a private mount then hides a workspace under it
    for p in ("/tmp", "/var/tmp"):
        mk(p, 0o1777)
        mount("swtmp", root + p, "tmpfs", MS_NOSUID | MS_NODEV, "mode=1777")
    mk("/dev")
    mount("swdev", root + "/dev", "tmpfs", MS_NOSUID | MS_NOEXEC, "mode=0755")
    for n, fd in devfd.items():
        os.makedirs(os.path.dirname(root + "/dev/" + n), exist_ok=True)
        open(root + "/dev/" + n, "w").close()
        mount(fdp(fd), root + "/dev/" + n, None, MS_BIND)
        os.close(fd)
    os.mkdir(root + "/dev/pts")
    mount("devpts", root + "/dev/pts", "devpts", MS_NOSUID | MS_NOEXEC, "newinstance,ptmxmode=0666,mode=620")
    os.symlink("pts/ptmx", root + "/dev/ptmx")
    os.mkdir(root + "/dev/shm")
    mount("swshm", root + "/dev/shm", "tmpfs", MS_NOSUID | MS_NODEV, "mode=1777")
    for name, tgt in (("fd", "/proc/self/fd"), ("stdin", "/proc/self/fd/0"),
                      ("stdout", "/proc/self/fd/1"), ("stderr", "/proc/self/fd/2")):
        os.symlink(tgt, root + "/dev/" + name)
    mk("/proc")
    mount("proc", root + "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC)
    mk("/sys")
    mount("sysfs", root + "/sys", "sysfs", MS_NOSUID | MS_NODEV | MS_NOEXEC | MS_RDONLY)
    mk("/run")
    mount("swrun", root + "/run", "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755")
    # The workspace goes on top of the private mounts, so one under /tmp,
    # /var/tmp or /run is the host directory inside exec too, never hidden.
    if "exec_ws_before_private" not in knobs:
        bind_ws()
    # resolv.conf naming this namespace's own DNS instance (design 4.5)
    if cfg.get("resolver"):
        text = f"nameserver {cfg['resolver']}\noptions edns0\n"
        rc = root + "/etc/resolv.conf"
        if os.path.islink("/etc/resolv.conf"):
            tgt = os.path.normpath(os.path.join("/etc", os.readlink("/etc/resolv.conf")))
            if not tgt.startswith("/run/"):
                raise NsError("resolv_conf_symlink_outside_run")
            os.makedirs(os.path.dirname(root + tgt), exist_ok=True)
            with open(root + tgt, "w") as f:
                f.write(text)
        else:
            src = os.path.join(base, "resolv.conf")
            with open(src, "w") as f:
                f.write(text)
            mount(src, rc, None, MS_BIND)
            mount(None, rc, None, MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV)
    # pivot
    old = root + "/.old"
    os.mkdir(old)
    if libc.syscall(sysnr("pivot_root"), root.encode(), old.encode()) != 0:
        _err("pivot_root")
    os.chdir("/")
    if libc.umount2(b"/.old", MNT_DETACH) != 0:
        _err("umount old root")
    os.rmdir("/.old")


# ----------------------------------------------------------------------------
# holder
# ----------------------------------------------------------------------------
def refuse_zero_principal(uid, gid):
    """SF1: a uid-0 principal maps exec root to host root; file caps written
    in exec are then unscoped (v2) and honoured by every host process."""
    if uid == 0:
        die("principal_uid_zero")
    if gid == 0:
        die("principal_gid_zero")


def check_workspace(ws, uid, gid):
    """F5 (design B12): the exec workspace must be owned by the principal and
    carry no group or other bit, or another uid can reach what exec makes
    there (measured: an exec-made 0777 socket at workspace mode 0711 let the
    agent run a command in exec with no START)."""
    st = os.lstat(ws)
    if not stat.S_ISDIR(st.st_mode):
        die("workspace_not_directory")
    if st.st_uid != uid or st.st_gid != gid:
        die(f"workspace_owner:{st.st_uid}:{st.st_gid}")
    if st.st_mode & 0o077:
        die(f"workspace_mode:{stat.S_IMODE(st.st_mode):04o}")


def under_root(path, roots):
    """The entry of `roots` that `path` is at or under (both resolved), or None."""
    p = os.path.realpath(path)
    for r in roots:
        rr = os.path.realpath(r)
        if p == rr or p.startswith(rr.rstrip("/") + "/"):
            return r
    return None


def check_workspace_visible(ws):
    """The workspace is bound on top of the exec view's private mounts, so
    only a pseudo filesystem (no host directory to bind) is refused."""
    r = under_root(ws, VIEW_PSEUDO_ROOTS)
    if r:
        die(f"workspace_on_pseudo_fs:{r} exec builds its own {r}, so this path cannot be bound into exec; "
            "remedy: use a directory the principal owns at mode 0700 on a real filesystem "
            "(the installed default is under /var/lib)")


def check_agent_paths(paths):
    """Agent home, declared paths and the runner directory are bound into the
    agent view on top of its private mounts; under a pseudo filesystem there
    is no host directory to bind."""
    for p in paths:
        r = under_root(p, VIEW_PSEUDO_ROOTS)
        if r:
            die(f"agent_path_on_pseudo_fs:{r} {p} cannot be bound into the agent view; "
                "remedy: use a directory on a real filesystem (the runner directory may be under /run)")


def _in_init_userns():
    try:
        with open("/proc/self/uid_map") as f:
            return f.read().split() == ["0", "0", "4294967295"]
    except OSError:
        return False


def check_subid_disjoint(principal_uid, principal_gid, sub, reserved):
    """N2: exec's subordinate ids must not collide with any other identity,
    or exec uids become indistinguishable from it (SO_PEERCRED, file owner).
    Checked against the principal itself, the --reserved-uid list (runner,
    agent, relay, sink, operator; C9 passes them), and, when this process is
    in the init user namespace (where those files name the same ids), every
    passwd uid, group gid and other account's subordinate range."""
    if not sub:
        return
    lo, hi = sub[0], sub[0] + sub[1]
    hits = [f"principal:{principal_uid}" for x in (principal_uid, principal_gid) if lo <= x < hi][:1]
    hits += [f"reserved:{r}" for r in reserved if lo <= r < hi]
    if _in_init_userns():
        for path, field in (("/etc/passwd", 2), ("/etc/group", 2)):
            try:
                with open(path) as f:
                    for line in f:
                        p = line.split(":")
                        if len(p) > field and p[field].isdigit() and lo <= int(p[field]) < hi:
                            hits.append(f"{os.path.basename(path)}:{p[0]}")
            except OSError:
                pass
        for path in ("/etc/subuid", "/etc/subgid"):
            try:
                with open(path) as f:
                    for line in f:
                        p = line.strip().split(":")
                        if len(p) == 3 and p[1].isdigit() and p[2].isdigit():
                            s0, c0 = int(p[1]), int(p[2])
                            if (s0, c0) != tuple(sub) and s0 < hi and lo < s0 + c0:
                                hits.append(f"{os.path.basename(path)}:{p[0]}")
            except OSError:
                pass
    if hits:
        die("subid_overlap:" + ",".join(sorted(set(hits)))[:200])


def cmd_holder(a):
    knobs = testbuild(a.test_build)
    pr = PRINCIPALS.get(a.principal)
    if not pr:
        die(f"unknown_principal:{a.principal}")
    build_seccomp_program()  # arch check at start, never per command
    refuse_zero_principal(a.uid, a.gid)                          # SF1, before unshare
    check_workspace_visible(a.workspace)
    check_workspace(os.path.realpath(a.workspace), a.uid, a.gid)  # F5
    uid, gid = a.uid, a.gid
    sub_u = sub_g = None
    if "single_map" not in knobs:
        if a.subuid:
            s, c = a.subuid.split(":")
            sub_u = sub_g = (int(s), int(c))
        else:
            sub_u = subid_range(a.principal, "/etc/subuid")
            sub_g = subid_range(a.principal, "/etc/subgid")
    check_subid_disjoint(a.uid, a.gid, sub_u, a.reserved_uid or [])   # N2
    if sub_g != sub_u:
        check_subid_disjoint(a.uid, a.gid, sub_g, a.reserved_uid or [])
    state_fd = os.open(a.state, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    cfg = {"workspace": os.path.realpath(a.workspace), "ro_base": a.ro_base or RO_BASE,
           "resolver": a.resolver}
    r1, w1 = os.pipe()      # holder -> mapper: "unshared"
    r2, w2 = os.pipe()      # mapper -> holder: result
    started_as_root = os.geteuid() == 0
    mapper = os.fork()
    if mapper == 0:
        os.close(w1); os.close(r2)
        holder_pid = os.getppid()
        os.read(r1, 1)
        res = "single"
        try:
            if sub_u and sub_g:
                ul, gl = map_lines(uid, sub_u), map_lines(gid, sub_g)
                if started_as_root:
                    write_maps_direct(holder_pid, ul, gl); res = "direct"
                else:
                    write_maps_helper(holder_pid, ul, gl); res = "newuidmap"
        except OSError as e:
            print(f"SW-NS map_write_failed detail={e}", file=sys.stderr, flush=True)
            res = "single"
        os.write(w2, res.encode())
        os._exit(0)
    os.close(r1); os.close(w2)
    if started_as_root:
        os.setgroups([])
        os.setresgid(gid, gid, gid)
        os.setresuid(uid, uid, uid)
    elif os.geteuid() != uid:
        die("holder_uid_mismatch")
    prctl(PR_SET_DUMPABLE, 0)                                    # FIB-R3-4
    os.unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWPID | CLONE_NEWIPC | CLONE_NEWUTS)
    os.write(w1, b"u")
    res = os.read(r2, 32).decode() or "single"
    os.waitpid(mapper, 0)
    if res == "single":
        prctl(PR_SET_DUMPABLE, 1)        # own /proc files writable for this one write
        write_own_single_map(uid, gid)
        prctl(PR_SET_DUMPABLE, 0)
    os.setresgid(0, 0, 0)
    os.setresuid(0, 0, 0)
    prctl(PR_SET_DUMPABLE, 1 if "holder_dumpable" in knobs else 0)   # setresuid can reset it
    try:
        import socket as _s
        _s.sethostname("exec")
    except OSError:
        pass
    with open("/proc/self/uid_map") as f:
        uidmap = [l.split() for l in f.read().strip().splitlines()]
    r3, w3 = os.pipe()
    reaper = os.fork()
    if reaper == 0:
        os.close(r3)
        try:
            prctl(PR_SET_PDEATHSIG, signal.SIGKILL)
            build_exec_view(cfg, knobs)
            if "reaper_dumpable" in knobs:
                prctl(PR_SET_DUMPABLE, 1)
            else:
                prctl(PR_SET_DUMPABLE, 0)                            # AF5
            if "reaper_no_seccomp" not in knobs:
                prctl(PR_SET_NO_NEW_PRIVS, 1)
                install_seccomp()                                    # AF5
            os.write(w3, b"ok")
        except Exception as e:  # report through the pipe, then die
            os.write(w3, f"err:{e}".encode()[:500])
            os._exit(1)
        os.close(w3)
        for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            signal.signal(s, lambda *_: os._exit(0))
        while True:                                                  # reap, never exec
            try:
                os.wait()
            except ChildProcessError:
                signal.pause()
            except InterruptedError:
                pass
    os.close(w3)
    msg = os.read(r3, 600).decode()
    if msg != "ok":
        os.write(state_fd, json.dumps({"ok": False, "error": msg}).encode())
        os.close(state_fd)
        os.kill(reaper, signal.SIGKILL)
        sys.exit(1)
    st = {"ok": True, "principal": a.principal, "holder_pid": os.getpid(), "reaper_pid": reaper,
          "map_writer": res, "uid_map_lines": len(uidmap), "uid_map": uidmap,
          "workspace": cfg["workspace"], "knobs": sorted(knobs),
          "loss": None if res != "single" else "single-line map: tools that switch uid need -Z root"}
    os.write(state_fd, json.dumps(st).encode())
    os.close(state_fd)

    def stop(*_):
        try:
            os.kill(reaper, signal.SIGKILL)
        finally:
            os._exit(0)
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    _, status = os.waitpid(reaper, 0)
    sys.exit(3)  # reaper gone: namespaces gone; the unit restarts and apply re-pins


# ----------------------------------------------------------------------------
# pinning namespace files (root)
# ----------------------------------------------------------------------------
def private_ns_root(run):
    """Pin namespace files only under a PRIVATE mount: on a shared tree
    (systemd's default) a bind of an nsfs file would propagate into peer
    mount namespaces, and the kernel refuses one that would loop (EINVAL)."""
    d = os.path.join(run, "ns")
    os.makedirs(d, mode=0o755, exist_ok=True)
    with open("/proc/self/mountinfo") as f:
        mounted = any(l.split()[4] == os.path.realpath(d) for l in f)
    if not mounted:
        mount(d, d, None, MS_BIND)
    mount(None, d, None, MS_PRIVATE)
    return d


def nsdir_for(run, principal):
    return os.path.join(run, "ns", principal)


def cmd_pin(a):
    private_ns_root(a.run)
    d = nsdir_for(a.run, a.principal)
    os.makedirs(d, mode=0o755, exist_ok=True)
    for k in a.kinds.split(","):
        t = os.path.join(d, k)
        if not os.path.exists(t):
            open(t, "w").close()
        mount(f"/proc/{a.pid}/ns/{k}", t, None, MS_BIND)
    print(f"SW-NS pin verdict=PASS principal={a.principal} kinds={a.kinds}")


def unpin(run, principal):
    d = nsdir_for(run, principal)
    if not os.path.isdir(d):
        return
    for k in os.listdir(d):
        libc.umount2(os.path.join(d, k).encode(), MNT_DETACH)
        try:
            os.unlink(os.path.join(d, k))
        except OSError:
            pass


# ----------------------------------------------------------------------------
# exec-join: the runner child path (A1.4 fixed order)
# ----------------------------------------------------------------------------
NS_ORDER = [("user", CLONE_NEWUSER), ("mnt", CLONE_NEWNS), ("net", CLONE_NEWNET), ("pid", CLONE_NEWPID)]
# what exec-join relays to its child
EXEC_JOIN_FWD = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGQUIT, signal.SIGUSR1, signal.SIGUSR2)


def close_all_but(keep):
    keep = sorted(set(keep) | {0, 1, 2})
    lo = 0
    for k in keep + [None]:
        hi = (k - 1) if k is not None else 0xFFFFFFFF
        if hi >= lo:
            if libc.syscall(sysnr("close_range"), lo, hi, 0) != 0:
                os.closerange(lo, min(hi, os.sysconf("SC_OPEN_MAX")) + 1)
        if k is not None:
            lo = k + 1


class _OpenHow(ctypes.Structure):
    _fields_ = [("flags", ctypes.c_uint64), ("mode", ctypes.c_uint64), ("resolve", ctypes.c_uint64)]


def chdir_beneath(top, rel):
    """fchdir to `rel` resolved from the directory `top` with openat2
    RESOLVE_BENEATH | NO_SYMLINKS | NO_MAGICLINKS | NO_XDEV (the same four the
    workspace-op program in swcommon resolves every path with). OSError."""
    o_path = getattr(os, "O_PATH", 0o10000000)
    top_fd = os.open(top, o_path | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    how = _OpenHow(o_path | os.O_DIRECTORY | os.O_CLOEXEC, 0, 0x01 | 0x02 | 0x04 | 0x08)
    fd = libc.syscall(437, top_fd, os.fsencode(rel), ctypes.byref(how), ctypes.sizeof(how))   # openat2
    if fd < 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))
    os.fchdir(fd)
    os.close(fd)
    os.close(top_fd)


def cmd_exec_join(a):
    knobs = testbuild(a.test_build)
    if not a.argv:
        die("no_command")
    if a.cwd_beneath is not None and not a.cwd:
        die("cwd_beneath_without_cwd")
    argv = a.argv[1:] if a.argv[0] == "--" else a.argv
    if os.geteuid() != a.uid:
        os.setgroups([])
        os.setresgid(a.gid, a.gid, a.gid)
        os.setresuid(a.uid, a.uid, a.uid)
    close_all_but(a.keep_fd or [])
    d = nsdir_for(a.run, a.principal)
    fds = [(n, t, os.open(os.path.join(d, n), os.O_RDONLY | os.O_CLOEXEC)) for n, t in NS_ORDER]
    for n, t, fd in fds:
        if n == "mnt" and "skip_mnt_join" in knobs:
            continue
        os.setns(fd, t)
    for _, _, fd in fds:
        os.close(fd)
    os.chdir("/")
    if a.cwd:
        os.chdir(a.cwd)
    # From here on this process only relays: nothing of its own may reach fd 2
    # (in a session that is the request's RECORDED stream) and its exit status
    # is the child's, never an exception's.
    #   - an inherited SIGCHLD=SIG_IGN makes the kernel reap the child itself
    #     and every wait fail ECHILD; the child gets the inherited value back.
    #   - the forwarded signals are held until the handlers exist, so none is
    #     taken by a default action (or as KeyboardInterrupt) in between.
    chld = signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    signal.pthread_sigmask(signal.SIG_BLOCK, EXEC_JOIN_FWD)
    child = os.fork()                                                 # FIB-9
    if child == 0:
        try:
            if chld == signal.SIG_IGN:
                signal.signal(signal.SIGCHLD, signal.SIG_IGN)
            # The command gets the kernel's dispositions, not this interpreter's.
            # Python's SIGINT handler would raise KeyboardInterrupt in this
            # forked copy (a traceback in the stream); an inherited ignore is
            # left alone. Python ignores SIGPIPE and SIGXFSZ at startup, and
            # an ignore survives exec: `yes | head -1` would then end in EPIPE
            # and a "Broken pipe" line instead of dying of the signal.
            if signal.getsignal(signal.SIGINT) is signal.default_int_handler:
                signal.signal(signal.SIGINT, signal.SIG_DFL)
            signal.signal(signal.SIGPIPE, signal.SIG_DFL)             # exec-join child: SIGPIPE default
            signal.signal(signal.SIGXFSZ, signal.SIG_DFL)             # exec-join child: SIGXFSZ default
            signal.pthread_sigmask(signal.SIG_UNBLOCK, EXEC_JOIN_FWD)  # the mask survives exec
            prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL)
            if "skip_bset_drop" not in knobs:
                drop_bounding_to_exec_set(
                    ("SETFCAP",) if "exec_set_without_setfcap" in knobs else ())  # AF1
                clear_inheritable()
            prctl(PR_SET_NO_NEW_PRIVS, 1)
            if "skip_seccomp" not in knobs:
                install_seccomp()                                     # D13-A, AF4
            if a.cwd_beneath is not None:
                # The request's working directory, resolved by the dropped
                # child itself where a second interpreter (`WSOP cd`) used to
                # sit between this exec and the command: that interpreter
                # ignored SIGPIPE and SIGXFSZ again and could put its own
                # KeyboardInterrupt traceback into the stream. A refusal keeps
                # the line and the status that step gave (SWOP ..., 3).
                try:
                    chdir_beneath(a.cwd, a.cwd_beneath)
                except OSError as e:
                    os.write(2, b"SWOP " + json.dumps({"ok": False, "errno": e.errno or 0,
                                                        "why": (e.strerror or str(e))[:60]},
                                                       sort_keys=True).encode() + b"\n")
                    os._exit(3)
            os.execvp(argv[0], argv)
        except Exception as e:       # SIGINT here is the default action now (see above), not an exception
            print(f"SW-NS exec-join failed: {e}", file=sys.stderr, flush=True)
            os._exit(127)

    def fwd(s, _f):
        # Best effort and silent. The request cgroup is the control that ends
        # a request; this forward is a courtesy to the command. A failure here
        # has no channel but the recorded stream, so it is dropped.
        try:
            os.kill(child, s)
        except OSError:              # exec-join forward: never raised into the stream
            pass
    for s in EXEC_JOIN_FWD:
        signal.signal(s, fwd)
    # A forward runs only while the child's pid is still ours: wait for the
    # exit WITHOUT reaping (a zombie keeps its pid, and a signal to it is a
    # no-op), hold the forwarded signals again, and only then reap. After the
    # reap the pid may belong to anyone, and nothing is sent to it.
    signal.pthread_sigmask(signal.SIG_UNBLOCK, EXEC_JOIN_FWD)
    os.waitid(os.P_PID, child, os.WEXITED | os.WNOWAIT)
    signal.pthread_sigmask(signal.SIG_BLOCK, EXEC_JOIN_FWD)
    _, status = os.waitpid(child, 0)
    if os.WIFSIGNALED(status):
        sys.exit(128 + os.WTERMSIG(status))
    sys.exit(os.WEXITSTATUS(status))


# ----------------------------------------------------------------------------
# spawn: clone3 into the request cgroup (A1.2), library entry for C4
# ----------------------------------------------------------------------------
class SpawnError(OSError):
    """Raised when no child could be created or placed. The runner turns it
    into an END with cause spawn_failed; no child is left behind."""


class CloneArgs(ctypes.Structure):
    _fields_ = [(n, ctypes.c_uint64) for n in ("flags", "pidfd", "child_tid", "parent_tid", "exit_signal",
                                               "stack", "stack_size", "tls", "set_tid", "set_tid_size", "cgroup")]


def spawn_into_cgroup(argv, cgroup_dir, env=None, stdio=(0, 1, 2), parent=False):
    """Create a child directly in `cgroup_dir` and exec argv there.

    Returns (pid, pidfd, into_cgroup) where into_cgroup is "clone3" (the child
    was in the cgroup from birth) or "fallback" (fork + cgroup.procs write: the
    N19 window exists; reported, never silent). Call from a single-threaded
    point of the runner: between clone3 and execve the child runs only dup2
    and execve on pre-built buffers.
    """
    env = os.environ if env is None else env
    # F4: raw bytes, so the bytes recorded are the bytes executed (a str that
    # came from surrogate-escaped bytes is turned back into those bytes).
    try:
        bargv = [os.fsencode(x) for x in argv]
        envl = [os.fsencode(k) + b"=" + os.fsencode(v) for k, v in env.items()]
        if not bargv or any(b"\0" in x for x in bargv + envl):
            raise ValueError("empty argv or NUL in argv/env")
        cgfd = os.open(cgroup_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except (OSError, ValueError, TypeError) as e:
        raise SpawnError(errno.EINVAL, f"spawn_prepare: {e}")
    exe = bargv[0]
    c_argv = (ctypes.c_char_p * (len(bargv) + 1))(*bargv, None)
    c_env = (ctypes.c_char_p * (len(envl) + 1))(*envl, None)
    pidfd = ctypes.c_int(-1)
    ca = CloneArgs()
    # parent=True (the runner's spawner, sw-runner-fence.py): CLONE_PARENT, so
    # the child is the RUNNER's child (it waits on it as before) while it
    # inherits the spawner's credentials and seccomp state, never the runner's.
    ca.flags = CLONE_INTO_CGROUP | CLONE_PIDFD | (CLONE_PARENT if parent else 0)
    ca.pidfd = ctypes.addressof(pidfd)
    ca.exit_signal = 0 if parent else signal.SIGCHLD   # clone3 refuses one with CLONE_PARENT: the child takes the caller's (SIGCHLD)
    ca.cgroup = cgfd
    try:
        pid = libc.syscall(sysnr("clone3"), ctypes.byref(ca), ctypes.sizeof(ca))
    except NsError:
        pid = -1
    how = "clone3"
    if pid == -1:
        e = ctypes.get_errno()
        if parent or e not in (errno.ENOSYS, errno.E2BIG, errno.EINVAL, errno.EOPNOTSUPP, 0):
            os.close(cgfd)                 # parent mode has no fork fallback: a forked
            raise SpawnError(e, f"clone3 into cgroup: {os.strerror(e)}")   # child is not the runner's
        how = "fallback"
        try:
            pid = os.fork()
        except OSError as fe:
            os.close(cgfd)
            raise SpawnError(fe.errno, f"fork: {fe}")
        if pid == 0:
            try:
                with open(os.path.join(cgroup_dir, "cgroup.procs"), "w") as f:
                    f.write("0")
            except OSError:
                os._exit(126)
        pidfd.value = -1
    if pid == 0:
        for i, fd in enumerate(stdio):
            if fd != i:
                os.dup2(fd, i)
        libc.execve(exe, c_argv, c_env)
        os._exit(127)
    os.close(cgfd)
    if how == "fallback":
        try:
            pidfd.value = os.pidfd_open(pid)
        except OSError:
            pidfd.value = -1
    return pid, pidfd.value, how


def cmd_spawn(a):
    argv = a.argv[1:] if a.argv and a.argv[0] == "--" else a.argv
    join = [sys.executable, "-I", os.path.realpath(__file__), "exec-join", "--run", a.run,
            "--principal", a.principal, "--uid", str(a.uid), "--gid", str(a.gid)]
    for k in a.test_build:
        join += ["--test-build", k]
    if a.cwd:
        join += ["--cwd", a.cwd]
    if a.cwd_beneath is not None:
        join += ["--cwd-beneath=" + a.cwd_beneath]
    before = cgroup_counters(a.cgroup)
    try:
        pid, pidfd, how = spawn_into_cgroup(join + ["--"] + argv, a.cgroup, env=dict(os.environ))
    except SpawnError as e:
        print(f"SW-NS end rc=70 cause=spawn_failed detail={e}", file=sys.stderr, flush=True)
        sys.exit(70)
    print(f"SW-NS spawn pid={pid} into_cgroup={how}", file=sys.stderr, flush=True)
    _, status = os.waitpid(pid, 0)
    after = cgroup_counters(a.cgroup)
    cause = end_cause(before, after)
    rc = (128 + os.WTERMSIG(status)) if os.WIFSIGNALED(status) else os.WEXITSTATUS(status)
    print(f"SW-NS end rc={rc} cause={cause} into_cgroup={how}", file=sys.stderr, flush=True)
    sys.exit(rc)


# ----------------------------------------------------------------------------
# limits and end causes (P4-5)
# ----------------------------------------------------------------------------
def host_limits(tasks_override=None, mem_override=None, log_reserve=512 << 20):
    with open("/proc/sys/kernel/threads-max") as f:
        tmax = int(f.read())
    with open("/proc/sys/kernel/pid_max") as f:
        pmax = int(f.read())
    cap = min(tmax, pmax)
    tasks = cap - max(2048, cap // 10)           # host keeps a tenth, at least 2048
    mem_total = 0
    with open("/proc/meminfo") as f:
        for line in f:
            if line.startswith("MemTotal:"):
                mem_total = int(line.split()[1]) * 1024
    headroom = max(1 << 30, mem_total // 10)
    mem = max(256 << 20, mem_total - headroom - log_reserve)
    return {"tasks_max": int(tasks_override) if tasks_override else tasks,
            "memory_max": int(mem_override) if mem_override else mem,
            "source": "override" if (tasks_override or mem_override) else "host"}


def _events(path):
    out = {}
    try:
        with open(path) as f:
            for line in f:
                k, v = line.split()
                out[k] = int(v)
    except OSError:
        pass
    return out


def cgroup_counters(cg):
    return {"oom_kill": _events(os.path.join(cg, "memory.events")).get("oom_kill", 0),
            "pids_max": _events(os.path.join(cg, "pids.events")).get("max", 0)}


def end_cause(before, after):
    if after["oom_kill"] > before["oom_kill"]:
        return "oom_kill"
    if after["pids_max"] > before["pids_max"]:
        return "tasks_max"
    return "none"


def cmd_limits(a):
    lim = host_limits(a.tasks_max, a.memory_max)
    print(json.dumps(lim))
    if a.apply_to:
        with open(os.path.join(a.apply_to, "pids.max"), "w") as f:
            f.write(str(lim["tasks_max"]))
        try:
            with open(os.path.join(a.apply_to, "memory.max"), "w") as f:
                f.write(str(lim["memory_max"]))
        except OSError:
            pass
    print(f"SW-NS limits tasks_max={lim['tasks_max']} memory_max={lim['memory_max']} source={lim['source']}")


def cmd_end_cause(a):
    before = json.loads(a.before) if a.before else {"oom_kill": 0, "pids_max": 0}
    print(f"SW-NS cause={end_cause(before, cgroup_counters(a.cgroup))}")


# ----------------------------------------------------------------------------
# agent namespace holder (root): plain netns, init-owned
# ----------------------------------------------------------------------------
def build_agent_view(cfg):
    """Shielding F1(b): the agent's explicit-base mount view. Same shape as
    the exec view: read-only system tree, then ONLY the agent's own home, the
    declared agent paths, and the runner socket directory, with a private
    /run, /tmp, /var/tmp and /dev/shm and a resolv.conf naming the agent DNS
    instance. Host unix sockets (daemons under /run, /tmp, abstract sockets
    are netns-scoped already) are therefore absent: no list of daemons."""
    mount(None, "/", None, MS_REC | MS_PRIVATE)
    src = {}
    for p in cfg["ro_base"]:
        if os.path.isdir(p) and not os.path.islink(p):
            src[p] = os.open(p, os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    rw = []
    for p in cfg["rw"]:
        p = os.path.realpath(p)
        for b in cfg["ro_base"]:
            if p == b or p.startswith(b.rstrip("/") + "/"):
                raise NsError(f"agent_path_under_readonly_base:{p}")
        rw.append((p, os.open(p, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)))
    devfd = {n: os.open("/dev/" + n, os.O_PATH | os.O_CLOEXEC)
             for n in ("null", "zero", "full", "random", "urandom", "tty") if os.path.exists("/dev/" + n)}
    procfd = os.open("/proc", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    fdp = lambda fd: f"/proc/self/fd/{fd}"
    base = "/mnt" if os.path.isdir("/mnt") else "/tmp"
    mount("swaview", base, "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755")
    root = os.path.join(base, "root")
    os.mkdir(root)
    mount("swaroot", root, "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755")
    mk = lambda p, m=0o755: os.makedirs(root + p, mode=m, exist_ok=True)
    for p in cfg["ro_base"]:
        if os.path.islink(p):
            os.symlink(os.readlink(p), root + p)
        elif p in src:
            mk(p)
            mount(fdp(src[p]), root + p, None, MS_BIND | MS_REC)
            _remount_ro_bind(root + p)
    def bind_rw():
        for p, fd in rw:
            mk(p)
            mount(fdp(fd), root + p, None, MS_BIND)
            mount(None, root + p, None, MS_BIND | MS_REMOUNT | MS_NOSUID | MS_NODEV)
    if "agent_rw_before_private" in cfg.get("knobs", ()):
        bind_rw()       # test build: the old order, a private mount then hides a path under it
    for p in ("/tmp", "/var/tmp"):
        mk(p, 0o1777)
        mount("swatmp", root + p, "tmpfs", MS_NOSUID | MS_NODEV, "mode=1777")
    mk("/run")
    mount("swarun", root + "/run", "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755")
    mk("/dev")
    mount("swadev", root + "/dev", "tmpfs", MS_NOSUID | MS_NOEXEC, "mode=0755")
    for n, fd in devfd.items():
        open(root + "/dev/" + n, "w").close()
        mount(fdp(fd), root + "/dev/" + n, None, MS_BIND)
    os.mkdir(root + "/dev/pts")
    mount("devpts", root + "/dev/pts", "devpts", MS_NOSUID | MS_NOEXEC, "newinstance,ptmxmode=0666,mode=620")
    os.symlink("pts/ptmx", root + "/dev/ptmx")
    os.mkdir(root + "/dev/shm")
    mount("swashm", root + "/dev/shm", "tmpfs", MS_NOSUID | MS_NODEV, "mode=1777")
    for name, tgt in (("fd", "/proc/self/fd"), ("stdin", "/proc/self/fd/0"),
                      ("stdout", "/proc/self/fd/1"), ("stderr", "/proc/self/fd/2")):
        os.symlink(tgt, root + "/dev/" + name)
    mk("/proc")
    proc_mode = "fresh"
    try:   # a fresh proc hiding other users' processes (S-FIB-8 in depth)
        mount("proc", root + "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, "hidepid=invisible")
    except OSError:
        mount(fdp(procfd), root + "/proc", None, MS_BIND | MS_REC)   # rootless harness: no own pidns
        proc_mode = "bind"
    mk("/sys")
    try:
        mount("sysfs", root + "/sys", "sysfs", MS_NOSUID | MS_NODEV | MS_NOEXEC | MS_RDONLY)
    except OSError:
        pass
    # Declared paths go on top of the private mounts, so one under /run or
    # /tmp (the installed runner directory is under /run) stays reachable.
    if "agent_rw_before_private" not in cfg.get("knobs", ()):
        bind_rw()
    if cfg.get("resolver"):
        text = f"nameserver {cfg['resolver']}\noptions edns0\n"
        if os.path.islink("/etc/resolv.conf"):
            tgt = os.path.normpath(os.path.join("/etc", os.readlink("/etc/resolv.conf")))
            if not tgt.startswith("/run/"):
                raise NsError("resolv_conf_symlink_outside_run")
            os.makedirs(os.path.dirname(root + tgt), exist_ok=True)
            with open(root + tgt, "w") as f:
                f.write(text)
        else:
            rsrc = os.path.join(base, "resolv.conf")
            with open(rsrc, "w") as f:
                f.write(text)
            mount(rsrc, root + "/etc/resolv.conf", None, MS_BIND)
            mount(None, root + "/etc/resolv.conf", None, MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV)
    old = root + "/.old"
    os.mkdir(old)
    if libc.syscall(sysnr("pivot_root"), root.encode(), old.encode()) != 0:
        _err("pivot_root")
    os.chdir("/")
    if libc.umount2(b"/.old", MNT_DETACH) != 0:
        _err("umount old root")
    os.rmdir("/.old")
    return proc_mode


def cmd_agent_holder(a):
    knobs = testbuild(a.test_build)
    fd = os.open(a.state, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    os.unshare(CLONE_NEWNET | CLONE_NEWNS)
    view, proc_mode = "explicit", None
    if "agent_host_mounts" in knobs:
        view = "host"
    else:
        try:
            rwl = ([a.home] if a.home else []) + (a.rw or []) + ([a.runner_dir] if a.runner_dir else [])
            for p in rwl:
                if under_root(p, VIEW_PSEUDO_ROOTS):
                    raise NsError(f"agent_path_on_pseudo_fs:{p}")
            proc_mode = build_agent_view({"ro_base": RO_BASE, "rw": rwl, "resolver": a.resolver,
                                          "knobs": knobs})
        except (OSError, NsError) as e:
            os.write(fd, json.dumps({"ok": False, "error": f"agent_view:{e}"}).encode())
            os.close(fd)
            sys.exit(1)
    os.write(fd, json.dumps({"ok": True, "agent_pid": os.getpid(), "view": view,
                             "proc": proc_mode, "knobs": sorted(knobs)}).encode())
    os.close(fd)
    signal.signal(signal.SIGTERM, lambda *_: os._exit(0))
    while True:
        signal.pause()


# ----------------------------------------------------------------------------
# state
# ----------------------------------------------------------------------------
def state_path(run):
    return os.path.join(run, "state.json")


def load_state(run):
    try:
        with open(state_path(run)) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


_STATE_LOCKS = {}


def lock_state(run, timeout=None):
    """An exclusive flock on <run>/state.json.lock, held until the process
    exits (die() included) or unlock_state(run). EVERY command that writes
    the state takes it BEFORE it reads the state and keeps it across its
    read, modify and write (s4e8, Shielding N5 = Pentest R11; first taken by
    dns-up and dns-zone-add only, Pentest R5 gap 2): up, net-up, load,
    unload, dns-up, dns-zone-add, dns-egress, dns-down and down. So no
    writer saves a copy it read before another writer's change: an unlocked
    net-up could restore the `declared` a TCP-ONLY dns-up had just replaced
    with `none`, and a refill could lose a zone. Re-entrant within a process
    (up calls net-up, down calls dns-down): the second call returns the fd
    already held. O_CLOEXEC, so no child (a holder, an unbound instance)
    inherits it. `timeout` (seconds): give up and return None instead of
    waiting for ever, for a caller that must never block (sw-guard's
    close-time bookkeeping). Returns the open lock fd."""
    key = os.path.realpath(run)
    if key in _STATE_LOCKS:
        return _STATE_LOCKS[key]
    os.makedirs(run, mode=0o755, exist_ok=True)
    fd = os.open(state_path(run) + ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    if timeout is None:
        fcntl.flock(fd, fcntl.LOCK_EX)
    else:
        t0 = time.monotonic()
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() - t0 >= timeout:
                    os.close(fd)
                    return None
                time.sleep(0.05)
    _STATE_LOCKS[key] = fd
    return fd


def unlock_state(run):
    """Release the lock lock_state(run) took in this process, for a caller
    that goes on to start another state writer (sw-guard's restart_holders)."""
    fd = _STATE_LOCKS.pop(os.path.realpath(run), None)
    if fd is not None:
        os.close(fd)


def save_state(run, st):
    os.makedirs(run, mode=0o755, exist_ok=True)
    tmp = state_path(run) + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(st, f, indent=1, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, state_path(run))


def sh(cmd, check=True, **kw):
    r = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if check and r.returncode != 0:
        raise NsError(f"cmd_failed:{' '.join(cmd)}:{r.stderr.strip()[:200]}")
    return r


# ----------------------------------------------------------------------------
# net-up / rules / forwarding
# ----------------------------------------------------------------------------
def link_addrs(cidr):
    net = ipaddress.ip_network(cidr)
    hosts = list(net.hosts())
    return str(hosts[0]), str(hosts[1]), net.prefixlen


def rule_prefs_in_use():
    r = sh(["ip", "-j", "-4", "rule", "show"])
    return [x.get("priority") for x in json.loads(r.stdout or "[]")]


def cmd_net_up(a):
    _lock = lock_state(a.run)    # noqa: F841 -- held to process exit (N5 = R11)
    st = load_state(a.run)
    rows = [(p, PRINCIPALS[p]) for p in a.principal]
    rows.append(("agent", AGENT))
    # prior forwarding (F18): record before any change
    if "prior_ip_forward" not in st:
        with open("/proc/sys/net/ipv4/ip_forward") as f:
            st["prior_ip_forward"] = f.read().strip()
    if "prior_src_valid_mark" not in st:
        with open("/proc/sys/net/ipv4/conf/all/src_valid_mark") as f:
            st["prior_src_valid_mark"] = f.read().strip()
    used = [p for p in rule_prefs_in_use() if p is not None and RULE_PREF_FIRST <= p <= LOCAL_PREF]
    if used and not st.get("rules_installed"):
        die(f"rule_pref_taken:{','.join(map(str, sorted(set(used))))}")
    # Recorded BEFORE creation, so a crash part-way through the loop still
    # tells `down` which links to remove (and no more than those).
    st["link_names"] = sorted({row["host_if"] for _, row in rows})
    save_state(a.run, st)
    links = {}
    for name, row in rows:
        nsnet = os.path.join(nsdir_for(a.run, name), "net")
        if not os.path.exists(nsnet):
            die(f"namespace_not_pinned:{name}")
        h, n, plen = link_addrs(row["link"])
        sh(["ip", "link", "add", row["host_if"], "type", "veth", "peer", "name", row["peer_if"]])
        pid_for = st.get("pids", {}).get(name)
        sh(["ip", "link", "set", row["peer_if"], "netns", str(pid_for)])
        sh(["ip", "addr", "add", f"{h}/{plen}", "dev", row["host_if"]])
        sh(["ip", "link", "set", row["host_if"], "up"])
        with open(f"/proc/sys/net/ipv6/conf/{row['host_if']}/disable_ipv6", "w") as f:
            f.write("1")
        ns = ["nsenter", f"--net={nsnet}", "--"]
        sh(ns + ["sysctl", "-q", "-w", "net.ipv6.conf.all.disable_ipv6=1", "net.ipv6.conf.default.disable_ipv6=1"])
        sh(ns + ["ip", "link", "set", row["peer_if"], "name", "eth0"])
        sh(ns + ["ip", "link", "set", "lo", "up"])
        sh(ns + ["ip", "addr", "add", f"{n}/{plen}", "dev", "eth0"])
        sh(ns + ["ip", "link", "set", "eth0", "up"])
        sh(ns + ["ip", "route", "add", "default", "via", h])
        links[name] = {"host_if": row["host_if"], "host_addr": h, "ns_addr": n}
    # fail-closed routing (F20, S-FIB-4): blackhole BEFORE the local lookup
    if not st.get("rules_installed"):
        sh(["ip", "rule", "add", "pref", str(LOCAL_PREF), "lookup", "local"])
        sh(["ip", "rule", "del", "pref", "0", "lookup", "local"], check=False)
        st["moved_local_rule"] = True
    pref = RULE_PREF_FIRST
    st["rules"] = []
    for name, row in rows:
        mk = f"0x{PERMIT_MARK:x}/0x{PERMIT_MASK:x}"
        sh(["ip", "rule", "add", "pref", str(pref), "iif", row["host_if"], "fwmark", mk, "goto", str(LOCAL_PREF)])
        sh(["ip", "rule", "add", "pref", str(pref + 1), "iif", row["host_if"], "blackhole"])
        st["rules"] += [pref, pref + 1]
        pref += 2
        if pref >= LOCAL_PREF:
            die("too_many_principals_for_rule_prefs")
    st["rules_installed"] = True
    # The kernel's reverse-path check for a FORWARDED reply looks the source
    # up as if it arrived on the output veth; unmarked, that lookup would hit
    # our own blackhole rule and the reply would be dropped as a martian.
    # src_valid_mark lets that lookup carry the reply's mark, which the
    # ruleset restores from conntrack (contract: reply_mark_restore). Same
    # host setting wg-quick uses; prior value recorded and restored at down.
    with open("/proc/sys/net/ipv4/conf/all/src_valid_mark", "w") as f:
        f.write("1")
    with open("/proc/sys/net/ipv4/ip_forward", "w") as f:
        f.write("1")
    st["links"] = links
    save_state(a.run, st)
    print(f"SW-NS net-up verdict=PASS links={len(links)} rules={len(st['rules'])} "
          f"prior_ip_forward={st['prior_ip_forward']} local_pref={LOCAL_PREF}")


# ----------------------------------------------------------------------------
# ruleset loader
# ----------------------------------------------------------------------------
MAX_RULESET = 4 << 20


def read_ruleset(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        s = os.fstat(fd)
        if not stat.S_ISREG(s.st_mode):
            raise NsError("ruleset_not_regular")
        if s.st_size > MAX_RULESET:
            raise NsError("ruleset_too_large")
        data = b""
        while True:
            b = os.read(fd, 65536)
            if not b:
                break
            data += b
            if len(data) > MAX_RULESET:
                raise NsError("ruleset_too_large")
    finally:
        os.close(fd)
    return data


def nft_tables():
    r = sh(["nft", "-j", "list", "tables"])
    out = []
    for item in json.loads(r.stdout or "{}").get("nftables", []):
        t = item.get("table")
        if t:
            out.append(f"{t['family']} {t['name']}")
    return sorted(out)


def nft_sets_ipv4():
    """{set name: [ip_network,...]} of every live ipv4_addr set."""
    r = sh(["nft", "-j", "list", "ruleset"], check=False)
    sets = {}
    for item in json.loads(r.stdout or "{}").get("nftables", []):
        s = item.get("set")
        if not s or s.get("type") != "ipv4_addr":
            continue
        nets = []
        for e in s.get("elem", []):
            if isinstance(e, str):
                nets.append(ipaddress.ip_network(e))
            elif isinstance(e, dict) and "prefix" in e:
                nets.append(ipaddress.ip_network(f"{e['prefix']['addr']}/{e['prefix']['len']}"))
            elif isinstance(e, dict) and "range" in e:
                lo, hi = e["range"]
                nets += list(ipaddress.summarize_address_range(ipaddress.ip_address(lo), ipaddress.ip_address(hi)))
            elif isinstance(e, dict) and "elem" in e and isinstance(e["elem"].get("val"), str):
                nets.append(ipaddress.ip_network(e["elem"]["val"]))
        sets[s["name"]] = nets
    return sets


def permitted(sets, allow, deny):
    ok = list(ipaddress.collapse_addresses(sets.get(allow, [])))
    for d in sets.get(deny, []):
        nxt = []
        for n in ok:
            if n.overlaps(d):
                if d.supernet_of(n):
                    continue
                nxt += list(n.address_exclude(d)) if n.supernet_of(d) else [n]
            else:
                nxt.append(n)
        ok = nxt
    return list(ipaddress.collapse_addresses(ok))


def subtract(a_nets, b_nets):
    out = list(a_nets)
    for b in b_nets:
        nxt = []
        for n in out:
            if not n.overlaps(b):
                nxt.append(n)
            elif b.supernet_of(n):
                continue
            else:
                nxt += list(n.address_exclude(b))
        out = nxt
    return list(ipaddress.collapse_addresses(out))


def _is_meta_mark(x):
    return isinstance(x, dict) and x.get("meta", {}).get("key") == "mark"


def _is_ct_mark(x):
    return isinstance(x, dict) and x.get("ct", {}).get("key") == "mark"


def check_mark_structure(host_ifs):
    """Structural check of the LOADED ruleset (nft -j), never a text match:
    each veth must have a netdev ingress chain bound to it containing a
    statement `meta mark set <PERMIT_MARK>` (the exact 32-bit value), and some
    prerouting chain must save the mark to conntrack (`ct mark set meta mark`)
    and restore it (`meta mark set ct mark`). Returns a list of problems."""
    r = sh(["nft", "-j", "list", "ruleset"])
    items = json.loads(r.stdout or "{}").get("nftables", [])
    chains, rules = {}, []
    for it in items:
        if "chain" in it:
            c = it["chain"]
            devs = c.get("dev", [])
            devs = [devs] if isinstance(devs, str) else list(devs or [])
            chains[(c["family"], c["table"], c["name"])] = {"hook": c.get("hook"), "devs": devs}
        elif "rule" in it:
            rules.append(it["rule"])
    sets_mark, saves, restores = set(), False, False
    for ru in rules:
        ch = chains.get((ru["family"], ru["table"], ru["chain"]), {})
        for e in ru.get("expr", []):
            m = e.get("mangle") if isinstance(e, dict) else None
            if not m:
                continue
            key, val = m.get("key"), m.get("value")
            if ru["family"] == "netdev" and ch.get("hook") == "ingress" and _is_meta_mark(key) \
                    and isinstance(val, int) and val == PERMIT_MARK:
                sets_mark.update(ch["devs"])
            if ch.get("hook") == "prerouting" and _is_ct_mark(key) and _is_meta_mark(val):
                saves = True
            if ch.get("hook") == "prerouting" and _is_meta_mark(key) and _is_ct_mark(val):
                restores = True
    problems = [f"ingress_never_sets_permit_mark:{d}" for d in host_ifs if d not in sets_mark]
    if not saves:
        problems.append("ruleset_never_saves_mark_to_ct")
    if not restores:
        problems.append("ruleset_never_restores_reply_mark")
    return problems


def live_digest(tables):
    h = hashlib.sha256()
    for t in tables:
        fam, name = t.split()
        h.update(sh(["nft", "list", "table", fam, name]).stdout.encode())
    return h.hexdigest()


def cmd_load(a):
    _lock = lock_state(a.run)    # noqa: F841 -- held to process exit (N5 = R11)
    st = load_state(a.run)
    try:
        data = read_ruleset(a.ruleset)
    except (OSError, NsError) as e:
        die(f"ruleset_unreadable:{e}")
    r = subprocess.run(["nft", "-c", "-f", "-"], input=data, capture_output=True)
    if r.returncode != 0:
        die("nft_check_failed:" + r.stderr.decode()[:200].replace("\n", " "))
    before_sets = nft_sets_ipv4()
    before_tables = set(nft_tables())
    r = subprocess.run(["nft", "-f", "-"], input=data, capture_output=True)
    if r.returncode != 0:
        die("nft_load_failed:" + r.stderr.decode()[:200].replace("\n", " "))
    after_tables = set(nft_tables())
    created = sorted((after_tables - before_tables) | set(st.get("ruleset_tables", [])))
    created = [t for t in created if t in after_tables]
    host_ifs = [PRINCIPALS[p]["host_if"] for p in PRINCIPALS if p in st.get("links", {})]
    if "agent" in st.get("links", {}):
        host_ifs.append(AGENT["host_if"])
    problems = check_mark_structure(host_ifs or [r["host_if"] for r in PRINCIPALS.values()] + [AGENT["host_if"]])
    if problems:
        # Roll back: with the tables gone the blackhole rules hold (fail-closed).
        for t in (after_tables - before_tables) | set(created):
            fam, name = t.split()
            sh(["nft", "delete", "table", fam, name], check=False)
        st["ruleset_tables"] = []
        st.pop("ruleset_live_digest", None)
        save_state(a.run, st)
        die("ruleset_refused:" + ",".join(problems))
    # changed-verdict conntrack flush (FIX-6): only peers that lost permission
    flushed = 0
    if a.allow_set and before_sets:
        old_ok = permitted(before_sets, a.allow_set, a.deny_set)
        new_ok = permitted(nft_sets_ipv4(), a.allow_set, a.deny_set)
        for net in subtract(old_ok, new_ok):
            for flag in ("-d", "-s"):
                rr = subprocess.run(["conntrack", "-D", flag, str(net.network_address),
                                     "--mask-" + ("dst" if flag == "-d" else "src"), str(net.netmask)],
                                    capture_output=True, text=True)
                m = re.search(r"(\d+) flow entries have been deleted", rr.stderr + rr.stdout)
                flushed += int(m.group(1)) if m else 0
    # Probes made while fail-closed leave the gateway neighbour FAILED inside
    # each namespace (first connects would get EHOSTUNREACH): flush them.
    for name in list(st.get("links", {})):
        nsnet = os.path.join(nsdir_for(a.run, name), "net")
        if os.path.exists(nsnet):
            sh(["nsenter", f"--net={nsnet}", "--", "ip", "neigh", "flush", "dev", "eth0"], check=False)
    st["ruleset_tables"] = created
    st["ruleset_file_digest"] = hashlib.sha256(data).hexdigest()
    st["ruleset_live_digest"] = live_digest(created)
    save_state(a.run, st)
    print(f"SW-NS load verdict=PASS tables={len(created)} digest={st['ruleset_file_digest'][:16]} "
          f"ct_flushed={flushed}")


def cmd_unload(a):
    _lock = lock_state(a.run)    # noqa: F841 -- held to process exit (N5 = R11)
    st = load_state(a.run)
    n = 0
    for t in st.get("ruleset_tables", []):
        fam, name = t.split()
        if sh(["nft", "delete", "table", fam, name], check=False).returncode == 0:
            n += 1
    st["ruleset_tables"] = []
    st.pop("ruleset_live_digest", None)
    save_state(a.run, st)
    print(f"SW-NS unload tables_deleted={n}")


def cmd_status(a):
    st = load_state(a.run)
    tables = st.get("ruleset_tables", [])
    live = set(nft_tables())
    loaded = bool(tables) and all(t in live for t in tables)
    dig = "NONE"
    if loaded:
        dig = "MATCH" if live_digest(tables) == st.get("ruleset_live_digest") else "MISMATCH"
    print(f"SW-NS status table_loaded={int(loaded)} live_digest={dig} rules={len(st.get('rules', []))} "
          f"fail_closed={'on' if st.get('rules_installed') else 'off'} "
          f"dns_qtype_allowlist={'NONE' if 'dns' not in st else ('LIVE' if st['dns'].get('qtype_allowlist') else 'ABSENT')} "
          f"dns_fence={dns_fence_status(st)}")


# ----------------------------------------------------------------------------
# DNS (D3-A, F16, AF12, FI-6)
# ----------------------------------------------------------------------------
ZONE_RE = re.compile(r"^(?=.{1,253}\.?$)([A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)*"
                     r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.?$")


def _ip(s):
    return str(ipaddress.ip_address(s))


QTYPE_MODULE_SRC = os.path.join(os.path.dirname(os.path.realpath(__file__)), "units", "unbound-qtype-allow.py")
QTYPE_MODULE_NAME = "unbound-qtype-allow.py"
_UB_PREFIX = re.compile(r"^\[\d+\] \S+\[[\d:]+\] ")   # "[ts] unbound[pid:tid] "


def _dns_ask(addr, port, name, qtype, timeout):
    """One UDP DNS query; the rcode of a reply carrying our id, else None."""
    qid = int.from_bytes(os.urandom(2), "big")
    q = b"".join(bytes([len(x)]) + x.encode() for x in name.rstrip(".").split(".") if x) + b"\0"
    pkt = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + q + struct.pack("!HH", qtype, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.settimeout(timeout)
        s.sendto(pkt, (addr, port))
        t_end = time.time() + timeout
        while time.time() < t_end:
            data = s.recv(4096)
            if len(data) >= 12:
                rid, flags = struct.unpack("!HH", data[:4])
                if rid == qid and flags & 0x8000:
                    return flags & 0xF
    except OSError:
        return None
    finally:
        s.close()
    return None


def qtype_allowlist_probe(timeout=4.0):
    """(usable, why). D3-B: the allowlist is usable only if the unbound that
    sw-ns will exec (first `unbound` on PATH) can load the module AND run it:
    unbound built with its python module, `unboundmodule` importable by the
    interpreter unbound EMBEDS (it needs `_unboundmodule`, which exists only
    inside unbound, so no outside `import` can answer this), and the script
    itself working. Measured by running that unbound on a throwaway config,
    127.0.0.1 and a free port, with the real script and a probe zone, and
    asking it two types for one name in that zone: an allowlisted type (A)
    must NOT come back REFUSED and a non-allowlisted one (65534) MUST. Only
    the module discriminates by type, so the pair cannot be satisfied by an
    access-control refusal or by a module that loads but cannot operate (a
    stub `unboundmodule` passes init and fails every query). The probe name
    sits under a made-up TLD that no unbound default local zone covers (as
    `invalid.` is), so it reaches the module. No egress: the
    only forwarder is 127.0.0.1, which unbound will not query
    (do-not-query-localhost default). Anything else is False with a reason."""
    ub = shutil.which("unbound")
    if not ub:
        return False, "unbound_not_found"
    d = tempfile.mkdtemp(prefix="sw-qtprobe-")
    p = None
    try:
        shutil.copyfile(QTYPE_MODULE_SRC, os.path.join(d, QTYPE_MODULE_NAME))
        with open(os.path.join(d, "zones.json"), "w") as f:
            json.dump(["qtprobe.sw-ns-probe."], f)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        except OSError:
            return False, "probe_no_loopback"
        finally:
            s.close()
        with open(os.path.join(d, "unbound.conf"), "w") as f:
            f.write("\n".join([
                "server:", "  interface: 127.0.0.1", f"  port: {port}", "  do-ip6: no", "  do-tcp: no",
                '  username: ""', '  chroot: ""', f'  directory: "{d}"', f'  pidfile: "{d}/unbound.pid"',
                "  use-syslog: no", '  logfile: ""', "  do-daemonize: no",
                '  module-config: "python iterator"',
                "python:", f'  python-script: "{os.path.join(d, QTYPE_MODULE_NAME)}"',
                "forward-zone:", '  name: "."', "  forward-addr: 127.0.0.1@9", "  forward-first: no", ""]))
        env = dict(os.environ, SW_DNS_ZONES_FILE=os.path.join(d, "zones.json"))
        log = open(os.path.join(d, "probe.log"), "wb")
        p = subprocess.Popen([ub, "-d", "-c", os.path.join(d, "unbound.conf")], env=env,
                             stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        log.close()
        t_end = time.time() + timeout
        while time.time() < t_end:
            if p.poll() is not None:
                try:
                    with open(os.path.join(d, "probe.log"), errors="replace") as f:
                        lines = [x for x in f.read().splitlines() if x.strip()]
                    last = ([x for x in lines if " error: " in x] or lines)[:1]
                except OSError:
                    last = []
                tail = re.sub(r"[^A-Za-z0-9_.:-]+", "_", _UB_PREFIX.sub("", last[0]).strip())[:120] if last else ""
                return False, "probe_unbound_exited" + (":" + tail if tail else "")
            rc_bad = _dns_ask("127.0.0.1", port, "qtprobe.sw-ns-probe.", 65534, 0.3)
            if rc_bad is None:
                time.sleep(0.1)
                continue
            rc_ok = _dns_ask("127.0.0.1", port, "qtprobe.sw-ns-probe.", 1, 0.5)
            if rc_bad == 5 and rc_ok is not None and rc_ok != 5:
                return True, "module_refused_unlisted_type"
            return False, f"probe_rcodes_{rc_bad}_{rc_ok}"
        return False, "probe_no_answer"
    except OSError as e:
        return False, "probe_error_" + (errno.errorcode.get(e.errno, "os") if e.errno else "os").lower()
    finally:
        if p is not None and p.poll() is None:
            p.kill()
            p.wait()
        shutil.rmtree(d, ignore_errors=True)


def qtype_allowlist_available():
    """True only when the exec instance's query-type allowlist module is
    genuinely usable by the unbound sw-ns runs (qtype_allowlist_probe)."""
    return qtype_allowlist_probe()[0]


def stage_qtype_module(run):
    """The exec instance reads its python module from its OWN dns directory,
    a copy staged here, never from the guard tree: the instance runs as
    swdns-exec, and run from a checkout (dev, the harnesses) the guard tree
    sits under an operator home that is often mode 0700 (this host's is), so
    a module read from there kills the instance the moment the allowlist is
    live. The installed tree (/opt/swarnam/guard, umask 022) is readable, so
    there this only means the instance reads nothing outside its own
    directory. Returns the staged path."""
    d = dns_dir_secure(run, "exec")
    with open(QTYPE_MODULE_SRC, "rb") as f:
        data = f.read()
    return write_dns_file(d, QTYPE_MODULE_NAME, data)


def unbound_conf(kind, listen, peer_net, upstreams, zones, ddir, pymod, agent_refuse=()):
    lines = ["server:",
             f"  interface: {listen}", "  port: 53",
             f"  access-control: {peer_net} allow", "  access-control: 0.0.0.0/0 refuse",
             "  do-ip6: no", '  username: ""', '  chroot: ""', f'  directory: "{ddir}"',
             f'  pidfile: "{ddir}/{DNS_VAR}/unbound.pid"', "  use-syslog: no",
             f'  logfile: "{ddir}/{DNS_VAR}/unbound.log"',
             "  log-queries: yes", "  log-replies: no", "  do-daemonize: no", "  deny-any: yes",
             "  ratelimit: 1000", "  harden-glue: yes", "  hide-identity: yes", "  hide-version: yes"]
    if any(ipaddress.ip_address(u).is_loopback for u in upstreams):
        lines.append("  do-not-query-localhost: no")
    if kind == "agent":
        # Pentest F9 (and the same leak for forward names): competition
        # zones and the reverse zones of the competition prefixes, as the
        # generator derives them from declared data, are answered REFUSED
        # here and never sent to an internet upstream.
        for z in agent_refuse:
            lines.append(f'  local-zone: "{z}" refuse')
    else:
        # A forwarded zone must not be swallowed by one of unbound's default
        # local zones (RFC 1918 / documentation reverse zones, `test`), which
        # would answer it locally; transparent turns the default off for the
        # zone and its subzones and leaves resolution to the forward below.
        for z in zones:
            lines.append(f'  local-zone: "{z}" transparent')
    if kind == "exec" and pymod:
        lines += ['  module-config: "python iterator"', "python:", f'  python-script: "{pymod}"']
    else:
        lines += ['  module-config: "iterator"']
    if kind == "exec":
        for z, addrs in zones.items():
            lines += ["forward-zone:", f'  name: "{z}"'] + [f"  forward-addr: {x}" for x in addrs] + \
                     ["  forward-first: no"]
    lines += ["forward-zone:", '  name: "."'] + [f"  forward-addr: {u}" for u in upstreams] + \
             ["  forward-first: no"]
    return "\n".join(lines) + "\n"


def dns_dir(run, kind):
    return os.path.join(run, "dns", kind)


# s4e5 F2 (Shielding): root writes into the instance directory, so the
# instance must not own it. dns/<kind>/ and every file root writes there
# (unbound.conf, zones.json, the staged module, stderr.log) are ROOT-owned
# and only read by the instance; the instance's only writable place is
# dns/<kind>/var/ (its pidfile and logfile), which root never writes into.
# Root's writes replace the directory entry (temp file O_EXCL|O_NOFOLLOW in
# the same directory, fchmod on the fd, rename over the name), so a link
# planted at a name, symbolic or hard, is replaced and never written through.
DNS_VAR = "var"


def _own_dir(path, uid, gid, mode):
    """fchown/fchmod a directory through an fd opened O_NOFOLLOW|O_DIRECTORY:
    a symlink or a non-directory at `path` raises, nothing is followed."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as e:
        raise NsError(f"dns_dir_not_directory:{os.path.basename(path)}:{errno.errorcode.get(e.errno, e.errno)}")
    try:
        os.fchown(fd, uid, gid)
        os.fchmod(fd, mode)
    finally:
        os.close(fd)


def dns_dir_secure(run, kind, acct=None):
    """The instance directory, root-owned 0755 (re-owned if an earlier
    layout left it owned by the instance; a symlink there is refused: its
    parent is root's, so only root could have put one). With `acct`, also
    the instance's own var/ (owned by it): a non-directory planted at var/
    while the old layout let the instance write here is removed, never
    followed. Returns the directory."""
    base = os.path.join(run, "dns")
    os.makedirs(base, mode=0o755, exist_ok=True)
    _own_dir(base, os.geteuid(), os.getegid(), 0o755)
    d = dns_dir(run, kind)
    try:
        os.mkdir(d, 0o755)
    except FileExistsError:
        pass
    _own_dir(d, os.geteuid(), os.getegid(), 0o755)
    if acct:
        v = os.path.join(d, DNS_VAR)
        try:
            if not stat.S_ISDIR(os.lstat(v).st_mode):
                os.unlink(v)
        except FileNotFoundError:
            pass
        try:
            os.mkdir(v, 0o755)
        except FileExistsError:
            pass
        _own_dir(v, acct["uid"], acct["gid"], 0o755)
    return d


def write_dns_file(d, name, data, mode=0o644):
    """Write `name` in root's instance directory `d` without following
    anything: a new temp file (O_CREAT|O_EXCL|O_NOFOLLOW), fchmod on its fd,
    rename over `name`. A symlink or hard link at `name` is replaced (the
    link itself, never its target); a directory there is refused. Returns
    the path."""
    if isinstance(data, str):
        data = data.encode()
    dst = os.path.join(d, name)
    tmp = os.path.join(d, ".%s.%d.%s.tmp" % (name, os.getpid(), os.urandom(4).hex()))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fchmod(fd, mode)
        finally:
            os.close(fd)
        os.rename(tmp, dst)
    except OSError as e:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise NsError(f"dns_write_refused:{name}:{errno.errorcode.get(e.errno, e.errno)}")
    return dst


def open_dns_log(d, name):
    """Root's append log in its instance directory: anything at `name` that
    is not a regular single-link file root owns is removed first (never
    followed), then opened O_APPEND|O_NOFOLLOW. Returns (file, size)."""
    p = os.path.join(d, name)
    try:
        st = os.lstat(p)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_nlink != 1:
            os.unlink(p)
    except FileNotFoundError:
        pass
    fd = os.open(p, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
        os.close(fd)
        raise NsError(f"dns_log_refused:{name}")
    return os.fdopen(fd, "ab"), st.st_size


def _read_nofollow(p, limit=1 << 20, offset=0):
    """Bytes of a regular file, never through a link (the instance's own
    var/ is the instance's to plant in). None when it is not one."""
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        return os.pread(fd, limit, offset)
    finally:
        os.close(fd)


def _proc_start_time(pid):
    try:
        with open(f"/proc/{pid}/stat") as f:
            return f.read().rsplit(")", 1)[1].split()[19]
    except (OSError, IndexError):
        return None


DNS_EGRESS_TABLE = "swarnam_dns"
# s4e4 FBA-10: the exec instance's competition-resolver allowance is THIS
# named set, never an anonymous literal, so `sw-guard window-close` can cut it
# with a kernel-only flush (FM1: no file input) while exec's link stays up
# (D1-A precise close), and count what is left. sw-guard expects it by these
# two names (expected_close_sets): a missing set is doubt, so the close goes
# coarse.
DNS_COMP_SET = "exec_comp_dns4"
# s4e7 egress pin (Shielding A2 gate B1/FL1, R1 E1): every accept in the fence
# names the interface its destination is reached through, so it is rendered
# from the internet interface's NAME (the generator's `internet_interface`,
# passed to dns-up and recorded in the state). The same syntax the generator
# accepts; never `lo` or a namespace link (the pin would point at a hop).
IFNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,14}\Z")


def dns_internet_if(name):
    """The internet interface the fence pins its upstream accepts to, or
    NsError. Unknown (None or empty): dns_internet_interface_unknown, and no
    fence is rendered (an unpinned accept is never the fallback). Not an
    interface name, `lo`, or a namespace link name: dns_bad_internet_interface."""
    if not name:
        raise NsError("dns_internet_interface_unknown")
    reserved = {"lo", AGENT["host_if"], AGENT["peer_if"]}
    for row in PRINCIPALS.values():
        reserved |= {row["host_if"], row["peer_if"]}
    if not isinstance(name, str) or not IFNAME_RE.match(name) or name in reserved:
        raise NsError("dns_bad_internet_interface")
    return name


def dns_comp_fill(run):
    """(fill, why): whether the exec instance's competition-resolver set may
    hold elements now (s4e4 FBA-10). Filled only while swwindow's ONE
    predicate says the window is not expired (ABSENT, or OPEN before its
    end). A missing or unparseable token is expired there (fail closed), and
    so is a predicate that cannot be evaluated at all: every path that loads
    this table (dns-up at boot or on sw-ns.service reload, dns-zone-add,
    dns-egress) therefore leaves the set EMPTY after a close, and only
    `sw-guard apply` / `window-extend`, after minting an open token, refill it."""
    try:
        here = os.path.dirname(os.path.realpath(__file__))
        if here not in sys.path:
            sys.path.insert(0, here)
        import swwindow as W
        ev = W.evaluate(W.read_token(run), run, persist=False)
    except Exception:  # noqa: BLE001 -- no predicate, no fill (fail closed)
        return False, "unknown"
    return (not ev["expired"]), ("open" if not ev["expired"] else "closed")


def dns_egress_ruleset(acct, links, upstreams, zones, fill=True, inet_if=None):
    """AF12 actuator, structural: a host-netns output chain keyed on each
    instance's OWN uid. Agent instance: only the declared upstreams on port
    53. Exec instance: the same plus the competition zone resolvers, which it
    reaches ONLY through the named set DNS_COMP_SET (FBA-10; filled when
    `fill`, declared empty otherwise). Those explicit upstream/competition
    rules are the ONLY way either uid initiates a connection. Every accept
    is PINNED to an output interface (s4e7, Shielding A2 gate B1 and FL1, R1
    E1): the upstream accept to `oifname == inet_if` (the internet interface,
    the route every upstream was checked against at apply), exec's
    competition accept to `oifname != inet_if` (a competition resolver with
    no competition-side route, such as one in deny or with the tunnel or the
    competition link down, falls to the default route and is DROPPED, never
    sent to the internet, while that default route is `inet_if`; if the
    default route moves to another interface, such as a VPN or wired to
    Wi-Fi, this accept passes it out the new uplink: a pre-existing
    fail-open while the window is OPEN or ABSENT that these pins narrow but
    do not close, DNS-LEAK-CONTRACT.md P8, OPEN), and each link accept to
    that link's own host interface. So a uid cannot pick its own egress
    interface (SO_BINDTODEVICE, IP_UNICAST_IF, IP_PKTINFO ifindex) to send
    an upstream, or a reply on an established link flow, out another one:
    the upstream and link accepts are pinned positively. Exec's competition
    accept is pinned only negatively (`oifname != inet_if`), so a second
    live uplink not named `inet_if` (wired and Wi-Fi both up) is reachable
    for competition DNS by a socket-chosen interface, with no route move
    (DNS-LEAK-CONTRACT.md P8, OPEN).
    `inet_if` unknown or not an interface name raises NsError: no unpinned
    fence is ever rendered. Everywhere else
    it may only REPLY: on `lo` and on its own client link each uid may only
    send packets of a connection someone else opened (`ct state
    established`). So an instance answers its namespace clients and a local
    querier (D2-A's health check, root's tools; a reply to a local address
    leaves by `lo`, so it rides the `lo` accept), but it never OPENS a
    connection to a host listener, whether through a loopback address, its
    own link host address, or the link broadcast address, and so cannot
    relay through an unfenced host forwarder (a stub resolver whose uplink is
    a competition resolver, a wildcard proxy; s4e5 S2), nor initiate to its
    netns peer. Anything else that uid sends is dropped. So neither a
    mutated config nor an instance running attacker code can make that
    uid's packets reach a resolver outside its list, directly or through a
    host relay. Default drop per uid; no name or address deny list. Out of
    this chain's reach: a socket opened before the uid drop (no production
    path does), and the set's contents after load (root only)."""
    inet = dns_internet_if(inet_if)
    comp = sorted({x for v in zones.values() for x in v})
    ups = sorted(set(upstreams))
    rules = []
    for kind in ("agent", "exec"):
        uid = acct[kind]["uid"]
        row = AGENT if kind == "agent" else PRINCIPALS["swexec"]
        rules += [f"\t\tmeta skuid {uid} oifname \"{inet}\" ip daddr {{ {', '.join(ups)} }} "
                  "meta l4proto { udp, tcp } th dport 53 accept"]
        if kind == "exec":
            rules += [f"\t\tmeta skuid {uid} oifname != \"{inet}\" ip daddr @{DNS_COMP_SET} "
                      "meta l4proto { udp, tcp } th dport 53 accept"]
        rules += [f"\t\tmeta skuid {uid} oifname \"{row['host_if']}\" ip daddr {row['link']} ct state established accept",
                  f"\t\tmeta skuid {uid} oifname \"lo\" ct state established accept",
                  f"\t\tmeta skuid {uid} counter drop"]
    elems = f"\t\telements = {{ {', '.join(comp)} }}\n" if fill and comp else ""
    return (f"table inet {DNS_EGRESS_TABLE}\ndelete table inet {DNS_EGRESS_TABLE}\n"
            f"table inet {DNS_EGRESS_TABLE} {{\n\tset {DNS_COMP_SET} {{\n\t\ttype ipv4_addr\n{elems}\t}}\n"
            "\tchain out {\n"
            "\t\ttype filter hook output priority 0; policy accept;\n"
            "\t\tmeta nfproto ipv6 meta skuid { " + ", ".join(str(acct[k]["uid"]) for k in ("agent", "exec"))
            + " } drop\n" + "\n".join(rules) + "\n\t}\n}\n")


def dns_fence_digest():
    """sha256 of the fence chain as the kernel holds it, stateless (`nft -s`:
    no counter values) so traffic does not move it, and set ELEMENTS are not
    in a chain listing, so a fill or a close flush does not either. None when
    the chain cannot be listed."""
    r = subprocess.run(["nft", "-s", "list", "chain", "inet", DNS_EGRESS_TABLE, "out"], capture_output=True)
    return hashlib.sha256(r.stdout).hexdigest() if r.returncode == 0 else None


def dns_fence_status(st):
    """s4e5 F1 (Shielding): the DNS egress fence as the KERNEL holds it,
    whenever DNS instances are recorded. "n/a" with none recorded; else "ok"
    or the named reason: missing_table, missing_set (exec_comp_dns4: the
    window close counts it, and a missing set must never count as 0, i.e.
    clean), missing_chain, digest_unrecorded, chain_changed (the chain is
    not the one sw-ns loaded), unreadable. Every reason but ok is FAIL for
    verify (row dns_fence) and MISMATCH for the watchdog: deleting the table
    while the instances run leaves exec resolving competition names with no
    fence at all, after a close as well."""
    if not any(isinstance(i, dict) for i in (st.get("dns_pids") or {}).values()):
        return "n/a"
    r = subprocess.run(["nft", "-j", "list", "table", "inet", DNS_EGRESS_TABLE], capture_output=True, text=True)
    if r.returncode != 0:
        return "missing_table"
    try:
        items = json.loads(r.stdout).get("nftables", [])
    except ValueError:
        return "unreadable"
    if not any("set" in x and x["set"].get("name") == DNS_COMP_SET for x in items):
        return "missing_set"
    if not any("chain" in x and x["chain"].get("name") == "out" and x["chain"].get("hook") == "output"
               for x in items):
        return "missing_chain"
    want = st.get("dns_fence_digest")
    if not want:
        return "digest_unrecorded"
    return "ok" if dns_fence_digest() == want else "chain_changed"


def apply_dns_egress(st, run):
    """Load the egress fence; the competition-resolver set is filled only
    while the window allows (dns_comp_fill). Returns (elements, why).
    Records the chain's digest in `st` (F1); the caller saves it."""
    d = st["dns"]
    fill, why = dns_comp_fill(run)
    text = dns_egress_ruleset(d["accounts"], st.get("links", {}), d["upstreams"], d["zones"], fill,
                              inet_if=d.get("internet_interface"))
    r = subprocess.run(["nft", "-f", "-"], input=text.encode(), capture_output=True)
    if r.returncode != 0:
        raise NsError("dns_egress_load:" + r.stderr.decode()[:160].replace("\n", " "))
    st["dns_fence_digest"] = dns_fence_digest()
    return (len({x for v in d["zones"].values() for x in v}) if fill else 0), why


def dns_accounts(a):
    acct = {}
    for kind in ("agent", "exec"):
        uid = getattr(a, f"{kind}_dns_uid")
        if uid is None:
            import pwd
            try:
                pw = pwd.getpwnam(f"swdns-{kind}")
                uid, gid = pw.pw_uid, pw.pw_gid
            except KeyError:
                die(f"dns_account_missing:swdns-{kind}")
        else:
            gid = getattr(a, f"{kind}_dns_gid") or uid
        if uid == 0 or gid == 0:
            die(f"dns_account_zero:{kind}")
        acct[kind] = {"uid": uid, "gid": gid}
    if acct["agent"]["uid"] == acct["exec"]["uid"]:
        die("dns_accounts_not_distinct")   # per-instance egress is keyed on the uid
    return acct


def _start_unbound(run, kind, conf_text, zones, egress=(), cgroup_root=None, acct=None):
    d = dns_dir_secure(run, kind, acct)
    write_dns_file(d, "zones.json", json.dumps(sorted(zones)))
    write_dns_file(d, "unbound.conf", conf_text)
    chk = sh(["unbound-checkconf", os.path.join(d, "unbound.conf")], check=False)
    if chk.returncode != 0:
        raise NsError(f"unbound_checkconf_{kind}:{chk.stdout.strip()[:200]}")
    env = dict(os.environ, SW_DNS_ZONES_FILE=os.path.join(d, "zones.json"))
    # where this start's output begins in the (appended) logs, for D2-A's report
    log, so = open_dns_log(d, "stderr.log")
    log_off = {"stderr.log": so}
    try:
        ul = os.lstat(os.path.join(d, DNS_VAR, "unbound.log"))
        log_off["unbound.log"] = ul.st_size if stat.S_ISREG(ul.st_mode) else 0
    except OSError:
        log_off["unbound.log"] = 0
    # F2: nothing is chowned to the instance but its own var/ (dns_dir_secure)
    # dedicated non-zero uid, only NET_BIND_SERVICE, no_new_privs
    sp = subprocess.run(["sh", "-c", "command -v setpriv"], capture_output=True, text=True).stdout.strip() or "setpriv"
    argv = [sp, f"--reuid={acct['uid']}", f"--regid={acct['gid']}", "--clear-groups",
            "--inh-caps=-all,+net_bind_service", "--ambient-caps=+net_bind_service",
            "--bounding-set=-all,+net_bind_service", "--no-new-privs",
            "unbound", "-d", "-c", os.path.join(d, "unbound.conf")]
    cg = None
    if cgroup_root:
        # tracked by cgroup: teardown kills the whole cgroup, whatever forked
        cg = os.path.join(cgroup_root, f"sw-dns-{kind}")
        os.makedirs(cg, exist_ok=True)
        dn = os.open(os.devnull, os.O_RDONLY)
        pid, _pfd, _how = spawn_into_cgroup(argv, cg, env=env, stdio=(dn, log.fileno(), log.fileno()))
        os.close(dn)
    else:
        pid = subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                               start_new_session=True).pid
    return {"pid": pid, "start": _proc_start_time(pid), "cgroup": cg, "log_off": log_off}


def cmd_dns_up(a):
    _lock = lock_state(a.run)    # noqa: F841 -- held to process exit (R5 gap 2)
    st = load_state(a.run)
    links = st.get("links", {})
    upstreams = [_ip(u) for u in a.upstream]
    if not upstreams:
        die("dns_no_upstreams_declared")   # S-FIB-7: never inherit the system resolver
    zones = {}
    for z in a.zone:
        name, _, addrs = z.partition("=")
        if not ZONE_RE.match(name) or not addrs:
            die("dns_bad_zone_spec")
        zones[name.rstrip(".") + "."] = [_ip(x) for x in addrs.split(",")]
    # s4e8 W1 fix (Pentest W1-3): the generator passes `--exec-comp-zones
    # none` in TCP-ONLY (exec has no competition-side route, so it forwards
    # no competition zone, operator ruling D4-B). Recorded in the state, where
    # dns-zone-add reads it and refuses; a dns-up that names both is refused
    # here, before anything is started.
    # s4e8 W1 second fix (Pentest R5 gap 1): none is also the DEFAULT, so a
    # dns-up run by hand without the flag cannot forward a competition zone;
    # the generator passes `declared` in L3 and DIRECT.
    if a.exec_comp_zones == "none" and zones:
        die("dns_zone_with_exec_comp_zones_none")
    agent_refuse = []
    for z in a.agent_refuse:
        if not ZONE_RE.match(z):
            die("dns_bad_agent_refuse_zone")
        agent_refuse.append(z.rstrip(".").lower() + ".")
    agent_refuse = sorted(set(agent_refuse))
    allowlist, qwhy = qtype_allowlist_probe()
    pymod = None
    if not allowlist:
        # Capability first: competition names must still resolve. Run without
        # the allowlist, say so on every status line, never silently.
        print(f"SW-NS WARN dns_qtype_allowlist=ABSENT probe={qwhy} remedy: unbound built with its python "
              "module plus python3-unbound, and unbound not confined away from its run directory "
              "(operator, days before)", file=sys.stderr, flush=True)
    acct = dns_accounts(a)
    try:
        inet_if = dns_internet_if(a.internet_interface)   # s4e7 egress pin: unknown is FAIL, never unpinned
    except NsError as e:
        die(str(e))
    st["dns"] = {"upstreams": upstreams, "zones": zones, "qtype_allowlist": allowlist, "accounts": acct,
                 "agent_refuse": agent_refuse, "internet_interface": inet_if,
                 "exec_comp_zones": a.exec_comp_zones}
    pids = st.setdefault("dns_pids", {})
    try:
        if allowlist:
            pymod = stage_qtype_module(a.run)
        ncomp, cfill = apply_dns_egress(st, a.run)   # egress fence first, then the instances
        ag = links["agent"]
        conf = unbound_conf("agent", ag["host_addr"], AGENT["link"], upstreams, {}, dns_dir(a.run, "agent"), None,
                            agent_refuse)
        pids["agent"] = _start_unbound(a.run, "agent", conf, {}, upstreams, a.cgroup, acct["agent"])
        save_state(a.run, st)        # recorded at once: a later failure cannot orphan it
        ex = links[a.principal]
        conf = unbound_conf("exec", ex["host_addr"], PRINCIPALS[a.principal]["link"], upstreams, zones,
                            dns_dir(a.run, "exec"), pymod)
        pids["exec"] = _start_unbound(a.run, "exec", conf, zones,
                                      upstreams + [x for v in zones.values() for x in v], a.cgroup, acct["exec"])
        save_state(a.run, st)
    except (KeyError, NsError, OSError) as e:
        save_state(a.run, st)
        _dns_stop_all(st, set())
        save_state(a.run, st)
        die(f"dns_up:{e}")
    # D2-A: a started instance is not a running one (a host LSM profile, a
    # bind failure or a module that will not load all kill unbound AFTER the
    # spawn returned a pid). Verify both before any verdict that names pids.
    bad = verify_dns_instances({"agent": (pids["agent"], ag["host_addr"]), "exec": (pids["exec"], ex["host_addr"])})
    if bad:
        kind, why = bad
        tail = _dns_log_tail(a.run, kind, pids[kind])
        save_state(a.run, st)
        _dns_stop_all(st, set())
        save_state(a.run, st)
        print(f"SW-NS dns-up verdict=FAIL reason={why} instance={kind}" + (f" log={tail}" if tail else ""),
              flush=True)
        sys.exit(1)
    save_state(a.run, st)
    print(f"SW-NS dns-up verdict={'PASS' if allowlist else 'DEGRADED'} instances_serving=2 agent_pid={pids['agent']['pid']} "
          f"exec_pid={pids['exec']['pid']} zones={len(zones)} agent_refused_zones={len(agent_refuse)} agent_competition_resolvers=0 "
          f"dns_qtype_allowlist={'LIVE' if allowlist else 'ABSENT'} dns_uids={acct['agent']['uid']},{acct['exec']['uid']} "
          f"dns_egress=fenced {DNS_COMP_SET}={ncomp} dns_comp_fill={cfill}"
          + ("" if allowlist else f" dns_qtype_probe={qwhy}"))


def cmd_dns_zone_add(a):
    """FI-6: add a zone and reload the exec instance only; no apply, no conntrack."""
    _lock = lock_state(a.run)    # noqa: F841 -- held to process exit (R5 gap 2)
    st = load_state(a.run)
    # s4e8 W1 fix (Pentest W1-3): refused, before any write, when dns-up was
    # told exec forwards no competition zone (TCP-ONLY): a zone added here
    # would refill exec's competition-resolver set the mode keeps empty.
    # s4e8 W1 second fix (Pentest R5): fail closed, so a state that records
    # no `declared` (one written before s4e8, or none at all) is refused too;
    # re-apply is the upgrade path.
    ecz = (st.get("dns") or {}).get("exec_comp_zones")
    if ecz != "declared":
        die("dns_zone_add_refused_exec_comp_zones_%s" % ("none" if ecz == "none" else "unrecorded"))
    if not ZONE_RE.match(a.zone):
        die("dns_bad_zone")
    zones = st.get("dns", {}).get("zones", {})
    zones[a.zone.rstrip(".") + "."] = [_ip(x) for x in a.resolver]
    ex = st["links"][a.principal]
    try:
        pymod = stage_qtype_module(a.run) if st["dns"].get("qtype_allowlist") else None
        d = dns_dir_secure(a.run, "exec")
        conf = unbound_conf("exec", ex["host_addr"], PRINCIPALS[a.principal]["link"], st["dns"]["upstreams"],
                            zones, d, pymod)
        # F2: root-owned, written by replace-the-entry (write_dns_file); no chown
        write_dns_file(d, "zones.json", json.dumps(sorted(zones)))
        write_dns_file(d, "unbound.conf", conf)
    except (NsError, OSError) as e:
        die(f"dns_zone_add:{e}")
    st["dns"]["zones"] = zones
    ncomp, cfill = apply_dns_egress(st, a.run)
    ex_inst = st["dns_pids"]["exec"]
    if _proc_start_time(ex_inst["pid"]) == ex_inst["start"]:
        os.kill(ex_inst["pid"], signal.SIGHUP)
    st["dns"]["zones"] = zones
    save_state(a.run, st)
    print(f"SW-NS dns-zone-add verdict=PASS zones={len(zones)} reloaded=exec {DNS_COMP_SET}={ncomp} "
          f"dns_comp_fill={cfill}")


DNS_VERIFY_S = 5.0     # D2-A: how long a fresh instance has to answer


def _inst_running(inst):
    """The instance's own process: same start time as recorded and not a
    zombie (a dead child of this process keeps its /proc entry until reaped)."""
    try:
        with open(f"/proc/{inst['pid']}/stat") as f:
            rest = f.read().rsplit(")", 1)[1].split()
    except (OSError, IndexError):
        return False
    return rest[0] not in ("Z", "X", "x") and rest[19] == inst.get("start")


def verify_dns_instances(insts, deadline=DNS_VERIFY_S):
    """D2-A. insts: {kind: (inst, listen_addr)}. None when every instance is
    alive AND has answered a query on its own listen address (port 53), else
    (kind, reason) for the first that is not: dns_instance_dead (its process
    is gone, or a zombie) or dns_instance_not_serving (alive, no answer
    within the deadline). Serving is measured, not inferred from a pid: unbound
    binds and loads its modules before it answers, so an answer of ANY rcode
    with our id proves the process got through config, bind and module init
    and is in its event loop. The query is `localhost. A`, which unbound
    answers from its default local zone, so the check leaves the host for no
    upstream and does not depend on one being reachable. Sent from the host
    netns to the instance's address on the host side of its link: the source
    is that same address (inside the access-control allow), the egress fence
    passes the reply by its replies-only `lo` accept (the reply's daddr is a
    local address, so it leaves by `lo`; the link accept is pinned to the
    link's own interface since s4e7 and does not match it), and the C1 input
    chain only inspects packets arriving on a veth."""
    pending = dict(insts)
    t_end = time.time() + deadline
    while pending:
        for kind, (inst, addr) in list(pending.items()):
            if not _inst_running(inst):
                return kind, "dns_instance_dead"
            if _dns_ask(addr, 53, "localhost.", 1, 0.3) is not None:
                del pending[kind]
        if pending:
            if time.time() >= t_end:
                return sorted(pending)[0], "dns_instance_not_serving"
            time.sleep(0.1)
    for kind, (inst, _addr) in insts.items():   # still there after answering
        if not _inst_running(inst):
            return kind, "dns_instance_dead"
    return None


def _dns_log_tail(run, kind, inst):
    """Last line unbound wrote for this instance during THIS start (the logs
    are appended across starts), sanitised to one token."""
    for name, rel in (("stderr.log", "stderr.log"), ("unbound.log", os.path.join(DNS_VAR, "unbound.log"))):
        raw = _read_nofollow(os.path.join(dns_dir(run, kind), rel), 4 << 20,
                             (inst.get("log_off") or {}).get(name, 0))
        if raw is None:
            continue
        lines = [x for x in raw.decode(errors="replace").splitlines() if x.strip()]
        if lines:
            return re.sub(r"[^A-Za-z0-9_.:/-]+", "_", _UB_PREFIX.sub("", lines[-1]).strip())[:140]
    return ""


def _alive(inst):
    if inst.get("cgroup"):
        try:
            with open(os.path.join(inst["cgroup"], "cgroup.procs")) as f:
                return len(f.read().split())
        except OSError:
            return 0
    return 1 if _proc_start_time(inst["pid"]) == inst.get("start") else 0


def _dns_stop_all(st, knobs):
    """Kill and wait for every DNS instance this run started, by cgroup when
    one was used (cgroup.kill takes anything it forked), else by pid checked
    against its recorded start time (never by name)."""
    insts = st.get("dns_pids", {})
    if "dns_down_no_kill" not in knobs:
        for inst in insts.values():
            if not isinstance(inst, dict):
                continue
            if inst.get("cgroup") and os.path.isdir(inst["cgroup"]):
                try:
                    with open(os.path.join(inst["cgroup"], "cgroup.kill"), "w") as f:
                        f.write("1")
                except OSError:
                    pass
            elif _alive(inst):
                try:
                    os.kill(inst["pid"], signal.SIGTERM)
                except ProcessLookupError:
                    pass
        t0 = time.time()
        while time.time() - t0 < 5 and any(_alive(i) for i in insts.values() if isinstance(i, dict)):
            time.sleep(0.05)
        for inst in insts.values():
            if isinstance(inst, dict) and not inst.get("cgroup") and _alive(inst):
                try:
                    os.kill(inst["pid"], signal.SIGKILL)
                except ProcessLookupError:
                    pass
        time.sleep(0.1)
    survivors = sum(_alive(i) for i in insts.values() if isinstance(i, dict))
    if survivors == 0:
        for inst in insts.values():
            if isinstance(inst, dict) and inst.get("cgroup"):
                try:
                    os.rmdir(inst["cgroup"])
                except OSError:
                    pass
        st["dns_pids"] = {}
    return survivors


def cmd_dns_egress(a):
    _lock = lock_state(a.run)    # noqa: F841 -- held to process exit (N5 = R11)
    st = load_state(a.run)
    if not st.get("dns"):
        # no DNS instances recorded: nothing to fence or refill (sw-guard's
        # refill after apply/extend says so; the close then reads the set as
        # missing, which is doubt: coarse)
        print(f"SW-NS dns-egress verdict=SKIP reason=dns_not_up table=inet {DNS_EGRESS_TABLE}")
        return 0
    ncomp, cfill = apply_dns_egress(st, a.run)
    save_state(a.run, st)
    print(f"SW-NS dns-egress verdict=PASS table=inet {DNS_EGRESS_TABLE} {DNS_COMP_SET}={ncomp} "
          f"dns_comp_fill={cfill}")


def cmd_dns_down(a):
    _lock = lock_state(a.run)    # noqa: F841 -- held to process exit (N5 = R11)
    st = load_state(a.run)
    n = _dns_stop_all(st, set(getattr(a, "test_build", []) or []))
    if n == 0:
        sh(["nft", "delete", "table", "inet", DNS_EGRESS_TABLE], check=False)
    save_state(a.run, st)
    print(f"SW-NS dns-down survivors={n}")
    return n


def _wait_state(path, timeout=10):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            with open(path) as f:
                txt = f.read()
            if txt:
                return json.loads(txt)
        except (OSError, ValueError):
            pass
        time.sleep(0.05)
    raise NsError(f"timeout_waiting:{path}")


def cmd_up(a):
    refuse_zero_principal(a.uid, a.gid)                          # SF1
    check_workspace_visible(a.workspace)                         # before anything changes
    check_workspace(os.path.realpath(a.workspace), a.uid, a.gid)  # F5
    check_agent_paths(([a.agent_home] if a.agent_home else []) + (a.agent_rw or [])
                      + ([a.runner_dir] if a.runner_dir else []))
    if a.subuid:                                                 # N2, before anything changes
        s0, c0 = (int(x) for x in a.subuid.split(":"))
        check_subid_disjoint(a.uid, a.gid, (s0, c0), a.reserved_uid or [])
    os.makedirs(a.run, mode=0o755, exist_ok=True)
    _lock = lock_state(a.run)    # noqa: F841 -- held to process exit (N5 = R11)
    st = load_state(a.run)
    st.setdefault("pids", {})
    # SN1: host-side workspace nosuid,nodev (self bind), so even an unscoped
    # file cap or a setuid bit there is ignored by host processes. Costs no
    # capability: nothing legitimate executes privileged from the workspace.
    ws = os.path.realpath(a.workspace)
    mount(ws, ws, None, MS_BIND)
    mount(None, ws, None, MS_BIND | MS_REMOUNT | MS_NOSUID | MS_NODEV)
    st["workspace_nosuid"] = ws
    # Written before any holder starts: a crashed `up` then still has the state
    # file that `down` requires, so a partial stack stays recoverable.
    save_state(a.run, st)
    me = [sys.executable, "-I", os.path.realpath(__file__)]
    hs = os.path.join(a.run, f"holder-{a.principal}.json")
    if os.path.exists(hs):
        os.unlink(hs)
    cmd = me + ["holder", "--principal", a.principal, "--uid", str(a.uid), "--gid", str(a.gid),
                "--workspace", a.workspace, "--state", hs, "--resolver", link_addrs(PRINCIPALS[a.principal]["link"])[0]]
    if a.subuid:
        cmd += ["--subuid", a.subuid]
    for r in a.reserved_uid or []:
        cmd += ["--reserved-uid", str(r)]
    for k in a.test_build:
        if k not in ("agent_host_mounts", "agent_rw_before_private"):
            cmd += ["--test-build", k]
    hlog = open(os.path.join(a.run, f"holder-{a.principal}.log"), "ab")
    subprocess.Popen(cmd, start_new_session=True, stdin=subprocess.DEVNULL, stdout=hlog, stderr=hlog)
    h = _wait_state(hs)
    if not h.get("ok"):
        die(f"holder:{h.get('error')}")
    st["pids"][a.principal] = h["holder_pid"]
    st["holders"] = {a.principal: h}
    save_state(a.run, st)     # the holder exists now: recorded before the next step can fail
    ags = os.path.join(a.run, "agent-holder.json")
    if os.path.exists(ags):
        os.unlink(ags)
    acmd = me + ["agent-holder", "--state", ags, "--resolver", link_addrs(AGENT["link"])[0]]
    if a.agent_home:
        acmd += ["--home", a.agent_home]
    for p in a.agent_rw or []:
        acmd += ["--rw", p]
    if a.runner_dir:
        acmd += ["--runner-dir", a.runner_dir]
    for k in ("agent_host_mounts", "agent_rw_before_private"):
        if k in a.test_build:
            acmd += ["--test-build", k]
    subprocess.Popen(acmd, start_new_session=True, stdin=subprocess.DEVNULL, stdout=hlog, stderr=hlog)
    ag = _wait_state(ags)
    if not ag.get("ok"):
        die(f"agent_holder:{ag.get('error')}")
    st["agent_view"] = ag.get("view")
    st["pids"]["agent"] = ag["agent_pid"]
    save_state(a.run, st)
    private_ns_root(a.run)
    for name, pid, kinds in ((a.principal, h["reaper_pid"], "user,mnt,net,pid"),
                             ("agent", ag["agent_pid"], "net,mnt")):
        d = nsdir_for(a.run, name)
        os.makedirs(d, mode=0o755, exist_ok=True)
        for k in kinds.split(","):
            t = os.path.join(d, k)
            if not os.path.exists(t):
                open(t, "w").close()
            mount(f"/proc/{pid}/ns/{k}", t, None, MS_BIND)
    a.principal = [a.principal]
    cmd_net_up(a)
    st = load_state(a.run)
    print(f"SW-NS up verdict=PASS principal={a.principal[0]} map_writer={h['map_writer']} "
          f"uid_map_lines={h['uid_map_lines']} holder_pid={h['holder_pid']} reaper_pid={h['reaper_pid']} "
          f"agent_view={ag.get('view')} agent_proc={ag.get('proc')}")


def state_exists(run):
    return os.path.exists(state_path(run))


def cmd_down(a):
    # The link names (sw-ex0, sw-ag0) are SHARED between runs: deleting them
    # for a run directory that never came up would tear down a live stack
    # belonging to another run. A run directory this tool touched always has a
    # state file (`up` writes one before it starts a holder, so a crashed up
    # is still recoverable here), so no state file means not ours: refuse and
    # change nothing. --force is the recovery path for a run that DID come up
    # and whose state file was lost; it deletes the contract link names.
    if not state_exists(a.run) and not a.force:
        die(f"down_no_state:{a.run} holds no state file, so this tool never brought it up and "
            "deleting the shared link names could tear down a live stack; remedy: name the run "
            "directory `up` was given (it holds state.json), or, if its state file was lost, "
            "re-run with --force to delete the contract link names")
    _lock = lock_state(a.run)    # noqa: F841 -- held to process exit (N5 = R11)
    st = load_state(a.run)
    dns_left = cmd_dns_down(a)
    st = load_state(a.run)
    for t in st.get("ruleset_tables", []):
        fam, name = t.split()
        sh(["nft", "delete", "table", fam, name], check=False)
    for p in st.get("rules", []):
        sh(["ip", "rule", "del", "pref", str(p)], check=False)
    if st.get("moved_local_rule"):
        sh(["ip", "rule", "add", "pref", "0", "lookup", "local"], check=False)
        sh(["ip", "rule", "del", "pref", str(LOCAL_PREF), "lookup", "local"], check=False)
    # Only the links this run recorded (net-up records the names BEFORE it
    # creates them, so a crash mid-create still names them here). --force
    # falls back to the contract names, for a lost state file.
    names = st.get("link_names") or ([row["host_if"] for row in list(PRINCIPALS.values()) + [AGENT]]
                                     if a.force else [])
    links_deleted = 0
    for ifname in names:
        if sh(["ip", "link", "del", ifname], check=False).returncode == 0:
            links_deleted += 1
    for name in list(PRINCIPALS) + ["agent"]:
        unpin(a.run, name)
    libc.umount2(os.path.join(a.run, "ns").encode(), MNT_DETACH)
    if st.get("workspace_nosuid"):
        libc.umount2(st["workspace_nosuid"].encode(), MNT_DETACH)
    for name, pid in st.get("pids", {}).items():
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    psvm = st.get("prior_src_valid_mark")
    if psvm is not None:
        with open("/proc/sys/net/ipv4/conf/all/src_valid_mark", "w") as f:
            f.write(psvm)
    prior = st.get("prior_ip_forward")
    if prior is not None:
        with open("/proc/sys/net/ipv4/ip_forward", "w") as f:
            f.write(prior)
    with open("/proc/sys/net/ipv4/ip_forward") as f:
        now = f.read().strip()
    save_state(a.run, {"dns_pids": st.get("dns_pids", {})} if dns_left else {})
    print(f"SW-NS down verdict={'PASS' if dns_left == 0 else 'FAIL'} ip_forward_restored={now} prior={prior} "
          f"dns_survivors={dns_left} links_deleted={links_deleted}/{len(names)} "
          f"force={'yes' if a.force else 'no'}")


def cmd_contract(a):
    print(json.dumps({
        "permit_mark": f"0x{PERMIT_MARK:x}", "permit_mask": f"0x{PERMIT_MASK:x}",
        "permit_mark_nft": f"meta mark set 0x{PERMIT_MARK:08x}",
        "permit_mark_note": (f"the WHOLE 32-bit mark value is 0x{PERMIT_MARK:08x} (low 16 bits); "
                             f"policy rules match fwmark 0x{PERMIT_MARK:x}/0x{PERMIT_MASK:x}; "
                             "0x53570000 is a different value and is refused by the loader"),
        "rule_prefs": [RULE_PREF_FIRST, LOCAL_PREF - 1], "local_pref": LOCAL_PREF,
        "principals": PRINCIPALS, "agent": AGENT,
        "host_netns_absent": {
            "accounts": list(AGENT_ACCOUNTS) + list(PRINCIPALS),
            "subordinate_of": list(PRINCIPALS),
            "note": ("accounts that own no legitimate socket in the host netns (agent side: B4; exec "
                     "principals and their subordinate ranges: their sockets live in exec); the generator "
                     "resolves their uids from the account database and drops their host-netns output "
                     "(Shielding F1 cure a); forwarded namespace traffic has no socket owner and is untouched"),
        },
        "view_private_roots": list(VIEW_PRIVATE_ROOTS),
        # Mount roots each view replaces with its own private filesystem
        # (both views mount the same set; dev/ns-smoke.sh checks this against
        # each view's mountinfo). Flat list: the form swhost.py reads.
        "view_private": list(VIEW_PRIVATE_ROOTS),
        "view_private_by_view": {"exec": list(VIEW_PRIVATE_ROOTS), "agent": list(VIEW_PRIVATE_ROOTS)},
        # Which declared paths each view binds ON TOP of its private mounts
        # (so they stay visible under /run, /tmp, /var/tmp) and which it binds
        # before them (hidden under any private root: up refuses those).
        "view_binds_on_top": {"agent": ["agent_home", "agent_rw", "runner_dir"], "exec": ["workspace"]},
        "view_binds_hidden_under_private": {"exec": [], "agent": []},
        "view_pseudo_roots": list(VIEW_PSEUDO_ROOTS),
        "exec_caps": EXEC_CAPS, "exec_cap_mask": f"0x{EXEC_CAP_MASK:x}", "ro_base": RO_BASE,
        "setfcap_ground": ("inside exec: nosuid writable mounts + no_new_privs + bounding set; outside exec: "
                           "file caps are v3, scoped to the principal's host root uid, which is why a "
                           "principal with uid or gid 0 is refused (SF1); the principal must be a "
                           "dedicated account; host-side workspace is also remounted nosuid,nodev (SN1)"),
        "principal_uid_gid": "non-zero, dedicated account (holder and up refuse 0)",
        "dns": {"exec_listen": link_addrs(PRINCIPALS["swexec"]["link"])[0],
                "agent_listen": link_addrs(AGENT["link"])[0], "port": 53},
        "reply_mark_restore": "inet prerouting (priority mangle): permitted veth flows `ct mark set meta mark`; "
                              "every packet with that ct mark `meta mark set ct mark`; inbound DNAT to exec sets both",
        "sysctl_changed": ["net.ipv4.ip_forward=1", "net.ipv4.conf.all.src_valid_mark=1 (both restored at down)"],
        "default_conntrack_sets": {"allow": "allow4", "deny": "deny4"},
        "front": dict(FRONT, listen=link_addrs(PRINCIPALS["swexec"]["link"])[0],
                      note=("TCP-ONLY SOCKS front (s4e8 W1): a host-netns account, not a principal; listens on "
                            "exec's host-side link address only; rendered by the generator in TCP-ONLY only")),
        "seccomp": {"refuses": "socket(AF_NETLINK, *, NETLINK_NETFILTER)", "errno": "EPERM",
                    "abis": {ARCH: [hex(x) for x, _ in SECCOMP_ABIS.get(ARCH, [])]},
                    "residual": ["i386 socketcall (pointer args)", "io_uring IORING_OP_SOCKET"]},
    }, indent=1))


# ----------------------------------------------------------------------------
def main():
    p = argparse.ArgumentParser(prog="sw-ns")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp):
        sp.add_argument("--run", default="/run/swarnam")
        return sp

    def tb(sp):
        sp.add_argument("--test-build", action="append", default=[])
        return sp

    s = tb(sub.add_parser("holder"))
    s.add_argument("--principal", default="swexec"); s.add_argument("--uid", type=int, required=True)
    s.add_argument("--gid", type=int, required=True); s.add_argument("--workspace", required=True)
    s.add_argument("--state", required=True); s.add_argument("--resolver")
    s.add_argument("--subuid", help="START:COUNT; default from /etc/subuid for the principal")
    s.add_argument("--ro-base", action="append")
    s.add_argument("--reserved-uid", type=int, action="append")
    s.set_defaults(fn=cmd_holder)

    s = common(sub.add_parser("pin")); s.add_argument("--principal", required=True)
    s.add_argument("--pid", type=int, required=True); s.add_argument("--kinds", default="user,mnt,net,pid")
    s.set_defaults(fn=cmd_pin)

    for name, fn in (("exec-join", cmd_exec_join), ("spawn", cmd_spawn)):
        s = tb(common(sub.add_parser(name)))
        s.add_argument("--principal", default="swexec"); s.add_argument("--uid", type=int, required=True)
        s.add_argument("--gid", type=int, required=True); s.add_argument("--cwd")
        s.add_argument("--cwd-beneath", help="then a directory beneath --cwd, resolved without symlinks (exec-join)")
        s.add_argument("--keep-fd", type=int, action="append")
        if name == "spawn":
            s.add_argument("--cgroup", required=True)
        s.add_argument("argv", nargs=argparse.REMAINDER)
        s.set_defaults(fn=fn)

    s = tb(sub.add_parser("agent-holder")); s.add_argument("--state", required=True)
    s.add_argument("--resolver"); s.add_argument("--home"); s.add_argument("--rw", action="append")
    s.add_argument("--runner-dir"); s.set_defaults(fn=cmd_agent_holder)

    s = tb(common(sub.add_parser("up")))
    s.add_argument("--principal", default="swexec"); s.add_argument("--uid", type=int, required=True)
    s.add_argument("--gid", type=int, required=True); s.add_argument("--workspace", required=True)
    s.add_argument("--subuid"); s.add_argument("--reserved-uid", type=int, action="append")
    s.add_argument("--agent-home"); s.add_argument("--agent-rw", action="append"); s.add_argument("--runner-dir")
    s.set_defaults(fn=cmd_up)

    s = common(sub.add_parser("net-up")); s.add_argument("--principal", action="append", default=["swexec"])
    s.set_defaults(fn=cmd_net_up)

    s = common(sub.add_parser("load")); s.add_argument("--ruleset", required=True)
    s.add_argument("--allow-set", default="allow4"); s.add_argument("--deny-set", default="deny4")
    s.set_defaults(fn=cmd_load)
    common(sub.add_parser("unload")).set_defaults(fn=cmd_unload)
    common(sub.add_parser("status")).set_defaults(fn=cmd_status)

    s = common(sub.add_parser("dns-up")); s.add_argument("--principal", default="swexec")
    s.add_argument("--upstream", action="append", default=[])
    s.add_argument("--internet-interface",
                   help="the interface the upstreams route via (generator-derived); the fence pins its "
                        "accepts to it, and dns-up refuses without it")
    s.add_argument("--zone", action="append", default=[], help="ZONE=ADDR[,ADDR]")
    s.add_argument("--exec-comp-zones", choices=("declared", "none"), default="none",
                   help="generator-derived: declared (L3, DIRECT) or none (TCP-ONLY, and the default: "
                        "fail closed). With none, exec forwards no competition zone; a --zone here and "
                        "any later dns-zone-add are refused")
    s.add_argument("--agent-refuse", action="append", default=[],
                   help="zone the agent instance answers REFUSED locally (generator-derived)")
    s.add_argument("--cgroup", help="cgroup dir to hold one child cgroup per instance")
    for k in ("agent", "exec"):
        s.add_argument(f"--{k}-dns-uid", type=int, help=f"default: account swdns-{k}")
        s.add_argument(f"--{k}-dns-gid", type=int)
    s.set_defaults(fn=cmd_dns_up)
    common(sub.add_parser("dns-egress")).set_defaults(fn=cmd_dns_egress)
    s = common(sub.add_parser("dns-zone-add")); s.add_argument("--principal", default="swexec")
    s.add_argument("zone"); s.add_argument("--resolver", action="append", required=True)
    s.set_defaults(fn=cmd_dns_zone_add)
    tb(common(sub.add_parser("dns-down"))).set_defaults(fn=cmd_dns_down)
    s = tb(common(sub.add_parser("down")))
    s.add_argument("--force", action="store_true",
                   help="a run that came up but lost its state file: delete the contract link names")
    s.set_defaults(fn=cmd_down)

    s = sub.add_parser("limits"); s.add_argument("--tasks-max"); s.add_argument("--memory-max")
    s.add_argument("--apply-to"); s.set_defaults(fn=cmd_limits)
    s = sub.add_parser("end-cause"); s.add_argument("--cgroup", required=True); s.add_argument("--before")
    s.set_defaults(fn=cmd_end_cause)
    sub.add_parser("contract").set_defaults(fn=cmd_contract)

    a = p.parse_args()
    try:
        a.fn(a)
    except NsError as e:
        die(str(e))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
fence-probe-root.py -- stand-in runner for t6-tracer.sh's fence arms (PROTOCOL
4b, R-TR-1 cure). t6-tracer.sh starts it THROUGH sw-runner-fence.py as swrun
with the runner unit's grant (ambient SETUID/SETGID, no_new_privs), in a
delegated transient unit, so it holds exactly what the fenced runner holds.
It never touches the live runner. Prints one line:
  FENCE-PROBE {"setresuid0": <errno|ok>, "cgprocs": <errno|ok>, "spawn_uid": <uid|why>, ...}
    probe.py GUARD_DIR CHILD_NS_STANDIN
"""

import ctypes
import json
import os
import sys

g, standin = sys.argv[1], sys.argv[2]
libc = ctypes.CDLL(None, use_errno=True)


def sc(nr, *a):
    ctypes.set_errno(0)
    return "ok" if libc.syscall(ctypes.c_long(nr), *[ctypes.c_long(x) for x in a]) != -1 \
        else ctypes.get_errno()


res = {"setresuid0": sc(117, 0, 0, 0)}                     # x86_64 setresuid
try:
    fd = os.open("/sys/fs/cgroup/system.slice/cgroup.procs", os.O_WRONLY)
    os.close(fd)
    res["cgprocs"] = "ok"
except OSError as e:
    res["cgprocs"] = e.errno
st = {}
for line in open("/proc/self/status"):
    k, _, v = line.partition(":")
    if k in ("CapEff", "NoNewPrivs", "Seccomp"):
        st[k] = v.strip()
res["status"] = st
sys.path.insert(0, g)
import importlib.util  # noqa: E402
spec = importlib.util.spec_from_file_location("fence", os.path.join(g, "sw-runner-fence.py"))
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)
cli = F.SpawnClient(int(os.environ["SW_SPAWN_FD"]))
req = os.environ["FENCE_PROBE_REQ"]
os.makedirs(os.path.join(req, "q0000000000000001"), exist_ok=True)
r, w = os.pipe()
nul = os.open(os.devnull, os.O_RDONLY)
try:
    pid, _pfd, _how = cli.spawn("swexec", ["probe"], os.path.join(req, "q0000000000000001"), (nul, w, w))
    os.waitpid(pid, 0)
    os.close(w)
    res["spawn_uid"] = os.read(r, 256).decode().strip()
except OSError as e:
    res["spawn_uid"] = "refused:" + str(e)
print("FENCE-PROBE " + json.dumps(res, sort_keys=True), flush=True)

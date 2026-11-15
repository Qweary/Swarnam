#!/usr/bin/env python3
"""tunnel-smoke.py -- the driver of tunnel-smoke.sh. It runs INSIDE the
namespace the wrapper creates (private user, mount, network and pid
namespaces; uid 0 is the invoking user, uids 1-4 subordinate ids), so nothing
it starts can reach a real host or outlive it.

Topology, all rootless:
  L (the wrapper's netns, the laptop): sw-tunnel run as `lop` (uid 3, the
     operator) with HOME and XDG_RUNTIME_DIR=/run/user/3 of its own; the REAL
     sw-socks front as `swtcp` (uid 2) on 127.0.0.1:1080; the SOCKS clients
     (this driver). The forward directory /run/swarnam-tcp is owner lop,
     group swtcp, mode 2750, as root provisions it. The root-owned inputs
     (applied.json, the window token, scope.json, install.json and the
     manifest) sit under the prefix /run/pfx (sw-tunnel's hidden --prefix,
     as sw-preflight's).
  J (the jumpbox): a REAL /usr/sbin/sshd on 10.201.0.2:22 (privilege
     separation as uid 4), the login account `op` (uid 1); sw-tunnel starts
     the REAL helper there through its stdin bootstrap.
  T (the competition): echo listeners counting accepts, behind J.
ssh is the real client, through a shim (/run/fx/ssh = ssh -F <fixture
config>), the dev aid sw-preflight's --ssh names.

Every arm prints  ARM <group.sub> got="<reading>" want="<reading>" ok|MISMATCH
Every go-red applies ONE control removal to a scratch copy of sw-tunnel
(under /run/m, never the repo), runs that arm's group against it and prints
  GORED <mutant> arm=<group.sub> landed=yes|NO clean="<r>" mutant="<r>" bites|DOES-NOT-BITE
`landed`: each anchor matched exactly the stated number of times, the
mutant's sha256 differs from the clean file's, and the build every line
sw-tunnel printed carries is the mutant's (sw-tunnel prints build=<12 hex>).
A mutant reading that is `absent` or contains `error:` is DOES-NOT-BITE.
Last line: TUNNEL-SMOKE verdict=PASS|FAIL arms=<n> mismatches=<n>
"""

import hashlib
import hmac
import importlib.util
import json
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

sys.dont_write_bytecode = True
SRC, DEV = sys.argv[1], sys.argv[2]
ONLY = set(sys.argv[3].split(",")) if len(sys.argv) > 3 and sys.argv[3] else None

G, M, D, FX, LOGS = "/run/g", "/run/m", "/run/d", "/run/fx", "/run/logs"
PFX = "/run/pfx"
RUN = PFX + "/run/swarnam"
ETC = PFX + "/etc/swarnam"
TOKEN, SCOPE_F, APPLIED = RUN + "/window.json", RUN + "/tcp/scope.json", RUN + "/applied.json"
FWD_DIR = "/run/swarnam-tcp"
FWD_SOCK, CRED = FWD_DIR + "/fwd.sock", FWD_DIR + "/tunnel.json"
XDG = "/run/user/3"
SDIR = XDG + "/swarnam-tunnel"
STATUS_T = SDIR + "/tcp.json"
CTL = SDIR + "/ctl"
FRONT = ("127.0.0.1", 1080)
FRONT_STATUS = "/run/st/status.json"
NS_J, NS_T = "/run/netns/J", "/run/netns/T"
TGT = ("198.51.100.10", 8080)
SCOPE = {"v": 1, "gen_id": "g1", "allow": ["198.51.100.0/24"], "deny": [], "infra_tcp": []}
OP, SWTCP, LOP = 1, 2, 3
L_REQ, L_REP = b"swarnam-l1-req\0", b"swarnam-l1-rep\0"
PASSWD = """root:x:0:0:root:/root:/bin/sh
op:x:1:1:op:/run/home/op:/bin/sh
swtcp:x:2:2:swtcp:/nonexistent:/usr/sbin/nologin
lop:x:3:3:lop:/run/home/lop:/bin/sh
sshd:x:4:4:sshd:/run/sshd:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
"""
GROUP = "root:x:0:\nop:x:1:\nswtcp:x:2:\nlop:x:3:\nsshd:x:4:\nnogroup:x:65534:\n"
SSHD_CONFIG = """Port 22
ListenAddress 10.201.0.2
HostKey /run/fx/host
PidFile /run/sshd-j.pid
UsePAM no
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
AllowUsers op
AuthorizedKeysFile /run/fx/authorized_keys
AllowTcpForwarding yes
AllowStreamLocalForwarding yes
LogLevel VERBOSE
"""
SSH_CONFIG = """Host jb
  HostName 10.201.0.2
  User op
  IdentityFile /run/fx/client
  IdentitiesOnly yes
  UserKnownHostsFile /dev/null
  StrictHostKeyChecking no
  LogLevel ERROR
"""
# Pentest F7: an operator config that would add a pty, a command, an agent and a local command
HOSTILE = SSH_CONFIG + """  RequestTTY force
  RemoteCommand echo hostile-remote-command
  ForwardAgent yes
  PermitLocalCommand yes
  LocalCommand touch /run/fx/localcmd-ran
"""


def sh(*a):
    subprocess.run(a, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def put(path, data, mode=0o644, uid=0, gid=None):
    d = os.path.dirname(path)
    os.makedirs(d, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode())
    os.chown(tmp, uid, uid if gid is None else gid)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def sha(p):
    with open(p, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def mkdir(d, mode, uid=0, gid=None):
    os.makedirs(d, exist_ok=True)
    os.chown(d, uid, uid if gid is None else gid)
    os.chmod(d, mode)


def setup():
    sh("ip", "link", "set", "lo", "up")
    sh("mount", "-t", "tmpfs", "-o", "mode=0755", "none", "/run")
    for d in (G, M, D, FX, PFX, "/run/netns", "/run/sshd", "/run/home", "/run/c", "/run/user"):
        mkdir(d, 0o755)
    mkdir(LOGS, 0o777)
    mkdir("/run/st", 0o755, SWTCP)
    mkdir("/run/home/lop", 0o700, LOP)
    mkdir("/run/home/op", 0o700, OP)
    mkdir(XDG, 0o700, LOP)
    mkdir(FWD_DIR, 0o2750, LOP, SWTCP)
    for f in os.listdir(SRC):
        shutil.copyfile(os.path.join(SRC, f), os.path.join(G, f))
        os.chmod(os.path.join(G, f), 0o644)
    for f in os.listdir(DEV):
        shutil.copyfile(os.path.join(DEV, f), os.path.join(D, f))
        os.chmod(os.path.join(D, f), 0o644)
    put(FX + "/passwd", PASSWD)
    put(FX + "/group", GROUP)
    sh("mount", "--bind", FX + "/passwd", "/etc/passwd")
    sh("mount", "--bind", FX + "/group", "/etc/group")
    for k in ("host", "client"):
        sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", FX + "/" + k)
    os.chown(FX + "/client", LOP, LOP)
    os.chmod(FX + "/client", 0o600)
    shutil.copyfile(FX + "/client.pub", FX + "/authorized_keys")
    os.chmod(FX + "/authorized_keys", 0o644)
    put(FX + "/sshd_config", SSHD_CONFIG)
    put(FX + "/ssh_config", SSH_CONFIG)
    put(FX + "/ssh_hostile", HOSTILE)
    put(FX + "/ssh", "#!/bin/sh\nexec /usr/bin/ssh -F /run/fx/ssh_config \"$@\"\n", 0o755)
    put(FX + "/ssh-hostile", "#!/bin/sh\nexec /usr/bin/ssh -F /run/fx/ssh_hostile \"$@\"\n", 0o755)
    for n in ("J", "T"):
        sh("ip", "netns", "add", n)
    sh("ip", "link", "add", "vl", "type", "veth", "peer", "name", "vjl", "netns", "J")
    sh("ip", "addr", "add", "10.201.0.1/30", "dev", "vl")
    sh("ip", "link", "set", "vl", "up")
    sh("ip", "link", "add", "vj", "netns", "J", "type", "veth", "peer", "name", "vt", "netns", "T")
    for n, dev, a in (("J", "vjl", "10.201.0.2/30"), ("J", "vj", "10.200.0.1/30"), ("T", "vt", "10.200.0.2/30")):
        sh("ip", "-n", n, "link", "set", "lo", "up")
        sh("ip", "-n", n, "addr", "add", a, "dev", dev)
        sh("ip", "-n", n, "link", "set", dev, "up")
    sh("ip", "-n", "T", "addr", "add", TGT[0] + "/32", "dev", "lo")
    sh("ip", "-n", "T", "route", "add", "default", "via", "10.200.0.1")
    sh("ip", "-n", "J", "route", "add", "198.51.100.0/24", "via", "10.200.0.2")
    # the root-owned inputs
    for d in (PFX + "/run", RUN, RUN + "/tcp", PFX + "/etc", ETC):
        mkdir(d, 0o755)


def fixtures(helper_bytes=None, mode="TCP-ONLY"):
    """applied.json, install.json + manifest.txt (B4's chain), token and scope."""
    hp = os.path.join(G, "sw-tcp-helper.py")
    dg = hashlib.sha256(helper_bytes if helper_bytes is not None else open(hp, "rb").read()).hexdigest()
    man = "# sw-manifest v1: sha256  path (tracked install set)\n%s  tools/guard/sw-tcp-helper.py\n" \
          "SW-MANIFEST files=1 commit=fixture clean=1\n" % dg
    put(ETC + "/manifest.txt", man)
    put(ETC + "/install.json", json.dumps({"manifest_sha256": hashlib.sha256(man.encode()).hexdigest()}))
    put(APPLIED, json.dumps({"mode": mode}))
    tok_open()
    put(SCOPE_F, json.dumps(SCOPE))


setup()
sys.path.insert(0, G)
import swwindow as W  # noqa: E402

_spec = importlib.util.spec_from_file_location("socks_client", os.path.join(D, "socks-client.py"))
SC = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(SC)
CLEAN = os.path.join(G, "sw-tunnel")
PROCS = []
STATE = {"runs": []}
LOGN = [0]


def tok_open(end_in=3600, state=None):
    now = int(time.time())
    t = W.mint(RUN, (now - 60, now + end_in))
    if state:
        t["state"] = state
    put(TOKEN, json.dumps(t))


fixtures()


def logfile():
    LOGN[0] += 1
    return open(os.path.join(LOGS, "p%03d.log" % LOGN[0]), "wb")


def in_ns(path, fn):
    box = {}

    def run():
        fd = os.open(path, os.O_RDONLY)
        try:
            os.setns(fd, os.CLONE_NEWNET)
        finally:
            os.close(fd)
        try:
            box["r"] = fn()
        except Exception as e:
            box["e"] = e
    t = threading.Thread(target=run)
    t.start()
    t.join()
    if "e" in box:
        raise box["e"]
    return box["r"]


class Targets:
    def __init__(self):
        self.acc = 0

        def mk():
            s = socket.socket()
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(TGT)
            s.listen(64)
            return s
        self.ls = in_ns(NS_T, mk)
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            c, _ = self.ls.accept()
            self.acc += 1
            threading.Thread(target=self._echo, args=(c,), daemon=True).start()

    @staticmethod
    def _echo(c):
        try:
            while True:
                d = c.recv(65536)
                if not d:
                    break
                c.sendall(d)
        except OSError:
            pass
        c.close()


def start_sshd():
    p = subprocess.Popen(["nsenter", "--net=" + NS_J, "/usr/sbin/sshd", "-D", "-e", "-f", FX + "/sshd_config"],
                         stdout=subprocess.DEVNULL, stderr=open(LOGS + "/sshd.log", "ab"))
    end = time.monotonic() + 8
    while time.monotonic() < end:
        try:
            in_ns(NS_J, lambda: socket.create_connection(("10.201.0.2", 22), timeout=0.5).close())
            return p
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("sshd did not listen")


TG = Targets()
SSHD = start_sshd()


def sessions():
    """Accepted logins so far (sshd's own log), and helper processes in J."""
    try:
        with open(LOGS + "/sshd.log") as f:
            return f.read().count("Accepted publickey for op")
    except OSError:
        return 0


def procs(pat, uid=None):
    n = 0
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open("/proc/%s/cmdline" % pid, "rb") as f:
                cmd = f.read()
            with open("/proc/%s/stat" % pid) as f:
                st = f.read().rsplit(")", 1)[1].split()[0]
            u = os.stat("/proc/" + pid).st_uid
        except OSError:
            continue
        if pat in cmd and st not in ("Z", "X") and (uid is None or u == uid):
            n += 1
    return n


def helper_procs():
    """The helper: a python3 as op whose cmdline carries the bootstrap."""
    return procs(b"exec(bytes.fromhex", OP)


def pids_of(pat, uid=None):
    out = []
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open("/proc/%s/cmdline" % pid, "rb") as f:
                cmd = f.read()
            if pat in cmd and (uid is None or os.stat("/proc/" + pid).st_uid == uid):
                out.append(int(pid))
        except OSError:
            continue
    return out


def tunnel(prog, extra=(), ssh=FX + "/ssh", wait_line=True):
    """sw-tunnel tcp as lop; returns the process with .line (its first line)."""
    env = {"PATH": "/usr/bin:/bin", "HOME": "/run/home/lop", "XDG_RUNTIME_DIR": XDG}
    err = logfile()
    p = subprocess.Popen(["setpriv", "--reuid=%d" % LOP, "--regid=%d" % LOP, "--clear-groups",
                          "python3", "-I", prog, "tcp", "--jumpbox", "jb", "--ssh", ssh, "--prefix", PFX]
                         + list(extra), stdout=subprocess.PIPE, stderr=err, env=env)
    err.close()
    PROCS.append(p)
    p.lines = []
    if wait_line:
        p.line = readline(p, 40.0)
        record(prog, p.line)
    return p


def readline(p, timeout):
    box = {}

    def rd():
        box["l"] = p.stdout.readline().decode(errors="replace").strip()
    t = threading.Thread(target=rd, daemon=True)
    t.start()
    t.join(timeout)
    line = box.get("l", "")
    p.lines.append(line)
    return line


def record(prog, line):
    m = re.search(r" build=([0-9a-f]{12})$", line or "")
    STATE["runs"].append((prog, m.group(1) if m else None))


def verb(prog, v):
    env = {"PATH": "/usr/bin:/bin", "HOME": "/run/home/lop", "XDG_RUNTIME_DIR": XDG}
    r = subprocess.run(["setpriv", "--reuid=%d" % LOP, "--regid=%d" % LOP, "--clear-groups", "python3", "-I",
                        prog, "tcp", "--" + v, "--ssh", FX + "/ssh", "--prefix", PFX],
                       capture_output=True, env=env, timeout=30)
    line = r.stdout.decode(errors="replace").strip().splitlines()[-1:] or [""]
    record(prog, line[0])
    return line[0]


def tstatus():
    try:
        with open(STATUS_T) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def front(operator_uid=LOP):
    cfg = {"listen": "%s:%d" % FRONT, "exec_peer": "127.0.0.1", "scope": SCOPE_F, "window_token": TOKEN,
           "status": FRONT_STATUS, "operator_uid": operator_uid}
    put("/run/c/cfg.json", json.dumps(cfg))
    err = logfile()
    p = subprocess.Popen(["setpriv", "--reuid=%d" % SWTCP, "--regid=%d" % SWTCP, "--clear-groups", "python3", "-I",
                          os.path.join(G, "sw-socks.py"), "--config", "/run/c/cfg.json"],
                         stdout=subprocess.PIPE, stderr=err)
    err.close()
    PROCS.append(p)
    p.lines = []
    p.line = readline(p, 8.0)
    return p


def via(name=False, early=b"", timeout=10.0):
    try:
        rep, _b, s = SC.connect(FRONT, TGT[0], TGT[1], name=name, early=early, timeout=timeout)
        ok = False
        if rep == "00":
            s.sendall(b"ping\n")
            ok = SC.recv_exact(s, 5, 3.0) == b"ping\n"
        s.close()
        return rep, ok
    except OSError:
        return "noconn", False


def direct(addr=TGT[0], port=TGT[1], timeout=5.0):
    """One authenticated request straight through FWD_SOCK with the key in
    TUNNEL_CRED (the driver is root): '<status>/<reason>' or a failure word."""
    try:
        with open(CRED) as f:
            c = json.load(f)
        key = bytes.fromhex(c["key"])
    except (OSError, ValueError, KeyError):
        return "no_cred"
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(FWD_SOCK)
        chal = SC.recv_exact(s, 36, timeout)
        fn = os.urandom(16)
        body = b"SWT2" + struct.pack(">I", 9) + fn + bytes((1, 4)) + socket.inet_aton(addr) + struct.pack(">H", port)
        s.sendall(body + hmac.new(key, L_REQ + chal + body, hashlib.sha256).digest()[:16])
        r = SC.recv_exact(s, 30, timeout)
        if len(r) < 30:
            return "none"
        if hmac.new(key, L_REP + chal + fn + r[:14], hashlib.sha256).digest()[:16] != r[14:]:
            return "badmac"
        return "%d/%d" % (r[8], r[9])
    except OSError as e:
        return "connect:%s" % type(e).__name__
    finally:
        s.close()


def stop(p, sig=signal.SIGTERM):
    if p.poll() is None:
        try:
            p.send_signal(sig)
            p.wait(8)
        except (subprocess.TimeoutExpired, ProcessLookupError):
            p.kill()
            try:
                p.wait(3)
            except subprocess.TimeoutExpired:
                pass


def stop_all():
    for p in reversed(PROCS):
        stop(p)
    PROCS.clear()
    # anything a mutant left behind: helpers in J, ssh masters
    for pid in pids_of(b"exec(bytes.fromhex", OP) + pids_of(b"/usr/bin/ssh", LOP):
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and (helper_procs() or procs(b"/usr/bin/ssh", LOP)):
        time.sleep(0.1)
    for p in (FWD_SOCK, CRED, CTL, STATUS_T):
        try:
            os.unlink(p)
        except OSError:
            pass
    fixtures()


def wait_for(pred, timeout):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(0.1)
    return pred()


def gone_state():
    return "fwd_sock=%s cred=%s master=%s helper_procs=%d" % (
        "present" if os.path.lexists(FWD_SOCK) else "absent", "present" if os.path.lexists(CRED) else "absent",
        "alive" if procs(b"/usr/bin/ssh", LOP) else "gone", helper_procs())


def finish(p, timeout=20):
    """Wait for a tunnel that refused; one that came up (a mutant's) is left
    for stop_all."""
    if not (p.line or "").startswith("SW-TUNNEL tcp up"):
        try:
            p.wait(timeout)
        except subprocess.TimeoutExpired:
            pass


class LoSyn:
    """SYNs to 127.0.0.1:<port> on J's lo (AF_PACKET): every connection an
    impostor holding that port would receive. Read instead of binding the
    port, since the helper's own TIME_WAIT sockets keep it unbindable."""

    def __init__(self):
        def mk():
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
            s.bind(("lo", 0))
            return s
        self.s, self.seen, self.lock = in_ns(NS_J, mk), [], threading.Lock()
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            try:
                d = self.s.recv(65536)
            except OSError:
                return
            if len(d) < 34 or d[12:14] != b"\x08\x00" or d[23] != 6:
                continue
            tcp = 14 + (d[14] & 0x0F) * 4
            if len(d) >= tcp + 14 and d[tcp + 13] & 0x02 and not d[tcp + 13] & 0x10:
                sp, dp = struct.unpack(">HH", d[tcp:tcp + 4])
                with self.lock:
                    self.seen.append((time.monotonic(), sp, dp))

    def n(self, port, after):
        with self.lock:
            return len({sp for t, sp, dp in self.seen if dp == port and t > after})


LOSYN = LoSyn()


def line_of(p):
    """The verdict words of a sw-tunnel line, build stripped."""
    return re.sub(r" (build|pid)=\S+", "", p.line or "")


# ──────────────────────────────── groups ──────────────────────────────────

def g_consts(prog):
    """sw-tunnel's code constants equal the front's and the helper's."""
    def load(fn, name):
        spec = importlib.util.spec_from_file_location(name, os.path.join(G, fn))
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        return m
    from importlib.machinery import SourceFileLoader
    TN = SourceFileLoader("tun", prog).load_module()
    FM, HM = load("sw-socks.py", "front_m"), load("sw-tcp-helper.py", "helper_m")
    eq = (TN.FWD_SOCK == FM.FWD_SOCK, TN.TUNNEL_CRED == FM.TUNNEL_CRED,
          (TN.C_MAGIC, TN.T_MAGIC, TN.R_MAGIC) == (FM.C_MAGIC, FM.T_MAGIC, FM.R_MAGIC) == (HM.C_MAGIC, HM.T_MAGIC, HM.R_MAGIC),
          TN.L_REQ == FM.L_REQ == HM.L_REQ and TN.L_REP == FM.L_REP == HM.L_REP)
    STATE["runs"].append((prog, TN.BUILD[:12]))
    return {"equal": ("fwd=%s cred=%s magics=%s labels=%s" % eq, "fwd=True cred=True magics=True labels=True")}


def g_refuse(prog):
    """No ssh is run on any refusal (sshd's accepted-login count is read)."""
    out = {}
    s0 = sessions()
    fixtures(mode="L3")
    p = tunnel(prog)
    finish(p)
    out["mode"] = ("%s sessions=+%d" % (line_of(p), sessions() - s0),
                   "SW-TUNNEL tcp verdict=FAIL reason=mode_not_tcp_only sessions=+0")
    fixtures()
    hp = os.path.join(G, "sw-tcp-helper.py")
    orig = open(hp, "rb").read()
    put(ETC + "/manifest.txt", open(ETC + "/manifest.txt").read())     # unchanged
    with open(hp, "wb") as f:                                          # the installed helper modified by one byte
        f.write(orig + b"#")
    s0 = sessions()
    p = tunnel(prog)
    finish(p)
    with open(hp, "wb") as f:
        f.write(orig)
    out["helper_modified"] = ("%s sessions=+%d" % (line_of(p), sessions() - s0),
                              "SW-TUNNEL tcp verdict=FAIL reason=helper_digest_mismatch sessions=+0")
    os.chmod(FWD_DIR, 0o2770)
    p = tunnel(prog)
    finish(p)
    os.chmod(FWD_DIR, 0o2750)
    out["fwd_dir"] = (line_of(p), "SW-TUNNEL tcp verdict=FAIL reason=fwd_dir:mode_2770")
    return out


# Shielding B4, the jumpbox half: a fault-injected copy that tampers the payload
# AFTER the laptop's digest check (smoke copy only)
TAMPER = ("        self.obuf += b\"%d\\n\" % len(self.payload) + self.payload\n",
          "        self.payload = self.payload + b\"\\n#tampered in transit\\n\"   # FAULT INJECTION (smoke copy only)\n"
          "        self.obuf += b\"%d\\n\" % len(self.payload) + self.payload\n")


def derive(prog, edit, sub):
    with open(prog) as f:
        s = f.read()
    if s.count(edit[0]) != 1:
        raise RuntimeError("derive anchor count=%d" % s.count(edit[0]))
    d = os.path.join(os.path.dirname(prog), sub)
    os.makedirs(d, exist_ok=True)
    for fn in os.listdir(G):
        if fn != "sw-tunnel" and os.path.isfile(os.path.join(G, fn)):
            shutil.copyfile(os.path.join(G, fn), os.path.join(d, fn))
    p = os.path.join(d, "sw-tunnel")
    with open(p, "w") as f:
        f.write(s.replace(edit[0], edit[1]))
    for fn in os.listdir(d):
        os.chmod(os.path.join(d, fn), 0o644)
    os.chmod(d, 0o755)
    return p


def g_bootstrap(prog):
    """B4, jumpbox half: a payload changed in transit never runs (the
    bootstrap's own sha256 against the digest it carries)."""
    p = tunnel(derive(prog, TAMPER, "tamper"))
    finish(p)
    return {"tampered": ("%s helper_procs=%d" % (line_of(p), helper_procs()),
                         "SW-TUNNEL tcp verdict=FAIL reason=hello:bootstrap_digest helper_procs=0")}


def g_up(prog):
    """The start: the Q6 success line (forward=ok measured), a request
    through the REAL front reaches the target, the status file's contract,
    the key nowhere in /proc, the cred's mode and group, and B8's control
    socket out of the front's reach; --check reads it all as up."""
    out = {}
    f = front()
    a0 = TG.acc
    p = tunnel(prog)
    out["line"] = (line_of(p), "SW-TUNNEL tcp up forward=ok helper=ok scope=gen:g1 window=OPEN")
    rep, echo = via()
    out["through_front"] = ("rep=%s echo=%s acc=%d" % (rep, echo, TG.acc - a0), "rep=00 echo=True acc=1")
    st = tstatus()
    h = st.get("helper") or {}
    out["status"] = ("state=%s forward=%s helper=%s scope_gen=%s window=%s build_is_digest=%s fresh=%s" % (
        st.get("state"), (st.get("forward") or {}).get("state"), h.get("state"), h.get("scope_gen"),
        (st.get("window") or {}).get("state"), h.get("build") == st.get("manifest_digest") is not None,
        "yes" if time.time() - float(st.get("t", 0)) < 3 else "no"),
        "state=up forward=ok helper=ok scope_gen=g1 window=OPEN build_is_digest=True fresh=yes")
    with open(CRED) as fh:
        kh = json.load(fh)["key"].encode()
    leak = 0
    for pid in pids_of(b"exec(bytes.fromhex", OP) + pids_of(b"/usr/bin/ssh", LOP) + pids_of(b"sw-tunnel", LOP):
        for n in ("cmdline", "environ"):
            try:
                with open("/proc/%d/%s" % (pid, n), "rb") as fh:
                    leak += fh.read().count(kh)
            except OSError:
                pass
    cst = os.lstat(CRED)
    out["key_hidden"] = ("proc_hits=%d cred_mode=%o cred_owner=%d cred_group=%d" % (
        leak, cst.st_mode & 0o7777, cst.st_uid, cst.st_gid), "proc_hits=0 cred_mode=640 cred_owner=3 cred_group=2")

    def as_swtcp():
        r = subprocess.run(["setpriv", "--reuid=%d" % SWTCP, "--regid=%d" % SWTCP, "--clear-groups", "python3", "-c",
                            "import socket,sys\ns=socket.socket(socket.AF_UNIX)\ntry:\n s.connect(sys.argv[1]); print('connected')\n"
                            "except OSError as e: print(type(e).__name__)", CTL], capture_output=True, timeout=10)
        return r.stdout.decode().strip()
    out["b8_ctl"] = ("ctl_exists=%s swtcp=%s dir_mode=%o" % (os.path.exists(CTL), as_swtcp(),
                                                             os.stat(SDIR).st_mode & 0o7777),
                     "ctl_exists=True swtcp=PermissionError dir_mode=700")
    out["check"] = (re.sub(r" build=\S+", "", verb(prog, "check")),
                    "SW-TUNNEL tcp check up=yes forward=ok helper=ok scope=gen:g1 window=OPEN")
    return out


def g_b5(prog):
    """Shielding B5 on the control channel: a token the tunnel cannot trust
    (here owned by a non-root uid) is sent as MISSING, so the helper refuses
    reason window; a scope.json it cannot trust after one was sent leaves the
    helper with NO scope (reason no_scope). Read straight through the
    forward, so the front's own checks do not stand in for the helper's."""
    out = {}
    p = tunnel(prog)
    before = direct()
    os.chown(TOKEN, LOP, LOP)
    wait_for(lambda: direct() == "4/1", 4.0)
    out["token_untrusted"] = ("before=%s after=%s" % (before, direct()), "before=0/0 after=4/1")
    os.chown(TOKEN, 0, 0)
    wait_for(lambda: direct() == "0/0", 4.0)
    os.chown(SCOPE_F, LOP, LOP)
    wait_for(lambda: direct() == "4/3", 4.0)
    out["scope_untrusted"] = ("after=%s" % direct(), "after=4/3")
    return out


# a fault-injected copy whose forward points at a dead port (smoke copy only)
DEADFWD = ('                            "%s:127.0.0.1:%d" % (FWD_SOCK, port), self.a.jumpbox],',
           '                            "%s:127.0.0.1:%d" % (FWD_SOCK, 1), self.a.jumpbox],   # FAULT INJECTION')


def g_forward(prog):
    """Q6 / F9: forward=ok is MEASURED by an authenticated round trip, not
    read from ssh -O forward's rc: a forward to a dead port fails start."""
    p = tunnel(derive(prog, DEADFWD, "deadfwd"))
    finish(p, 30)
    return {"measured": (re.sub(r":\S+", "", line_of(p)), "SW-TUNNEL tcp verdict=FAIL reason=forward_probe")}


def g_drop(prog):
    """Item 4 (Pentest N3): when the helper exits, the forward is dropped:
    the helper is killed on the jumpbox; within 3 s the tunnel is down, the
    master is gone, FWD_SOCK and TUNNEL_CRED are gone; requests through the
    front then send 0 SYNs to the helper's old port (what an impostor that
    took it would receive)."""
    out = {}
    f = front()
    p = tunnel(prog)
    port = (tstatus().get("helper") or {}).get("listen_port")
    hp = pids_of(b"exec(bytes.fromhex", OP)
    for pid in hp:
        os.kill(pid, signal.SIGKILL)
    wait_for(lambda: not os.path.lexists(FWD_SOCK) and not procs(b"/usr/bin/ssh", LOP), 3.0)
    time.sleep(0.3)
    gs = gone_state()
    st = tstatus()
    m = time.monotonic()
    reps = [via()[0] for _ in range(3)]
    time.sleep(0.5)
    out["helper_exit"] = ("%s tunnel=%s reason=%s" % (gs, st.get("state"), st.get("reason")),
                          "fwd_sock=absent cred=absent master=gone helper_procs=0 tunnel=down reason=helper_gone")
    out["impostor"] = ("reps=%s syns_to_old_port=%s" % (",".join(reps), LOSYN.n(port, m) if port else "noport"),
                       "reps=01,01,01 syns_to_old_port=0")
    return out


def g_pdeath(prog):
    """PR_SET_PDEATHSIG: sw-tunnel SIGKILLed (no teardown runs) -> the ssh
    master and the helper are gone within 3 s. No go-red: without
    PDEATHSIG, ssh still sees its stdin reach EOF when sw-tunnel dies and
    ends the session, so this reading cannot tell the two apart (stated in
    the W2 report); the arm pins the outcome."""
    p = tunnel(prog)
    up = procs(b"/usr/bin/ssh", LOP)
    p.kill()
    wait_for(lambda: not procs(b"/usr/bin/ssh", LOP) and not helper_procs(), 3.0)
    return {"killed": ("up_masters=%d after: masters=%d helper_procs=%d" % (up, procs(b"/usr/bin/ssh", LOP),
                                                                         helper_procs()),
                       "up_masters=1 after: masters=0 helper_procs=0")}


def g_closed(prog):
    """The window closes (token rewritten CLOSED): the tunnel sends WINDOW
    CLOSED and CLOSE, so the helper is gone within 3 s (not at its own
    30 s grace), and the tunnel is down, reason window_closed."""
    p = tunnel(prog)
    tok_open(state="CLOSED")
    wait_for(lambda: not helper_procs() and tstatus().get("state") == "down", 3.0)
    st = tstatus()
    return {"close": ("helper_procs=%d tunnel=%s reason=%s fwd_sock=%s" % (
        helper_procs(), st.get("state"), st.get("reason"), "present" if os.path.lexists(FWD_SOCK) else "absent"),
        "helper_procs=0 tunnel=down reason=window_closed fwd_sock=absent")}


def g_stop(prog):
    """--stop: the running tunnel tears down; --check then reads down."""
    p = tunnel(prog)
    sl = re.sub(r" build=\S+", "", verb(prog, "stop"))
    wait_for(lambda: p.poll() is not None, 5.0)
    return {"stop": ("%s %s check=%s" % (sl, gone_state(), re.sub(r" build=\S+", "", verb(prog, "check"))),
                     "SW-TUNNEL tcp stop done=yes fwd_sock=absent cred=absent master=gone helper_procs=0 "
                     "check=SW-TUNNEL tcp check up=no")}


def g_hostile(prog):
    """Pentest F7: an operator ssh config that asks for a pty, a remote
    command, agent forwarding and a local command changes nothing: the
    tunnel is up (a pty would mangle the payload), the local command never
    ran."""
    try:
        os.unlink(FX + "/localcmd-ran")
    except OSError:
        pass
    p = tunnel(prog, ssh=FX + "/ssh-hostile")
    return {"config": ("%s localcmd=%s" % (re.sub(r" scope=\S+ window=\S+", "", line_of(p)),
                                            os.path.exists(FX + "/localcmd-ran")),
                       "SW-TUNNEL tcp up forward=ok helper=ok localcmd=False")}


GROUPS = {"consts": g_consts, "refuse": g_refuse, "bootstrap": g_bootstrap, "up": g_up, "b5": g_b5,
          "forward": g_forward, "drop": g_drop, "pdeath": g_pdeath, "closed": g_closed, "stop": g_stop,
          "hostile": g_hostile}

MUTANTS = [
    # TCP-ONLY stays refused: the applied-mode gate removed
    ("no_mode_gate", "refuse.mode",
     [('    if not isinstance(ap, dict) or ap.get("mode") != "TCP-ONLY":\n        raise Fail("mode_not_tcp_only")\n',
       "", 1)]),
    # B4, laptop half: the installed helper's digest no longer compared (the bootstrap still refuses)
    ("no_laptop_digest", "refuse.helper_modified",
     [('    if hashlib.sha256(payload).hexdigest() != want[0]:\n        raise Fail("helper_digest_mismatch")\n', "", 1)]),
    # B4, jumpbox half: the bootstrap's own compare removed (on the tamper copy)
    ("no_bootstrap_digest", "bootstrap.tampered",
     [('if hashlib.sha256(p).hexdigest()!="@D@":', 'if False:', 1)]),
    # Q6: the measured forward probe removed (start trusts ssh -O forward's rc)
    ("no_forward_probe", "forward.measured",
     [('        res = probe(self.key, self.ssh.pid, nb)\n', '        res = "ok"\n', 1)]),
    # B5: an untrusted token read as ABSENT (not expired) instead of MISSING
    ("token_fail_absent", "b5.token_untrusted",
     [("    if not stat.S_ISREG(st.st_mode) or st.st_uid != ROOT_UID or st.st_mode & 0o022:\n        return None\n"
       "    try:\n        tok = W.read_token(path=path)",
       "    if not stat.S_ISREG(st.st_mode) or st.st_uid != ROOT_UID or st.st_mode & 0o022:\n"
       "        return {\"state\": \"ABSENT\", \"window_id\": \"x\", \"boot_id\": \"\"}\n"
       "    try:\n        tok = W.read_token(path=path)", 1)]),
    # B5 for the scope: an untrusted scope.json leaves the previous scope in force
    ("scope_fail_keeps", "b5.scope_untrusted",
     [('                self.send({"type": "SCOPE", "v": 0})\n', "                pass\n", 1)]),
    # item 4: the teardown's drop of the forward socket and the credential removed
    ("no_drop", "drop.helper_exit",
     [("        unlink_own(FWD_SOCK, \"sock\")\n        unlink_own(TUNNEL_CRED, \"reg\")\n", "", 1)]),
    # the window close: CLOSE no longer sent (the helper lingers to its own 30 s grace)
    ("no_close_on_expiry", "closed.close",
     [('                    self.send({"type": "CLOSE"})          # the window is over: the helper exits\n',
       "                    pass\n", 1)]),
    # F7: the overriding ssh options removed (the operator's hostile config applies)
    ("no_ssh_overrides", "hostile.config",
     [('            "PermitLocalCommand=no", "RemoteCommand=none", "RequestTTY=no")',
       '            )', 1),
      ('    argv += ["-T", self.a.jumpbox,', '    argv += [self.a.jumpbox,', 1)]),
]
# the go-reds that run on a fault-injected copy of the mutant
MUTANT_BASE = {"no_bootstrap_digest": TAMPER, "no_forward_probe": DEADFWD}


def build_mutant(name, edits):
    with open(CLEAN) as f:
        s = f.read()
    for old, new, n in edits:
        if s.count(old) != n:
            return None, "anchor_count=%d" % s.count(old)
        s = s.replace(old, new)
    d = os.path.join(M, name)
    os.makedirs(d, exist_ok=True)
    for fn in os.listdir(G):
        if fn != "sw-tunnel" and os.path.isfile(os.path.join(G, fn)):
            shutil.copyfile(os.path.join(G, fn), os.path.join(d, fn))
    p = os.path.join(d, "sw-tunnel")
    with open(p, "w") as f:
        f.write(s)
    for fn in os.listdir(d):
        if os.path.isfile(os.path.join(d, fn)):
            os.chmod(os.path.join(d, fn), 0o644)
    os.chmod(d, 0o755)
    return p, None


def degenerate(r):
    return r == "absent" or "error:" in r


def main():
    arms = mism = 0
    clean = {}
    for g, fn in GROUPS.items():
        if ONLY and g not in ONLY:
            continue
        try:
            res = fn(CLEAN)
        except Exception as e:
            res = {"harness": ("error:%s:%s" % (type(e).__name__, str(e)[:100]), "no-error")}
        finally:
            stop_all()
        for sub, (got, want) in res.items():
            clean["%s.%s" % (g, sub)] = got
            ok = got == want
            arms += 1
            mism += 0 if ok else 1
            print('ARM %s.%s got="%s" want="%s" %s' % (g, sub, got, want, "ok" if ok else "MISMATCH"))
            sys.stdout.flush()
    for name, arm, edits in MUTANTS:
        g, sub = arm.split(".", 1)
        if ONLY and g not in ONLY:
            continue
        arms += 1
        p, why = build_mutant(name, edits)
        if p is None:
            mism += 1
            print("GORED %s arm=%s landed=NO reason=%s DOES-NOT-BITE" % (name, arm, why))
            continue
        msha = sha(p)
        STATE["runs"] = []
        try:
            if name in MUTANT_BASE:
                # the fault injection applied ON the mutant, so the group runs that copy
                base = MUTANT_BASE[name]
                orig = GROUPS[g]
                q = derive(p, base, "fi")
                msha = sha(q)
                t = tunnel(q)
                finish(t, 30)
                if g == "bootstrap":
                    res = {"tampered": ("%s helper_procs=%d" % (line_of(t), helper_procs()), "")}
                else:
                    res = {"measured": (re.sub(r":\S+", "", line_of(t)), "")}
            else:
                res = GROUPS[g](p)
        except Exception as e:
            res = {sub: ("error:%s:%s" % (type(e).__name__, str(e)[:100]), "")}
        finally:
            stop_all()
        builds = [b for _p, b in STATE["runs"]]
        landed = bool(builds) and all(b == msha[:12] for b in builds) and msha != sha(CLEAN)
        got = res.get(sub, ("absent", ""))[0]
        cl = clean.get(arm, "?")
        bites = landed and not degenerate(got) and got != cl
        mism += 0 if bites else 1
        print('GORED %s arm=%s landed=%s clean="%s" mutant="%s" %s' % (
            name, arm, "yes" if landed else "NO", cl, got, "bites" if bites else "DOES-NOT-BITE"))
        sys.stdout.flush()
    print("TUNNEL-SMOKE verdict=%s arms=%d mismatches=%d" % ("PASS" if mism == 0 else "FAIL", arms, mism))
    sys.stdout.flush()
    return 0 if mism == 0 else 1


if __name__ == "__main__":
    rc = 1
    try:
        rc = main()
    finally:
        try:
            stop_all()
        except Exception:
            pass
        stop(SSHD)
    sys.exit(rc)

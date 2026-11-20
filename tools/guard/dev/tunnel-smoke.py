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
     manifest) sit under /run/pfx: the driver patches sw-tunnel's code
     constant PREFIX in ITS OWN COPY (setup), since the shipped file has no
     option that moves them (Shielding FL-8 = Pentest I2).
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
AllowAgentForwarding yes
X11Forwarding yes
PermitTunnel yes
PermitTTY yes
AcceptEnv SWX_* LC_*
LogLevel VERBOSE
TrustedUserCAKeys /run/fx/ca.pub
"""
# G7: a second sshd in J that speaks ONE cipher, which is not among the client's defaults
SSHD2_CONFIG = SSHD_CONFIG.replace("Port 22\n", "Port 2222\n").replace(
    "PidFile /run/sshd-j.pid", "PidFile /run/sshd-j2.pid") + "Ciphers aes128-cbc\n"
SSH_CONFIG = """Host jb
  HostName 10.201.0.2
  User op
  IdentityFile /run/fx/client
  IdentitiesOnly yes
  UserKnownHostsFile /dev/null
  StrictHostKeyChecking no
  LogLevel ERROR
"""
# Shielding B-1 = Pentest F-A: an operator's ordinary forwards for the alias
FWD_LINES = """  LocalForward 127.0.0.1:2223 198.51.100.10:8080
  DynamicForward 127.0.0.1:1081
  RemoteForward 127.0.0.1:2224 127.0.0.1:9
"""
FWDCFG = SSH_CONFIG + FWD_LINES
# Operator ruling G3: EVERY channel kind an operator's ssh config can ask for. One config
# per kind (so one kind's effect cannot mask another's) and one with all of them.
FOREIGN_CTL = "/run/home/lop/foreign-ctl"
KIND_LINES = {
    "fwd": FWD_LINES,
    "x11": "  ForwardX11 yes\n  ForwardX11Trusted yes\n",
    "agent": "  ForwardAgent yes\n",
    "tun": "  Tunnel yes\n",
    "gss": "  GSSAPIAuthentication yes\n  GSSAPIDelegateCredentials yes\n",
    "local": "  PermitLocalCommand yes\n  LocalCommand touch /run/logs/localcmd-ran\n",
    "env": "  SendEnv SWX_SEND LC_*\n  SetEnv SWX_SET=1\n",
    "rcmd": "  RemoteCommand echo hostile-remote-command\n",
    "tty": "  RequestTTY force\n",
    "ctl": "  ControlMaster auto\n  ControlPath %s\n" % FOREIGN_CTL,
}
HOSTILE = SSH_CONFIG + "".join(KIND_LINES[k] for k in KIND_LINES)
# what the operator's desktop session would hand any ssh it starts
HOSTILE_ENV = {"DISPLAY": "localhost:77", "XAUTHORITY": "/run/home/lop/.Xauthority", "WAYLAND_DISPLAY": "wayland-0",
               "SSH_AUTH_SOCK": "/run/home/lop/agent.sock", "LANG": "C.UTF-8", "LC_SWX": "1", "SWX_SEND": "1"}
FAR_WATCH = ("DISPLAY", "SSH_AUTH_SOCK", "SWX_SEND", "SWX_SET", "LC_SWX", "LANG", "XAUTHORITY", "WAYLAND_DISPLAY")
# the capability control: an ordinary config, reached through a jump host whose OWN entry is hostile
HOP_LINES = """  PermitLocalCommand yes
  LocalCommand touch /run/logs/hop-localcmd-ran
  ForwardX11 yes
  ForwardAgent yes
  LocalForward 127.0.0.1:2226 127.0.0.1:9
"""
JUMPCFG = """Host jb
  HostName 10.201.0.2
  Port 22
  User op
  IdentityFile /run/fx/client
  IdentitiesOnly yes
  UserKnownHostsFile /dev/null
  StrictHostKeyChecking no
  LogLevel ERROR
  ProxyJump hop
Host hop
  HostName 10.201.0.2
  User op
  IdentityFile /run/fx/client
  IdentitiesOnly yes
  UserKnownHostsFile /dev/null
  StrictHostKeyChecking no
""" + HOP_LINES
# the key only in the operator's agent: no IdentityFile for the alias
AGENTCFG = """Host jb
  HostName 10.201.0.2
  User op
  UserKnownHostsFile /dev/null
  StrictHostKeyChecking no
  LogLevel ERROR
"""
# Pentest F-1: the usual jump written as a ProxyCommand. The inner ssh reads a config (here
# named with -F; an operator's reads ~/.ssh/config), so the hop's own entry applies to it:
# its local command, and with ClearAllForwardings no its forward.
PCMDCFG = SSH_CONFIG + "  ProxyCommand /usr/bin/ssh -F /run/fx/ssh_pcmd -W %h:%p hop\n" + """Host hop
  HostName 10.201.0.2
  User op
  IdentityFile /run/fx/client
  IdentitiesOnly yes
  UserKnownHostsFile /dev/null
  StrictHostKeyChecking no
  ClearAllForwardings no
""" + HOP_LINES
# F-1, the hop's side: a ProxyJump whose hop entry carries a ProxyCommand (not an ssh)
PCMDHOPCFG = JUMPCFG + "  ProxyCommand /usr/bin/touch /run/logs/hop-pcmd-ran\n"
# Pentest F-2: a key sw-tunnel never carries (ControlPath) expands a variable; the alias has
# NO IdentityFile and there is no agent, so only a forged `identityfile` line can log in
ENVNLCFG = AGENTCFG + "  ControlPath /run/home/lop/${SWNL}\n"
ENVNL_FORGED = "c\nidentityfile /run/fx/client"
# G7 + Pentest F-4: the key and an explicit certificate, both under ${SWKEYS}; the key is NOT
# in authorized_keys (only the certificate, signed by the CA sshd trusts, logs in), and the
# certificate is NOT beside the key (ssh finds <key>-cert.pub by itself)
G7CERTCFG = """Host jb
  HostName 10.201.0.2
  User op
  IdentityFile ${SWKEYS}/client2
  CertificateFile ${SWKEYS}/certs/c2-%r.pub
  IdentitiesOnly yes
  UserKnownHostsFile /dev/null
  StrictHostKeyChecking no
  LogLevel ERROR
"""
G7CIPHERCFG = SSH_CONFIG + "  Port 2222\n  Ciphers +aes128-cbc\n"
# Pentest W2 finding 4: a ${...} split across two variables (A=`/c/$`, B=`{HOME}`); neither
# value holds a ${, the result does, and the master would expand it from its own environment
ENVSPLITCFG = SSH_CONFIG + "  CertificateFile ${SWA}${SWB}\n"
# Pentest W2 finding 1: a path that is a FIFO, in each of the four file keys. ssh opens it and
# waits for a writer. pct: IdentityFile written with %d (`ssh -G` prints it unexpanded).
# gkhlit: GlobalKnownHostsFile takes no tokens, so `g%d` is the file's literal name.
NR = FX + "/nr"
NONREG = {
    "id": SSH_CONFIG + "  IdentityFile %s/fifo\n" % NR,
    "cert": SSH_CONFIG + "  CertificateFile %s/fifo\n" % NR,
    "ukh": SSH_CONFIG.replace("UserKnownHostsFile /dev/null", "UserKnownHostsFile %s/fifo" % NR),
    "gkh": SSH_CONFIG + "  GlobalKnownHostsFile %s/fifo\n" % NR,
    "pct": SSH_CONFIG + "  IdentityFile %d/nr-fifo\n",
    "gkhlit": SSH_CONFIG + "  GlobalKnownHostsFile %s/g%%d\n" % NR,
}
# Pentest W2 finding 2: two starts that hold. slowpy: the jumpbox "python" never runs the
# helper, so no HELLO comes (the 30 s HELLO wait). slowfwd: the shim moves `-O forward` onto
# a J port where a listener never answers, so the start's forward probe waits its 8 s, and
# marks the moment the forward was asked for.
SLOWPY = "#!/bin/sh\nexec sleep 45\n"
SILENT_PORT = 7999
SLOWFWD_PRE = ('case " $* " in *" -O forward "*) : > /run/logs/fwd-called; '
               'set -- $(printf \'%%s\\n\' "$@" | sed \'s/:127\\.0\\.0\\.1:[0-9]*$/:127.0.0.1:%d/\');; esac\n'
               % SILENT_PORT)
# the control: the same keys naming REGULAR files, a %-token path among them
NONREG_CTL = SSH_CONFIG + "  IdentityFile %d/nr-reg\n  CertificateFile %d/nr-reg\n" + \
    "  GlobalKnownHostsFile %s/greg\n" % NR
ALGO_OPTS = ("HostKeyAlgorithms", "KexAlgorithms", "PubkeyAcceptedAlgorithms", "Ciphers", "MACs")
# the shim: the dev aid --ssh names. It records the master's argv (the one call with "--"
# that is neither -G nor -W) so the driver can ask ssh itself what that argv resolves to.
SHIM = """#!/bin/sh
m=0; x=0
for a in "$@"; do case "$a" in --) m=1;; -G|-W) x=1;; esac; done
if [ $m = 1 ] && [ $x = 0 ]; then printf '%%s\\0' "$@" > /run/logs/master.argv; fi
%sexec /usr/bin/ssh -F /run/fx/ssh_%s "$@"
"""
NOPRCTL_C = "int prctl(int o, unsigned long a, unsigned long b, unsigned long c, unsigned long d) { return 0; }\n"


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


def shim(name, text, pre=""):
    """An ssh config and the shim that reads it; the shim's path."""
    put(FX + "/ssh_" + name, text)
    put(FX + "/ssh-" + name, SHIM % (pre, name), 0o755)
    return FX + "/ssh-" + name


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
    # FL-8: the root-owned inputs' PREFIX is a code constant; THIS copy points it at the fixtures
    with open(os.path.join(G, "sw-tunnel")) as f:
        t = f.read()
    anchor = '\nPREFIX = "/" '
    if t.count(anchor) != 1:
        raise RuntimeError("PREFIX anchor count=%d" % t.count(anchor))
    with open(os.path.join(G, "sw-tunnel"), "w") as f:
        f.write(t.replace(anchor, '\nPREFIX = "%s" ' % PFX))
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
    put(FX + "/sshd2_config", SSHD2_CONFIG)
    # G7: a CA, and a second client key that logs in ONLY with its certificate
    for k in ("ca", "client2"):
        sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", FX + "/" + k)
    sh("ssh-keygen", "-q", "-s", FX + "/ca", "-I", "swsmoke", "-n", "op", FX + "/client2.pub")
    mkdir(FX + "/certs", 0o755)
    os.replace(FX + "/client2-cert.pub", FX + "/certs/c2-op.pub")
    os.chown(FX + "/client2", LOP, LOP)
    os.chmod(FX + "/client2", 0o600)
    for n, text in (("pcmd", PCMDCFG), ("pcmdhop", PCMDHOPCFG), ("envnl", ENVNLCFG), ("g7cert", G7CERTCFG),
                    ("g7cipher", G7CIPHERCFG), ("envsplit", ENVSPLITCFG)):
        shim(n, text)
    shim("config", SSH_CONFIG)
    os.symlink(FX + "/ssh-config", FX + "/ssh")
    shim("hostile", HOSTILE)
    shim("fwdcfg", FWDCFG)
    for k, lines in KIND_LINES.items():
        shim("k" + k, SSH_CONFIG + lines)
    shim("jump", JUMPCFG)
    mkdir(NR, 0o755)
    for f in (NR + "/fifo", NR + "/g%d", "/run/home/lop/nr-fifo"):
        os.mkfifo(f, 0o644)
    for f in (NR + "/greg", "/run/home/lop/nr-reg"):
        put(f, "")
    for f in ("/run/home/lop/nr-fifo", "/run/home/lop/nr-reg"):
        os.chown(f, LOP, LOP)
    for k, text in NONREG.items():
        shim("nr" + k, text)
    shim("nrctl", NONREG_CTL)
    put(FX + "/slowpy", SLOWPY, 0o755)
    shim("slowfwd", SSH_CONFIG, SLOWFWD_PRE)
    shim("agentkey", AGENTCFG)
    # `ssh -G` whose answer lacks the user (a missing needed key must fail loudly, naming it)
    shim("nouser", SSH_CONFIG, 'if [ "$1" = -G ]; then /usr/bin/ssh -F /run/fx/ssh_nouser "$@" | grep -v "^user "; exit 0; fi\n')
    # Pentest R-4: a prctl that does nothing, for an rc file to preload
    put(FX + "/noprctl.c", NOPRCTL_C)
    subprocess.run(["gcc", "-shared", "-fPIC", "-o", FX + "/noprctl.so", FX + "/noprctl.c"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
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


def start_sshd(cfg="sshd_config", port=22, log="sshd.log"):
    p = subprocess.Popen(["nsenter", "--net=" + NS_J, "/usr/sbin/sshd", "-D", "-e", "-f", FX + "/" + cfg],
                         stdout=subprocess.DEVNULL, stderr=open(LOGS + "/" + log, "ab"))
    end = time.monotonic() + 8
    while time.monotonic() < end:
        try:
            in_ns(NS_J, lambda: socket.create_connection(("10.201.0.2", port), timeout=0.5).close())
            return p
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("sshd did not listen")


TG = Targets()
SSHD = start_sshd()
SSHD2 = start_sshd("sshd2_config", 2222, "sshd2.log")
LOP_ENV = {"PATH": "/usr/bin:/bin", "HOME": "/run/home/lop", "XDG_RUNTIME_DIR": XDG}
AS_LOP = ["setpriv", "--reuid=%d" % LOP, "--regid=%d" % LOP, "--clear-groups"]
# the operator's ssh-agent, holding the client key (not in PROCS: it lives for the whole run)
AGENT = subprocess.Popen(AS_LOP + ["ssh-agent", "-D", "-a", HOSTILE_ENV["SSH_AUTH_SOCK"]], env=LOP_ENV,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
for _ in range(50):
    if os.path.exists(HOSTILE_ENV["SSH_AUTH_SOCK"]):
        break
    time.sleep(0.1)
subprocess.run(AS_LOP + ["ssh-add", "-q", FX + "/client"], env=dict(LOP_ENV, SSH_AUTH_SOCK=HOSTILE_ENV["SSH_AUTH_SOCK"]),
               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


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


def tunnel(prog, extra=(), ssh=FX + "/ssh", wait_line=True, env_extra=None):
    """sw-tunnel tcp as lop; returns the process with .line (its first line)."""
    env = {"PATH": "/usr/bin:/bin", "HOME": "/run/home/lop", "XDG_RUNTIME_DIR": XDG}
    env.update(env_extra or {})
    try:
        os.unlink(LOGS + "/master.argv")
    except OSError:
        pass
    err = logfile()
    p = subprocess.Popen(["setpriv", "--reuid=%d" % LOP, "--regid=%d" % LOP, "--clear-groups",
                          "python3", "-I", prog, "tcp", "--jumpbox", "jb", "--ssh", ssh]
                         + list(extra), stdout=subprocess.PIPE, stderr=err, env=env)
    p.errpath = err.name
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
                        prog, "tcp", "--" + v, "--ssh", FX + "/ssh"],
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
    for p in (FWD_SOCK, CRED, CTL, STATUS_T, FOREIGN_CTL):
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


def stderr_of(p):
    """What sw-tunnel wrote to stderr (the operator's sentences)."""
    try:
        with open(p.errpath, "rb") as f:
            return f.read().decode(errors="replace")
    except OSError:
        return ""


def master_opts():
    """The -o option NAMES of the master's argv, as the shim recorded it."""
    try:
        with open(LOGS + "/master.argv", "rb") as f:
            args = [a.decode(errors="replace") for a in f.read().split(b"\0")[:-1]]
    except OSError:
        return None
    return [args[i + 1].split("=", 1)[0] for i, a in enumerate(args[:-1]) if a == "-o"]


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
    s0 = sessions()
    p = tunnel(prog, extra=("--prefix", "/"))                  # FL-8: no option moves the root-owned inputs
    finish(p)
    out["no_prefix_option"] = ("%s sessions=+%d" % (line_of(p), sessions() - s0),
                               "SW-TUNNEL tcp verdict=USAGE sessions=+0")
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
                         "SW-TUNNEL tcp verdict=FAIL reason=hello:bootstrap_digest:garbage=0 helper_procs=0")}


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
    wait_for(lambda: isinstance((tstatus().get("helper") or {}).get("counts"), dict), 3.0)
    c = (tstatus().get("helper") or {}).get("counts") or {}
    out["counts"] = ("keys=%s ints=%s" % (",".join(sorted(c)), all(isinstance(v, int) for v in c.values())),
                     "keys=auth_fail,cap_busy,cap_paused,clamp_error,frame_deadline,local_check_error,"
                     "preauth_evicted ints=True")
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
    """PR_SET_PDEATHSIG: sw-tunnel SIGKILLed (no teardown runs).
    idle: no relay open; the ssh master and the helper are gone within 3 s.
    This reading does not separate PDEATHSIG from stdin EOF (with no relay
    open the master also ends without it; Shielding measured both).
    relay: a relay through the front is held open when sw-tunnel is killed
    (Shielding FL-1). With PDEATHSIG the master is gone and new requests
    send 0 SYNs to the dead helper's port; without it (go-red no_pdeathsig)
    the master and its forward stay, so stdin EOF is NOT what ends the
    master here, and PDEATHSIG is load-bearing."""
    out = {}
    p = tunnel(prog)
    up = procs(b"/usr/bin/ssh", LOP)
    p.kill()
    wait_for(lambda: not procs(b"/usr/bin/ssh", LOP) and not helper_procs(), 3.0)
    out["killed"] = ("up_masters=%d after: masters=%d helper_procs=%d" % (up, procs(b"/usr/bin/ssh", LOP),
                                                                        helper_procs()),
                     "up_masters=1 after: masters=0 helper_procs=0")
    stop_all()
    f = front()
    p = tunnel(prog)
    port = (tstatus().get("helper") or {}).get("listen_port")
    try:
        rep, _b, held = SC.connect(FRONT, TGT[0], TGT[1], timeout=10)
        held.sendall(b"x\n")
    except OSError:
        rep, held = "noconn", None
    p.kill()
    time.sleep(5.0)
    m = time.monotonic()
    reps = [via()[0] for _ in range(3)]
    time.sleep(0.5)
    out["relay"] = ("held=%s masters=%d helper_procs=%d fwd_sock=%s new_reps=%s syns_to_old_port=%s" % (
        rep, procs(b"/usr/bin/ssh", LOP), helper_procs(), "present" if os.path.lexists(FWD_SOCK) else "absent",
        ",".join(reps), LOSYN.n(port, m) if port else "noport"),
        "held=00 masters=0 helper_procs=0 fwd_sock=present new_reps=01,01,01 syns_to_old_port=0")
    if held:
        held.close()
    return out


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


def g_closebound(prog):
    """Shielding FL-2: CLOSE -> BYE is bounded. The helper is SIGSTOPped
    (its transport alive, so no EOF), then the window closes: the tunnel
    sends CLOSE, gets no BYE, and is down BYE_S (5 s) later, reason
    close_timeout, with the forward and credential gone."""
    p = tunnel(prog)
    hp = pids_of(b"exec(bytes.fromhex", OP)
    for pid in hp:
        os.kill(pid, signal.SIGSTOP)
    t0 = time.monotonic()
    tok_open(state="CLOSED")
    wait_for(lambda: tstatus().get("state") == "down", 14.0)
    dt = time.monotonic() - t0
    st = tstatus()
    return {"bye": ("tunnel=%s reason=%s within_14s=%s fwd_sock=%s cred=%s" % (
        st.get("state"), st.get("reason"), "yes" if dt < 14.0 else "no",
        "present" if os.path.lexists(FWD_SOCK) else "absent", "present" if os.path.lexists(CRED) else "absent"),
        "tunnel=down reason=close_timeout within_14s=yes fwd_sock=absent cred=absent")}


def g_wedge(prog):
    """A wedged helper (SIGSTOP, transport alive) answers neither a data
    request nor a PING. The data-path probe (Pentest R-5) is what tears the
    tunnel down first, reason data_probe; behind it, PONG_MAX_S (30 s)
    after the last PONG, is the PONG timeout (Shielding FL-2), which the
    go-red no_data_probe shows firing alone (reason pong_timeout, helper
    unknown). Read up to 40 s."""
    p = tunnel(prog)
    hp = pids_of(b"exec(bytes.fromhex", OP)
    for pid in hp:
        os.kill(pid, signal.SIGSTOP)
    t0 = time.monotonic()
    wait_for(lambda: tstatus().get("state") == "down", 40.0)
    dt = time.monotonic() - t0
    st = tstatus()
    h = st.get("helper") or {}
    return {"pong": ("stopped=%s tunnel=%s reason=%s helper=%s within_40s=%s fwd_sock=%s" % (
        "yes" if hp else "no", st.get("state"), str(st.get("reason")).split(":")[0], h.get("state"),
        "yes" if dt < 40.0 else "no", "present" if os.path.lexists(FWD_SOCK) else "absent"),
        "stopped=yes tunnel=down reason=data_probe helper=gone within_40s=yes fwd_sock=absent")}


def g_mode(prog):
    """Shielding FL-3: applied.json is read again every POLL_S. A running
    tunnel whose mode is switched to L3, or whose applied.json is no longer
    root-owned, is torn down within 4 s, reason mode_changed: the helper is
    gone, the forward and the credential too, and a direct request finds
    no credential."""
    out = {}
    p = tunnel(prog)
    put(APPLIED, json.dumps({"mode": "L3"}))
    wait_for(lambda: tstatus().get("state") == "down" and not helper_procs(), 4.0)
    st = tstatus()
    out["l3"] = ("tunnel=%s reason=%s helper_procs=%d fwd_sock=%s cred=%s direct=%s" % (
        st.get("state"), st.get("reason"), helper_procs(), "present" if os.path.lexists(FWD_SOCK) else "absent",
        "present" if os.path.lexists(CRED) else "absent", direct()),
        "tunnel=down reason=mode_changed helper_procs=0 fwd_sock=absent cred=absent direct=no_cred")
    stop_all()
    p = tunnel(prog)
    os.chown(APPLIED, LOP, LOP)
    wait_for(lambda: tstatus().get("state") == "down", 4.0)
    st = tstatus()
    out["unreadable"] = ("tunnel=%s reason=%s" % (st.get("state"), st.get("reason")),
                         "tunnel=down reason=mode_changed")
    return out


def unix_listen(pid_net, inodes=None):
    """The driver's own reading of a unix table: (inode, path) per LISTENING
    row, the path being everything after the seventh field's separator
    (found by regular expression, not by splitting the line into words)."""
    out = []
    with open("/proc/%d/net/unix" % pid_net, "rb") as f:
        rows = f.read().split(b"\n")[1:]
    for row in rows:
        m = re.match(rb"\S+ [0-9A-Fa-f]{8} [0-9A-Fa-f]{8} ([0-9A-Fa-f]{8}) [0-9A-Fa-f]{4} [0-9A-Fa-f]{2} +(\d+)(?: (.*))?\Z",
                     row, re.S)
        if m and int(m.group(1), 16) & 0x10000 and (inodes is None or int(m.group(2)) in inodes):
            out.append((m.group(3) or b"").decode(errors="replace"))
    return out


def tcp_listen(pid_net, inodes=None):
    out = []
    for name in ("tcp", "tcp6"):
        with open("/proc/%d/net/%s" % (pid_net, name)) as f:
            for line in f.read().splitlines()[1:]:
                q = line.split()
                if len(q) > 9 and q[3] == "0A" and (inodes is None or int(q[9]) in inodes):
                    a, pt = q[1].split(":")
                    if name == "tcp":
                        ip = socket.inet_ntoa(struct.pack("<I", int(a, 16)))
                    else:
                        ip = "v6:" + a
                    out.append("%s:%d" % (ip, int(pt, 16)))
    return out


def laptop_listeners():
    """The driver's own reading (ns root; not sw-tunnel's code): every
    listening socket held by a laptop ssh master (an ssh as lop with -M),
    as ctl, fwd, tcp:<addr>:<port> or unix:<path>; 'none' with no master."""
    names = []
    for pid in pids_of(b"/usr/bin/ssh", LOP):
        try:
            with open("/proc/%d/cmdline" % pid, "rb") as f:
                if b"\0-M\0" not in f.read():
                    continue
            ino = set()
            for fd in os.listdir("/proc/%d/fd" % pid):
                try:
                    l = os.readlink("/proc/%d/fd/%s" % (pid, fd))
                except OSError:
                    continue
                if l.startswith("socket:["):
                    ino.add(int(l[8:-1]))
            for u in unix_listen(pid, ino):
                names.append("fwd" if u == FWD_SOCK else "ctl" if re.fullmatch(re.escape(CTL) + r"(\.[A-Za-z0-9]+)?", u)
                             else "unix:" + u.replace(" ", "<sp>"))
            names += ["tcp:" + t for t in tcp_listen(pid, ino)]
        except OSError:
            continue
    return ",".join(sorted(names)) or "none"


def jumpbox_listeners():
    """Every TCP listener in J (read through sshd's netns), as sshd, helper
    (the port the status names) or remote:<addr>:<port>."""
    hport = (tstatus().get("helper") or {}).get("listen_port")
    names = []
    for a in tcp_listen(SSHD.pid):
        if a == "10.201.0.2:2222":
            continue                            # the fixture's second sshd (g7.cipher)
        names.append("sshd" if a == "10.201.0.2:22" else "helper" if a == "127.0.0.1:%s" % hport else "remote:" + a)
    return ",".join(sorted(names)) or "none"


def helper_far():
    """What the FAR END got, read from the helper's own process in J: its
    environment names of interest and whether its stdin is a pty."""
    pids = pids_of(b"exec(bytes.fromhex", OP)
    if not pids:
        return "far_env=nohelper tty=nohelper"
    names, tty = set(), "no"
    try:
        with open("/proc/%d/environ" % pids[0], "rb") as f:
            names = {kv.split(b"=", 1)[0].decode(errors="replace") for kv in f.read().split(b"\0") if kv}
        tty = "yes" if os.readlink("/proc/%d/fd/0" % pids[0]).startswith("/dev/pts") else "no"
    except OSError:
        return "far_env=unreadable tty=unreadable"
    if "USER" not in names and "HOME" not in names:
        return "far_env=unreadable tty=%s" % tty
    return "far_env=%s tty=%s" % (",".join(sorted(n for n in names if n in FAR_WATCH)) or "none", tty)


def master_envnames():
    for pid in pids_of(b"/usr/bin/ssh", LOP):
        try:
            with open("/proc/%d/cmdline" % pid, "rb") as f:
                if b"\0-M\0" not in f.read():
                    continue
            with open("/proc/%d/environ" % pid, "rb") as f:
                return ",".join(sorted(kv.split(b"=", 1)[0].decode(errors="replace") for kv in f.read().split(b"\0") if kv))
        except OSError:
            continue
    return "nomaster"


def effective(cfg):
    """ssh's OWN resolution of the argv sw-tunnel gave its master (recorded by
    the shim), under the same config the shim reads: `ssh -G <that argv>`.
    A config-level reading, not a far-end one; it is there for the kinds
    this rootless harness cannot exercise end to end (GSSAPI, tun)."""
    try:
        with open(LOGS + "/master.argv", "rb") as f:
            args = [a.decode(errors="replace") for a in f.read().split(b"\0")[:-1]]
    except OSError:
        return "noargv"
    if "--" not in args:
        return "noargv"
    args = args[:args.index("--") + 2]
    r = subprocess.run(AS_LOP + ["/usr/bin/ssh", "-F", FX + "/ssh_" + cfg, "-G"] + args, env=LOP_ENV,
                       stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
    d = {}
    for line in r.stdout.decode(errors="replace").splitlines():
        k, _, v = line.partition(" ")
        d.setdefault(k, []).append(v)
    one = ("forwardx11", "forwardagent", "tunnel", "gssapidelegatecredentials", "permitlocalcommand", "requesttty")
    return "%s ctl_is_ours=%s fwd_lines=%d env_lines=%d cmd_lines=%d" % (
        " ".join("%s=%s" % (k, ",".join(d.get(k, ["-"]))) for k in one), d.get("controlpath") == [CTL],
        sum(len(d.get(k, [])) for k in ("localforward", "remoteforward", "dynamicforward")),
        sum(len(d.get(k, [])) for k in ("sendenv", "setenv")),
        sum(len([v for v in d.get(k, []) if v != "none"]) for k in ("remotecommand", "localcommand")))


# master_env: sw-tunnel hands its ssh PATH and HOME (all this harness's environment has of
# the four names it keeps); PWD is added by the shim's own /bin/sh, not by sw-tunnel.
CLEAN_CHANNELS = ("SW-TUNNEL tcp up forward=ok helper=ok localcmd=False far_env=none tty=no master_env=HOME,PATH,PWD "
                  "laptop=ctl,fwd jumpbox=helper,sshd foreign_ctl=absent "
                  "eff: forwardx11=no forwardagent=no tunnel=false gssapidelegatecredentials=no "
                  "permitlocalcommand=no requesttty=false ctl_is_ours=True fwd_lines=0 env_lines=0 cmd_lines=0")


def channels(prog, cfg):
    """One start under config `cfg` and the operator's desktop environment,
    then EVERY channel read: at the far end (the helper's environment and
    stdin, J's listeners), on the laptop (the local command's mark, the
    master's environment and listeners, a foreign control socket) and what
    ssh resolves the master's argv to."""
    for f in (LOGS + "/localcmd-ran",):
        try:
            os.unlink(f)
        except OSError:
            pass
    p = tunnel(prog, ssh=FX + "/ssh-" + cfg, env_extra=HOSTILE_ENV)
    finish(p, 40)
    time.sleep(0.7)
    return "%s localcmd=%s %s master_env=%s laptop=%s jumpbox=%s foreign_ctl=%s eff: %s" % (
        re.sub(r" scope=\S+ window=\S+", "", line_of(p)), os.path.exists(LOGS + "/localcmd-ran"), helper_far(),
        master_envnames(), laptop_listeners(), jumpbox_listeners(),
        "present" if os.path.lexists(FOREIGN_CTL) else "absent", effective(cfg))


def g_hostile(prog):
    """Operator ruling G3 (Pentest R-1, F7; Shielding B-1 = Pentest F-A): an
    operator ssh config asking for EVERY channel kind at once (the three
    forwards, X11 trusted, the agent, a tun device, GSSAPI delegation, a
    local command, SendEnv and SetEnv, a remote command, a pty, and a
    foreign ControlMaster/ControlPath), started from a desktop session's
    environment, yields none of them on the master. Read at the far end
    where the harness can (see channels)."""
    return {"config": (channels(prog, "hostile"), CLEAN_CHANNELS)}


def kind_group(kind):
    def g(prog):
        return {"only": (channels(prog, "k" + kind), CLEAN_CHANNELS)}
    g.__doc__ = "G3, one channel kind alone (%s): the same reading as hostile.config." % kind
    return g


def g_cap(prog):
    """G3's capability control: an ordinary config still connects and the
    tunnel works.
    jump: HostName, Port, User, IdentityFile and ProxyJump, the jump host's
    own entry being hostile (a local command, X11, the agent, a forward).
    Two logins are accepted (the hop's and the target's), a request through
    the front reaches the target, and the hop's local command never ran:
    the hop is started by sw-tunnel as `ssh -F none`, not by ssh from the
    operator's config.
    agent_key: the key is ONLY in the operator's agent (no IdentityFile):
    the tunnel is up (the agent socket is passed as IdentityAgent), and the
    far end has no agent. no_agent: the same with no agent in the
    environment cannot authenticate.
    missing_key: an `ssh -G` answer without the user is refused, naming it,
    before any login."""
    out = {}
    for f in (LOGS + "/hop-localcmd-ran",):
        try:
            os.unlink(f)
        except OSError:
            pass
    f = front()
    s0, a0 = sessions(), TG.acc
    p = tunnel(prog, ssh=FX + "/ssh-jump", env_extra=HOSTILE_ENV)
    finish(p, 40)
    rep, echo = via()
    time.sleep(0.5)
    out["jump"] = ("%s sessions=+%d rep=%s echo=%s acc=%d hop_localcmd=%s %s laptop=%s jumpbox=%s" % (
        re.sub(r" scope=\S+ window=\S+", "", line_of(p)), sessions() - s0, rep, echo, TG.acc - a0,
        os.path.exists(LOGS + "/hop-localcmd-ran"), helper_far(), laptop_listeners(), jumpbox_listeners()),
        "SW-TUNNEL tcp up forward=ok helper=ok sessions=+2 rep=00 echo=True acc=1 hop_localcmd=False "
        "far_env=none tty=no laptop=ctl,fwd jumpbox=helper,sshd")
    stop_all()
    p = tunnel(prog, ssh=FX + "/ssh-agentkey", env_extra={"SSH_AUTH_SOCK": HOSTILE_ENV["SSH_AUTH_SOCK"]})
    finish(p, 40)
    time.sleep(0.3)
    out["agent_key"] = ("%s %s" % (re.sub(r" scope=\S+ window=\S+", "", line_of(p)), helper_far()),
                        "SW-TUNNEL tcp up forward=ok helper=ok far_env=none tty=no")
    stop_all()
    p = tunnel(prog, ssh=FX + "/ssh-agentkey")
    finish(p, 40)
    # Shielding N-4: the failure names its cause (ssh's own "Permission denied")
    out["no_agent"] = (line_of(p), "SW-TUNNEL tcp verdict=FAIL reason=hello:ssh_auth:garbage=0")
    stop_all()
    s0 = sessions()
    p = tunnel(prog, ssh=FX + "/ssh-nouser")
    finish(p, 40)
    out["missing_key"] = ("%s sessions=+%d" % (line_of(p), sessions() - s0),
                          "SW-TUNNEL tcp verdict=FAIL reason=sshcfg:missing:user sessions=+0")
    return out


def g_parser(prog):
    """Shielding FL-R1 = Pentest R-2, hostile inputs aimed at step 6b's
    reader itself (sw-tunnel's own master_listeners and listener_verdict,
    in process, against a child that holds the listeners). exact: one
    control socket under ssh's temporary name and FWD_SOCK read as no
    finding. Then one more listener each time, named to fool a reader that
    splits the table line into words or accepts any ctl.* name: a path with
    a space after FWD_SOCK's; the control socket's name and a space; its
    name and a newline; a second ctl.<suffix>; and a plain one (the
    control). fwd_replaced holds the space-named path INSTEAD of FWD_SOCK:
    two listeners, which only reading the whole path tells apart.
    fwd_leadspace (Shielding N-5) holds, INSTEAD of FWD_SOCK, a relative
    name that is a space and then FWD_SOCK's path: two listeners, which
    only keeping the path's leading space tells apart."""
    TN = load_tn(prog, "ps")
    d = "/run/parser"
    shutil.rmtree(d, ignore_errors=True)
    mkdir(d, 0o700)
    cwd = "/run/parser-cwd"                 # where the relative name " /run/swarnam-tcp/fwd.sock" is bound
    twin_dir = cwd + "/ " + os.path.dirname(FWD_SOCK)
    os.makedirs(twin_dir, exist_ok=True)
    ctl = d + "/ctl"
    code = ("import socket,sys,time\nk=[]\nfor n in sys.argv[1:]:\n s=socket.socket(socket.AF_UNIX);"
            "s.bind(n.encode().decode('unicode_escape'));s.listen(1);k.append(s)\nprint('ready',flush=True)\ntime.sleep(60)\n")
    res = []
    tmp = ctl + ".Ab12Cd34Ef56Gh78"
    for label, held in (("exact", [tmp, FWD_SOCK]), ("fwd_space", [tmp, FWD_SOCK, FWD_SOCK + " x"]),
                        ("fwd_replaced", [tmp, FWD_SOCK + " x"]), ("ctl_space", [tmp, FWD_SOCK, ctl + " evil"]),
                        ("ctl_newline", [tmp, FWD_SOCK, ctl + "\\nevil"]), ("ctl_second", [tmp, FWD_SOCK, ctl + ".x"]),
                        ("plain", [tmp, FWD_SOCK, d + "/plain"]), ("fwd_leadspace", [tmp, " " + FWD_SOCK])):
        for f in os.listdir(d):
            os.unlink(os.path.join(d, f))
        for f in (FWD_SOCK, FWD_SOCK + " x", twin_dir + "/" + os.path.basename(FWD_SOCK)):
            try:
                os.unlink(f)
            except OSError:
                pass
        c = subprocess.Popen(["python3", "-I", "-c", code] + held, stdout=subprocess.PIPE, cwd=cwd)
        c.stdout.readline()
        try:
            names = TN.master_listeners(c.pid)
            v = TN.listener_verdict(names, ctl)
            res.append("%s=%s/%d" % (label, "none" if v is None else v.split(":", 1)[0], len(names)))
        except Exception as e:
            res.append("%s=error:%s" % (label, type(e).__name__))
        c.kill()
        c.wait()
    for f in (FWD_SOCK, FWD_SOCK + " x"):
        try:
            os.unlink(f)
        except OSError:
            pass
    return {"fool": (" ".join(res), "exact=none/2 fwd_space=extra/3 fwd_replaced=extra/2 ctl_space=extra/3 "
                                    "ctl_newline=extra/3 ctl_second=extra/3 plain=extra/3 fwd_leadspace=extra/2")}


def port_open(port):
    s = socket.socket()
    s.settimeout(1.0)
    try:
        s.connect(("127.0.0.1", port))
        return "open"
    except OSError:
        return "closed"
    finally:
        s.close()


def g_own(prog):
    """Shielding B-1: the operator's OWN session using the same forwards is
    already open. The tunnel still comes up beside it and works; after the
    tunnel's teardown the operator's session and its forward are alive."""
    env = {"PATH": "/usr/bin:/bin", "HOME": "/run/home/lop", "XDG_RUNTIME_DIR": XDG}
    own = subprocess.Popen(["setpriv", "--reuid=%d" % LOP, "--regid=%d" % LOP, "--clear-groups",
                            FX + "/ssh-fwdcfg", "-N", "jb"], stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
    PROCS.append(own)
    wait_for(lambda: port_open(2223) == "open", 10.0)
    before = port_open(2223)
    p = tunnel(prog, ssh=FX + "/ssh-fwdcfg")
    d = direct()
    alive = own.poll() is None
    stop(p)
    time.sleep(1.0)
    return {"first": ("own_l2223=%s %s direct=%s own_alive=%s after_teardown: own_alive=%s own_l2223=%s" % (
        before, re.sub(r" scope=\S+ window=\S+", "", line_of(p)), d, alive, own.poll() is None, port_open(2223)),
        "own_l2223=open SW-TUNNEL tcp up forward=ok helper=ok direct=0/0 own_alive=True "
        "after_teardown: own_alive=True own_l2223=open")}


def g_lcheck(prog):
    """Step 6b in the loop, on real ssh: a forward added to the master
    after start through its control socket (by the operator's uid) and
    left in place is seen within POLL_S and the tunnel tears down, reason
    listener_extra. extra: a TCP forward. space: a unix forward whose path
    is FWD_SOCK's, a space and a letter (Shielding FL-R1). ctlprefix: a
    unix forward named <ctl>.x (Pentest R-2). Both of the last two passed
    the check as first built."""
    out = {}
    for sub, spec in (("extra", "127.0.0.1:2225:127.0.0.1:9"), ("space", FWD_SOCK + " x:127.0.0.1:9"),
                      ("ctlprefix", CTL + ".x:127.0.0.1:9")):
        p = tunnel(prog)
        r = subprocess.run(AS_LOP + ["/usr/bin/ssh", "-F", "none", "-S", CTL, "-O", "forward", "-L", spec, "jb"],
                           env=LOP_ENV, capture_output=True, timeout=15)
        wait_for(lambda: tstatus().get("state") == "down", 4.0)
        st = tstatus()
        out[sub] = ("added_rc=%d tunnel=%s reason=%s" % (r.returncode, st.get("state"), st.get("reason")),
                    "added_rc=0 tunnel=down reason=listener_extra")
        stop_all()
        for f in (FWD_SOCK + " x", CTL + ".x"):
            try:
                os.unlink(f)
            except OSError:
                pass
    return out


def g_dataprobe(prog):
    """Pentest R-5: PONG shows the control channel, not the data path. J's
    loopback is taken down under a running tunnel: sshd can no longer
    connect to the helper's listener, while the control channel (the ssh
    session, over the link) and the helper's PONGs go on. The data-path
    probe sw-tunnel repeats every REFRESH_S fails, twice, and the tunnel is
    down within 20 s, reason data_probe. Without it (go-red no_data_probe)
    the tunnel stays up, its status says the helper is open, and a request
    gets nothing."""
    TN = load_tn(prog, "dp")
    p = tunnel(prog)
    before = direct()
    sh("ip", "-n", "J", "link", "set", "lo", "down")
    try:
        wait_for(lambda: tstatus().get("state") == "down", 20.0)
        st = tstatus()
        view = TN.consumer_view(st, time.time(), lambda _p: True)
        got = "before=%s tunnel=%s reason=%s consumer_open=%s direct=%s" % (
            before, st.get("state"), str(st.get("reason")).split(":")[0], view["helper_open"], direct(timeout=3.0))
    finally:
        sh("ip", "-n", "J", "link", "set", "lo", "up")
    return {"lo_down": (got, "before=0/0 tunnel=down reason=data_probe consumer_open=False direct=no_cred")}


def set_op_shell(shell):
    with open(FX + "/passwd") as f:
        s = f.read()
    s = re.sub(r"^(op:x:1:1:op:/run/home/op:)[^\n]*$", r"\g<1>" + shell, s, flags=re.M)
    with open(FX + "/passwd", "w") as f:          # in place: /etc/passwd is a bind mount of this inode
        f.write(s)


def g_rc(prog):
    """Shielding FL-4 = Pentest I1: the jumpbox account's login shell is
    bash, whose rc (sourced for an sshd command) prints a partial line. The
    bootstrap's leading newline ends it, so the tunnel is up. Without it
    (go-red no_rc_newline) the HELLO line is garbage and the FAIL carries
    the garbage-line count.
    preload (operator ruling G6, which FLIPPED this arm): the rc file
    preloads a prctl that does nothing, so the helper is dumpable and says
    so. It used to assert a refusal (hello:dumpable, no helper left). It
    now asserts that the tunnel is UP with the helper running, and that
    the warning is in all three places an operator or a reader looks: the
    word warn=helper_dumpable on the up line, helper.nondumpable false and
    the word in the status file's `warn`, and a sentence on stderr."""
    rc = "/run/home/op/.bashrc"
    set_op_shell("/bin/bash")
    try:
        put(rc, "printf rc-noise-nonl\n", 0o644, OP)
        p = tunnel(prog, extra=())
        finish(p, 40)
        out = {"partial": (re.sub(r" scope=\S+ window=\S+", "", line_of(p)), "SW-TUNNEL tcp up forward=ok helper=ok")}
        stop_all()
        # Pentest R-4: the rc file preloads a prctl that does nothing, so the bootstrap's
        # PR_SET_DUMPABLE 0 is undone silently. The helper reads its own state (prctl says
        # non-dumpable, the ownership of its /proc/self/fd says otherwise) and HELLO says
        # dumpable; sw-tunnel WARNS, records it and goes on (G6).
        put(rc, "export LD_PRELOAD=%s/noprctl.so\n" % FX, 0o644, OP)
        p = tunnel(prog, extra=())
        finish(p, 40)
        time.sleep(1.5)
        st = tstatus()
        out["preload"] = ("so=%s %s helper_procs=%d status_nondumpable=%s status_warn=%s stderr_warn=%s" % (
            "built" if os.path.exists(FX + "/noprctl.so") else "NOT-BUILT",
            re.sub(r" scope=\S+ window=\S+", "", line_of(p)), helper_procs(),
            (st.get("helper") or {}).get("nondumpable"), ",".join(st.get("warn") or []) or "none",
            "yes" if "WARN: the helper says it is dumpable" in stderr_of(p) else "no"),
            "so=built SW-TUNNEL tcp up forward=ok helper=ok warn=helper_dumpable helper_procs=1 "
            "status_nondumpable=False status_warn=helper_dumpable stderr_warn=yes")
        return out
    finally:
        try:
            os.unlink(rc)
        except OSError:
            pass
        set_op_shell("/bin/sh")


def g_dumpable(prog):
    """Pentest F-D: every jumpbox process carrying the bootstrap (the
    remote command execs python, so no shell stays behind) is non-dumpable:
    another process of the same jumpbox account cannot open its fd 0."""
    p = tunnel(prog)
    res = []
    for pid in pids_of(b"exec(bytes.fromhex", OP):
        r = subprocess.run(["setpriv", "--reuid=%d" % OP, "--regid=%d" % OP, "--clear-groups", "python3", "-I", "-c",
                            "import os,sys\ntry:\n os.close(os.open('/proc/%s/fd/0' % sys.argv[1], os.O_RDONLY | "
                            "os.O_NONBLOCK)); print('ok')\nexcept OSError as e: print(type(e).__name__)", str(pid)],
                           capture_output=True, timeout=10)
        res.append(r.stdout.decode().strip() or "none")
    return {"fd0": ("procs=%d fd0=%s" % (len(res), ",".join(sorted(res)) or "none"), "procs=1 fd0=PermissionError")}


def g_pcmd(prog):
    """Pentest F-1 (blocking): a ProxyCommand the operator's config sets is
    REFUSED before any login, with the sentence that says to write a
    ProxyJump. plain: the usual `ssh -W %h:%p hop`, whose hop entry has a
    local command and (ClearAllForwardings no) a forward: no login, the
    hop's command did not run, no laptop listener opened, and stderr names
    ProxyJump. As first built it was passed as written (go-red
    proxycommand_passed): the tunnel came up, the hop's local command ran
    and 127.0.0.1:2226 listened on the laptop. hop: a ProxyJump whose HOP
    entry sets a ProxyCommand (here not an ssh at all) is refused the same
    way, and that command never runs. The capability control is cap.jump:
    the same jump written as ProxyJump is up."""
    out = {}
    for f in (LOGS + "/hop-localcmd-ran", LOGS + "/hop-pcmd-ran"):
        try:
            os.unlink(f)
        except OSError:
            pass
    s0 = sessions()
    p = tunnel(prog, ssh=FX + "/ssh-pcmd", env_extra=HOSTILE_ENV)
    finish(p, 40)
    time.sleep(1.0)
    out["plain"] = ("%s sessions=+%d hop_localcmd=%s laptop_2226=%s hint=%s" % (
        re.sub(r" scope=\S+ window=\S+", "", line_of(p)), sessions() - s0, os.path.exists(LOGS + "/hop-localcmd-ran"),
        port_open(2226), "ProxyJump" if "ProxyJump" in stderr_of(p) else "none"),
        "SW-TUNNEL tcp verdict=FAIL reason=sshcfg:proxycommand sessions=+0 hop_localcmd=False laptop_2226=closed "
        "hint=ProxyJump")
    stop_all()
    s0 = sessions()
    p = tunnel(prog, ssh=FX + "/ssh-pcmdhop", env_extra=HOSTILE_ENV)
    finish(p, 40)
    time.sleep(0.5)
    out["hop"] = ("%s sessions=+%d hop_pcmd_ran=%s" % (
        re.sub(r" scope=\S+ window=\S+", "", line_of(p)), sessions() - s0, os.path.exists(LOGS + "/hop-pcmd-ran")),
        "SW-TUNNEL tcp verdict=FAIL reason=sshcfg:proxycommand sessions=+0 hop_pcmd_ran=False")
    return out


def g_envnl(prog):
    """Pentest F-2: `ssh -G` expands ${VAR} in ControlPath (a key never
    carried) and prints the value raw, so a value with a newline writes a
    line of its own. forged: the variable carries `identityfile <the
    client key>` for an alias that has NO IdentityFile and no agent. The
    variable is dropped before `ssh -G` runs, so the forged line no longer
    appears: the config that expands it does not resolve, no login is
    made, stderr names the variable and never its value. As first built
    (go-red no_env_drop) the forged key logged in and the tunnel was up.
    control: the same config and a clean value cannot log in (it has no
    key), which is what makes the go-red's `up` the forged line's doing.
    unrelated: an ordinary config, and a variable with a control character
    that the config does not use (an exported shell function looks like
    this): the tunnel is up, says env_dropped=1, and the status file
    records the NAME only. Shielding B-2: stderr says nothing about it
    (no name, no line with the `sw-tunnel: WARN:` prefix the dumpable
    warning uses); the names are printed only on a resolution failure,
    as forged shows. As first built (go-red env_drop_warn_routine) every
    such start wrote a WARN line naming the variable."""
    out = {}
    s0 = sessions()
    p = tunnel(prog, ssh=FX + "/ssh-envnl", env_extra={"SWNL": ENVNL_FORGED})
    finish(p, 40)
    err = stderr_of(p)
    out["forged"] = ("%s sessions=+%d stderr_name=%s stderr_value=%s" % (
        re.sub(r" scope=\S+ window=\S+", "", line_of(p)), sessions() - s0, "SWNL" if "SWNL" in err else "none",
        "LEAKED" if "identityfile" in err or "/run/fx/client" in err else "absent"),
        "SW-TUNNEL tcp verdict=FAIL reason=sshcfg:resolve:rc_255:env_dropped=1 sessions=+0 stderr_name=SWNL "
        "stderr_value=absent")
    stop_all()
    p = tunnel(prog, ssh=FX + "/ssh-envnl", env_extra={"SWNL": "c"})
    finish(p, 40)
    out["control"] = (line_of(p), "SW-TUNNEL tcp verdict=FAIL reason=hello:ssh_auth:garbage=0")
    stop_all()
    p = tunnel(prog, env_extra={"SWFN": "() {  echo secret-body\n}"})
    finish(p, 40)
    time.sleep(1.2)
    st, err = tstatus(), stderr_of(p)
    try:
        with open(STATUS_T) as f:
            raw = f.read()
    except OSError:
        raw = ""
    out["unrelated"] = ("%s status_names=%s stderr_name=%s warn_lines=%d value=%s" % (
        re.sub(r" scope=\S+ window=\S+", "", line_of(p)), ",".join(st.get("env_dropped") or []) or "none",
        "SWFN" if "SWFN" in err else "none", err.count("sw-tunnel: WARN:"),
        "LEAKED" if "secret-body" in err + raw else "absent"),
        "SW-TUNNEL tcp up forward=ok helper=ok env_dropped=1 status_names=SWFN stderr_name=none warn_lines=0 "
        "value=absent")
    return out


def master_unix():
    """The unix names of the laptop master's own listening sockets (the
    driver's reading of the table, by the master's socket inodes)."""
    for pid in pids_of(b"/usr/bin/ssh", LOP):
        try:
            with open("/proc/%d/cmdline" % pid, "rb") as f:
                if b"\0-M\0" not in f.read():
                    continue
            ino = set()
            for fd in os.listdir("/proc/%d/fd" % pid):
                try:
                    l = os.readlink("/proc/%d/fd/%s" % (pid, fd))
                except OSError:
                    continue
                if l.startswith("socket:["):
                    ino.add(int(l[8:-1]))
            return unix_listen(pid, ino)
        except OSError:
            continue
    return []


def g_swap(prog):
    """Pentest F-3: through the control socket the operator's uid CANCELS
    the real FWD_SOCK forward, adds an unscoped one bound at FWD_SOCK plus
    a newline and a letter (which the unix table renders as exactly
    FWD_SOCK), and renames that socket file to FWD_SOCK. The NAMES step 6b
    reads are unchanged; the socket behind FWD_SOCK's name is another one.
    The pinned inode set sees it at the next poll: down within 3 s, reason
    listener_swapped. sw-tunnel is SIGSTOPped across the three steps so
    that no poll lands between the cancel and the add (which would read
    listener_missing: a race in the arm, not in the check). As first built
    (go-red no_inode_pin) the tunnel was still up 3 s later, the swapped
    forward reaching the target unscoped until the data probe failed."""
    p = tunnel(prog)
    hport = (tstatus().get("helper") or {}).get("listen_port") or 0
    evil = FWD_SOCK + "\nX"
    os.kill(p.pid, signal.SIGSTOP)
    try:
        r1 = subprocess.run(AS_LOP + ["/usr/bin/ssh", "-F", "none", "-S", CTL, "-O", "cancel", "-L",
                                      "%s:127.0.0.1:%d" % (FWD_SOCK, hport), "jb"], env=LOP_ENV,
                            capture_output=True, timeout=15)
        r2 = subprocess.run(AS_LOP + ["/usr/bin/ssh", "-F", "none", "-S", CTL, "-O", "forward", "-L",
                                      "%s:%s:%d" % (evil, TGT[0], TGT[1]), "jb"], env=LOP_ENV,
                            capture_output=True, timeout=15)
        r3 = subprocess.run(AS_LOP + ["python3", "-I", "-c", "import os,sys; os.rename(sys.argv[1], sys.argv[2])",
                                      evil, FWD_SOCK], env=LOP_ENV, capture_output=True, timeout=10)
        shown = master_unix().count(FWD_SOCK)       # the MASTER's listeners the table names FWD_SOCK
    finally:
        os.kill(p.pid, signal.SIGCONT)
    t0 = time.monotonic()
    wait_for(lambda: tstatus().get("state") == "down", 3.0)
    dt = time.monotonic() - t0
    st = tstatus()
    for f in (evil,):
        try:
            os.unlink(f)
        except OSError:
            pass
    return {"rename": ("cancel_rc=%d add_rc=%d rename_rc=%d table_rows_named_fwd=%d tunnel=%s reason=%s within_3s=%s" % (
        r1.returncode, r2.returncode, r3.returncode, shown, st.get("state"), st.get("reason"),
        "yes" if dt < 3.0 else "no"),
        "cancel_rc=0 add_rc=0 rename_rc=0 table_rows_named_fwd=1 tunnel=down reason=listener_swapped within_3s=yes")}


def g_g7(prog):
    """Operator ruling G7: CertificateFile and the algorithm lists are
    carried from `ssh -G`.
    cert_env: the key is not in authorized_keys; only its certificate
    (signed by the CA sshd trusts) logs in, and it is named by an explicit
    CertificateFile that is not beside the key. Both paths are written
    with ${SWKEYS} (Pentest F-4: `ssh -G` prints them unexpanded, and the
    master's environment is scrubbed) and the certificate's with %r, which
    the master expands. The tunnel is up, and the master was given NO
    algorithm option: an ordinary config's lists equal this ssh's own
    defaults and are not carried.
    env_unset: the same config without the variable is refused before any
    login, naming the key.
    cipher: a jumpbox (the second sshd) that speaks one cipher the client
    does not offer by default, and a config that adds it. The tunnel is
    up, and Ciphers is the only algorithm option the master was given.
    Without the carry (go-red no_algo_keys) the failure NAMES its cause:
    hello:ssh_no_matching_cipher (Shielding N-4)."""
    out = {}

    def algo():
        o = master_opts()
        return "noargv" if o is None else ",".join(x for x in o if x in ALGO_OPTS) or "none"
    p = tunnel(prog, ssh=FX + "/ssh-g7cert", env_extra={"SWKEYS": FX})
    finish(p, 40)
    o = master_opts() or []
    out["cert_env"] = ("%s cert_opts=%d algo_opts=%s" % (
        re.sub(r" scope=\S+ window=\S+", "", line_of(p)), o.count("CertificateFile"), algo()),
        "SW-TUNNEL tcp up forward=ok helper=ok cert_opts=1 algo_opts=none")
    stop_all()
    s0 = sessions()
    p = tunnel(prog, ssh=FX + "/ssh-g7cert")
    finish(p, 40)
    out["env_unset"] = ("%s sessions=+%d hint=%s" % (line_of(p), sessions() - s0,
                                                    "yes" if "is not set" in stderr_of(p) else "no"),
                        "SW-TUNNEL tcp verdict=FAIL reason=sshcfg:env_unset:identityfile sessions=+0 hint=yes")
    stop_all()
    p = tunnel(prog, ssh=FX + "/ssh-g7cipher")
    finish(p, 40)
    out["cipher"] = ("%s algo_opts=%s" % (re.sub(r" scope=\S+ window=\S+", "", line_of(p)), algo()),
                     "SW-TUNNEL tcp up forward=ok helper=ok algo_opts=Ciphers")
    return out


def master_values(opt):
    """The values the master's argv gives option `opt`, as the shim recorded it."""
    try:
        with open(LOGS + "/master.argv", "rb") as f:
            args = [a.decode(errors="replace") for a in f.read().split(b"\0")[:-1]]
    except OSError:
        return None
    return [args[i + 1].split("=", 1)[1] for i, a in enumerate(args[:-1])
            if a == "-o" and args[i + 1].split("=", 1)[0] == opt]


def held_start(prog, ssh, cap=8.0):
    """sw-tunnel's first line within `cap` seconds, or `held_<cap>s` (the
    process is then killed: its master dies by PDEATHSIG)."""
    p = tunnel(prog, ssh=ssh, wait_line=False)
    line = readline(p, cap)
    if line:
        p.line = line
        record(prog, line)
        finish(p, 10)
        return re.sub(r" scope=\S+ window=\S+", "", line_of(p))
    p.kill()
    try:
        p.wait(5)
    except subprocess.TimeoutExpired:
        pass
    return "held_%ds" % cap


def g_nonreg(prog):
    """Pentest W2 finding 1: a path that exists and is not a regular file
    (here a FIFO) in IdentityFile, CertificateFile, UserKnownHostsFile or
    GlobalKnownHostsFile held the start until the HELLO wait ran out
    (about 60 s, measured by the pentest). It is refused at resolution,
    naming the key, at once. pct: the IdentityFile is written with %d,
    which `ssh -G` prints unexpanded; it is checked as ssh's own expander
    gives it (go-red nonregular_skips_tokens, the pentest's measured cure,
    which skipped %-paths: held). gkhlit: GlobalKnownHostsFile takes no
    tokens, so a `%` in it is part of the name and is checked as written.
    ukh: go-red nonregular_two_keys (only IdentityFile and
    CertificateFile checked, the plan as first written): held. control:
    the same keys on regular files, one with a %-token: the tunnel is up.
    /dev/null is allowed (every other arm's UserKnownHostsFile)."""
    out = {}
    for k in NONREG:
        out[k] = (held_start(prog, FX + "/ssh-nr" + k),
                  "SW-TUNNEL tcp verdict=FAIL reason=sshcfg:not_regular:%s" % (
                      {"id": "identityfile", "pct": "identityfile", "cert": "certificatefile",
                       "ukh": "userknownhostsfile"}.get(k, "globalknownhostsfile")))
        stop_all()
    out["control"] = (held_start(prog, FX + "/ssh-nrctl"), "SW-TUNNEL tcp up forward=ok helper=ok")
    return out


def signal_reading(prog, p, cap=8.0):
    """SIGTERM to a sw-tunnel that is starting: its next line and whether it
    exited within 5 s of the signal (a process still there at `cap` is killed)."""
    t0 = time.monotonic()
    p.send_signal(signal.SIGTERM)
    line = readline(p, cap)
    if line:
        record(prog, line)
    try:
        p.wait(max(0.1, cap - (time.monotonic() - t0)))
    except subprocess.TimeoutExpired:
        p.kill()
        try:
            p.wait(5)
        except subprocess.TimeoutExpired:
            pass
    dt = time.monotonic() - t0 if p.returncode is not None else 99.0
    return "%s exit_within_5s=%s" % (re.sub(r" (build|pid)=\S+", "", line) or "noline",
                                     "yes" if dt < 5.0 and p.returncode != -signal.SIGKILL else "no")


def g_stopstart(prog):
    """Pentest W2 finding 2: a stop signal while the tunnel is STARTING was
    ignored until the start's own wait ran out (61 s on a FIFO key path,
    measured by the pentest), and `--stop` gives up after 8 s. Every wait
    of the start now looks for the signal at least every 0.25 s and ends
    the start: verdict=FAIL reason=signal_during_start, within 5 s (the
    teardown's own CLOSE/BYE wait included).
    hello: the jumpbox's python never starts the helper; SIGTERM 2 s in,
    inside the 30 s HELLO wait (go-red no_start_signal_check: held).
    probe: `-O forward` is moved onto a J port whose listener never
    answers; SIGTERM 1 s after the forward was asked for, inside the
    start's 8 s forward probe (go-red start_probe_no_abort, the probe
    called without abort as the pentest's cure left it: held).
    stop_verb: the operator's own path, `sw-tunnel tcp --stop` 2 s into
    the same held HELLO wait: done=yes (it gives up after 8 s, so the
    pre-cure start read done=no).
    after_up: a tunnel that is UP, then SIGTERM: down reason=signal, rc 0.
    The check is keyed on state "starting" (go-red signal_check_not_up,
    the pentest's first try `!= "up"`: it fired inside teardown and the
    line read signal_during_start)."""
    out = {}
    p = tunnel(prog, extra=("--python", FX + "/slowpy"), wait_line=False)
    time.sleep(2.0)
    out["hello"] = (signal_reading(prog, p),
                    "SW-TUNNEL tcp verdict=FAIL reason=signal_during_start exit_within_5s=yes")
    stop_all()
    p = tunnel(prog, extra=("--python", FX + "/slowpy"), wait_line=False)
    time.sleep(2.0)
    sl = re.sub(r" build=\S+", "", verb(prog, "stop"))
    out["stop_verb"] = ("%s tunnel_gone=%s" % (sl, "yes" if wait_for(lambda: p.poll() is not None, 1.0) else "no"),
                        "SW-TUNNEL tcp stop done=yes tunnel_gone=yes")
    stop_all()
    try:
        os.unlink(LOGS + "/fwd-called")
    except OSError:
        pass

    def mk():
        ls = socket.socket()
        ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ls.bind(("127.0.0.1", SILENT_PORT))
        ls.listen(16)
        return ls
    ls = in_ns(NS_J, mk)
    try:
        p = tunnel(prog, ssh=FX + "/ssh-slowfwd", wait_line=False)
        asked = wait_for(lambda: os.path.exists(LOGS + "/fwd-called"), 20.0)
        time.sleep(1.0)
        out["probe"] = ("%s asked=%s" % (signal_reading(prog, p), "yes" if asked else "no"),
                        "SW-TUNNEL tcp verdict=FAIL reason=signal_during_start exit_within_5s=yes asked=yes")
    finally:
        ls.close()
    stop_all()
    p = tunnel(prog)
    first = re.sub(r" scope=\S+ window=\S+", "", line_of(p))
    nxt = signal_reading(prog, p)
    out["after_up"] = ("%s then %s rc=%s" % (first, nxt, p.returncode),
                       "SW-TUNNEL tcp up forward=ok helper=ok then SW-TUNNEL tcp down reason=signal "
                       "exit_within_5s=yes rc=0")
    return out


def g_envsplit(prog):
    """Pentest W2 finding 4: `CertificateFile ${SWA}${SWB}` with SWA=`/c/$`
    and SWB=`{HOME}`. Neither value holds a ${; the expanded result is
    `/c/${HOME}`, which the master would expand again from its scrubbed
    environment. The RESULT is tested, so it is refused before any login,
    naming the key. As first built (go-red env_value_per_variable, the
    check on each variable's value) the tunnel came up and the master's
    CertificateFile held `${`. The certificate is not needed to log in
    (the alias's own key is authorized), which is what lets the go-red
    come up and SHOW the value the master was given."""
    s0 = sessions()
    p = tunnel(prog, ssh=FX + "/ssh-envsplit", env_extra={"SWA": "/c/$", "SWB": "{HOME}"})
    finish(p, 40)
    cv = master_values("CertificateFile")
    return {"split": ("%s sessions=+%d master_cert_ref=%s" % (
        re.sub(r" scope=\S+ window=\S+", "", line_of(p)), sessions() - s0,
        "none" if cv is None else ("yes" if any("${" in v for v in cv) else "no")),
        "SW-TUNNEL tcp verdict=FAIL reason=sshcfg:env_value:certificatefile sessions=+0 master_cert_ref=none")}


def g_probe(prog):
    """Shielding N-1, in process (sw-tunnel's own probe, against a peer this
    driver puts at FWD_SOCK): the probe has ONE deadline. drip: the peer
    sends one byte of the challenge every half second for 8 s. A 2 s probe
    is back within 3 s, reading deadline. With a timeout per read (as
    first built; go-red probe_deadline_per_read) it is held the whole 8 s.
    silent: a peer that sends nothing reads the same. abort: the stop flag
    raised 0.3 s into a 30 s probe ends it within a second."""
    TN = load_tn(prog, "pb")
    try:
        os.unlink(FWD_SOCK)
    except OSError:
        pass
    ls = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    ls.bind(FWD_SOCK)
    ls.listen(4)
    mode = {"m": "drip"}

    def serve():
        while True:
            try:
                c, _ = ls.accept()
            except OSError:
                return
            threading.Thread(target=one, args=(c, mode["m"]), daemon=True).start()

    def one(c, m):
        try:
            if m == "drip":
                for _ in range(16):
                    c.sendall(b"S")
                    time.sleep(0.5)
            else:
                time.sleep(12)
        except OSError:
            pass
        c.close()
    threading.Thread(target=serve, daemon=True).start()
    res = []
    try:
        for m, to in (("drip", 2.0), ("silent", 2.0)):
            mode["m"] = m
            t0 = time.monotonic()
            r = TN.probe(b"k" * 32, os.getpid(), b"n" * 16, timeout=to)
            res.append("%s=%s/within_3s=%s" % (m, r, time.monotonic() - t0 < 3.0))
        mode["m"] = "silent"
        flag = threading.Event()
        threading.Timer(0.3, flag.set).start()
        t0 = time.monotonic()
        r = TN.probe(b"k" * 32, os.getpid(), b"n" * 16, timeout=30.0, abort=flag.is_set)
        res.append("abort=%s/within_1s=%s" % (r, time.monotonic() - t0 < 1.0))
    except Exception as e:
        res.append("error:%s" % type(e).__name__)
    finally:
        try:
            ls.shutdown(socket.SHUT_RDWR)     # wakes the accept, so the listener really goes
        except OSError:
            pass
        ls.close()
        try:
            os.unlink(FWD_SOCK)
        except OSError:
            pass
    return {"drip": (" ".join(res), "drip=deadline/within_3s=True silent=deadline/within_3s=True "
                                    "abort=aborted/within_1s=True")}


def load_tn(prog, tag):
    from importlib.machinery import SourceFileLoader
    TN = SourceFileLoader("tun_%s_%d" % (tag, len(STATE["runs"])), prog).load_module()
    STATE["runs"].append((prog, TN.BUILD[:12]))
    return TN


class _A:
    ssh, jumpbox, python = "ssh", "jb", "python3"


def g_status(prog):
    """Shielding FL-2, in process (sw-tunnel's own Tunnel class, no ssh):
    big_pong: a 200 KB window object from the helper is cut to the
    whitelisted keys, so the file is written and stays under 64 KiB.
    wrong_type: a list, a string or deep nesting where an object is
    expected raises nothing and reads null.
    cap: an over-size document (injected past the whitelist) is never
    written, and the tunnel is told to tear down.
    counts: helper.counts keeps exactly the bounded subset, ints only."""
    TN = load_tn(prog, "st")
    out = {}

    def fresh(name):
        d = "/run/stprobe-" + name
        shutil.rmtree(d, ignore_errors=True)
        mkdir(d, 0o700)
        return TN.Tunnel(_A(), {"token": TOKEN, "run": RUN, "scope": SCOPE_F, "applied": APPLIED}, d)
    t = fresh("big")
    t.on_frame({"type": "PONG", "window": {"pad": "A" * 200000, "state": "OPEN", "expired": False}})
    t.write_status(force=True)
    doc = TN.read_status(t.sdir)
    sz = os.path.getsize(t.status_path) if os.path.exists(t.status_path) else -1
    w = ((doc or {}).get("helper") or {}).get("window") or {}
    out["big_pong"] = ("written=%s bytes_le_64k=%s window_keys_exact=%s pad=%s" % (
        "yes" if doc else "no", 0 < sz <= 65536, sorted(w) == sorted(TN.HELPER_WINDOW_KEYS),
        "present" if "pad" in w else "absent"),
        "written=yes bytes_le_64k=True window_keys_exact=True pad=absent")
    raised, vals = [], []
    for fr in ({"type": "PONG", "window": [1]}, {"type": "PONG", "scope": "x"}, {"type": "PONG", "counts": "x"},
               {"type": "PONG", "window": json.loads("[" * 900 + "]" * 900)},
               {"type": "PONG", "window": {"state": "x" * 65}}, {"type": "ACK", "of": "SCOPE", "ok": True, "gen_id": [1]},
               {"type": "EVENT", "latched": "yes"}):
        t = fresh("wt")
        t.helper["state"] = "ok"
        try:
            t.on_frame(fr)
            t.write_status(force=True)
        except Exception as e:
            raised.append(type(e).__name__)
        d = TN.read_status(t.sdir) or {}
        h = d.get("helper") or {}
        vals.append("%s/%s/%s/%s" % ((h.get("window") or {}).get("state") if isinstance(h.get("window"), dict)
                                     else h.get("window"), h.get("scope_gen"), h.get("counts"), h.get("state")))
    out["wrong_type"] = ("raised=%s values=%s" % (",".join(raised) or "none", ";".join(vals)),
                         "raised=none values=None/None/None/ok;None/None/None/ok;None/None/None/ok;"
                         "None/None/None/ok;None/None/None/ok;None/None/None/ok;None/None/None/ok")
    t = fresh("cap")
    t.helper["tier_b"] = "x" * 70000
    t.write_status(force=True)
    out["cap"] = ("written=%s oversize=%s" % ("yes" if os.path.exists(t.status_path) else "no", t.oversize),
                  "written=no oversize=True")
    t = fresh("counts")
    t.on_frame({"type": "PONG", "counts": {"auth_fail": 3, "cap_busy": True, "frame_deadline": -1,
                                           "clamp_error": 1 << 60, "cap_paused": 2, "extra": 9}})
    t.write_status(force=True)
    c = ((TN.read_status(t.sdir) or {}).get("helper") or {}).get("counts") or {}
    out["counts"] = (",".join("%s:%s" % kv for kv in sorted(c.items())),
                     "auth_fail:3,cap_busy:None,cap_paused:2,clamp_error:None,frame_deadline:None,"
                     "local_check_error:0,preauth_evicted:0")
    return out


def g_contract(prog):
    """The consumer contract as sw-tunnel's own consumer_view states it
    (the code W3 uses): open only when the tunnel is up, the helper ok,
    the helper's window AND sw-tunnel's own window unexpired and the last
    PONG at most 30 s old (Shielding FL-2); GONE on unknown too."""
    TN = load_tn(prog, "ct")
    now = time.time()

    def doc(**kw):
        d = {"state": "up", "t": now, "pid": 1, "window": {"expired": False},
             "forward": {"state": "ok", "checked_t": now},
             "helper": {"state": "ok", "window": {"expired": False}, "last_pong_t": now}}
        for k, v in kw.items():
            if k == "own":
                d["window"] = {"expired": v}
            elif k == "hexp":
                d["helper"]["window"] = {"expired": v}
            elif k == "pong":
                d["helper"]["last_pong_t"] = now - v
            elif k == "hstate":
                d["helper"]["state"] = v
            elif k == "age":
                d["t"] = now - v
            elif k == "fwd":
                d["forward"]["state"] = v
            elif k == "probe":
                d["forward"]["checked_t"] = now - v
        return d

    def r(d):
        v = TN.consumer_view(d, now, lambda p: True)
        return "down" if v["down"] else ("open" if v["helper_open"] else ("gone" if v["gone"] else "closed"))
    got = "base=%s own_expired=%s helper_expired=%s pong_31s=%s stale_4s=%s unknown=%s missing=%s" % (
        r(doc()), r(doc(own=True)), r(doc(hexp=True)), r(doc(pong=31)), r(doc(age=4)), r(doc(hstate="unknown")),
        r(None))
    # Pentest R-5: open also needs the data path probed ok, and recently
    fw = "base=%s forward_fail=%s probe_31s=%s" % (r(doc()), r(doc(fwd="fail")), r(doc(probe=31)))
    return {"own_window": (got, "base=open own_expired=closed helper_expired=closed pong_31s=closed stale_4s=down "
                                "unknown=gone missing=down"),
            "forward": (fw, "base=open forward_fail=closed probe_31s=closed")}


def g_stop(prog):
    """--stop: the running tunnel tears down; --check then reads down."""
    p = tunnel(prog)
    sl = re.sub(r" build=\S+", "", verb(prog, "stop"))
    wait_for(lambda: p.poll() is not None, 5.0)
    return {"stop": ("%s %s check=%s" % (sl, gone_state(), re.sub(r" build=\S+", "", verb(prog, "check"))),
                     "SW-TUNNEL tcp stop done=yes fwd_sock=absent cred=absent master=gone helper_procs=0 "
                     "check=SW-TUNNEL tcp check up=no")}


GROUPS = {"consts": g_consts, "status": g_status, "contract": g_contract, "refuse": g_refuse,
          "bootstrap": g_bootstrap, "up": g_up, "b5": g_b5, "forward": g_forward, "drop": g_drop,
          "pdeath": g_pdeath, "closed": g_closed, "closebound": g_closebound, "wedge": g_wedge, "mode": g_mode,
          "stop": g_stop, "hostile": g_hostile, "own": g_own, "lcheck": g_lcheck, "rc": g_rc,
          "dumpable": g_dumpable, "cap": g_cap, "parser": g_parser, "dataprobe": g_dataprobe,
          "pcmd": g_pcmd, "envnl": g_envnl, "swap": g_swap, "g7": g_g7, "probe": g_probe,
          "envsplit": g_envsplit, "nonreg": g_nonreg, "stopstart": g_stopstart}
for _k in KIND_LINES:
    GROUPS["k" + _k] = kind_group(_k)

F_NONE = [('[self.a.ssh, "-F", "none", "-S", self.ctl, "-O", "forward", "-L",',
           '[self.a.ssh, "-S", self.ctl, "-O", "forward", "-L",', 1),
          ('[self.a.ssh, "-F", "none", "-S", self.ctl, "-O", "exit", self.a.jumpbox]',
           '[self.a.ssh, "-S", self.ctl, "-O", "exit", self.a.jumpbox]', 1)]
LCHECK = [("        why = listener_verdict([n for n, _i in rows], self.ctl, self.pinned)\n", "        return None\n", 1)]
# G3's layers, one edit each. A go-red that re-admits a channel kind removes EVERY layer
# that keeps that kind out, and its comment says how many that is.
A_FNONE = ('    argv = [ssh, "-F", "none", "-M", "-S", ctl]\n', '    argv = [ssh, "-M", "-S", ctl]\n', 1)
A_ENV = ("preexec_fn=pdeathsig, close_fds=True, env=ssh_env())", "preexec_fn=pdeathsig, close_fds=True)", 1)
_X11TUN = '            "ForwardX11=no", "ForwardX11Trusted=no", "Tunnel=no",\n            "GSSAPIDelegateCredentials=no",\n'
A_X11 = (_X11TUN, '            "Tunnel=no",\n            "GSSAPIDelegateCredentials=no",\n', 1)
A_TUN = (_X11TUN, '            "ForwardX11=no", "ForwardX11Trusted=no",\n            "GSSAPIDelegateCredentials=no",\n', 1)
A_GSS = ('\n            "GSSAPIDelegateCredentials=no",\n', "\n", 1)
A_AGENT = ('"StreamLocalBindUnlink=yes", "ForwardAgent=no",', '"StreamLocalBindUnlink=yes",', 1)
A_CLEAR = ('("ControlPersist=no", "ClearAllForwardings=yes", "ExitOnForwardFailure=yes",',
           '("ControlPersist=no", "ExitOnForwardFailure=yes",', 1)
_TAIL = '            "PermitLocalCommand=no", "RemoteCommand=none", "RequestTTY=no")\nHOP_OPTS'
A_LOCAL = (_TAIL, '            "RemoteCommand=none", "RequestTTY=no")\nHOP_OPTS', 1)
A_RCMD = (_TAIL, '            "PermitLocalCommand=no", "RequestTTY=no")\nHOP_OPTS', 1)
A_TTY = (_TAIL, '            "PermitLocalCommand=no", "RemoteCommand=none")\nHOP_OPTS', 1)
A_T = ('    return argv + ["-T", "--", alias, remote_cmd]\n', '    return argv + ["--", alias, remote_cmd]\n', 1)
A_PIN = ("    if pinned is not None and sorted(names) != pinned:\n", "    if False:\n", 1)
# F-3: the pinned socket inodes, a further layer behind the pinned names
A_INOPIN = ("        if why is None and self.pinned_ino is not None and sorted(i for _n, i in rows) != self.pinned_ino:\n",
            "        if False:\n", 1)
_PATHLINE = '                ino, _sp, path = p[6].partition(" ")  # the path: all that follows the inode\'s ONE space\n'
A_FIRSTWORD = (_PATHLINE, '                ino, path = (p[6].split() + [""])[:2]\n', 1)
# F-1: the refusal removed and the configured command passed as written, as first built (2 edits)
A_PCMD = [('    if (got.get("proxycommand") or ["none"])[0].strip().lower() != "none":\n'
           '        raise Fail("sshcfg:proxycommand")\n', '    out["proxycommand"] = got.get("proxycommand", [])\n', 1),
          ('        return via\n    return None\n', '        return via\n    pc = (res.get("proxycommand") or ["none"])[0]\n'
           '    return None if pc.lower() == "none" else pc\n', 1)]
A_OURCTL = ('    argv = [ssh, "-F", "none", "-M", "-S", ctl]\n', '    argv = [ssh]\n', 1)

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
     [('        res = probe(self.key, self.ssh.pid, nb, abort=self.starting_stopped)\n', '        res = "ok"\n', 1)]),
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
    # B-1 = F-A: -F none removed from the -O calls (the start-time listener check then catches it)
    ("no_F_none", "hostile.config", F_NONE),
    # TWO controls removed, to show what -F none alone keeps out: the leaked listeners on
    # both sides when the laptop listener check is not there to catch them
    ("no_F_none_no_lcheck", "hostile.config", F_NONE + LCHECK),
    # B-1: the operator's own session open first: without -F none the tunnel cannot start
    ("no_F_none_own", "own.first", F_NONE),
    # step 6b in the loop: the listener check removed
    ("no_listener_check", "lcheck.extra", LCHECK),
    # FL-1: PR_SET_PDEATHSIG removed (a held relay keeps the master and its forward)
    ("no_pdeathsig", "pdeath.relay", [("preexec_fn=pdeathsig, ", "", 1)]),
    # FL-2: the helper's window object stored verbatim (no whitelist)
    ("no_field_whitelist", "status.big_pong",
     [('            win = clean_window(f.get("window"))\n', '            win = f.get("window")\n', 1)]),
    # FL-2: the type check on the PONG's scope removed (the W2 code)
    ("no_type_checks", "status.wrong_type",
     [('scope_gen=clean_gen(f.get("scope"))', 'scope_gen=(f.get("scope") or {}).get("gen_id")', 1)]),
    # FL-2: the 64 KiB write refusal removed
    ("no_status_cap", "status.cap",
     [("        if len(data.encode()) > STATUS_MAX:\n            self.oversize = True              # FL-2: never written; the loop tears down\n            return\n", "", 1)]),
    # FL-2: helper_open no longer keyed on sw-tunnel's own window
    ("open_ignores_own_window", "contract.own_window",
     [('                   and own.get("expired") is False\n', "", 1)]),
    # FL-2: no PONG timeout (the W2 code)
    # (TWO controls removed, labelled: the data-path probe fires first on a wedged helper)
    ("no_pong_timeout_no_data_probe", "wedge.pong",
     [("            if now - self.pong_mono > PONG_MAX_S:\n", "            if False:\n", 1),
      ("                if not self.closing:\n", "                if False:\n", 1)]),
    # FL-2: CLOSE -> BYE unbounded
    ("no_bye_bound", "closebound.bye", [("            if self.closing and now >= self.close_dl:\n", "            if False:\n", 1)]),
    # FL-3: the mode checked at start only (the W2 code)
    ("mode_start_only", "mode.l3",
     [('                if not self.mode_ok():\n                    return "mode_changed"                  # FL-3: the mode left TCP-ONLY\n', "", 1)]),
    # FL-4 = I1: the bootstrap's leading newline removed
    ("no_rc_newline", "rc.partial", [('os.write(1,b"\\\\n")\n', "", 1)]),
    # F-D: PR_SET_DUMPABLE 0 removed from the bootstrap
    ("no_dumpable0", "dumpable.fd0", [("    import ctypes;ctypes.CDLL(None).prctl(4,0,0,0,0)\n", "    pass\n", 1)]),
    # ── G3: each channel kind re-admitted (every layer that keeps it out removed) ──
    # the forwards: -F none, ClearAllForwardings and the listener check (3 layers)
    ("readmit_forwards", "kfwd.only", [A_FNONE, A_CLEAR] + LCHECK),
    # X11: -F none, ForwardX11=no and the scrubbed environment's missing DISPLAY (3 layers)
    ("readmit_x11", "kx11.only", [A_FNONE, A_X11, A_ENV]),
    # the agent: -F none and ForwardAgent=no (2 layers)
    ("readmit_agent", "kagent.only", [A_FNONE, A_AGENT]),
    # a tun device: -F none, Tunnel=no and ClearAllForwardings, which ssh applies to the tun
    # request too (measured: with only the first two removed the reading did not move) (3 layers)
    ("readmit_tunnel", "ktun.only", [A_FNONE, A_TUN, A_CLEAR]),
    # GSSAPI delegation: -F none and GSSAPIDelegateCredentials=no (2 layers; config-level reading)
    ("readmit_gss", "kgss.only", [A_FNONE, A_GSS]),
    # a local command: -F none and PermitLocalCommand=no (2 layers)
    ("readmit_localcmd", "klocal.only", [A_FNONE, A_LOCAL]),
    # SetEnv: the deny-list build's one difference, -F none, is its ONLY layer
    ("deny_list_setenv", "kenv.only", [A_FNONE]),
    # SendEnv: -F none and the scrubbed environment (2 layers)
    ("readmit_sendenv", "kenv.only", [A_FNONE, A_ENV]),
    # a remote command: -F none and RemoteCommand=none (2 layers)
    ("readmit_remotecmd", "krcmd.only", [A_FNONE, A_RCMD]),
    # a pty: -F none, RequestTTY=no and -T (3 layers)
    ("readmit_tty", "ktty.only", [A_FNONE, A_TTY, A_T]),
    # a foreign ControlMaster/ControlPath: -F none and this program's own -M -S (2 layers, one edit)
    ("readmit_ctl", "kctl.only", [A_OURCTL]),
    # the environment alone: the master inherits the operator's desktop environment
    ("no_env_scrub", "hostile.config", [A_ENV]),
    # the capability control's jump hop reads the operator's config (-F none and its
    # PermitLocalCommand=no removed from the hop: 2 layers)
    ("hop_reads_config", "cap.jump",
     [('            argv = [ssh, "-F", "none"]\n', '            argv = [ssh]\n', 1),
      ('            "PermitLocalCommand=no", "RequestTTY=no")\n# the connection keys',
       '            "RequestTTY=no")\n# the connection keys', 1)]),
    # the agent socket not passed on: a key held only in the agent cannot authenticate
    ("no_identity_agent", "cap.agent_key",
     [('    opts.append("IdentityAgent=%s" % oq(ia))        # authentication only: ForwardAgent=no is fixed\n', "", 1)]),
    # a missing needed key not refused
    ("no_required_keys", "cap.missing_key",
     [('        if not out[k]:\n            raise Fail("sshcfg:missing:%s" % k)\n', "", 1)]),
    # FL-R1 = R-2: the unix path read as the line's next word (as first built)
    ("parser_first_word", "parser.fool",
     [A_FIRSTWORD]),
    # N-5: the path's leading space stripped (as first built)
    ("parser_strips_leading_space", "parser.fool",
     [(_PATHLINE, '                ino, path = (p[6].split(None, 1) + [""])[:2]\n', 1)]),
    # FL-R1 = R-2: any ctl.* name accepted, any number of them (as first built)
    ("ctl_prefix_any", "parser.fool",
     [("    for grp in (fwd, ctls):\n        if grp:\n            rest.remove(grp[0])\n",
       "    rest = [n for n in rest if n not in fwd and not n.startswith(cp)]\n", 1)]),
    # both of the above together (step 6b's reader as first built), on real ssh: the
    # space-named forward passes. The pinned set is a further layer and is removed too
    # (measured: with it in place neither of these two moved), and so are the pinned inodes
    # behind it (4 edits, labelled)
    ("listeners_as_first_built", "lcheck.space",
     [A_PIN, A_INOPIN, A_FIRSTWORD,
      ("    for grp in (fwd, ctls):\n        if grp:\n            rest.remove(grp[0])\n",
       "    rest = [n for n in rest if n not in fwd and not n.startswith(cp)]\n", 1)]),
    ("ctl_prefix_any_ssh", "lcheck.ctlprefix",          # and both pinned sets (3 edits, labelled)
     [A_PIN, A_INOPIN, ("    for grp in (fwd, ctls):\n        if grp:\n            rest.remove(grp[0])\n",
       "    rest = [n for n in rest if n not in fwd and not n.startswith(cp)]\n", 1)]),
    # R-5: the repeated data-path probe removed
    ("no_data_probe", "dataprobe.lo_down", [("                if not self.closing:\n", "                if False:\n", 1)]),
    # R-5 behind it: with the probe removed, the PONG timeout is what fires on a wedged helper
    ("no_data_probe_wedge", "wedge.pong", [("                if not self.closing:\n", "                if False:\n", 1)]),
    # R-5: helper_open no longer keyed on the data path's last probe
    ("open_ignores_forward", "contract.forward",
     [('                   and fw.get("state") == "ok" and ct is not None and now_t - ct <= PONG_MAX_S)\n', "                   )\n", 1)]),
    # G6: the dumpable warning not raised (the up line and the status file say nothing)
    ("no_dumpable_warn", "rc.preload",
     [('            self.warn.append("helper_dumpable" if nd is False else "helper_dumpable_unknown")\n',
       "            pass\n", 1)]),
    # F-1: a configured ProxyCommand passed as written (for the alias; for a jump hop)
    ("proxycommand_passed", "pcmd.plain", A_PCMD),
    ("proxycommand_passed_hop", "pcmd.hop", A_PCMD),
    # F-2: control-character variables no longer dropped from `ssh -G`'s environment
    ("no_env_drop", "envnl.forged",
     [("            if any(ord(c) < 32 or ord(c) == 127 for c in k + v):\n", "            if False:\n", 1)]),
    # F-3: the socket inodes behind the listeners' names not pinned
    ("no_inode_pin", "swap.rename", [A_INOPIN]),
    # F-4: ${VAR} in IdentityFile and CertificateFile passed on unexpanded
    ("no_env_expand", "g7.cert_env",
     [("            out[k] = [env_expand(k, v) for v in out[k]]\n", "            pass\n", 1)]),
    # G7: CertificateFile not carried
    ("no_certificate_file", "g7.cert_env",
     [('             ("stricthostkeychecking", "StrictHostKeyChecking", "one"),\n'
       '             ("certificatefile", "CertificateFile", "many"))\n',
       '             ("stricthostkeychecking", "StrictHostKeyChecking", "one"))\n', 1)]),
    # G7: an algorithm list carried even when it equals this ssh's own default
    ("algo_defaults_carried", "g7.cert_env",
     [("        if v is None or v == dflt.get(k):\n", "        if v is None:\n", 1)]),
    # G7: the algorithm lists not carried (and N-4: the failure then names its cause)
    ("no_algo_keys", "g7.cipher",
     [('            raise Fail("sshcfg:value:%s" % k)\n        out[k] = [v]\n',
       '            raise Fail("sshcfg:value:%s" % k)\n', 1)]),
    # N-4: the cause not read from ssh's stderr (every connection failure reads hello:none)
    ("cause_unnamed", "cap.no_agent", [(' or self.no_hello_cause()\n', ' or "none"\n', 1)]),
    # W2 finding 4: each variable's value checked for a ${, not the result (as first built)
    ("env_value_per_variable", "envsplit.split",
     [("        return x.replace(\"%\", \"%%\")\n    out = ENV_REF.sub(sub, v)\n    if \"${\" in out:\n",
       "        if \"${\" in x:\n            raise Fail(\"sshcfg:env_value:%s\" % key)\n"
       "        return x.replace(\"%\", \"%%\")\n    out = ENV_REF.sub(sub, v)\n    if False:\n", 1)]),
    # Shielding B-2: the dropped names written as a WARN on every start (as first built)
    ("env_drop_warn_routine", "envnl.unrelated",
     [("    t.digest, t.payload = digest, payload\n",
       "    t.digest, t.payload = digest, payload\n    if env_dropped():\n"
       "        sys.stderr.write(\"sw-tunnel: WARN: %d environment variable(s) hold a control character: %s\\n\"\n"
       "                         % (len(env_dropped()), \", \".join(env_dropped())))\n", 1)]),
    # W2 finding 2: the start's waits no longer look for a stop signal (as first built: the
    # await, the flush and the check before -O forward; the probe's abort is a separate go-red)
    ("no_start_signal_check", "stopstart.hello",
     [("        return self.stop_sig is not None and self.state == \"starting\"\n", "        return False\n", 1),
      ("        res = probe(self.key, self.ssh.pid, nb, abort=self.starting_stopped)\n",
       "        res = probe(self.key, self.ssh.pid, nb, abort=lambda: self.stop_sig is not None)\n", 1)]),
    # ... the start probe called without abort, as the pentest's cure left it
    ("start_probe_no_abort", "stopstart.probe",
     [("        res = probe(self.key, self.ssh.pid, nb, abort=self.starting_stopped)\n",
       "        res = probe(self.key, self.ssh.pid, nb)\n", 1)]),
    # ... keyed on `!= "up"` (the pentest's first try): it fires inside teardown
    ("signal_check_not_up", "stopstart.after_up",
     [("        return self.stop_sig is not None and self.state == \"starting\"\n",
       "        return self.stop_sig is not None and self.state != \"up\"\n", 1)]),
    # W2 finding 1: the not-regular refusal removed (a FIFO key path holds the start)
    ("no_nonregular_check", "nonreg.id",
     [('            if any(q is not None and not_regular(q) for q in paths):\n', '            if False:\n', 1)]),
    # ... with %-token paths skipped, as the pentest's measured cure did
    ("nonregular_skips_tokens", "nonreg.pct",
     [('                paths = [expand_path(ssh, argv, alias, env, v)]\n',
       '                paths = [None if "%" in v else expand_path(ssh, argv, alias, env, v)]\n', 1)]),
    # ... with only IdentityFile and CertificateFile checked, as the plan first named them
    ("nonregular_two_keys", "nonreg.ukh",
     [('    for k in FILE_KEYS:\n        for v in out.get(k, []):\n',
       '    for k in TOKEN_KEYS:\n        for v in out.get(k, []):\n', 1)]),
    # N-1: the probe's timeout applied to each read, not to the probe (as first built)
    ("probe_deadline_per_read", "probe.drip",
     [("        chal = recv_n(s, 4 + 2 * NONCE_LEN, end, abort)\n",
       "        s.settimeout(timeout)\n        chal = recv_n(s, 4 + 2 * NONCE_LEN)\n", 1)]),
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
        stop(SSHD2)
        stop(AGENT)
    sys.exit(rc)

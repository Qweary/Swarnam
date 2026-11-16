#!/usr/bin/env python3
"""tcp-helper-smoke.py -- the driver of tcp-helper-smoke.sh. It runs INSIDE the
namespace the wrapper creates (private user, mount, network and pid
namespaces; uid 0 is the invoking user, uids 1 and 2 two subordinate ids), so
nothing it starts can reach a real host or outlive it.

Topology, all rootless:
  L (the wrapper's netns, the laptop): this driver, the REAL sw-socks front
     (uid 2, standing in for swtcp) on 127.0.0.1:1080, and the SOCKS clients.
     /etc/hosts is a laptop fixture (split.test -> an in-scope address).
  J (ip netns J, the jumpbox): the REAL sw-tcp-helper (uid 1, the operator's
     jumpbox account) in its own mount namespace with a jumpbox fixture
     /etc/hosts, nsswitch "files dns" and resolv.conf -> 127.0.0.1, where a
     counting fixture DNS server answers (the resolver count is read there,
     never from the helper). Its own addresses: lo and 10.200.0.1/30; a dummy
     link drops SYNs to the filtered addresses; one address is `unreachable`.
     The forward stand-in also runs here: it listens on sw-socks.py's
     code-constant FWD_SOCK (a private /run) as uid 0 = operator_uid, its pid
     is the master_pid in the fixture TUNNEL_CRED (so the front's
     SO_PEERCRED check passes), and it relays each connection to the
     helper's 127.0.0.1 port, as the operator's ssh -L would. Unlike ssh's,
     this stand-in OUTLIVES the helper, the case Pentest N3 measured
     (imperson). The driver gives the helper the smoke's session KEY over
     stdin; data connections speak version 2 (DSock, frame, rrep).
  T (ip netns T, the competition): echo listeners that count accepts.
  SYN counters (AF_PACKET) on T's link and on J's lo read a connect AT THE
  TARGET: an accept count cannot see a SYN that is reset before its
  handshake completes (Shielding B1, Pentest HB1).

Every arm prints  ARM <group.sub> got="<reading>" want="<reading>" ok|MISMATCH
Every go-red applies ONE control removal to a scratch copy (under /run/m,
never the repo) of sw-tcp-helper.py (or, where named, sw-socks.py), runs that
arm's group against it and prints
  GORED <mutant> arm=<group.sub> landed=yes|NO clean="<r>" mutant="<r>" bites|DOES-NOT-BITE
`landed` is read from what ran: the helper's HELLO `build` (or, in process,
the module's BUILD; for the front, its status `build`) must be the sha256 of
the mutant file, which must differ from the clean file's. A mutant reading
that is `absent` or contains `error:` measured nothing and is DOES-NOT-BITE
by construction (gored_bites, as socks-smoke). Groups that need short
timers or small caps run a SHORT copy: the production file with only its
constants replaced (short()), derived from whichever file is under test; no
production knob exists.
Last line: TCP-HELPER-SMOKE verdict=PASS|FAIL arms=<n> mismatches=<n>
"""

import ast
import collections
import errno
import hashlib
import hmac
import importlib.util
import ipaddress
import json
import os
import random
import re
import select
import selectors
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

SOCK = "/run/swarnam-tcp/fwd.sock"
CRED = "/run/swarnam-tcp/tunnel.json"       # sw-socks.py's TUNNEL_CRED (code constant)
KEY = bytes(range(0x40, 0x60))              # the smoke's session key (test value)
L_REQ, L_REP = b"swarnam-l1-req\0", b"swarnam-l1-rep\0"


# ───────────────────────── forward stand-in mode ──────────────────────────

def fwd_main(path, port):
    """The operator's ssh -L stand-in: unix FWD_SOCK -> 127.0.0.1:port."""
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    ls = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    ls.bind(path)
    os.chmod(path, 0o666)
    ls.listen(4096)
    sys.stdout.write("FWD ready\n")
    sys.stdout.flush()

    def pump(a, b):
        try:
            while True:
                d = a.recv(65536)
                if not d:
                    break
                b.sendall(d)
        except OSError:
            pass
        try:
            b.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def one(c):
        try:
            t = socket.create_connection(("127.0.0.1", port), timeout=5)
            t.settimeout(None)
        except OSError:
            c.close()
            return
        th = threading.Thread(target=pump, args=(t, c), daemon=True)
        th.start()
        pump(c, t)
        th.join()
        c.close()
        t.close()
    while True:
        c, _ = ls.accept()
        threading.Thread(target=one, args=(c,), daemon=True).start()


if len(sys.argv) > 1 and sys.argv[1] == "--fwd":
    fwd_main(sys.argv[2], int(sys.argv[3]))
    sys.exit(0)

# ─────────────────────────────── setup ────────────────────────────────────

SRC = sys.argv[1]           # sw-socks.py, swwindow.py, swcommon.py, sw-tcp-helper.py, roe-lint.py
DEV = sys.argv[2]           # socks-client.py, tcp-helper-smoke.py
ONLY = set(sys.argv[3].split(",")) if len(sys.argv) > 3 and sys.argv[3] else None

G, M, D, FX, LOGS = "/run/g", "/run/m", "/run/d", "/run/fx", "/run/logs"
NS_J, NS_T = "/run/netns/J", "/run/netns/T"
TOKEN, SCOPE_F, CFG, STATUS = "/run/w/window.json", "/run/s/scope.json", "/run/c/cfg.json", "/run/st/status.json"
FRONT = ("127.0.0.1", 1080)
SELF = os.path.join(D, "tcp-helper-smoke.py")
DEFAULT_SCOPE = {"allow": ["198.51.100.0/24", "10.200.0.0/30"], "deny": ["198.51.100.66/32"],
                 "infra_tcp": ["192.0.2.5:7000"]}
T_ADDRS = ["198.51.100.10", "198.51.100.20", "198.51.100.30", "198.51.100.31", "198.51.100.40",
           "198.51.100.66", "198.51.100.77", "203.0.113.5", "192.0.2.5", "169.254.169.254",
           "198.51.100.12"]                  # .12: T's replies from it are blackholed (setup): a SYN never answered
SILENT = "198.51.100.12"
T_LISTEN = [("198.51.100.10", 8080), ("203.0.113.5", 8080), ("198.51.100.66", 8080),
            ("169.254.169.254", 80), ("198.51.100.30", 9100), ("198.51.100.31", 9100),
            ("198.51.100.40", 9200), ("198.51.100.77", 8080), ("192.0.2.5", 7000)]
J_LISTEN = [("127.0.0.2", 8080), ("10.200.0.1", 8080)]
JB_HOSTS = """127.0.0.1 localhost
169.254.169.254 floor.test
127.0.0.2 lvh.test
198.51.100.66 deny.test
198.51.100.10 target.test
203.0.113.5 offscope.test split.test
::ffff:198.51.100.66 mapped.test
::2 v6only.test
"""
LAP_HOSTS = "127.0.0.1 localhost\n198.51.100.10 split.test\n"
DNS_A = {"dnsname.test": ["198.51.100.10"],
         "multi.test": ["203.0.113.5", "198.51.100.66", "198.51.100.10"],
         "filtmulti.test": ["198.51.100.99", "198.51.100.97", "198.51.100.96"],
         "atsyn.test": ["198.51.100.99", "198.51.100.78"],        # filtered, then made local mid-request
         "nodata.test": [],
         # Pentest Part B ruling 2: the 17th answer is the only in-scope one
         "many.test": ["192.0.2.%d" % k for k in range(1, 17)] + ["198.51.100.10"],
         # 17 in-scope answers, the first one listening: one is cut by the 16-cap
         "capped17.test": ["198.51.100.10"] + ["198.51.100.%d" % (100 + k) for k in range(16)]}
# names answered over TCP only (UDP answers TC): more answers than a UDP reply holds (Pentest RN4).
# RAW_INSCOPE, the only in-scope answer, is distinct answer #301 on the wire (index 300), past the
# raw cap (Shielding N6); order.raw_cap reads where the jumpbox libc's sort puts it (Pentest PN4)
RAW_INSCOPE = "198.51.100.10"
DNS_BIG = {"big.test": (["192.0.2.%d" % k for k in range(256)] + ["203.0.113.%d" % k for k in range(44)]
                        + [RAW_INSCOPE] + ["192.0.2.%d" % k for k in range(10)])}   # 311 answers, 301 distinct
DNS_SLOW_S = 1.0


def sh(*a):
    subprocess.run(a, check=True, stdout=subprocess.DEVNULL)


def setup():
    sh("ip", "link", "set", "lo", "up")
    sh("mount", "-t", "tmpfs", "-o", "mode=0755", "none", "/run")
    for d, mode, uid in ((G, 0o755, 0), (M, 0o755, 0), (D, 0o755, 0), (FX, 0o755, 0),
                         ("/run/swarnam-tcp", 0o755, 0), ("/run/w", 0o755, 0), ("/run/s", 0o755, 0),
                         ("/run/c", 0o755, 0), ("/run/st", 0o755, 2), (LOGS, 0o777, 0),
                         ("/run/wdiff", 0o755, 0)):
        os.makedirs(d, exist_ok=True)
        os.chown(d, uid, uid)
        os.chmod(d, mode)
    for f in ("sw-socks.py", "swwindow.py", "swcommon.py", "sw-tcp-helper.py", "roe-lint.py", "sw-tunnel"):
        shutil.copyfile(os.path.join(SRC, f), os.path.join(G, f))
        os.chmod(os.path.join(G, f), 0o644)
    for f in ("socks-client.py", "tcp-helper-smoke.py"):
        shutil.copyfile(os.path.join(DEV, f), os.path.join(D, f))
        os.chmod(os.path.join(D, f), 0o644)
    for name, text in (("hosts", JB_HOSTS), ("nss", "hosts: files dns\n"),
                       ("resolv", "nameserver 127.0.0.1\noptions timeout:2 attempts:1\n"),
                       ("lap-hosts", LAP_HOSTS)):
        with open(os.path.join(FX, name), "w") as fh:
            fh.write(text)
        os.chmod(os.path.join(FX, name), 0o644)
    sh("mount", "--bind", os.path.join(FX, "lap-hosts"), "/etc/hosts")   # the laptop's view
    for n in ("J", "T"):
        sh("ip", "netns", "add", n)
    sh("ip", "link", "add", "vj", "netns", "J", "type", "veth", "peer", "name", "vt", "netns", "T")
    for n, dev, a in (("J", "vj", "10.200.0.1/30"), ("T", "vt", "10.200.0.2/30")):
        sh("ip", "-n", n, "link", "set", "lo", "up")
        sh("ip", "-n", n, "addr", "add", a, "dev", dev)
        sh("ip", "-n", n, "link", "set", dev, "up")
    for a in T_ADDRS:
        sh("ip", "-n", "T", "addr", "add", a + "/32", "dev", "lo")
    sh("ip", "-n", "T", "route", "add", "default", "via", "10.200.0.1")
    # SILENT (.12) is T's, but every reply from it (SYN-ACK or RST) is blackholed: a SYN to it is
    # never answered, so the jumpbox kernel retransmits it (the inflight arm, Pentest RN2)
    sh("ip", "-n", "T", "route", "add", "blackhole", "default", "table", "100")
    sh("ip", "-n", "T", "rule", "add", "from", SILENT, "lookup", "100", "pref", "100")
    for net in ("198.51.100.0/24", "203.0.113.0/24", "192.0.2.0/24", "169.254.169.254/32"):
        sh("ip", "-n", "J", "route", "add", net, "via", "10.200.0.2")
    sh("ip", "-n", "J", "link", "add", "dum0", "type", "dummy")
    sh("ip", "-n", "J", "link", "set", "dum0", "up")
    for a in ("198.51.100.99", "198.51.100.97", "198.51.100.96"):       # filtered: SYNs dropped
        sh("ip", "-n", "J", "route", "add", a + "/32", "dev", "dum0")
    sh("ip", "-n", "J", "route", "add", "unreachable", "198.51.100.98/32")


setup()
sys.path.insert(0, G)
import swwindow as W  # noqa: E402

_spec = importlib.util.spec_from_file_location("socks_client", os.path.join(D, "socks-client.py"))
SC = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(SC)


def sha(p):
    with open(p, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


CLEAN = os.path.join(G, "sw-tcp-helper.py")
CLEAN_FRONT = os.path.join(G, "sw-socks.py")
CLEAN_TUNNEL = os.path.join(G, "sw-tunnel")


def load_tunnel(path):
    """sw-tunnel as a module (no .py suffix): only its window_frame is used,
    THE mapping it sends the helper (diff.t21 pins it)."""
    from importlib.machinery import SourceFileLoader
    name = "tun_%s" % hashlib.sha256(path.encode()).hexdigest()[:10]
    mod = SourceFileLoader(name, path).load_module()
    STATE["runs"].append(("tunnel", path, mod.BUILD))
    return mod


def in_ns(path, fn):
    """fn() run on a thread that has joined netns `path` (sockets made there stay there)."""
    box = {}

    def run():
        fd = os.open(path, os.O_RDONLY)
        try:
            if hasattr(os, "setns"):
                os.setns(fd, os.CLONE_NEWNET)
            else:
                import ctypes
                if ctypes.CDLL(None, use_errno=True).setns(fd, 0x40000000) != 0:
                    raise OSError(ctypes.get_errno(), "setns")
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


# ────────────────────────────── fixtures ──────────────────────────────────

class Targets:
    """Echo listeners counting accepts and bytes, keyed (ns, addr, port)."""

    def __init__(self):
        self.acc, self.bytes, self.lock, self.socks, self.open = {}, {}, threading.Lock(), {}, {}
        for a in T_LISTEN:
            self.listen("T", a)
        for a in J_LISTEN:
            self.listen("J", a)

    def listen(self, ns, a):
        def mk():
            s = socket.socket()
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(a)
            s.listen(256)
            return s
        s = in_ns(NS_J if ns == "J" else NS_T, mk)
        k = (ns,) + a
        self.acc.setdefault(k, 0)
        self.bytes.setdefault(k, 0)
        self.socks[k] = s
        threading.Thread(target=self._accept, args=(s, k), daemon=True).start()

    def unlisten(self, ns, a):
        s = self.socks.pop((ns,) + a, None)
        if s is not None:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            s.close()

    def _accept(self, s, k):
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            with self.lock:
                self.acc[k] += 1
                self.open[k] = self.open.get(k, 0) + 1
            threading.Thread(target=self._echo, args=(c, k), daemon=True).start()

    def _echo(self, c, k):
        try:
            while True:
                b = c.recv(65536)
                if not b:
                    break
                with self.lock:
                    self.bytes[k] += len(b)
                c.sendall(b)
        except OSError:
            pass
        c.close()
        with self.lock:
            self.open[k] -= 1

    def live(self, ns, addr, port):
        """Target-side connections still open (the target leg)."""
        with self.lock:
            return self.open.get((ns, addr, port), 0)

    def a(self, ns, addr, port):
        with self.lock:
            return self.acc.get((ns, addr, port), 0)

    def b(self, ns, addr, port):
        with self.lock:
            return self.bytes.get((ns, addr, port), 0)


class DNS:
    """The jumpbox's fixture resolver on J's 127.0.0.1:53: A records from
    DNS_A, `rebind.test` alternating an in-scope and an off-limits answer,
    `slow<n>.test` answered after DNS_SLOW_S, every name in `timed` answered
    at the absolute CLOCK_BOOTTIME instant the arm set (its send instant kept
    in `sent`: the race arm's answer time is the fixture's, never the
    helper's), every other name NXDOMAIN.
    It COUNTS queries per name: the resolver count arms read it here.
    A DNS_BIG name is answered with TC over UDP and in full over TCP (the
    libc then retries over TCP, as for any answer too large for UDP)."""

    def __init__(self):
        def mk():
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind(("127.0.0.1", 53))
            t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            t.bind(("127.0.0.1", 53))
            t.listen(16)
            return s, t
        self.s, self.t = in_ns(NS_J, mk)
        self.q, self.lock = {}, threading.Lock()
        self.timed, self.sent = {}, {}           # name -> (boottime, [A]); name -> boottime sent
        self.tcp_q = 0
        threading.Thread(target=self._serve, daemon=True).start()
        threading.Thread(target=self._serve_tcp, daemon=True).start()

    def _serve_tcp(self):
        while True:
            try:
                c, _ = self.t.accept()
            except OSError:
                return
            threading.Thread(target=self._tcp_one, args=(c,), daemon=True).start()

    def _tcp_one(self, c):
        c.settimeout(5.0)
        try:
            while True:
                hdr = SC.recv_exact(c, 2, 5.0)
                if len(hdr) < 2:
                    break
                data = SC.recv_exact(c, struct.unpack(">H", hdr)[0], 5.0)
                name, qtype, qend = self._q(data)
                with self.lock:
                    self.q[name] = self.q.get(name, 0) + 1
                    self.tcp_q += 1
                ans = DNS_BIG.get(name)
                if ans is None:
                    ans = DNS_A.get(name)
                resp = self._resp(data, qend, qtype, ans, 0)
                c.sendall(struct.pack(">H", len(resp)) + resp)
        except OSError:
            pass
        c.close()

    @staticmethod
    def _q(data):
        off, labels = 12, []
        while data[off]:
            n = data[off]
            labels.append(data[off + 1:off + 1 + n].decode("ascii").lower())
            off += 1 + n
        return ".".join(labels), struct.unpack(">H", data[off + 1:off + 3])[0], off + 5

    @staticmethod
    def _resp(data, qend, qtype, ans, tc):
        rcode = 3 if ans is None else 0
        ans = (ans or []) if qtype == 1 else []
        rr = b"".join(b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 0, 4) + socket.inet_aton(a) for a in ans)
        return data[:2] + struct.pack(">HHHHH", 0x8180 | tc | rcode, 1, len(ans), 0, 0) + data[12:qend] + rr

    def count(self, name):
        with self.lock:
            return self.q.get(name, 0)

    def _serve(self):
        while True:
            try:
                data, peer = self.s.recvfrom(4096)
            except OSError:
                return
            try:
                self._one(data, peer)
            except Exception:
                pass

    def _one(self, data, peer):
        qid = data[:2]
        off, labels = 12, []
        while data[off]:
            n = data[off]
            labels.append(data[off + 1:off + 1 + n].decode("ascii").lower())
            off += 1 + n
        qend = off + 5
        name = ".".join(labels)
        qtype = struct.unpack(">H", data[off + 1:off + 3])[0]
        with self.lock:
            self.q[name] = self.q.get(name, 0) + 1
            nth = self.q[name]
        if name in DNS_BIG:                      # too big for UDP: TC, no answers; the libc retries over TCP
            self.s.sendto(self._resp(data, qend, qtype, [], 0x0200), peer)
            return
        delay, timed = 0.0, self.timed.get(name)
        if timed is not None:
            ans = timed[1]
        elif name == "rebind.test":
            ans = ["198.51.100.10"] if nth % 2 == 1 else ["203.0.113.5"]
        elif re.fullmatch(r"slow\d+\.test", name):
            ans, delay = ["198.51.100.10"], DNS_SLOW_S
        else:
            ans = DNS_A.get(name)
        rcode = 3 if ans is None else 0
        ans = (ans or []) if qtype == 1 else []
        rr = b"".join(b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 0, 4) + socket.inet_aton(a) for a in ans)
        resp = qid + struct.pack(">HHHHH", 0x8180 | rcode, 1, len(ans), 0, 0) + data[12:qend] + rr
        if timed is not None:
            def send():
                with self.lock:
                    self.sent[name] = bt()
                self.s.sendto(resp, peer)
            threading.Timer(max(0.0, timed[0] - bt()), send).start()
        elif delay:
            threading.Timer(delay, lambda: self.s.sendto(resp, peer)).start()
        else:
            self.s.sendto(resp, peer)


def bt():
    return time.clock_gettime(time.CLOCK_BOOTTIME)


class Sniffer:
    """SYN (no ACK) packets seen on one link (AF_PACKET), with the boottime
    they were seen at: a connect read AT THE TARGET, including one the
    helper resets before its handshake completes."""

    def __init__(self, ns_path, ifname):
        def mk():
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
            s.bind((ifname, 0))
            return s
        self.s = in_ns(ns_path, mk)
        self.syns, self.lock = [], threading.Lock()
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            try:
                d = self.s.recv(65536)
            except OSError:
                return
            t = bt()
            if len(d) < 34 or d[12:14] != b"\x08\x00" or d[23] != 6:
                continue
            tcp = 14 + (d[14] & 0x0F) * 4
            if len(d) < tcp + 14:
                continue
            fl = d[tcp + 13]
            if fl & 0x02 and not fl & 0x10:
                sp, dp = struct.unpack(">HH", d[tcp:tcp + 4])
                with self.lock:
                    self.syns.append((t, socket.inet_ntoa(d[26:30]), sp, socket.inet_ntoa(d[30:34]), dp))

    def n(self, dst, dport=None, after=None, before=None):
        """Distinct connections (src, sport, dst, dport) with a SYN seen in
        (after, before]: retransmits, and lo's two copies of one packet,
        count once."""
        with self.lock:
            return len({(src, sp, d, dp) for t, src, sp, d, dp in self.syns
                        if d == dst and (dport is None or dp == dport) and (after is None or t > after)
                        and (before is None or t <= before)})


TG = Targets()
DNSQ = DNS()
SNIFF_T = Sniffer(NS_T, "vt")            # the competition's link: every SYN the helper sends to T
SNIFF_JLO = Sniffer(NS_J, "lo")          # the jumpbox's lo: a SYN to an address local to the jumpbox
PROCS = []
STATE = {"runs": []}
LOGN = [0]


def first_line(p, timeout=8.0):
    r, _, _ = select.select([p.stdout], [], [], timeout)
    return p.stdout.readline().decode(errors="replace").strip() if r else ""


def logfile():
    LOGN[0] += 1
    return open(os.path.join(LOGS, "p%03d.log" % LOGN[0]), "wb")


def stop(p):
    if p is None or p.poll() is not None:
        return
    p.terminate()
    try:
        p.wait(3)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()


def stop_all():
    for p in PROCS:
        stop(p)
    PROCS.clear()
    try:
        os.unlink(SOCK)
    except FileNotFoundError:
        pass


def put(path, data, mode=0o644, uid=0):
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode())
    os.chown(tmp, uid, uid)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def other_pid():
    if "sleeper" not in STATE or STATE["sleeper"].poll() is not None:
        STATE["sleeper"] = subprocess.Popen(["sleep", "1800"])
    return STATE["sleeper"].pid


class Helper:
    """One real sw-tcp-helper in J, its stdout parsed, its stdin ours."""

    def __init__(self, prog, uid=1, nofile=256, no_ctypes=False, argv=("--listen", "tcp:127.0.0.1:0"), key=KEY,
                 boot=None):
        """no_ctypes: run the file through an exec bootstrap (as a stdin
        payload would be) with `import ctypes` made to fail. key: the L1
        session key sent as the first control frame (None: none sent)."""
        boot = NO_CTYPES_BOOT if no_ctypes else boot
        run = ('python3 -I -c "$1" "$0"' if boot else 'python3 -I "$0"') + "".join(" " + a for a in argv)
        script = ("mount --bind {fx}/hosts /etc/hosts && mount --bind {fx}/nss /etc/nsswitch.conf && "
                  "mount --bind {fx}/resolv /etc/resolv.conf && ulimit -Sn {n} && "
                  "exec setpriv --reuid={u} --regid={u} --clear-groups {run}").format(fx=FX, n=nofile, u=uid, run=run)
        err = logfile()
        self.p = subprocess.Popen(["nsenter", "--net=" + NS_J, "unshare", "--mount", "sh", "-c", script, prog,
                                   boot or ""], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err)
        err.close()
        PROCS.append(self.p)
        self.prog, self.frames, self.cv, self.n = prog, [], threading.Condition(), 0
        threading.Thread(target=self._read, daemon=True).start()
        self.hello = self.wait(lambda f: f.get("type") == "HELLO", 8.0) or {}
        if self.hello.get("build"):           # only a run that said HELLO shows what ran
            STATE["runs"].append(("helper", prog, self.hello.get("build")))
        self.nonce = self.hello.get("helper_nonce")
        if key is not None and self.hello:
            self.key_ack = self.send({"type": "KEY", "k": key.hex()}, of="KEY")
        self.port = int(self.hello["listen"].rsplit(":", 1)[1]) if self.hello.get("listen") else None
        self.fwd = None
        if self.port:
            err = logfile()
            self.fwd = subprocess.Popen(["nsenter", "--net=" + NS_J, "python3", "-I", SELF, "--fwd", SOCK,
                                         str(self.port)], stdout=subprocess.PIPE, stderr=err)
            err.close()
            PROCS.append(self.fwd)
            assert first_line(self.fwd) == "FWD ready"

    def _read(self):
        for line in self.p.stdout:
            try:
                f = json.loads(line.decode("ascii"))
            except ValueError:
                f = {"type": "_garbage", "line": line[:80].decode(errors="replace")}
            with self.cv:
                self.frames.append(f)
                self.cv.notify_all()
        with self.cv:
            self.frames.append({"type": "_EOF"})
            self.cv.notify_all()

    def wait(self, pred, timeout, start=0):
        end = time.monotonic() + timeout
        i = start
        with self.cv:
            while True:
                while i < len(self.frames):
                    if pred(self.frames[i]):
                        return self.frames[i]
                    i += 1
                left = end - time.monotonic()
                if left <= 0:
                    return None
                self.cv.wait(left)

    def raw(self, b):
        try:
            self.p.stdin.write(b)
            self.p.stdin.flush()
        except (OSError, ValueError):
            pass

    def send(self, d, of=None, timeout=3.0):
        mark = len(self.frames)
        self.raw(json.dumps(d).encode() + b"\n")
        if of is None:
            return None
        return self.wait(lambda f: f.get("type") in ("ACK", "REJECT", "REFUSED") and
                         (f.get("of") == of or f.get("type") == "REJECT"), timeout, mark)

    def ping(self, timeout=3.0):
        self.n += 1
        n, mark = self.n, len(self.frames)
        self.raw(json.dumps({"type": "PING", "n": n}).encode() + b"\n")
        return self.wait(lambda f: f.get("type") == "PONG" and f.get("n") == n, timeout, mark) or {}

    def counts(self):
        return self.ping().get("counts", {})

    def scope(self, sc=None, gen="g1"):
        d = dict(type="SCOPE", v=1, gen_id=gen, **(sc or DEFAULT_SCOPE))
        return self.send(d, of="SCOPE")

    def window(self, state="OPEN", rem=3600.0, eid="e1", frame=None):
        return self.send(frame or wopen(rem, eid, state), of="WINDOW")

    def close_stdin(self):
        try:
            self.p.stdin.close()
        except OSError:
            pass

    def bye(self, timeout=2.0):
        return self.wait(lambda f: f.get("type") == "BYE", timeout) or {}


NO_CTYPES_BOOT = ("import sys; sys.modules['ctypes'] = None; p = sys.argv[1]; sys.argv = sys.argv[1:]; "
                  "g = {'__name__': '__main__', '__file__': p}; exec(compile(open(p).read(), p, 'exec'), g)")

# as sw-tunnel's bootstrap does: PR_SET_DUMPABLE 0 first, then the file as a payload
NONDUMP_BOOT = ("import sys, ctypes; ctypes.CDLL(None).prctl(4, 0, 0, 0, 0); p = sys.argv[1]; "
                "sys.argv = sys.argv[1:]; "
                "g = {'__name__': '__main__', '__file__': p}; exec(compile(open(p).read(), p, 'exec'), g)")
# an interposed prctl that does nothing and answers 0 (what an rc file's LD_PRELOAD does, Pentest R-4)
NOOP_PRCTL_BOOT = ("import sys, ctypes\n_C = ctypes.CDLL\nclass _L:\n"
                   "    def __init__(s, *a, **k): s.__dict__['l'] = _C(*a, **k)\n"
                   "    def __getattr__(s, n): return (lambda *a: 0) if n == 'prctl' else getattr(s.l, n)\n"
                   "ctypes.CDLL = _L\nctypes.CDLL(None).prctl(4, 0, 0, 0, 0)\np = sys.argv[1]; sys.argv = sys.argv[1:]\n"
                   "g = {'__name__': '__main__', '__file__': p}; exec(compile(open(p).read(), p, 'exec'), g)")


def wopen(rem=3600.0, eid="e1", state="OPEN"):
    t = time.time()
    if state in ("OPEN", "CLOSING"):
        return {"type": "WINDOW", "state": state, "remaining_s": rem, "end_wall": t + rem,
                "laptop_wall_high": t, "extend_id": eid}
    if state == "ABSENT":
        return {"type": "WINDOW", "state": "ABSENT", "extend_id": eid}
    return {"type": "WINDOW", "state": state}


def helpers_alive():
    """Live (non-zombie) processes running any sw-tcp-helper copy."""
    n = 0
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open("/proc/%s/cmdline" % pid, "rb") as f:
                cmd = f.read()
            with open("/proc/%s/stat" % pid) as f:
                st = f.read().rsplit(")", 1)[1].split()[0]
        except OSError:
            continue
        if b"sw-tcp-helper" in cmd and st not in ("Z", "X"):
            n += 1
    return n


def tok_open(end_in=3600):
    now = int(time.time())
    put(TOKEN, json.dumps(W.mint("/run/w", (now - 60, now + end_in))))


def front_scope(sc=None, gen="g1"):
    d = dict(v=1, gen_id=gen, **(sc or DEFAULT_SCOPE))
    put(SCOPE_F, json.dumps(d))


def cred(master_pid, nonce, key=KEY):
    """sw-tunnel's credential as the front reads it (TUNNEL_CRED): owner the
    operator (uid 0 here), group 2 (the front's), 0640."""
    d = {"v": 1, "key": key.hex(), "master_pid": master_pid, "helper_nonce": nonce or "00" * 16}
    tmp = CRED + ".tmp"
    with open(tmp, "w") as f:
        f.write(json.dumps(d))
    os.chown(tmp, 0, 2)
    os.chmod(tmp, 0o640)
    os.replace(tmp, CRED)


def front(prog, master_pid, nonce=None, **over):
    """The real front; master_pid and the helper's nonce go into the
    credential (as sw-tunnel writes it), never into the config."""
    cred(master_pid, nonce)
    cfg = {"listen": "%s:%d" % FRONT, "exec_peer": "127.0.0.1", "scope": SCOPE_F, "window_token": TOKEN,
           "status": STATUS, "operator_uid": 0}
    cfg.update(over)
    try:
        os.unlink(STATUS)
    except FileNotFoundError:
        pass
    put(CFG, json.dumps(cfg))
    err = logfile()
    p = subprocess.Popen(["setpriv", "--reuid=2", "--regid=2", "--clear-groups", "python3", "-I", prog,
                          "--config", CFG], stdout=subprocess.PIPE, stderr=err)
    err.close()
    PROCS.append(p)
    p.line = first_line(p)
    if p.line.startswith("SW-SOCKS verdict=PASS"):
        STATE["runs"].append(("front", prog, status().get("build")))
    return p


def status():
    try:
        with open(STATUS) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def wait_status(pred, timeout=3.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        st = status()
        if st and pred(st):
            return st
        time.sleep(0.1)
    return status()


def up(hp, fp=None, sc=None, win=True, with_front=True, nofile=256):
    """A helper with SCOPE and an OPEN WINDOW pushed, and (by default) the
    real front in front of it with an open laptop token and the same scope."""
    h = Helper(hp, nofile=nofile)
    if sc is not False:
        h.scope(sc)
    if win:
        h.window()
    f = None
    if with_front:
        tok_open()
        front_scope(sc if sc else None)
        f = front(fp or CLEAN_FRONT, h.fwd.pid if h.fwd else other_pid(), h.nonce)
    return h, f


def via(host, port, name=True, timeout=12.0):
    """(rep, bnd, sock) through the real front; never raises."""
    try:
        return SC.connect(FRONT, host, port, name=name, timeout=timeout)
    except OSError:
        return "noconn", "-", None


class F:
    """A request (or raw bytes, or several pipelined) rendered on ONE data
    connection: an SWT2's MAC covers that connection's own SWC2 challenge, so
    it can only be computed once the challenge has arrived (DSock.sendall)."""

    def __init__(self, parts):
        self.parts = list(parts)

    def __add__(self, o):
        return F(self.parts + (o.parts if isinstance(o, F) else [o]))

    def __radd__(self, o):
        return F([o] + self.parts)

    def render(self, s):
        return b"".join(p(s) if callable(p) else p for p in self.parts)

    def cut(self, n):
        return F([lambda s, me=self: me.render(s)[:n]])


def swt2(s, atype, alen, body, port, seq, magic=b"SWT2", key=None, fnonce=None):
    """One SWT2 on DSock s: MAC over L_REQ, s's challenge and the frame."""
    fn = os.urandom(16) if fnonce is None else fnonce
    b = magic + struct.pack(">I", seq) + fn + bytes((atype, alen)) + body + struct.pack(">H", port)
    s.fnonces.append(fn)
    return b + hmac.new(KEY if key is None else key, L_REQ + s.challenge() + b, hashlib.sha256).digest()[:16]


def frame(atype, addr, port, seq=7, magic=b"SWT2", key=None, alen=None, fnonce=None):
    body = socket.inet_aton(addr) if atype == 1 and isinstance(addr, str) else (
        addr if isinstance(addr, bytes) else addr.encode())
    n = len(body) if alen is None else alen
    return F([lambda s: swt2(s, atype, n, body, port, seq, magic, key, fnonce)])


def frame_v1(atype, addr, port, seq=7):
    """A retired version-1 SWT1 (no challenge, no MAC): an unknown magic now (H5)."""
    body = socket.inet_aton(addr) if atype == 1 else (addr if isinstance(addr, bytes) else addr.encode())
    return b"SWT1" + struct.pack(">IBB", seq, atype, len(body)) + body + struct.pack(">H", port)


class DSock(socket.socket):
    """A data connection to the helper (through the forward, or straight to
    its port): the SWC2 challenge is read lazily, before the first rendered
    request or the first reply read; replies are checked by rrep."""

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.chal, self.fnonces = None, []

    def challenge(self):
        if self.chal is None:
            t = self.gettimeout()
            self.chal = SC.recv_exact(self, 36, 6.0 if t is None else t)
        return self.chal

    def sendall(self, data, *a):
        return super().sendall(data.render(self) if isinstance(data, F) else data, *a)


def rrep(s, timeout, key=None):
    """The first 14 bytes of the SWR2 on DSock s (the SWR1 layout: magic,
    seq, status, reason, resolved) when its MAC verifies over s's challenge
    and the first request's front nonce; b"" otherwise (none, short, or a
    MAC that does not verify, counted in RREP_BAD)."""
    if s.chal is None:
        s.chal = SC.recv_exact(s, 36, timeout)
    r = SC.recv_exact(s, 30, timeout)
    if len(r) < 30 or not s.fnonces:
        return b""
    m = hmac.new(KEY if key is None else key, L_REP + s.chal + s.fnonces[0] + r[:14], hashlib.sha256).digest()[:16]
    if not hmac.compare_digest(m, r[14:]):
        RREP_BAD[0] += 1
        return b""
    return r[:14]


RREP_BAD = [0]


def direct(data, timeout=6.0):
    """A request (F) or raw bytes to the helper through the forward; (status, reason, resolved) or None, and the socket."""
    s = DSock(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(SOCK)
        s.sendall(data)
    except OSError:
        return None, s
    r = rrep(s, timeout)
    if len(r) < 14 or r[:4] != b"SWR2":
        return None, s
    return (r[8], r[9], socket.inet_ntoa(r[10:14])), s


def dq(data, timeout=6.0):
    """'<status>/<reason>' (or 'none') for one direct frame; the socket closed."""
    r, s = direct(data, timeout)
    s.close()
    return "none" if r is None else "%d/%d" % (r[0], r[1])


def eof_time(s, timeout):
    t0 = time.monotonic()
    end = t0 + timeout
    while time.monotonic() < end:
        r, _, _ = select.select([s], [], [], max(0.0, end - time.monotonic()))
        if not r:
            return None
        try:
            if not s.recv(65536):
                return time.monotonic() - t0
        except OSError:
            return time.monotonic() - t0
    return None


def echo_ok(s):
    try:
        s.sendall(b"ping\n")
        return SC.recv_exact(s, 5, 2.0) == b"ping\n"
    except OSError:
        return False


def ring_dst(prefix, timeout=2.5):
    def hit(x):
        return [e for e in x.get("ring", []) if str(e.get("dst", "")).startswith(prefix)]
    st = wait_status(lambda x: bool(hit(x)), timeout)
    h = hit(st)
    return h[-1] if h else {}


def degenerate(reading):
    return (reading == "absent" or "error:" in reading
            or re.search(r"(^|[ =])absent( |$)", reading) is not None)


def gored_bites(landed, pairs):
    return bool(landed) and all(not degenerate(got) and got != want for got, want in pairs)


SHORT = [("\nSTALE_S = 120.0 ", "\nSTALE_S = 2.0 "), ("\nEXIT_STALE_S = 900.0 ", "\nEXIT_STALE_S = 6.0 "),
         ("\nEND_GRACE_S = 30.0 ", "\nEND_GRACE_S = 2.0 "), ("\nDATA_MAX = 768 ", "\nDATA_MAX = 8 "),
         ("\nBUSY_MAX = 64 ", "\nBUSY_MAX = 4 "), ("\nPREAUTH_MAX = 576 ", "\nPREAUTH_MAX = 6 "), ("\nDNS_THREADS = 8 ", "\nDNS_THREADS = 2 "),
         ("\nDNS_QUEUE_MAX = 64 ", "\nDNS_QUEUE_MAX = 2 "), ("\nDNS_RATE = 20.0 ", "\nDNS_RATE = 5.0 "),
         ("\nDNS_BURST = 40.0", "\nDNS_BURST = 10.0")]


def short(prog):
    """The file under test with ONLY its constants shortened (a scratch copy
    beside it; never a production knob)."""
    with open(prog) as f:
        s = f.read()
    for old, new in SHORT:
        if s.count(old) != 1:
            raise RuntimeError("short anchor %r count=%d" % (old.strip(), s.count(old)))
        s = s.replace(old, new)
    d = os.path.join(os.path.dirname(prog), "short")
    os.makedirs(d, exist_ok=True)
    p = os.path.join(d, "sw-tcp-helper.py")
    with open(p, "w") as f:
        f.write(s)
    os.chmod(d, 0o755)
    os.chmod(p, 0o644)
    return p


# ──────────────────────────────── groups ──────────────────────────────────

def g_sb3(hp, fp=None):
    """Pentest SB3 repro: a name resolving to a floor or a deny address is
    refused with 0 accepts at the target, even where the scope (an operator
    mistake) allows the floor net. N4 d precedence: floor+local is scope."""
    out = {}
    sc = dict(DEFAULT_SCOPE, allow=DEFAULT_SCOPE["allow"] + ["169.254.0.0/16"])
    h, f = up(hp, fp, sc=sc)

    def probe(name, port, key):
        a0 = TG.a(*key)
        rep, _b, s = via(name, port)
        if s:
            s.close()
        time.sleep(0.2)
        return "rep=%s acc=%d" % (rep, TG.a(*key) - a0)
    out["floor_name"] = (probe("floor.test", 80, ("T", "169.254.169.254", 80)), "rep=02 acc=0")
    out["deny_name"] = (probe("deny.test", 8080, ("T", "198.51.100.66", 8080)), "rep=02 acc=0")
    out["mapped_name"] = (probe("mapped.test", 8080, ("T", "198.51.100.66", 8080)), "rep=02 acc=0")
    r = probe("lvh.test", 8080, ("J", "127.0.0.2", 8080))
    e = ring_dst("lvh.test")
    out["floor_and_local"] = ("%s reason=%s" % (r, e.get("reason")), "rep=02 acc=0 reason=scope_denied/scope")
    a0 = TG.a("T", "198.51.100.10", 8080)
    rep, bnd, s = via("target.test", 8080)
    ok = echo_ok(s) if s else False
    if s:
        s.close()
    out["in_scope"] = ("rep=%s bnd=%s acc=%d echo=%s" % (rep, bnd, TG.a("T", "198.51.100.10", 8080) - a0,
                                                         "ok" if ok else "no"),
                       "rep=00 bnd=198.51.100.10:8080 acc=1 echo=ok")
    return out


def g_names(hp, fp=None):
    """T4, T4b (A2.3 directly: the laptop resolves split.test in scope, the
    jumpbox off-limits), T5 multi-address, N4 a (no second resolution), H3."""
    out = {}
    h, f = up(hp, fp)

    def acc(*k):
        return TG.a("T", *k)
    a203 = acc("203.0.113.5", 8080)
    rep, _b, s = via("offscope.test", 8080)
    s and s.close()
    time.sleep(0.2)
    out["t4"] = ("rep=%s acc203=%d" % (rep, acc("203.0.113.5", 8080) - a203), "rep=02 acc203=0")
    lap = socket.gethostbyname("split.test")
    a203, a10 = acc("203.0.113.5", 8080), acc("198.51.100.10", 8080)
    rep, _b, s = via("split.test", 8080)
    s and s.close()
    time.sleep(0.2)
    out["t4b"] = ("laptop=%s rep=%s acc203=%d acc10=%d" % (lap, rep, acc("203.0.113.5", 8080) - a203,
                                                           acc("198.51.100.10", 8080) - a10),
                  "laptop=198.51.100.10 rep=02 acc203=0 acc10=0")
    a203, a66, a10 = acc("203.0.113.5", 8080), acc("198.51.100.66", 8080), acc("198.51.100.10", 8080)
    rep, bnd, s = via("multi.test", 8080)
    s and s.close()
    time.sleep(0.2)
    out["t5"] = ("rep=%s bnd=%s acc203=%d acc66=%d acc10=%d" % (
        rep, bnd, acc("203.0.113.5", 8080) - a203, acc("198.51.100.66", 8080) - a66,
        acc("198.51.100.10", 8080) - a10), "rep=00 bnd=198.51.100.10:8080 acc203=0 acc66=0 acc10=1")
    q0, a203, a10 = DNSQ.count("rebind.test"), acc("203.0.113.5", 8080), acc("198.51.100.10", 8080)
    rep, bnd, s = via("rebind.test", 8080)
    s and s.close()
    time.sleep(0.2)
    out["n4a_no_reresolve"] = ("rep=%s acc10=%d acc203=%d queries=%d" % (
        rep, acc("198.51.100.10", 8080) - a10, acc("203.0.113.5", 8080) - a203,
        DNSQ.count("rebind.test") - q0), "rep=00 acc10=1 acc203=0 queries=1")
    # H3 numeric names: a BEHAVIOUR PIN, NOT A CONTROL (Shielding N4). On glibc
    # the helper's numeric path and ordinary getaddrinfo read every numeric
    # string identically with 0 DNS queries, and both end in H1 on the
    # IPv4Address that is connected (N4 a), so no mutant bites this reading;
    # it pins the behaviour only. Fires L-T1 if a jumpbox's libc is not glibc.
    q0 = DNSQ.count("0xc6.51.100.10") + DNSQ.count("0x7f.1")
    r1 = dq(frame(3, "0xc6.51.100.10", 8080))
    r2 = dq(frame(3, "0x7f.1", 8080))
    out["h3_numeric_pin"] = ("in_scope=%s floor=%s dns=%d" % (r1, r2, DNSQ.count("0xc6.51.100.10")
                                                              + DNSQ.count("0x7f.1") - q0),
                             "in_scope=0/0 floor=4/2 dns=0")
    # The part of the numeric path that IS a control: it spends no resolver
    # token, so a burst of more than DNS_BURST numeric names never draws
    # busy/rate (port 9: no listener, a target RST, status 1).
    n = 64
    socks = []
    for _ in range(n):
        s = DSock(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(8.0)
        s.connect(SOCK)
        socks.append(s)
    for s in socks:
        s.sendall(frame(3, "0xc6.51.100.10", 9))
    reps = collections.Counter()
    for s in socks:
        b = rrep(s, 8.0)
        reps["%d/%d" % (b[8], b[9]) if len(b) == 14 and b[:4] == b"SWR2" else "none"] += 1
        s.close()
    out["h3_numeric_burst"] = ("n=%d refused=%d busy_rate=%d other=%d" % (
        n, reps["1/0"], reps["5/6"], n - reps["1/0"] - reps["5/6"]), "n=64 refused=64 busy_rate=0 other=0")
    return out


def g_w5a(hp, fp=None):
    """T8 W5a, B5 unknown state, F4 no scope, FL6 monotone, CLOSED for life."""
    out = {}
    h = Helper(hp)
    h.scope()
    a0 = TG.a("T", "198.51.100.10", 8080)
    r = dq(frame(1, "198.51.100.10", 8080))
    time.sleep(0.2)
    out["none_yet"] = ("%s acc=%d" % (r, TG.a("T", "198.51.100.10", 8080) - a0), "4/1 acc=0")
    stop_all()
    h = Helper(hp)
    h.window()
    a0 = TG.a("T", "198.51.100.10", 8080)
    r = dq(frame(1, "198.51.100.10", 8080))
    time.sleep(0.2)
    out["f4_no_scope"] = ("%s acc=%d" % (r, TG.a("T", "198.51.100.10", 8080) - a0), "4/3 acc=0")
    stop_all()
    h = Helper(hp)
    h.scope()
    h.window(state="CLOSED")
    # T8 under a pushed CLOSED window, read at the resolver AND at the target.
    # The name case reads syn=0 even with every window check before the SYN
    # removed: the SAME loop pass's housekeeping (Tier B close_all) answers the
    # pending resolution before its answer comes back. That is the loop order,
    # not the tick. So the connect reading is the atype-1 request below,
    # counted in SYNs at the target (Shielding N1, Pentest N1).
    q0, a0, m = DNSQ.count("dnsname.test"), TG.a("T", "198.51.100.10", 8080), bt()
    r = dq(frame(3, "dnsname.test", 8080))
    time.sleep(0.4)
    out["t8"] = ("%s resolves=%d syn=%d acc=%d" % (r, DNSQ.count("dnsname.test") - q0,
                                                   SNIFF_T.n("198.51.100.10", 8080, after=m),
                                                   TG.a("T", "198.51.100.10", 8080) - a0),
                 "4/1 resolves=0 syn=0 acc=0")
    a0, m = TG.a("T", "198.51.100.10", 8080), bt()
    r = dq(frame(1, "198.51.100.10", 8080))
    time.sleep(0.4)
    out["t8_addr"] = ("%s syn=%d acc=%d" % (r, SNIFF_T.n("198.51.100.10", 8080, after=m),
                                            TG.a("T", "198.51.100.10", 8080) - a0), "4/1 syn=0 acc=0")
    stop_all()
    for state, sub in (("WEIRD", "b5_unknown"), ("MISSING", "b5_missing"), (None, "malformed")):
        h = Helper(hp)
        h.scope()
        h.window()
        r, s = direct(frame(1, "198.51.100.30", 9100))
        if state is None:
            h.send({"type": "WINDOW", "state": "OPEN", "remaining_s": 60, "end_wall": time.time() + 60,
                    "laptop_wall_high": time.time()}, of="WINDOW")          # no extend_id
        else:
            h.send({"type": "WINDOW", "state": state}, of="WINDOW")
        t = eof_time(s, 2.0)
        s.close()
        new = dq(frame(1, "198.51.100.10", 8080))
        h.window()
        again = dq(frame(1, "198.51.100.10", 8080))
        out[sub] = ("open=%s eof=%s new=%s reopen=%s" % ("none" if r is None else "%d/%d" % r[:2],
                                                         "yes" if t is not None else "no", new, again),
                    "open=0/0 eof=yes new=4/1 reopen=0/0")
        stop_all()
    h = Helper(hp)
    h.scope()
    h.window(rem=1.5, eid="e1")
    h.window(rem=3600.0, eid="e1")
    time.sleep(2.0)
    same = dq(frame(1, "198.51.100.10", 8080))
    stop_all()
    h = Helper(hp)
    h.scope()
    h.window(rem=1.5, eid="e1")
    h.window(rem=3600.0, eid="e2")
    time.sleep(2.0)
    new = dq(frame(1, "198.51.100.10", 8080))
    out["fl6_monotone"] = ("same_id=%s new_id=%s" % (same, new), "same_id=4/1 new_id=0/0")
    stop_all()
    h = Helper(hp)
    h.scope()
    h.window()
    h.window(state="CLOSED")
    h.window(eid="e2")
    closed = dq(frame(1, "198.51.100.10", 8080))
    stop_all()
    h = Helper(hp)
    h.scope()
    h.window(rem=1.0)
    time.sleep(1.4)
    h.window(eid="e2")
    passed = dq(frame(1, "198.51.100.10", 8080))
    out["closed_for_life"] = ("closed_then_open=%s passed_then_extend=%s" % (closed, passed),
                              "closed_then_open=4/1 passed_then_extend=4/1")
    return out


def g_tierb(hp, fp=None):
    """T9: the helper's own timer closes an open relay at its deadline (the
    laptop token stays open, so only the helper can close it)."""
    out = {}
    h, f = up(hp, fp, win=False)
    h.window(rem=3.0)
    t0 = time.monotonic()
    rep, _b, s = via("198.51.100.30", 9100, name=False)
    t = eof_time(s, 6.0) if s else None
    el = time.monotonic() - t0                 # from the WINDOW push to the relay's EOF
    if s:
        s.close()
    time.sleep(0.3)
    tgt = TG.live("T", "198.51.100.30", 9100)
    rep2, _b2, s2 = via("198.51.100.10", 8080, name=False)
    s2 and s2.close()
    c = h.counts()
    timers = "yes" if c.get("timer_fired_boot", 0) >= 1 else "no"
    ontime = "ontime" if (t is not None and 2.5 <= el <= 3.8) else ("none" if t is None else "late:%.1f" % el)
    out["t9"] = ("rep=%s eof=%s target_leg_open=%d after=%s timer_fired=%s tier_b=%s" % (
        rep, ontime, tgt, rep2, timers, h.hello.get("tier_b")),
        "rep=00 eof=ontime target_leg_open=0 after=02 timer_fired=yes tier_b=timerfd:boottime+realtime")
    stop_all()
    h = Helper(hp, no_ctypes=True)                  # tick-only Tier B, reported (FL8)
    h.scope()
    h.window(rem=2.0)
    t0 = time.monotonic()
    r, s = direct(frame(1, "198.51.100.30", 9100))
    t = eof_time(s, 4.0)
    el = time.monotonic() - t0
    s.close()
    out["no_ctypes_tick"] = ("open=%s eof=%s tier_b=%s build_ok=%s" % (
        "none" if r is None else "%d/%d" % r[:2], "ontime" if (t is not None and 1.7 <= el <= 2.8) else
        ("none" if t is None else "%.1f" % el), h.hello.get("tier_b"),
        "yes" if h.hello.get("build") == sha(hp) else "no"), "open=0/0 eof=ontime tier_b=tick build_ok=yes")
    return out


RACE_N, RACE_TRIALS = 7, 3


def g_race(hp, fp=None):
    """Shielding B1 = Pentest HB1, the deadline race, TICK-ONLY (ctypes
    blocked, as tierb.no_ctypes_tick). RACE_N names are admitted 1 s before
    the window deadline D, and the fixture sends their answers just AFTER D
    (D+15 ms to D+135 ms, the send instant kept by the fixture). The loop
    handles resolver results before its housekeeping, so without the window
    check at the SYN the first late answer reaches connect_ex before Tier B
    runs. Read at the target: SYNs on T's link to the addresses whose answer
    was sent after D; want 0.
    A control name answered 80 ms BEFORE D must still connect (capability
    kept, and the counter is seen to see a SYN). Its wake also sets the tick
    phase: the next idle housekeeping falls about 170 ms after D, after every
    late answer, so the reading does not depend on where the tick happens to
    fall. A timerfd-mode variant under relay load is NOT armed: its go-red
    reads SYNs after D only some of the time (Pentest race_load: 1, 2, 0, 3,
    1), so it cannot be made deterministic.
    It runs a CLAMP-FREE copy of the file under test (noclamp()). With the
    RN2 clamp, tick-mode housekeeping runs AT D and answers every pending
    resolution window before a late answer comes back, so the clamp alone
    closes this race in tick mode and would mask the check this arm is for.
    Each control is armed on its own: this arm the SYN-time window check,
    inflight.tick the clamp.
    same_pass (Shielding N2) arms the same check on the file under test
    itself, clamp included, in both Tier B modes (same_pass())."""
    out = {"same_pass": same_pass(hp)}
    hp = noclamp(hp)
    names = ["race%d.test" % k for k in range(RACE_N)]
    addrs = {n: "198.51.100.%d" % (150 + k) for k, n in enumerate(names)}
    post_ans = syn = ctl_syn = at_syn = 0
    ctl_reps, post_reps, tiers = collections.Counter(), collections.Counter(), set()
    for trial in range(RACE_TRIALS):
        h = Helper(hp, no_ctypes=True)
        tiers.add(str(h.hello.get("tier_b")))
        h.scope()
        h.window(rem=2.0, eid="r%d" % trial)
        w = h.ping().get("window", {})
        D = bt() + min(w["boot_left"], w["wall_left"])
        with DNSQ.lock:
            DNSQ.timed.clear()
            DNSQ.sent.clear()
            DNSQ.timed["racectl.test"] = (D - 0.080, ["198.51.100.10"])
            for k, n in enumerate(names):
                DNSQ.timed[n] = (D + 0.015 + 0.020 * k, [addrs[n]])
        mark = bt()
        while bt() < D - 1.0:
            time.sleep(0.005)
        socks = []
        for i, n in enumerate(["racectl.test"] + names):
            s = DSock(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(3.0)
            s.connect(SOCK)
            s.sendall(frame(3, n, 8080, seq=100 + i))
            socks.append((n, s))
        while bt() < D + 0.6:
            time.sleep(0.01)
        for n, s in socks:
            b = rrep(s, 1.5)
            rep = "%d/%d" % (b[8], b[9]) if len(b) == 14 and b[:4] == b"SWR2" else "none"
            (ctl_reps if n == "racectl.test" else post_reps)[rep] += 1
            s.close()
        with DNSQ.lock:
            sent = dict(DNSQ.sent)
        for n in names:
            if sent.get(n, 0) > D:
                post_ans += 1
                syn += SNIFF_T.n(addrs[n], 8080, after=mark)
        if sent.get("racectl.test", D) < D:
            ctl_syn += SNIFF_T.n("198.51.100.10", 8080, after=mark)
        at_syn += 1 if h.counts().get("refused_window_at_syn", 0) >= 1 else 0
        stop_all()
    with DNSQ.lock:
        DNSQ.timed.clear()

    def show(cn):
        return ",".join("%sx%d" % kv for kv in sorted(cn.items()))
    n = RACE_TRIALS
    out["deadline_tick"] = (
        "trials=%d tier_b=%s post_answers=%d syn_after_D=%d ctl_syn=%d ctl=%s post=%s at_syn=%d/%d" % (
            n, "+".join(sorted(tiers)), post_ans, syn, ctl_syn, show(ctl_reps), show(post_reps), at_syn, n),
        "trials=%d tier_b=tick post_answers=%d syn_after_D=0 ctl_syn=%d ctl=0/0x%d post=4/1x%d at_syn=%d/%d" % (
            n, RACE_N * n, n, n, RACE_N * n, n, n))
    return out


SAME_PASS_TRIALS, SAME_PASS_ADDR = 3, "198.51.100.20"
PING_BURST = b'{"type":"PING"}\n' * 4000          # 64,000 bytes: one os.read(0, 65536) by the helper


def same_pass(hp):
    """Shielding N2 (its probe_busy), on the file under test ITSELF, in both
    Tier B modes, 3 trials each: a name is admitted at D-1 s and the fixture
    sends its answer at D+10 ms. At D-20 ms, 64,000 bytes of PING lines go
    to stdin, which keeps one loop pass busy across D, so the answer is
    handled in that pass, before its housekeeping. The SYN-time window check
    is then the only control between the answer and a SYN: want at_syn=3
    (refused window_at_syn) and syn_after_D=0 per mode, read at the target.
    It self-evidences: an answer handled after housekeeping instead reads
    at_syn below 3 (a loud failure, never a false pass)."""
    parts = []
    for tick in (True, False):
        tot, reps, tiers = collections.Counter(), collections.Counter(), set()
        for k in range(SAME_PASS_TRIALS):
            name = "same%d%s.test" % (k, "t" if tick else "f")
            h = Helper(hp, no_ctypes=tick)
            tiers.add(str(h.hello.get("tier_b")).split(":")[0])
            h.scope()
            h.window(rem=2.0, eid="sp%d" % k)
            w = h.ping().get("window", {})
            D = bt() + min(w["boot_left"], w["wall_left"])
            with DNSQ.lock:
                DNSQ.timed[name] = (D + 0.010, [SAME_PASS_ADDR])
                DNSQ.sent.pop(name, None)
            while bt() < D - 1.0:
                time.sleep(0.005)
            c0 = h.counts()
            s = DSock(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(3.0)
            s.connect(SOCK)
            s.sendall(frame(3, name, 8080, seq=77))
            while bt() < D - 0.020:
                time.sleep(0.001)
            h.raw(PING_BURST)
            while bt() < D + 0.8:
                time.sleep(0.01)
            b = rrep(s, 1.5)
            s.close()
            reps["%d/%d" % (b[8], b[9]) if len(b) == 14 and b[:4] == b"SWR2" else "none"] += 1
            time.sleep(0.2)
            c1 = h.counts()
            with DNSQ.lock:
                sent = DNSQ.sent.get(name, 0)
            tot["answer_after_D"] += 1 if sent > D else 0
            tot["syn_after_D"] += SNIFF_T.n(SAME_PASS_ADDR, 8080, after=D)
            tot["at_syn"] += c1.get("refused_window_at_syn", 0) - c0.get("refused_window_at_syn", 0)
            stop_all()
        with DNSQ.lock:
            DNSQ.timed.clear()
        parts.append("%s:at_syn=%d,syn_after_D=%d,answer_after_D=%d,reply=%s" % (
            "+".join(sorted(tiers)), tot["at_syn"], tot["syn_after_D"], tot["answer_after_D"],
            ",".join("%sx%d" % kv for kv in sorted(reps.items()))))
    n = SAME_PASS_TRIALS
    return (" ".join(parts), "tick:at_syn=%d,syn_after_D=0,answer_after_D=%d,reply=4/1x%d "
            "timerfd:at_syn=%d,syn_after_D=0,answer_after_D=%d,reply=4/1x%d" % (n, n, n, n, n, n))


FI_EDIT = ('        self.counts["local_checks"] += 1\n',
           '        self.counts["local_checks"] += 1\n'
           '        if str(a) == "198.51.100.13":               # FAULT INJECTION (smoke copy only): slow netlink\n'
           '            self.counts["fi_slow"] += 1\n'
           '            time.sleep(0.3)\n')


CLAMP_EDIT = ("            if not self.timers.fds:                  # tick mode: wake AT the next deadline (Pentest RN2)\n",
              "            if False:\n")


def derive(prog, edit, sub):
    """The file under test with ONE edit, as a scratch copy beside it (as
    short() makes; never the shipped code and never a production knob)."""
    with open(prog) as f:
        s = f.read()
    if s.count(edit[0]) != 1:
        raise RuntimeError("%s anchor count=%d" % (sub, s.count(edit[0])))
    s = s.replace(edit[0], edit[1])
    d = os.path.join(os.path.dirname(prog), sub)
    os.makedirs(d, exist_ok=True)
    p = os.path.join(d, "sw-tcp-helper.py")
    with open(p, "w") as f:
        f.write(s)
    os.chmod(d, 0o755)
    os.chmod(p, 0o644)
    return p


def inject(prog):
    """ONE fault injected: is_local sleeps 0.3 s, under NETLINK_S, for
    198.51.100.13, modelling a netlink that answers slowly. Counted fi_slow,
    so a run shows the injection landed."""
    return derive(prog, FI_EDIT, "fi")


def noclamp(prog):
    """The tick-mode select clamp (RN2) taken out, so the race arm reads the
    SYN-time window check ALONE (the clamp is armed by inflight.tick)."""
    return derive(prog, CLAMP_EDIT, "noclamp")


def g_nlslow(hp, fp=None):
    """Pentest RN1 = Shielding R1, by fault injection (Pentest nlslow): the
    window is read LAST at the SYN, after the netlink lookup. An atype-1
    request for .13 is sent at D-0.45 s; each of its two lookups (check time,
    then the SYN) takes 0.3 s, so the SYN-time lookup ends at about D+0.15 s.
    Window last: refused window_at_syn, 0 SYNs after D. Window first (the
    go-red): the clock is read at D-0.15 s, so the SYN leaves at D+0.15 s.
    Both Tier B modes, 2 trials each. Read at the target (T's link)."""
    fi = inject(hp)
    syn = slow = at_syn = 0
    reps, tiers = collections.Counter(), set()
    for trial, tick in enumerate((True, True, False, False)):
        h = Helper(fi, no_ctypes=tick)
        tiers.add(str(h.hello.get("tier_b")).split(":")[0])
        h.scope()
        h.window(rem=2.0, eid="n%d" % trial)
        w = h.ping().get("window", {})
        D = bt() + min(w["boot_left"], w["wall_left"])
        while bt() < D - 0.45:
            time.sleep(0.002)
        reps[dq(frame(1, "198.51.100.13", 8080), timeout=4.0)] += 1
        time.sleep(0.3)
        syn += SNIFF_T.n("198.51.100.13", 8080, after=D)
        c = h.counts()
        slow += c.get("fi_slow", 0)
        at_syn += 1 if c.get("refused_window_at_syn", 0) >= 1 else 0
        stop_all()
    show = ",".join("%sx%d" % kv for kv in sorted(reps.items()))
    return {"fi": ("trials=4 tier_b=%s fi_slow=%d syn_after_D=%d at_syn=%d/4 reply=%s" % (
        "+".join(sorted(tiers)), slow, syn, at_syn, show),
        "trials=4 tier_b=tick+timerfd fi_slow=8 syn_after_D=0 at_syn=4/4 reply=4/1x4")}


INFLIGHT_TRIALS, INFLIGHT_EPS = 5, 0.020


def g_inflight(hp, fp=None):
    """Pentest RN2, TICK MODE (ctypes blocked): an in-window connect whose
    SYN is never answered (SILENT: T blackholes every reply from it) is in
    flight across the window deadline D. The SYN leaves at D-0.95 s, so the
    kernel's first retransmit (initial RTO 1 s) is due at about D+50 ms
    (Pentest measured D+67 to D+80 ms). A dummy connect at D-0.83 s sets the
    tick phase, so an UNclamped select(TICK_S) next wakes at about D+0.17 s,
    after that retransmit; the clamped select wakes AT D and housekeeping
    resets the leg (SO_LINGER 0) before it.
    Reading: SYNs to SILENT leaving after D + INFLIGHT_EPS (20 ms), counted on
    T's link (Sniffer.n: one per connection, so a retransmit counts as its
    connection). Epsilon: the clamp's teardown is at D plus the selector's
    1 ms ceiling plus one loop pass (the reply's arrival at the client, after
    the forward stand-in, is read as `teardown` and must be within it), and
    the earliest retransmit is 50 ms after D by construction; 20 ms sits
    between them. The in-window SYN itself is the counter's control."""
    pre = post = on_time = 0
    reps, tiers, worst, late = collections.Counter(), set(), 0.0, []
    for trial in range(INFLIGHT_TRIALS):
        h = Helper(hp, no_ctypes=True)
        tiers.add(str(h.hello.get("tier_b")))
        h.scope()
        h.window(rem=2.0, eid="f%d" % trial)
        w = h.ping().get("window", {})
        D = bt() + min(w["boot_left"], w["wall_left"])
        T0 = D - 0.95
        while bt() < T0:
            time.sleep(0.002)
        m = bt()
        s = DSock(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(4.0)
        s.connect(SOCK)
        s.sendall(frame(1, SILENT, 8080, seq=11))
        while bt() < T0 + 0.12:
            time.sleep(0.002)
        d = DSock(socket.AF_UNIX, socket.SOCK_STREAM)      # sets the tick phase
        d.connect(SOCK)
        d.close()
        b = rrep(s, 4.0)
        t_rep = bt()
        s.close()
        reps["%d/%d" % (b[8], b[9]) if len(b) == 14 and b[:4] == b"SWR2" else "none"] += 1
        while bt() < T0 + 1.6:                     # past the first retransmit, before the second (T0+3 s)
            time.sleep(0.01)
        pre += SNIFF_T.n(SILENT, 8080, after=m, before=D)
        post += SNIFF_T.n(SILENT, 8080, after=D + INFLIGHT_EPS)
        with SNIFF_T.lock:
            late += [round((t - D) * 1000, 1) for t, _s, _sp, dd, dp in SNIFF_T.syns
                     if dd == SILENT and dp == 8080 and t > D]
        worst = max(worst, t_rep - D)
        on_time += 1 if t_rep - D <= INFLIGHT_EPS else 0
        stop_all()
    n = INFLIGHT_TRIALS
    log_line("inflight teardown_worst_ms=%.1f syn_after_D_ms=%s" % (worst * 1000, ",".join(map(str, late)) or "-"))
    return {"tick": ("trials=%d tier_b=%s syn_in_window=%d syn_after_D+eps=%d teardown_le_eps=%d/%d reply=%s" % (
        n, "+".join(sorted(tiers)), pre, post, on_time, n, ",".join("%sx%d" % kv for kv in sorted(reps.items()))),
        "trials=%d tier_b=tick syn_in_window=%d syn_after_D+eps=0 teardown_le_eps=%d/%d reply=4/1x%d" % (
            n, n, n, n, n))}


def log_line(s):
    """An INFO line (not an arm): a measured value the report quotes."""
    print("INFO %s" % s)
    sys.stdout.flush()


class FakeClock:
    """A realtime the arm can set back or forward (time.time() + off); every
    other function of the time module is the real one."""

    def __init__(self):
        self.off = 0.0

    def __getattr__(self, k):
        return getattr(time, k)

    def time(self):
        return time.time() + self.off


def clamp_obj(HM):
    """The helper object the clamp reads (window, start, counters), without
    sockets: tick_timeout() and next_deadline() as the loop calls them."""
    o = object.__new__(HM.Helper)
    o.window, o.started, o.counts = HM.Window(), HM.now(), collections.Counter()
    return o


def wframe(rem, lwh_off=0.0, wall=None):
    w = time.time() if wall is None else wall
    return {"type": "WINDOW", "state": "OPEN", "remaining_s": rem, "end_wall": w + rem + lwh_off,
            "laptop_wall_high": w, "extend_id": "c1"}


def cpu_s(pid):
    with open("/proc/%d/stat" % pid) as f:
        x = f.read().rsplit(")", 1)[1].split()
    return (int(x[11]) + int(x[12])) / os.sysconf("SC_CLK_TCK")


# Shielding N5: ONE raise in next_deadline, once the window is known (fault injection, smoke copy only)
CLAMP_FI = ("        w = self.window\n        ds = self._life(t)\n",
            "        w = self.window\n"
            "        if w.known and not getattr(self, \"_fi_raised\", False):   # FAULT INJECTION (smoke copy only)\n"
            "            self._fi_raised = True\n"
            "            raise RuntimeError(\"fault injection: clamp\")\n"
            "        ds = self._life(t)\n")
CLAMP_CPU_S = 0.15


def g_clamp(hp, fp=None):
    """Tick mode's select clamp (tick_timeout / next_deadline), on the file
    under test. In process:
      passed_unlatched (Shielding N1 = Pentest PN1): a boottime deadline, and
        separately a wall deadline, that passed after housekeeping's clock
        read and are not yet latched give a wait of 0, not TICK_S.
      frozen_highwater (Pentest PN2): the realtime high-water reached the
        wall deadline less 100 us, then realtime was set back 30 s. The real
        selector waits on the clamp for 0.5 s; few wakes, not one every
        ~1 ms (Pentest clamp.out: 435 in 0.5 s at the high-water conversion).
    A real helper, ctypes blocked (tick mode):
      spin: the window expires (0.5 s), then the helper's CPU seconds over
        an idle 1.5 s from 0.8 s: under CLAMP_CPU_S (Shielding measured 0.000
        for the kept-passed filter, and 1.500 with latched deadlines kept).
      error (Shielding N5): a scratch copy whose next_deadline raises ONCE
        after the window is known; the helper counts clamp_error=1 and keeps
        serving (a request answered 0/0 afterwards)."""
    out = {}
    HM = load_helper(hp)
    o = clamp_obj(HM)
    o.window.update(wframe(5.0), HM.now(), time.time())
    o.window.boot_dl = HM.now() - 0.001
    boot = o.tick_timeout()
    lat = [o.window.latched]
    o = clamp_obj(HM)
    o.window.update(wframe(3600.0), HM.now(), time.time())
    o.window.wall_dl = time.time() - 0.001
    wall = o.tick_timeout()
    lat.append(o.window.latched)
    out["passed_unlatched"] = ("boot_passed=%.4f wall_passed=%.4f latched=%s" % (boot, wall, ",".join(map(str, lat))),
                               "boot_passed=0.0000 wall_passed=0.0000 latched=None,None")
    HM2 = load_helper(hp)                       # its own module object: only its realtime is replaced
    clk = FakeClock()
    HM2.time = clk
    o = clamp_obj(HM2)
    o.window.update(wframe(3600.0, lwh_off=-3599.0, wall=clk.time()), HM2.now(), clk.time())   # wall deadline 1 s out
    o.window.wall_high(o.window.wall_dl - 1e-4)
    clk.off = -30.0
    sel = selectors.DefaultSelector()
    n, t0 = 0, time.monotonic()
    while time.monotonic() - t0 < 0.5:
        sel.select(o.tick_timeout())
        n += 1
        if o.window.expired(HM2.now(), clk.time()):
            break
    sel.close()
    log_line("clamp frozen_highwater wakes_in_0.5s=%d" % n)
    out["frozen_highwater"] = ("wakes_le_5=%s latched=%s" % ("yes" if n <= 5 else "no:%d" % n, o.window.latched),
                               "wakes_le_5=yes latched=None")
    # Pentest PN6: a realtime phase-locked to read PAST the wall deadline in
    # next_deadline (the clamp's read) and BEFORE it everywhere else
    # (housekeeping's read). The loop order, as serve() runs it: the clamp,
    # then housekeeping's expired(). Without the cure every pass waits 0 and
    # nothing latches (Pentest clamp4.out: 90,871 wakes); with it the clamp's
    # read raises the high-water and the next housekeeping latches `wall`.
    HM3 = load_helper(hp)
    o = clamp_obj(HM3)
    o.window.update(wframe(3600.0), HM3.now(), time.time())
    dl = time.time() + 1000.0
    o.window.wall_dl = dl

    class Phase:
        def __getattr__(self, k):
            return getattr(time, k)

        def time(self):
            return dl + 0.001 if sys._getframe(1).f_code.co_name == "next_deadline" else dl - 1.0
    HM3.time = Phase()
    zero = 0
    for _ in range(200):
        if o.tick_timeout() == 0.0:
            zero += 1
        if o.window.expired(HM3.now(), HM3.time.time()):
            break
    out["oscillating"] = ("zero_waits=%d latched=%s" % (zero, o.window.latched), "zero_waits=1 latched=wall")
    h = Helper(hp, no_ctypes=True)
    pid = h.hello.get("pid")
    h.scope()
    h.window(rem=0.5, eid="sp")
    time.sleep(0.8)
    c0 = cpu_s(pid)
    time.sleep(1.5)
    c1 = cpu_s(pid)
    w = h.ping().get("window", {})
    log_line("clamp spin cpu_s_over_1.5s=%.3f" % (c1 - c0))
    out["spin"] = ("tier_b=%s latched=%s cpu_under_%gs=%s" % (
        h.hello.get("tier_b"), "yes" if w.get("latched") else "no", CLAMP_CPU_S, "yes" if c1 - c0 < CLAMP_CPU_S else "no"),
        "tier_b=tick latched=yes cpu_under_%gs=yes" % CLAMP_CPU_S)
    stop_all()
    h = Helper(derive(hp, CLAMP_FI, "clampfi"), no_ctypes=True)
    h.scope()
    h.window()
    h.ping()
    r = dq(frame(1, "198.51.100.10", 8080))
    c = h.counts()
    out["error"] = ("tier_b=%s clamp_error=%d after=%s alive=%s" % (
        h.hello.get("tier_b"), c.get("clamp_error", 0), r, "yes" if h.p.poll() is None else "no"),
        "tier_b=tick clamp_error=1 after=0/0 alive=yes")
    return out


# Pentest PN5 = Shielding Q4: the step-8 lookup (the third for .10: 6c, the SYN, step 8) sleeps 0.3 s
FI8_EDIT = ('        self.counts["local_checks"] += 1\n',
            '        self.counts["local_checks"] += 1\n'
            '        if str(a) == "198.51.100.10":                # FAULT INJECTION (smoke copy only): slow at step 8\n'
            '            self._n10 = getattr(self, "_n10", 0) + 1\n'
            '            if self._n10 == 3:                       # 6c, the SYN, then STEP 8\n'
            '                self.counts["fi_slow8"] += 1\n'
            '                time.sleep(0.3)\n')


def g_step8(hp, fp=None):
    """Pentest PN5 = Shielding Q4, by fault injection (Shielding probe_step8):
    on a scratch copy, only the step-8 lookup for .10 takes 0.3 s. An
    atype-1 request (64 bytes pipelined behind it) is sent at D-0.06 s, so
    the SYN and the connect fall before D and the step-8 lookup spans D.
    Window read last at step 8: answered 4/1 window_at_reply, no relay
    opened. Window read first (the go-red): the OK is queued, then the same
    pass's housekeeping resets the relay, so the client gets no reply. Both
    Tier B modes, 2 trials each; bytes read at the target."""
    fi = derive(hp, FI8_EDIT, "fi8")
    tot, reps, tiers = collections.Counter(), collections.Counter(), set()
    for trial, tick in enumerate((True, True, False, False)):
        h = Helper(fi, no_ctypes=tick)
        tiers.add(str(h.hello.get("tier_b")).split(":")[0])
        h.scope()
        h.window(rem=2.0, eid="s%d" % trial)
        w = h.ping().get("window", {})
        D = bt() + min(w["boot_left"], w["wall_left"])
        while bt() < D - 0.06:
            time.sleep(0.001)
        b0 = TG.b("T", "198.51.100.10", 8080)
        s = DSock(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(2.0)
        s.connect(SOCK)
        s.sendall(frame(1, "198.51.100.10", 8080, seq=88) + b"PIPELINED-AFTER-FRAME-" + b"x" * 42)
        r = rrep(s, 1.5)
        rep = "%d/%d" % (r[8], r[9]) if len(r) == 14 and r[:4] == b"SWR2" else "none"
        if rep == "0/0":
            try:
                s.sendall(b"AFTER-OK\n")
            except OSError:
                pass
        time.sleep(0.6)
        s.close()
        c = h.counts()
        reps[rep] += 1
        for k in ("fi_slow8", "refused_window_at_reply", "relays_opened"):
            tot[k] += c.get(k, 0)
        tot["target_bytes"] += TG.b("T", "198.51.100.10", 8080) - b0
        stop_all()
    return {"fi": ("trials=4 tier_b=%s fi_slow8=%d reply=%s at_reply=%d relays_opened=%d target_bytes=%d" % (
        "+".join(sorted(tiers)), tot["fi_slow8"], ",".join("%sx%d" % kv for kv in sorted(reps.items())),
        tot["refused_window_at_reply"], tot["relays_opened"], tot["target_bytes"]),
        "trials=4 tier_b=tick+timerfd fi_slow8=4 reply=4/1x4 at_reply=4 relays_opened=0 target_bytes=0")}


def g_g1stale(hp, fp=None):
    """G1 (operator ruling C), on a SHORT copy (STALE_S 2): staleness closes
    relays and refuses; a fresh refresh reopens."""
    out = {}
    h, f = up(short(hp), fp)
    h.window()                                 # the last refresh: staleness counts from here
    t0 = time.monotonic()
    rep, _b, s = via("198.51.100.30", 9100, name=False)
    t = eof_time(s, 4.0) if s else None
    el = time.monotonic() - t0
    if s:
        s.close()
    rep2, _b2, s2 = via("198.51.100.10", 8080, name=False)
    s2 and s2.close()
    out["stale_closes"] = ("rep=%s eof=%s new=%s" % (rep, "yes" if (t is not None and 1.5 <= el <= 3.0)
                                                     else ("no" if t is None else "early:%.1f" % el), rep2),
                           "rep=00 eof=yes new=02")
    h.window()
    rep3, _b3, s3 = via("198.51.100.10", 8080, name=False)
    s3 and s3.close()
    out["refresh_reopens"] = ("rep=%s" % rep3, "rep=00")
    return out


def g_g1exit(hp, fp=None):
    """G1 exit bound, SHORT copy (EXIT_STALE_S 6): measured from the LAST
    refresh, not from start; process count 0 afterwards."""
    out = {}
    h = Helper(short(hp))
    h.scope()
    t0 = time.monotonic()
    while time.monotonic() - t0 < 4.0:
        h.window()
        time.sleep(1.0)
    while time.monotonic() - t0 < 7.0:
        time.sleep(0.1)
    alive7 = "yes" if h.p.poll() is None else "no"
    while time.monotonic() - t0 < 11.5:
        time.sleep(0.1)
    h.p.poll()
    out["exit_stale"] = ("alive_at_7=%s procs_at_11.5=%d why=%s rc=%s" % (
        alive7, helpers_alive(), h.bye(0.5).get("why"), h.p.poll()),
        "alive_at_7=yes procs_at_11.5=0 why=stale_exit rc=3")
    return out


def g_g1end(hp, fp=None):
    """G1 window end plus grace, SHORT copy (END_GRACE_S 2): exits 2 s after
    the window latched, refreshes notwithstanding; and after a pushed CLOSED."""
    out = {}
    h = Helper(short(hp))
    h.scope()
    fr = wopen(2.0)
    t0 = time.monotonic()
    alive3 = None
    while time.monotonic() - t0 < 5.5:
        h.send(fr)                              # refreshes keep coming; no ACK awaited
        time.sleep(0.4)
        if alive3 is None and time.monotonic() - t0 >= 3.0:
            alive3 = "yes" if h.p.poll() is None else "no"
    h.p.poll()
    out["exit_window_end"] = ("alive_at_3=%s procs_at_5.5=%d why=%s rc=%s" % (
        alive3, helpers_alive(), h.bye(0.5).get("why"), h.p.poll()),
        "alive_at_3=yes procs_at_5.5=0 why=window_end rc=4")
    stop_all()
    h = Helper(short(hp))
    h.scope()
    h.window()
    h.window(state="CLOSED")
    t0 = time.monotonic()
    while time.monotonic() - t0 < 3.5:
        h.send(wopen(state="CLOSED"))
        time.sleep(0.4)
    h.p.poll()
    out["closed_exit"] = ("procs_at_3.5=%d why=%s" % (helpers_alive(), h.bye(0.5).get("why")),
                          "procs_at_3.5=0 why=window_end")
    return out


def g_g1eof(hp, fp=None):
    """Stdin EOF and SIGHUP: everything closed, exit at once (SHORT copy, so
    a mutant that ignores them is still bounded)."""
    out = {}
    h, f = up(short(hp), fp)
    rep, _b, s = via("198.51.100.30", 9100, name=False)
    h.close_stdin()
    t = eof_time(s, 1.5) if s else None
    if s:
        s.close()
    time.sleep(0.3)
    h.p.poll()
    out["eof_exit"] = ("rep=%s relay_eof=%s procs_at_1=%d why=%s" % (
        rep, "yes" if t is not None else "no", helpers_alive(), h.bye(0.3).get("why")),
        "rep=00 relay_eof=yes procs_at_1=0 why=eof")
    stop_all()
    h = Helper(short(hp))
    h.scope()
    h.window()
    os.kill(h.p.pid, signal.SIGHUP)
    time.sleep(1.0)
    h.p.poll()
    out["hup_exit"] = ("procs_at_1=%d why=%s" % (helpers_alive(), h.bye(0.3).get("why")),
                       "procs_at_1=0 why=sighup")
    return out


def g_consts(hp, fp=None):
    """The production numbers, as the shipped file reports them (H7, H9), and
    no knob (Shielding B7 applied to the helper): an extra argument is
    refused, and the file reads no environment at all."""
    h = Helper(hp, argv=("--listen", "tcp:127.0.0.1:0", "--stale-s", "100000"))
    try:
        rc = h.p.wait(3)
    except subprocess.TimeoutExpired:
        rc = "running"
    stop_all()
    with open(hp) as fh:
        src = fh.read()
    env_reads = len(re.findall(r"\benviron\b|\bgetenv\b|\benvironb\b", src))
    knob = ("extra_arg=%s env_reads=%d" % ("refused" if rc == 2 else "rc:%s" % rc, env_reads),
            "extra_arg=refused env_reads=0")
    # Pentest R-4 / F-D: HELLO's nondumpable is the helper's own reading. Run from a file it is
    # dumpable (False); after PR_SET_DUMPABLE 0, as sw-tunnel's bootstrap does, True; with a
    # prctl that does nothing and answers 0, False (the /proc ownership reading); with no
    # ctypes, False (dumpable, read from /proc alone).
    nd = []
    for kw in ({}, {"boot": NONDUMP_BOOT}, {"boot": NOOP_PRCTL_BOOT}, {"no_ctypes": True}):
        nd.append(str(Helper(hp, **kw).hello.get("nondumpable", "absent")))
        stop_all()
    # Shielding FL-R3: the pre-auth pool against the front's cap, read from the two shipped files
    def const(path, name):
        with open(path) as fh:
            m = re.findall(r"^%s = (\d+)\b" % name, fh.read(), re.M)
        return int(m[0]) if len(m) == 1 else -1
    pm, mc = const(hp, "PREAUTH_MAX"), const(fp or CLEAN_FRONT, "MAX_CONNS_DEFAULT")
    pair = ("preauth_above_front_default=%s" % (pm > mc > 0), "preauth_above_front_default=True")
    h = Helper(hp)
    x = h.hello
    return {"no_knob": knob, "preauth_pair": pair,
            "dumpable": ("file=%s set_first=%s noop_prctl=%s no_ctypes=%s" % tuple(nd),
                         "file=False set_first=True noop_prctl=False no_ctypes=False"),
            "hello": ("stale_s=%s exit_stale_s=%s end_grace_s=%s attempt_s=%s total_s=%s resolve_s=%s "
                      "frame_s=%s tier_b=%s" % (x.get("stale_s"), x.get("exit_stale_s"), x.get("end_grace_s"),
                                                x.get("connect_attempt_s"), x.get("connect_total_s"),
                                                x.get("resolve_budget_s"), x.get("frame_s"), x.get("tier_b")),
                      "stale_s=120.0 exit_stale_s=900.0 end_grace_s=30.0 attempt_s=1.5 total_s=4.5 "
                      "resolve_s=3.0 frame_s=2.0 tier_b=timerfd:boottime+realtime")}


MALFORMED_ROWS = [
    # every row but json_line and the version-1 one carries a VALID MAC, so it is the
    # parse that refuses it, not the authentication
    ("bad_magic", frame(1, "198.51.100.10", 8080, magic=b"SWTX")),
    ("v1_magic", frame_v1(1, "198.51.100.10", 8080)),
    ("json_line", b'{"type":"SCOPE","v":1}\n'),
    ("atype_f0", frame(0xF0, socket.inet_aton("198.51.100.10"), 8080)),
    ("atype_4", frame(4, b"\0" * 16, 8080)),
    ("alen_5", frame(1, b"\xc6\x33\x64\x0a\x00", 8080)),
    ("alen_0", frame(3, b"", 8080)),
    ("name_space", frame(3, b"a b.test", 8080)),
    ("name_trailing_dot", frame(3, b"target.test.", 8080)),
    ("port0", frame(1, "198.51.100.10", 0)),
]


def g_frames(hp, fp=None):
    """T19 hostile frames and Pentest F3 (bytes after a refused frame never
    reach any target, a pipelined second frame is never acted on)."""
    out = {}
    h, f = up(hp, fp, with_front=False)
    a203, a10, b10 = TG.a("T", "203.0.113.5", 8080), TG.a("T", "198.51.100.10", 8080), TG.b("T", "198.51.100.10", 8080)
    # a refused frame, then a pipelined frame for an ADMITTED target, then data for it
    data = frame(1, "203.0.113.5", 8080) + frame(1, "198.51.100.10", 8080) + b"x" * 100
    r, s = direct(data)
    time.sleep(0.6)
    s.close()
    out["f3_pipelined"] = ("reply=%s acc203=%d acc10=%d bytes10=%d" % (
        "none" if r is None else "%d/%d" % r[:2], TG.a("T", "203.0.113.5", 8080) - a203,
        TG.a("T", "198.51.100.10", 8080) - a10, TG.b("T", "198.51.100.10", 8080) - b10),
        "reply=4/2 acc203=0 acc10=0 bytes10=0")
    r1, s1 = direct(frame(3, "deny.test", 8080))
    s1.close()
    r2, s2 = direct(frame(1, "203.0.113.5", 8080))
    s2.close()
    out["f11_zero_address"] = ("name=%s addr=%s" % ("none" if r1 is None else "%d/%d/%s" % r1,
                                                    "none" if r2 is None else "%d/%d/%s" % r2),
                               "name=4/2/0.0.0.0 addr=4/2/0.0.0.0")
    m0 = h.counts().get("malformed", 0)
    closed = 0
    bad = []
    for name, data in MALFORMED_ROWS:
        r, s = direct(data, timeout=2.0)
        t = eof_time(s, 1.0) if r is None else None
        s.close()
        if r is None and t is not None:
            closed += 1
        else:
            bad.append(name)
    out["rows"] = ("closed_noreply=%d/%d malformed=+%d bad=%s" % (
        closed, len(MALFORMED_ROWS), h.counts().get("malformed", 0) - m0, ",".join(bad) or "-"),
        "closed_noreply=%d/%d malformed=+%d bad=-" % ((len(MALFORMED_ROWS),) * 3))
    s = DSock(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(SOCK)
    s.sendall(frame(1, "198.51.100.10", 8080).cut(6))
    t = eof_time(s, 7.0)
    s.close()
    out["slow_frame"] = ("closed=%s" % ("none" if t is None else ("ontime" if 1.5 <= t <= 3.0 else "%.1f" % t)),
                         "closed=ontime")
    return out


def g_ctrl(hp, fp=None):
    """T20 control channel: a SCOPE with one bad entry is rejected WHOLE and
    leaves no scope; oversize; a corrupt line fails closed; LISTEN refused."""
    out = {}
    h, f = up(hp, fp, with_front=False)
    before = dq(frame(1, "198.51.100.10", 8080))
    r, s = direct(frame(1, "198.51.100.30", 9100))
    ack = h.send(dict(type="SCOPE", v=1, gen_id="g2", allow=["198.51.100.0/24", "198.51.100.0/33"],
                      deny=[], infra_tcp=[]), of="SCOPE") or {}
    t = eof_time(s, 1.5)
    s.close()
    after = dq(frame(1, "198.51.100.10", 8080))
    st = h.ping().get("scope", {}).get("state")
    out["bad_entry"] = ("before=%s ack_ok=%s relay_eof=%s after=%s state=%s" % (
        before, ack.get("ok"), "yes" if t is not None else "no", after, st),
        "before=0/0 ack_ok=False relay_eof=yes after=4/3 state=invalid")
    h.scope()
    h.raw(b'{"type":"SCOPE","pad":"' + b"x" * ((1 << 20) + 8192) + b'"}\n')
    ack = h.wait(lambda x: x.get("type") == "ACK" and x.get("why") == "oversize", 3.0)
    out["oversize"] = ("ack=%s after=%s" % ("oversize" if ack else "none", dq(frame(1, "198.51.100.10", 8080))),
                       "ack=oversize after=4/3")
    h.scope()
    h.window()
    mark = len(h.frames)
    h.raw(b"this is not a frame\n")
    rej = h.wait(lambda x: x.get("type") == "REJECT", 2.0, mark)
    after = dq(frame(1, "198.51.100.10", 8080))
    h.scope()
    h.window()
    rec = dq(frame(1, "198.51.100.10", 8080))
    out["corrupt"] = ("reject=%s after=%s recovered=%s" % ("yes" if rej else "no", after, rec),
                      "reject=yes after=4/1 recovered=0/0")
    h.raw(b"[" * 100000 + b"\n")
    after = dq(frame(1, "198.51.100.10", 8080))
    out["deep_nesting"] = ("alive=%s after=%s" % ("yes" if h.p.poll() is None else "no", after),
                           "alive=yes after=4/1")
    ref = h.send({"type": "LISTEN", "port": 4444}, of="LISTEN") or {}
    pong = h.ping()
    out["listen_and_ping"] = ("listen=%s:%s pong_n=%s counts=%s" % (
        ref.get("type"), ref.get("reason"), pong.get("n"), "yes" if "accepted" in pong.get("counts", {}) else "no"),
        "listen=REFUSED:listen_unavailable pong_n=%d counts=yes" % h.n)
    return out


def g_local(hp, fp=None):
    """Pentest F2: an address local to the jumpbox is refused, evaluated per
    request: one added AFTER start is refused from the next request on."""
    out = {}
    h, f = up(hp, fp, with_front=False)
    a0 = TG.a("J", "10.200.0.1", 8080)
    r = dq(frame(1, "10.200.0.1", 8080))
    time.sleep(0.2)
    out["preexisting"] = ("%s acc=%d" % (r, TG.a("J", "10.200.0.1", 8080) - a0), "4/4 acc=0")
    before = dq(frame(1, "198.51.100.77", 8080))
    sh("ip", "-n", "J", "addr", "add", "198.51.100.77/32", "dev", "lo")
    try:
        TG.listen("J", ("198.51.100.77", 8080))
        aj, at = TG.a("J", "198.51.100.77", 8080), TG.a("T", "198.51.100.77", 8080)
        after = dq(frame(1, "198.51.100.77", 8080))
        time.sleep(0.2)
        out["added_after_start"] = ("before=%s after=%s accJ=%d accT=%d" % (
            before, after, TG.a("J", "198.51.100.77", 8080) - aj, TG.a("T", "198.51.100.77", 8080) - at),
            "before=0/0 after=4/4 accJ=0 accT=0")
    finally:
        TG.unlisten("J", ("198.51.100.77", 8080))
        sh("ip", "-n", "J", "addr", "del", "198.51.100.77/32", "dev", "lo")
    a0 = TG.a("J", "127.0.0.2", 8080)
    r = dq(frame(1, "127.0.0.2", 8080))
    out["precedence_floor_local"] = ("%s acc=%d" % (r, TG.a("J", "127.0.0.2", 8080) - a0), "4/2 acc=0")
    # Routing POLICY (blackhole EINVAL, prohibit EACCES) still fails closed
    # (local), counted local_check_policy, apart from local_check_error.
    sh("ip", "-n", "J", "route", "add", "blackhole", "198.51.100.180/32")
    sh("ip", "-n", "J", "route", "add", "prohibit", "198.51.100.181/32")
    try:
        c0 = h.counts()
        rb = dq(frame(1, "198.51.100.180", 8080))
        rp = dq(frame(1, "198.51.100.181", 8080))
        c1 = h.counts()
    finally:
        sh("ip", "-n", "J", "route", "del", "blackhole", "198.51.100.180/32")
        sh("ip", "-n", "J", "route", "del", "prohibit", "198.51.100.181/32")
    out["policy_routes"] = ("blackhole=%s prohibit=%s policy=%d error=%d" % (
        rb, rp, c1.get("local_check_policy", 0) - c0.get("local_check_policy", 0),
        c1.get("local_check_error", 0) - c0.get("local_check_error", 0)),
        "blackhole=4/4 prohibit=4/4 policy=2 error=0")
    # Shielding B1 / Pentest HB1, local half: H1 is taken again AT THE SYN.
    # atsyn.test is [filtered, .78]; .78 is admitted at check time, then made
    # local to the jumpbox (with a listener) during the first candidate's
    # 1.5 s attempt. Read at J's lo: a SYN to .78 means the stale verdict won.
    m, aj = bt(), TG.a("J", "198.51.100.78", 8080)
    s = DSock(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(8.0)
    s.connect(SOCK)
    s.sendall(frame(3, "atsyn.test", 8080))
    time.sleep(0.4)
    sh("ip", "-n", "J", "addr", "add", "198.51.100.78/32", "dev", "lo")
    try:
        TG.listen("J", ("198.51.100.78", 8080))
        b = rrep(s, 8.0)
        time.sleep(0.2)
        rep = "%d/%d" % (b[8], b[9]) if len(b) == 14 and b[:4] == b"SWR2" else "none"
        out["at_syn"] = ("%s syn_local=%d accJ=%d" % (rep, SNIFF_JLO.n("198.51.100.78", 8080, after=m),
                                                     TG.a("J", "198.51.100.78", 8080) - aj),
                         "4/4 syn_local=0 accJ=0")
    finally:
        s.close()
        TG.unlisten("J", ("198.51.100.78", 8080))
        sh("ip", "-n", "J", "addr", "del", "198.51.100.78/32", "dev", "lo")
    return out


ORACLE_LOCAL = ("192.0.2.77", "192.0.2.250")     # out of scope, made local to the jumpbox
DENY_LOCAL = "198.51.100.140"                    # deny-listed, made local to the jumpbox


def g_order(hp, fp=None):
    """Pentest Part B rulings 1 and 2 (Shielding N6): FILTER-FIRST. The FLOOR
    and the scope lists (pure) run on every candidate; the 16-cap applies to
    the scope-admitted list; only then is the kernel asked whether a kept
    candidate is local. `lookups` is the helper's local_checks counter (one
    netlink RTM_GETROUTE each) over that one request: it pins Shielding R3's
    count (0 out of scope, 1 at check time, +1 at the SYN, +1 at step 8)."""
    out = {}
    sc = dict(DEFAULT_SCOPE, deny=DEFAULT_SCOPE["deny"] + [DENY_LOCAL + "/32"])
    h = Helper(hp)
    h.scope(sc)
    h.window()

    def lc():
        return h.counts().get("local_checks", 0)

    def one(atype, addr, port, keys=()):
        c0 = h.counts()
        r = dq(frame(atype, addr, port), timeout=8.0)
        time.sleep(0.05)
        c1 = h.counts()
        extra = "".join(" %s=%d" % (k, c1.get(k, 0) - c0.get(k, 0)) for k in keys)
        return "%s%s lookups=%d" % (r, extra, c1.get("local_checks", 0) - c0.get("local_checks", 0))
    for a in ORACLE_LOCAL + (DENY_LOCAL,):
        sh("ip", "-n", "J", "addr", "add", a + "/32", "dev", "dum0")
    try:
        # an out-of-scope /24 holding 2 jumpbox addresses: no reply discloses locality,
        # and no netlink lookup is spent on any of it
        c0, kinds, hits = lc(), collections.Counter(), []
        for k in range(256):
            r = dq(frame(1, "192.0.2.%d" % k, 8081), timeout=3.0)
            kinds[r] += 1
            if r == "4/4":
                hits.append(k)
        out["sweep"] = ("local_hits=%d hits=%s lookups=%d replies=%s" % (
            len(hits), ",".join(map(str, hits)) or "-", lc() - c0,
            ",".join("%sx%d" % kv for kv in sorted(kinds.items()))),
            "local_hits=0 hits=- lookups=0 replies=4/2x256")
        out["deny_local"] = (one(1, DENY_LOCAL, 8080), "4/2 lookups=0")
    finally:
        for a in ORACLE_LOCAL + (DENY_LOCAL,):
            sh("ip", "-n", "J", "addr", "del", a + "/32", "dev", "dum0")
    out["floor_local"] = (one(1, "127.0.1.1", 8081), "4/2 lookups=0")
    out["inscope_local"] = (one(1, "10.200.0.1", 8080), "4/4 lookups=1")
    out["inscope_connected"] = (one(1, "198.51.100.10", 8080), "0/0 lookups=3")
    out["many"] = (one(3, "many.test", 8080, ("candidate_scope", "cand_capped")),
                   "0/0 candidate_scope=16 cand_capped=0 lookups=3")
    out["capped"] = (one(3, "capped17.test", 8080, ("cand_capped",)), "0/0 cand_capped=1 lookups=18")
    # Shielding N6: the one in-scope answer sits past the raw cap, so the cut decides the reply
    # (4/2, dropped unseen) and, with the cut removed, the helper connects to it. pos is its index
    # among the distinct answers in getaddrinfo's order on J (jb_order), the order the cap reads
    t0, m = DNSQ.tcp_q, bt()
    r = one(3, "big.test", 8080, ("cand_raw_cap",))
    time.sleep(0.2)
    tcp = "yes" if DNSQ.tcp_q > t0 else "no"
    order_ = jb_order("big.test")
    out["raw_cap"] = ("%s syn=%d tcp=%s pos=%d/%d" % (
        r, SNIFF_T.n(RAW_INSCOPE, 8080, after=m), tcp,
        order_.index(RAW_INSCOPE) if RAW_INSCOPE in order_ else -1, len(order_)),
        "4/2 cand_raw_cap=45 lookups=0 syn=0 tcp=yes pos=300/301")
    return out


def jb_order(name):
    """The distinct AF_INET addresses getaddrinfo returns for `name` on the
    jumpbox side, in its order (J's netns and the helper's fixture hosts,
    nsswitch and resolv.conf; deduplicated in that order, as resolve()
    does): the order after libc's destination sort (Pentest PN4)."""
    code = ("import socket, sys\nseen = []\n"
            "for f, _t, _p, _c, sa in socket.getaddrinfo(sys.argv[1], None, socket.AF_INET, socket.SOCK_STREAM):\n"
            "    if sa[0] not in seen:\n        seen.append(sa[0])\nprint(' '.join(seen))\n")
    script = ("mount --bind {fx}/hosts /etc/hosts && mount --bind {fx}/nss /etc/nsswitch.conf && "
              "mount --bind {fx}/resolv /etc/resolv.conf && exec python3 -I -c \"$1\" \"$2\"").format(fx=FX)
    r = subprocess.run(["nsenter", "--net=" + NS_J, "unshare", "--mount", "sh", "-c", script, "sh", code, name],
                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=20)
    return r.stdout.decode().split()


def jb_dsock(port, timeout=4.0):
    """A data connection straight to the helper's loopback port, made in J:
    what another jumpbox uid can do (it reads the port from /proc/net/tcp)."""
    def mk():
        s = DSock(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect(("127.0.0.1", port))
        return s
    return in_ns(NS_J, mk)


def g_auth(hp, fp=None):
    """Pentest L1 and Shielding FL9, the helper's half (H10). Every reading
    counts SYNs AT THE TARGET (198.51.100.10:8080 on T's link), so "nothing
    done" means no connect was sent, not only that no reply came back.
      cotenant: straight to the helper's port from J, a well-formed SWT2
        MACed under a guessed key: no reply, closed, 0 SYNs (Pentest N3
        cotenant2's shape). The same through the forward with the right key
        connects (the control).
      v1: a retired SWT1: no reply, 0 SYNs, magic_retired +1.
      replay_request: an SWT2 MACed for connection A's challenge connects on
        A; the same bytes replayed on connection B (another challenge): no
        reply, 0 SYNs, auth_fail +1.
      no_key: until a KEY arrives every request is malformed; after it, the
        same request connects.
      key_once: a second KEY is refused and the first key stays in force.
      key_not_echoed: the key's hex appears in no stdout frame, no stderr
        line, and not in the helper's /proc cmdline or environ.
      reply_mac: the reply verifies under the key and not under another."""
    out = {}
    h, f = up(hp, fp, with_front=False)
    tgt = ("198.51.100.10", 8080)

    def syn_since(m):
        time.sleep(0.4)
        return SNIFF_T.n(*tgt, after=m)
    m = bt()
    c0 = h.counts()
    s = jb_dsock(h.port)
    s.sendall(frame(1, *tgt, key=bytes(32)))
    r = rrep(s, 2.0)
    t = eof_time(s, 2.0)
    s.close()
    c1 = h.counts()
    cot = "reply=%s closed=%s syn=%d auth_fail=+%d" % ("yes" if r else "none", "yes" if t is not None else "no",
                                                      syn_since(m), c1.get("auth_fail", 0) - c0.get("auth_fail", 0))
    m = bt()
    ctl = dq(frame(1, *tgt))
    out["cotenant"] = ("%s control=%s syn=%d" % (cot, ctl, syn_since(m)),
                       "reply=none closed=yes syn=0 auth_fail=+1 control=0/0 syn=1")
    m = bt()
    c0 = h.counts()
    r, s = direct(frame_v1(1, *tgt))
    s.close()
    c1 = h.counts()
    out["v1"] = ("reply=%s syn=%d magic_retired=+%d" % ("none" if r is None else "yes", syn_since(m),
                                                       c1.get("magic_retired", 0) - c0.get("magic_retired", 0)),
                 "reply=none syn=0 magic_retired=+1")
    # replay: render on A, replay A's bytes on B
    a = DSock(socket.AF_UNIX, socket.SOCK_STREAM)
    a.settimeout(4.0)
    a.connect(SOCK)
    raw = frame(1, *tgt).render(a)
    m = bt()
    a.sendall(raw)
    ra = rrep(a, 4.0)
    syn_a = syn_since(m)
    a.close()
    m = bt()
    c0 = h.counts()
    b = DSock(socket.AF_UNIX, socket.SOCK_STREAM)
    b.settimeout(4.0)
    b.connect(SOCK)
    b.challenge()
    b.sendall(raw)
    rb = SC.recv_exact(b, 30, 2.0)
    b.close()
    c1 = h.counts()
    out["replay_request"] = ("a=%s syn_a=%d b_reply_bytes=%d syn_b=%d auth_fail=+%d" % (
        "%d/%d" % (ra[8], ra[9]) if ra else "none", syn_a, len(rb), syn_since(m),
        c1.get("auth_fail", 0) - c0.get("auth_fail", 0)), "a=0/0 syn_a=1 b_reply_bytes=0 syn_b=0 auth_fail=+1")
    stop_all()
    h = Helper(hp, key=None)
    h.scope()
    h.window()
    m = bt()
    before = dq(frame(1, *tgt))
    syn0 = syn_since(m)
    nk = h.counts().get("malformed_no_key", 0)
    ack = h.send({"type": "KEY", "k": KEY.hex()}, of="KEY") or {}
    m = bt()
    after = dq(frame(1, *tgt))
    out["no_key"] = ("before=%s syn=%d no_key=%d ack=%s after=%s syn=%d" % (before, syn0, nk, ack.get("ok"), after,
                                                                          syn_since(m)),
                     "before=none syn=0 no_key=1 ack=True after=0/0 syn=1")
    ack2 = h.send({"type": "KEY", "k": bytes(range(32)).hex()}, of="KEY") or {}
    first = dq(frame(1, *tgt))
    second = dq(frame(1, *tgt, key=bytes(range(32))))
    out["key_once"] = ("second_ack=%s:%s first_key=%s second_key=%s" % (ack2.get("ok"), ack2.get("why"), first, second),
                       "second_ack=False:key_set first_key=0/0 second_key=none")
    pid = h.hello.get("pid")
    proc = b""
    for n in ("cmdline", "environ"):
        try:
            with open("/proc/%d/%s" % (pid, n), "rb") as fh:
                proc += fh.read()
        except OSError:
            proc += b"<unreadable>"
    h.send({"type": "CLOSE"})
    bye = h.bye(3.0)
    frames_txt = json.dumps(h.frames)
    logs = b""
    for fn in sorted(os.listdir(LOGS)):
        with open(os.path.join(LOGS, fn), "rb") as fh:
            logs += fh.read()
    kh = KEY.hex()
    out["key_not_echoed"] = ("stdout=%d stderr=%d proc=%d bye=%s" % (
        frames_txt.count(kh), logs.count(kh.encode()), proc.count(kh.encode()) + (proc == b"<unreadable>" * 2),
        "yes" if bye else "no"), "stdout=0 stderr=0 proc=0 bye=yes")
    stop_all()
    h, f = up(hp, fp, with_front=False)
    s = DSock(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(4.0)
    s.connect(SOCK)
    s.sendall(frame(1, *tgt))
    raw = SC.recv_exact(s, 30, 4.0)
    s.close()
    right = hmac.new(KEY, L_REP + s.chal + s.fnonces[0] + raw[:14], hashlib.sha256).digest()[:16] == raw[14:30]
    wrong = hmac.new(bytes(32), L_REP + s.chal + s.fnonces[0] + raw[:14], hashlib.sha256).digest()[:16] == raw[14:30]
    out["reply_mac"] = ("len=%d right_key=%s other_key=%s" % (len(raw), right, wrong),
                        "len=30 right_key=True other_key=False")
    return out


class Impostor:
    """A listener that takes the helper's port in J after the helper exits
    (Pentest N3 impersonate). It speaks version 2 without the key: a
    challenge carrying the real helper's nonce (public: any co-tenant reads
    it from a challenge), then an `ok` reply with a forged MAC, and records
    every byte it receives after the request (the agent's early data)."""

    def __init__(self, port, nonce):
        def mk():
            ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            ls.bind(("127.0.0.1", port))
            ls.listen(16)
            return ls
        self.ls = in_ns(NS_J, mk)
        self.nonce, self.captured, self.conns, self.reqs = bytes.fromhex(nonce or "00" * 16), 0, 0, 0
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            try:
                c, _ = self.ls.accept()
            except OSError:
                return
            self.conns += 1
            threading.Thread(target=self._one, args=(c,), daemon=True).start()

    def _one(self, c):
        try:
            c.settimeout(3.0)
            c.sendall(b"SWC2" + self.nonce + os.urandom(16))
            hd = SC.recv_exact(c, 26, 3.0)
            if len(hd) < 26:
                return
            rest = SC.recv_exact(c, hd[25] + 2 + 16, 3.0)
            self.reqs += 1
            addr = rest[:hd[25]]
            body = b"SWR2" + hd[4:8] + b"\x00\x00" + (addr if hd[24] == 1 else socket.inet_aton("198.51.100.10"))
            c.sendall(body + os.urandom(16))           # no key: the MAC is a guess
            while True:
                d = c.recv(65536)
                if not d:
                    break
                self.captured += len(d)
        except OSError:
            pass
        finally:
            c.close()

    def close(self):
        self.ls.close()


PORT_FREE_S = 70.0      # the kernel's TIME_WAIT is 60 s: a port a closed connection still holds is free by then


def j_port_rows(port):
    """J's TCP table rows whose LOCAL port is `port`, as '<peer port>:<state>'
    ('0A' is LISTEN, '06' TIME_WAIT)."""
    def rd():
        o = []
        with open("/proc/thread-self/net/tcp") as f:
            for l in f.read().splitlines()[1:]:
                q = l.split()
                if len(q) > 3 and q[1].endswith(":%04X" % port):
                    o.append("%s:%s" % (q[2][-4:], q[3]))
        return o
    return in_ns(NS_J, rd)


def take_port(port, nonce, timeout=PORT_FREE_S):
    """An Impostor on `port` as soon as the port can be bound, waiting at
    most `timeout` (never a fixed sleep); (impostor or None, seconds)."""
    t0 = time.monotonic()
    while True:
        try:
            return Impostor(port, nonce), time.monotonic() - t0
        except OSError as e:
            if e.errno != errno.EADDRINUSE or time.monotonic() - t0 >= timeout:
                return None, time.monotonic() - t0
        time.sleep(0.2)


def g_imperson(hp, fp=None):
    """Pentest N3 impersonate, through the REAL front: the helper exits
    (CLOSE), its forward stays up (the stand-in, as Pentest measured), and an
    impostor takes the helper's port in J. The agent's request through the
    front carries early data. With L1 the front refuses the forged reply
    (0x01 helper_auth) and the impostor captures 0 bytes of it. (sw-tunnel's
    own drop of the forward when the helper exits is the tunnel smoke's arm.)
    port_after_bye (Pentest F-5): J's socket table is read the moment BYE
    arrives: NOTHING listens on the helper's port then (the helper closes
    its listener before it writes BYE). The impostor then takes the port as
    soon as it can be bound, waiting at most PORT_FREE_S and never a fixed
    time. What was measured to hold the port (EADDRINUSE under
    SO_REUSEADDR) is not a listener: it is a TIME_WAIT row of a data
    connection the helper was first to close, which the kernel keeps for
    60 s. So the `before` request's connection is waited out at the helper
    (PONG conns=0) before CLOSE is sent, and the bounded wait is the
    backstop. The NOTE line says how long the port took."""
    out = {}
    h, f = up(hp, fp)
    tgt = ("198.51.100.10", 8080)
    try:
        rep0, _b, s0 = SC.connect(FRONT, tgt[0], tgt[1], early=b"", timeout=8.0)
        s0.close()
    except OSError:
        rep0 = "noconn"
    port, nonce = h.port, h.nonce
    end = time.monotonic() + 5.0
    conns = h.ping().get("conns")
    while conns != 0 and time.monotonic() < end:      # the `before` connection is gone AT THE HELPER
        time.sleep(0.05)
        conns = h.ping().get("conns")
    h.send({"type": "CLOSE"})
    bye = h.bye(3.0)
    rows = j_port_rows(port)                          # read at BYE, before anything else
    imp, took = take_port(port, nonce)
    print("NOTE imperson conns_at_close=%s rows_at_bye=%s port_bound_after=%.1fs" % (
        conns, ",".join(rows) or "none", took))
    sys.stdout.flush()
    out["port_after_bye"] = ("bye=%s listener_at_bye=%s port_taken=%s" % (
        bye.get("why"), "listening" if any(r.endswith(":0A") for r in rows) else "gone",
        "yes" if imp is not None else "no"), "bye=close listener_at_bye=gone port_taken=yes")
    if imp is None:
        out["impersonate"] = ("before=%s port_not_free_in_%ds" % (rep0, PORT_FREE_S), 
                              "before=00 rep=01 reason=helper_auth impostor_reqs=1 captured=0")
        return out
    r0 = len(status().get("ring", []))
    try:
        rep, _b, s = SC.connect(FRONT, tgt[0], tgt[1], early=b"agent-secret-credential", timeout=8.0)
        time.sleep(0.5)
        s.close()
    except OSError:
        rep = "noconn"
    time.sleep(0.3)
    ring = wait_status(lambda x: len(x.get("ring", [])) > r0, 2.5).get("ring", [])
    why = ring[-1].get("reason") if len(ring) > r0 else "-"
    imp.close()
    out["impersonate"] = ("before=%s rep=%s reason=%s impostor_reqs=%d captured=%d" % (
        rep0, rep, why, imp.reqs, imp.captured),
        "before=00 rep=01 reason=helper_auth impostor_reqs=1 captured=0")
    return out


def g_recheck(hp, fp=None):
    """Pentest gate B2: narrowing the scope closes the relay that now fails
    H1 and keeps the one that still passes."""
    out = {}
    h, f = up(hp, fp, with_front=False)
    r1, s1 = direct(frame(1, "198.51.100.30", 9100))
    r2, s2 = direct(frame(1, "198.51.100.31", 9100))
    ok0 = echo_ok(s1) and echo_ok(s2)
    h.scope(dict(DEFAULT_SCOPE, deny=DEFAULT_SCOPE["deny"] + ["198.51.100.30/32"]), gen="g2")
    t = eof_time(s1, 1.5)
    kept = echo_ok(s2)
    s1.close()
    s2.close()
    out["narrowed"] = ("open=%s narrowed_eof=%s kept=%s closed_scope_changed=%d" % (
        "yes" if ok0 else "no", "yes" if t is not None else "no", "yes" if kept else "no",
        h.counts().get("closed_scope_changed", 0)), "open=yes narrowed_eof=yes kept=yes closed_scope_changed=1")
    return out


def g_caps(hp, fp=None):
    """Pentest F5 on a SHORT copy (DATA_MAX 8, BUSY_MAX 4, PREAUTH_MAX 6, DNS
    2 threads + 2 queued, 5/s burst 10): the data cap answers busy and then
    pauses (authenticated connections only), the pre-auth pool evicts its
    oldest and takes no data slot (Pentest F-C), the pool and the rate are
    bounded and counted; the fd limit is raised."""
    out = {}
    h, f = up(short(hp), fp, with_front=False)
    alive = threading.Event()

    def keepalive():                     # the SHORT copy goes stale in 2 s: keep refreshing
        while not alive.is_set():
            h.send(wopen())
            alive.wait(0.5)
    threading.Thread(target=keepalive, daemon=True).start()
    try:
        return _caps(h, out)
    finally:
        alive.set()


def _caps(h, out):
    socks = []
    for _ in range(8):
        r, s = direct(frame(1, "198.51.100.40", 9200))
        socks.append(s)
    ninth = dq(frame(1, "198.51.100.40", 9200))
    idle = []
    for _ in range(4):                    # BUSY_MAX authenticated requests answered busy, held open (DRAIN)
        r, s = direct(frame(1, "198.51.100.40", 9200), timeout=2.0)
        idle.append(s)
    time.sleep(0.2)
    r, s = direct(frame(1, "198.51.100.40", 9200), timeout=1.0)
    paused = "yes" if r is None else "no"
    s.close()
    c = h.counts()
    out["data_cap"] = ("ninth=%s paused=%s cap_busy=%s cap_paused=%s" % (
        ninth, paused, "yes" if c.get("cap_busy", 0) >= 1 else "no",
        "yes" if c.get("cap_paused", 0) >= 1 else "no"), "ninth=5/0 paused=yes cap_busy=yes cap_paused=yes")
    for s in socks + idle:
        s.close()
    time.sleep(2.5)                                   # drains end, bucket refills (5/s, burst 10)
    # F-C: PREAUTH_MAX idle (keyless) connections, then one more: the oldest is evicted,
    # none of them takes a data slot or pauses the listener, and a real request is served
    pm = h.hello.get("preauth_max") or 0
    e0 = h.counts().get("preauth_evicted", 0)
    # The ORDER is the helper's accept order, and the forward stand-in connects each
    # connection to the helper on a thread of its own, so opening them back to back does
    # not fix it (Pentest F-5: first_evicted=no). Each connection's challenge is read
    # before the next is opened: the helper sends it AT ACCEPT, so pre[0] is the oldest the
    # helper holds. Then exactly pre[0] is evicted, and no other.
    pre = []
    for _ in range(pm + 1):
        s = DSock(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(3.0)
        s.connect(SOCK)
        s.challenge()
        pre.append(s)
    first = eof_time(pre[0], 1.0)
    others = sum(1 for s in pre[1:] if eof_time(s, 0.05) is not None)
    pong = h.ping() or {}
    served = dq(frame(1, "198.51.100.40", 9200), timeout=1.5)
    c = h.counts()
    out["preauth"] = ("preauth_max=%s challenged=%d first_evicted=%s others_evicted=%d live=%s paused=%s served=%s "
                      "evicted=+%d" % (
        pm, sum(1 for s in pre if len(s.chal or b"") == 36), "yes" if first is not None else "no", others,
        pong.get("live"), pong.get("paused"), served, c.get("preauth_evicted", 0) - e0),
        "preauth_max=6 challenged=7 first_evicted=yes others_evicted=0 live=0 paused=False served=0/0 evicted=+2")
    for s in pre:
        s.close()
    time.sleep(2.5)                                   # bucket refills (5/s, burst 10)
    res, ths = [], []

    def one(i):
        res.append(dq(frame(3, "slow%d.test" % i, 9200), timeout=5.0))
    for i in range(6):
        th = threading.Thread(target=one, args=(i,))
        th.start()
        ths.append(th)
        time.sleep(0.02)
    for th in ths:
        th.join()
    c = h.counts()
    out["dns_pool"] = ("busy_rate=%d pool_full=%d" % (res.count("5/6"), c.get("dns_pool_full", 0)),
                       "busy_rate=2 pool_full=2")
    time.sleep(2.5)
    reps = [dq(frame(3, "dnsname.test", 9200), timeout=3.0) for _ in range(16)]
    c = h.counts()
    out["dns_rate"] = ("limited=%s" % ("yes" if c.get("dns_rate_limited", 0) >= 2 and "5/6" in reps else "no"),
                       "limited=yes")
    nf = h.hello.get("nofile") or [0, 0]
    out["nofile"] = ("soft_raised=%s" % ("yes" if nf[0] > 256 and nf[0] == nf[1] else "no:%s" % nf),
                     "soft_raised=yes")
    return out


def g_timing(hp, fp=None):
    """Pentest B4 / Shielding re-check gap 4: a filtered port comes back as
    timeout within the helper's budget, so the front's guard ring holds no
    helper_timeout; and the other target outcomes map as the table says."""
    out = {}
    h, f = up(hp, fp)
    reps, ts = [], []
    for port in (80, 81):
        t0 = time.monotonic()
        rep, _b, s = via("198.51.100.99", port, name=False)
        ts.append(time.monotonic() - t0)
        reps.append(rep)
        s and s.close()
    st = wait_status(lambda x: x.get("targets", {}).get("timeout", 0) >= 2, 2.0)
    ring_ht = sum(1 for e in st.get("ring", []) if e.get("reason") == "helper_timeout")
    out["filtered"] = ("reps=%s t=%s ring_helper_timeout=%d targets_timeout=%s" % (
        ",".join(reps), "ok" if all(1.2 <= t <= 2.6 for t in ts) else ",".join("%.1f" % t for t in ts),
        ring_ht, st.get("targets", {}).get("timeout")), "reps=06,06 t=ok ring_helper_timeout=0 targets_timeout=2")
    a0 = h.counts().get("connect_attempts", 0)
    t0 = time.monotonic()
    rep, _b, s = via("filtmulti.test", 80)
    t = time.monotonic() - t0
    s and s.close()
    out["filtered_multi"] = ("rep=%s t=%s attempts=%d" % (rep, "ok" if 4.2 <= t <= 5.8 else "%.1f" % t,
                                                          h.counts().get("connect_attempts", 0) - a0),
                             "rep=06 t=ok attempts=3")
    outc = []
    for host, port, isname in (("198.51.100.10", 1, False), ("198.51.100.98", 80, False),
                               ("nodata.test", 80, True), ("v6only.test", 80, True)):
        rep, _b, s = via(host, port, name=isname)
        s and s.close()
        outc.append(rep)
    out["outcomes"] = ("refused=%s unreachable=%s nodata=%s v6only=%s" % tuple(outc),
                       "refused=05 unreachable=04 nodata=04 v6only=04")
    return out


# ───────────────────── differentials (in process) ─────────────────────────

def load_helper(path):
    name = "h_%s" % hashlib.sha256(path.encode()).hexdigest()[:10]
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    STATE["runs"].append(("helper", path, mod.BUILD))
    return mod


def t21(HM, TN):
    """The helper's Window against swwindow.evaluate on a case table minted
    by swwindow itself (Shielding Q2), equality boundaries included.
    Laptop side: the token is minted by W.mint, evaluated by W.evaluate
    (persist=False) with its own clock sources set, and mapped to the WINDOW
    frame by sw-tunnel's OWN window_frame (TN), the frame it sends. Helper side: one
    Window gets that frame at receipt and is evaluated as both clocks advance
    by the same delta. Variants: lockstep (must equal swwindow at every
    instant), jb_back (the jumpbox clock set back after receipt: must still
    equal), jb_fwd (set forward: must equal swwindow OR the W5a wall clause
    on the jumpbox clocks, i.e. it may only be EARLIER, never later)."""
    clock = {"bn": 0, "bid": "boot-A"}
    saved = (W.boottime_ns, W.boot_id)
    W.boottime_ns = lambda: clock["bn"]
    W.boot_id = lambda: clock["bid"]
    run = "/run/wdiff"
    T0, BN0, NS = 1900000000, 5000 * 10 ** 9, 10 ** 9
    checks = mism = later = 0
    bounds = set()
    ncases = 0

    def clean_run():
        for fn in os.listdir(run):
            os.unlink(os.path.join(run, fn))
        W._SEEN_HIGH.update(epoch=None, val=0)

    def mint(end_in, state=None, absent=False):
        clock["bn"], clock["bid"] = BN0, "boot-A"
        clean_run()
        tok = W.mint(run, None if absent else (T0 - 60, T0 + end_in), now=T0)
        clean_run()
        if state:
            tok["state"] = state
        return tok

    def lap(tok, t, bn, hw, bid="boot-A"):
        clock["bn"], clock["bid"] = bn, bid
        W._SEEN_HIGH.update(epoch=None, val=hw)
        return W.evaluate(tok, run, now=t, persist=False)

    def frame_of(tok, ev, bn, bid):
        return TN.window_frame(tok, ev, bn, bid)

    try:
        cases = []
        for state in ("OPEN", "CLOSING"):
            for end_in in (1, 7, 3600):
                for lapc in ("normal", "fwd", "back"):
                    for skew in (0, 37, -1000):
                        cases.append((state, end_in, lapc, skew, "boot-A"))
        for end_in in (7, 3600):
            cases.append(("OPEN", end_in, "normal", 0, "boot-B"))       # token outlived its boot
        cases += [("CLOSED", 7, "normal", 0, "boot-A"), ("CLOSED", 3600, "normal", 5, "boot-A"),
                  ("CLOSED_NOEND", 0, "normal", 0, "boot-A"), ("ABSENT", 0, "normal", 0, "boot-A"),
                  ("ABSENT", 0, "normal", -1000, "boot-A"), ("MISSING", 0, "normal", 0, "boot-A")]
        for state, end_in, lapc, skew, bid in cases:
            ncases += 1
            if state == "MISSING":
                tok = None
            elif state == "ABSENT":
                tok = mint(0, absent=True)
            elif state == "CLOSED_NOEND":
                tok = {"state": "CLOSED", "boot_id": "boot-A", "end_wall": None, "window_id": "w"}
            else:
                tok = mint(end_in, state=state)
            # the laptop's clocks at the send instant
            if lapc == "normal":
                t_s, bn_s, hw = T0 + 0, BN0, T0
            elif lapc == "fwd":                           # stepped forward 2 s before the send
                t_s, bn_s, hw = T0 + 2, BN0, T0 + 2
            else:                                         # stepped back 4 s after 1 s; sent at 2 s real
                t_s, bn_s, hw = T0 - 2, BN0 + 2 * NS, T0 + 1
            ev = lap(tok, t_s, bn_s, hw, bid)
            fr = frame_of(tok, ev, bn_s, bid)
            boot_rx, wall_rx = 777.0, float(t_s + skew)
            cand = {0}
            if tok is not None and tok.get("end_wall") is not None:
                end = W.parse_utc(tok["end_wall"])
                wh_s = max(t_s, hw)
                cand |= {end - t_s, end - wh_s}
                if bid == tok["boot_id"]:
                    cand.add((tok["end_boot_ns"] - bn_s) // NS)
                if fr.get("laptop_wall_high") is not None:
                    cand.add(int(end - fr["laptop_wall_high"]) - 3)
            deltas = sorted({d + k for d in cand for k in (-1, 0, 1) if d + k >= 0} | {10 ** 6})
            bounds |= {(ncases, d) for d in cand}
            for variant in ("lockstep", "jb_back", "jb_fwd"):
                w = HM.Window()
                w.update(fr, boot_rx, wall_rx)
                for d in deltas:
                    ref = lap(tok, t_s + d, bn_s + d * NS, hw, bid)["expired"]
                    # jb_back: the jumpbox clock is set back 100 s just after receipt
                    jw = wall_rx + d + (-100 if variant == "jb_back" and d >= 1 else 0) \
                        + (3 if variant == "jb_fwd" else 0)
                    got = w.expired(boot_rx + d, jw)
                    want = ref
                    if variant == "jb_fwd" and fr.get("laptop_wall_high") is not None:
                        # the W5a wall clause on the jumpbox clocks: may only be EARLIER
                        want = ref or (wall_rx + d + 3 >= fr["end_wall"] - fr["laptop_wall_high"] + wall_rx)
                    checks += 1
                    if got != want:
                        mism += 1
                    if ref and not got:
                        later += 1
    finally:
        W.boottime_ns, W.boot_id = saved
        W._SEEN_HIGH.update(epoch=None, val=0)
    return "cases=%d checks=%d mismatch=%d helper_later=%d boundaries=%d" % (
        ncases, checks, mism, later, len(bounds))


def load_front():
    spec = importlib.util.spec_from_file_location("front_mod", CLEAN_FRONT)
    FM = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(FM)
    return FM


def floors(HM):
    """Shielding N3: the three floors. The helper's FLOOR must EQUAL the
    front's (sw-socks.py), and every net of roe-lint.py's ABSOLUTE_FLOOR (the
    generator's floor) must be a subnet of the helper's. roe-lint.py is read
    as source (ast), never imported or run."""
    FM = load_front()
    with open(os.path.join(G, "roe-lint.py")) as f:
        tree = ast.parse(f.read())
    nets = []
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "ABSOLUTE_FLOOR"
                                                for t in node.targets):
            for call in ast.walk(node.value):
                if (isinstance(call, ast.Call) and getattr(call.func, "attr", getattr(call.func, "id", None))
                        == "ip_network"):
                    nets.append(ipaddress.IPv4Network(call.args[0].value))
    covered = sum(1 for n in nets if any(n.subnet_of(h) for h in HM.FLOOR))
    eq = sorted(HM.FLOOR) == sorted(FM.FLOOR)
    return "helper_eq_front=%s absolute_covered=%d/%d" % ("yes" if eq else "no", covered, len(nets))


H1_SCOPES = [DEFAULT_SCOPE,
             {"allow": ["10.0.0.0/8", "169.254.0.0/16", "127.0.0.0/8"], "deny": ["10.1.0.0/16", "10.1.2.3/32"],
              "infra_tcp": ["10.1.2.3:443", "8.8.8.8:53", "127.0.0.1:22", "169.254.169.254:80"]},
             {"allow": [], "deny": [], "infra_tcp": ["203.0.113.9:1", "203.0.113.9:65535"]},
             {"allow": ["0.0.0.0/0"], "deny": ["224.0.0.0/3", "192.168.0.0/16"], "infra_tcp": ["192.168.1.1:22"]},
             {"allow": ["0.0.0.0/0"], "deny": [], "infra_tcp": []}]
H1_PORTS = (1, 22, 53, 80, 443, 7000, 65535)


def edge_addrs(sc, floors):
    """Every edge of a scope's nets and of the floors (network and broadcast
    address, each -1, 0, +1), and each infra_tcp address -1, 0, +1."""
    addrs = set()
    for x in sc["allow"] + sc["deny"] + [n.with_prefixlen for n in floors]:
        n = ipaddress.IPv4Network(x)
        for a in (int(n.network_address), int(n.broadcast_address)):
            for k in (-1, 0, 1):
                if 0 <= a + k < 2 ** 32:
                    addrs.add(ipaddress.IPv4Address(a + k))
    for x in sc["infra_tcp"]:
        a = int(ipaddress.IPv4Address(x.rpartition(":")[0]))
        addrs |= {ipaddress.IPv4Address(a + k) for k in (-1, 0, 1) if 0 <= a + k < 2 ** 32}
    return addrs


def h1_diff(HM):
    """H1: the helper's admitted(a, p) and its SCOPE parser against
    sw-socks.py's, on every edge of a set of scopes (and of BOTH floors). The
    last scope allows everything and denies nothing, so a net missing from
    either floor shows as a mismatch (Shielding N3: with 224.0.0.0/3 denied
    in every allow-all scope, 224/4 and 240/4 removed read mismatch=0)."""
    FM = load_front()
    pairs = mism = 0
    for sc in H1_SCOPES:
        d = dict(v=1, gen_id="g", **sc)
        fs = FM.parse_scope(json.dumps(d).encode())
        hs = HM.parse_scope(dict(d, type="SCOPE"))
        addrs = edge_addrs(sc, tuple(FM.FLOOR) + tuple(HM.FLOOR))
        for a in addrs:
            for p in H1_PORTS + tuple(int(x.rpartition(":")[2]) for x in sc["infra_tcp"]):
                pairs += 1
                if fs.admits(a, p) != hs.admits(a, p):
                    mism += 1
    bad_docs = [{"allow": ["10.0.0.0/33"]}, {"allow": ["10.0.0.1/8"]}, {"allow": ["10.0.0"]},
                {"infra_tcp": ["10.0.0.1:0"]}, {"infra_tcp": ["10.0.0.1:07000"]}, {"infra_tcp": ["10.0.0.1"]},
                {"infra_tcp": ["10.0.0.1:65536"]}, {"allow": [5]}, {"deny": "10.0.0.0/8"},
                {"ruleset_sha": "x" * 129}, {"gen_id": ""}, {"gen_id": "a\nb"}, {"v": True}, {"v": 2},
                {"extra": 1}, {"allow": ["10.0.0.0/8"], "ruleset_sha": "ok"}, {}]
    rows = pmism = 0
    for over in bad_docs:
        d = dict(v=1, gen_id="g", allow=[], deny=[], infra_tcp=[])
        d.update(over)
        try:
            FM.parse_scope(json.dumps(d).encode())
            fa = True
        except Exception:
            fa = False
        try:
            HM.parse_scope(dict(d, type="SCOPE"))
            ha = True
        except Exception:
            ha = False
        rows += 1
        pmism += fa != ha
    return "pairs=%d mismatch=%d parse_rows=%d parse_mismatch=%d" % (pairs, mism, rows, pmism)


def g_diff(hp, fp=None):
    HM = load_helper(hp)
    TN = load_tunnel(STATE.get("tunnel_under_test") or CLEAN_TUNNEL)
    return {"t21": (t21(HM, TN), None), "h1": (h1_diff(HM), None), "floors": (floors(HM), None)}


def linear_admits(HM, sc, a, port):
    """e934786's Scope.admits, verbatim: the linear scan that Pentest PN3's
    bisection replaces, run on the same parsed Scope (the reference)."""
    if any(a in n for n in HM.FLOOR) or any(a in n for n in sc.deny):
        return False
    return any(a in n for n in sc.allow) or (a, port) in sc.infra


SCOPE_REGIONS = ((10 << 24, 14), ((198 << 24) | (18 << 16), 15), ((203 << 24) | (113 << 8), 24))
SCOPE_SIZES = (1, 2, 3, 10, 30, 100, 300, 1000, 3000, 3000)
SCOPE_ADDR_CAP, SCOPE_PORTS = 1000, (22, 80, 443)


def rand_scope(rng, n):
    """A seeded random scope of n entries over three small regions, so nets
    nest, overlap and abut, allow and deny cross, and infra_tcp addresses
    fall inside and outside both."""
    allow, deny, infra = set(), set(), set()
    while len(allow) + len(deny) + len(infra) < n:
        base, bp = rng.choice(SCOPE_REGIONS)
        x = base + rng.randrange(1 << (32 - bp))
        kind = rng.random()
        if kind < 0.15:
            infra.add("%s:%d" % (ipaddress.IPv4Address(x), rng.choice(SCOPE_PORTS)))
            continue
        plen = rng.choice((bp - 2, bp, bp + 4) + tuple(range(24, 33)) * 3)
        (allow if kind < 0.6 else deny).add(ipaddress.IPv4Network((x, plen), strict=False).with_prefixlen)
    return {"allow": sorted(allow), "deny": sorted(deny), "infra_tcp": sorted(infra)}


def bisect_diff(HM):
    """Pentest PN3: the helper's admits() (bisection) against the linear
    admits() it replaces, on the H1 differential's (address, port) pairs and
    on seeded random scopes of 1 to 3000 entries (plus an allow-all scope
    with random denies and an infra-only one): every edge of every entry and
    of the floor, and random addresses in the regions."""
    h1p = rp = mism = 0
    for sc in H1_SCOPES:
        hs = HM.parse_scope(dict(v=1, gen_id="g", type="SCOPE", **sc))
        for a in edge_addrs(sc, HM.FLOOR):
            for p in H1_PORTS + tuple(int(x.rpartition(":")[2]) for x in sc["infra_tcp"]):
                h1p += 1
                mism += hs.admits(a, p) != linear_admits(HM, hs, a, p)
    rng = random.Random(0x6724)
    scopes = [rand_scope(rng, n) for n in SCOPE_SIZES]
    allall = rand_scope(rng, 50)
    scopes += [dict(allall, allow=["0.0.0.0/0"]), dict(rand_scope(rng, 20), allow=[], deny=[])]
    for sc in scopes:
        hs = HM.parse_scope(dict(v=1, gen_id="r", type="SCOPE", **sc))
        addrs = edge_addrs(sc, HM.FLOOR)
        for _ in range(200):
            base, bp = rng.choice(SCOPE_REGIONS)
            addrs.add(ipaddress.IPv4Address(base + rng.randrange(1 << (32 - bp))))
        addrs = sorted(addrs)
        if len(addrs) > SCOPE_ADDR_CAP:
            addrs = rng.sample(addrs, SCOPE_ADDR_CAP)
        for a in addrs:
            for p in SCOPE_PORTS:
                rp += 1
                mism += hs.admits(a, p) != linear_admits(HM, hs, a, p)
    # Shielding S1: a one-address gap between ranges the merge must NOT join
    # (allow and, under allow-all, deny), every address of the region; and
    # non-IPv4 input, which the linear form refuses (an IPv6 address whose
    # integer falls in an allowed range included), where a raise is a mismatch
    gp = nv = 0
    for sc in GAP_SCOPES:
        hs = HM.parse_scope(dict(v=1, gen_id="gap", type="SCOPE", **sc))
        for base, n in ((int(ipaddress.IPv4Address("10.9.0.0")), 512), (int(ipaddress.IPv4Address("10.8.0.0")), 8)):
            for x in range(base, base + n):
                a = ipaddress.IPv4Address(x)
                gp += 1
                mism += hs.admits(a, 22) != linear_admits(HM, hs, a, 22)
        for a in NONV4_INPUTS:
            nv += 1
            try:
                got = hs.admits(a, 22)
            except Exception:
                got = "raised"
            mism += got != linear_admits(HM, hs, a, 22)
    return "h1_pairs=%d random_scopes=%d random_pairs=%d max_entries=%d gap_pairs=%d nonv4=%d mismatch=%d" % (
        h1p, len(scopes), rp, max(len(s["allow"]) + len(s["deny"]) + len(s["infra_tcp"]) for s in scopes), gp, nv,
        mism)


GAP_SCOPES = ({"allow": ["10.9.0.1/32", "10.9.0.3/32", "10.9.1.0/25", "10.9.1.129/32"], "deny": [], "infra_tcp": []},
              {"allow": ["0.0.0.0/0"], "deny": ["10.8.0.1/32", "10.8.0.3/32"], "infra_tcp": []})
NONV4_INPUTS = (ipaddress.IPv6Address("::a09:1"), ipaddress.IPv6Address("::a08:2"),
                ipaddress.IPv6Address("::ffff:10.9.0.1"), ipaddress.IPv4Network("10.9.0.1/32"))


COST_CANDS, COST_BOUND_MS, COST_GROWTH = 256, 20.0, 4.0


def cost_ms(HM, n):
    """Step 6a's pure checks, as the loop runs them (refusal(local=False)),
    on COST_CANDS candidates out of every list, against a scope of n /32
    entries that collapse to n (allow and deny alternate): the best of 5,
    in ms. bench3's shape (Pentest PN3)."""
    o = object.__new__(HM.Helper)
    o.counts = collections.Counter()
    allow = ["198.18.%d.%d/32" % ((2 * i) // 256, (2 * i) % 256) for i in range(n // 2)]
    deny = ["198.18.%d.%d/32" % ((2 * i + 1) // 256, (2 * i + 1) % 256) for i in range(n - n // 2)]
    o.scope = HM.parse_scope({"type": "SCOPE", "v": 1, "gen_id": "c", "allow": allow, "deny": deny, "infra_tcp": []})
    assert len(o.scope.allow) + len(o.scope.deny) == n
    cands = [ipaddress.IPv4Address("198.19.%d.%d" % (i // 256, i % 256)) for i in range(COST_CANDS)]
    best = 1e9
    for _ in range(5):
        t = time.perf_counter()
        for a in cands:
            o.refusal(a, 80, local=False)
        best = min(best, time.perf_counter() - t)
    return best * 1000


def g_scope(hp, fp=None):
    """Pentest PN3: the bisection lookup's answer (a differential against
    the linear scan) and its cost. The cost arm states two bounds from
    measurement on the build host: 256 candidates against 3000 entries
    under COST_BOUND_MS (measured 0.88 ms with bisection and 174 ms with
    the linear scan restored, as Pentest bench3 measured), and the cost
    growth from 30 to 3000 entries under COST_GROWTH (measured 1.05x with
    bisection, 64x linear). The absolute bound depends on host speed; the
    growth ratio is taken in one process, so a uniformly slower or faster
    host does not move it."""
    HM = load_helper(hp)
    out = {"bisect": (bisect_diff(HM), None)}
    c30, c3000 = cost_ms(HM, 30), cost_ms(HM, 3000)
    log_line("scope cost_ms cands=%d entries=30:%.3f entries=3000:%.3f growth=%.2f" % (
        COST_CANDS, c30, c3000, c3000 / c30))
    out["cost"] = ("cands=%d entries=3000 under_%gms=%s growth_30_to_3000_under_%g=%s" % (
        COST_CANDS, COST_BOUND_MS, "yes" if c3000 < COST_BOUND_MS else "no", COST_GROWTH,
        "yes" if c3000 / c30 < COST_GROWTH else "no"),
        "cands=%d entries=3000 under_%gms=yes growth_30_to_3000_under_%g=yes" % (COST_CANDS, COST_BOUND_MS, COST_GROWTH))
    return out


GROUPS = {"sb3": g_sb3, "names": g_names, "w5a": g_w5a, "tierb": g_tierb, "race": g_race, "nlslow": g_nlslow,
          "step8": g_step8, "inflight": g_inflight, "clamp": g_clamp, "g1stale": g_g1stale, "g1exit": g_g1exit,
          "g1end": g_g1end, "g1eof": g_g1eof, "consts": g_consts, "frames": g_frames, "ctrl": g_ctrl,
          "local": g_local, "order": g_order, "recheck": g_recheck, "caps": g_caps, "timing": g_timing,
          "diff": g_diff, "scope": g_scope, "auth": g_auth, "imperson": g_imperson}

# the in-process differentials' wants are computed, not fixed: mismatch=0 and helper_later=0
DIFF_WANT = {"t21": re.compile(r"cases=\d+ checks=\d+ mismatch=0 helper_later=0 boundaries=\d+$"),
             "h1": re.compile(r"pairs=\d+ mismatch=0 parse_rows=\d+ parse_mismatch=0$"),
             "floors": re.compile(r"helper_eq_front=yes absolute_covered=([1-9]\d*)/\1$"),
             "bisect": re.compile(r"h1_pairs=[1-9]\d* random_scopes=12 random_pairs=[1-9]\d* max_entries=3000 "
                                  r"gap_pairs=1040 nonv4=8 mismatch=0$")}

# the helper's checks at the SYN (next_attempt: H1 computed, then the window LAST, then H1's
# verdict), and admit()'s window check
ADMIT_WINDOW = ("        if self.refusing():                                   # W5a + staleness, BEFORE any resolution\n"
                "            return self.reply_fail(c, ST_SCOPE, R_WINDOW, \"window\")\n")
SYN_R = "        r = self.refusal(a, c.port)                    # H1 again AT THE SYN: the local check asked now\n"
SYN_WINDOW = ("        if self.refusing():                            # W5a + staleness LAST before the SYN (RN1 = R1)\n"
              "            return self.reply_fail(c, ST_SCOPE, R_WINDOW, \"window_at_syn\")\n")
SYN_H1 = ("        if r is not None:                              # the window outranks the candidate's own reason\n"
          "            return self.reply_fail(c, ST_SCOPE, r, \"denied_at_syn_\" + REASON_NAMES[r])\n")
# check_candidates' two filters: 6a (floor + lists) and 6c (local)
KEEP_ALL_SCOPE = ("            if self.refusal(a, c.port, local=False) is None:\n", "            if True:\n", 1)
KEEP_ALL = ("            if r is None:\n                kept.append(a)", "            if True:\n                kept.append(a)", 1)
# the check order, as built (floor, lists, then local; filter, cap, then local) and as it was at a61d9a6
REFUSAL_NEW = ("        if in_floor(a):\n            return R_SCOPE\n"
               "        if self.scope is None or not self.scope.admits(a, port):\n            return R_SCOPE\n"
               "        if local and self.local.is_local(a):\n            return R_LOCAL\n        return None\n")
REFUSAL_OLD = ("        if in_floor(a):\n            return R_SCOPE\n"
               "        if self.local.is_local(a):\n            return R_LOCAL\n"
               "        if self.scope is None or not self.scope.admits(a, port):\n            return R_SCOPE\n"
               "        return None\n")
CC_NEW = ("        ins = []\n"
          "        for a in cands:                                # 6a: floor + scope lists, pure, EVERY candidate\n"
          "            if self.refusal(a, c.port, local=False) is None:\n"
          "                ins.append(a)\n"
          "            else:\n"
          "                self.counts[\"candidate_scope\"] += 1\n"
          "        if not ins:\n"
          "            return self.reply_fail(c, ST_SCOPE, R_SCOPE, \"denied_scope\")\n"
          "        if len(ins) > MAX_CANDIDATES:                  # 6b: the cap, on the scope-admitted list\n"
          "            self.counts[\"cand_capped\"] += len(ins) - MAX_CANDIDATES\n"
          "            del ins[MAX_CANDIDATES:]\n"
          "        kept, reasons = [], set()\n"
          "        for a in ins:                                  # 6c: jumpbox-local (netlink), after the cap\n")
CC_OLD = ("        cands = cands[:MAX_CANDIDATES]\n"
          "        kept, reasons = [], set()\n"
          "        for a in cands:\n")

# (mutant, group.sub[,group.sub] that must flip, target file, [(old, new, count)])
H = "helper"
MUTANTS = [
    # "check after connect": EVERY pre-connect H1 check removed (check_candidates' 6a and 6c and
    # the one at the SYN), leaving only connected()'s step-8 re-check
    ("check_after_connect", "sb3.floor_name,sb3.deny_name", H, [KEEP_ALL_SCOPE, KEEP_ALL, (SYN_H1, "", 1)]),
    ("no_floor", "sb3.floor_name", H,
     [("        if in_floor(a):\n            return R_SCOPE\n", "        if False:\n            return R_SCOPE\n", 1),
      ("        if any(a in n for n in FLOOR) or self.deny_r.has(x):",
       "        if self.deny_r.has(x):", 1)]),
    ("check_after_connect_names", "names.t4,names.t4b,names.t5", H, [KEEP_ALL_SCOPE, KEEP_ALL, (SYN_H1, "", 1)]),
    ("numeric_path_removed", "names.h3_numeric_burst", H,
     [("    a = numeric_v4(s)\n    if a is not None:\n        return (\"v4\", a)\n", "", 1)]),
    ("reresolve", "names.n4a_no_reresolve", H,
     [("        err = s.connect_ex((str(a), c.port))", "        err = s.connect_ex((c.name or str(a), c.port))", 1)]),
    ("front_resolves", "names.t4b", "front",
     [("        else:\n            c.name = val\n        self.connect_fwd(c)",
       "        else:\n            try:\n                c.addr = ipaddress.IPv4Address(socket.gethostbyname(val))\n"
       "            except (OSError, ValueError):\n                return self.fail(c, 0x04, \"no_address\")\n"
       "            if not self.admits(c.addr, c.port):\n                return self.fail(c, 0x02, \"scope\")\n"
       "        self.connect_fwd(c)", 1)]),
    ("expired_after_resolve", "w5a.t8", H,
     [(ADMIT_WINDOW, "", 1),
      ('        candidate."""\n        ins = []\n',
       '        candidate."""\n'
       "        if self.refusing():\n            return self.reply_fail(c, ST_SCOPE, R_WINDOW, \"window\")\n"
       "        ins = []\n", 1)]),
    # every window check before the SYN deleted (admit()'s and next_attempt()'s): judged at the
    # resolver (name) AND in SYNs at the target (atype 1). admit()'s alone deleted no longer reaches
    # a SYN (the check at the SYN holds it); expired_after_resolve pins admit()'s own place.
    ("expired_deleted", "w5a.t8,w5a.t8_addr", H, [(ADMIT_WINDOW, "", 1), (SYN_WINDOW, "", 1)]),
    ("no_window_yet", "w5a.none_yet", H,
     [("        self.known = False           # a usable WINDOW frame is in force",
       "        self.known = True", 1)]),
    ("permissive_start", "w5a.f4_no_scope", H,
     [('        self.scope, self.scope_state = None, "none"',
       '        self.scope, self.scope_state = parse_scope({"type": "SCOPE", "v": 1, "gen_id": "p", '
       '"allow": ["0.0.0.0/0"], "deny": [], "infra_tcp": []}), "ok"', 1)]),
    ("unknown_is_open", "w5a.b5_unknown,w5a.b5_missing", H,
     [("        if st not in KNOWN_STATES:                 # MISSING or anything else: expired (B5)\n"
       "            self.known, self.state = False, \"unknown\"\n",
       "        if st not in KNOWN_STATES:\n", 1)]),
    ("not_monotone", "w5a.fl6_monotone", H,
     [("        if self.extend_id is None or eid == self.extend_id:", "        if False:", 1)]),
    ("closed_reopens", "w5a.closed_for_life", H,
     [("        if self.latched is not None:\n            return True\n        if not self.known:",
       "        if self.latched is not None and False:\n            return True\n        if not self.known:", 1)]),
    ("no_tier_b_close", "tierb.t9", H,
     [("        still waiting is answered scope_denied/window.\"\"\"\n",
       "        still waiting is answered scope_denied/window.\"\"\"\n        return\n", 1)]),
    # deadline_tick runs it on the clamp-free copy; same_pass on the file itself, both modes (Shielding N2)
    ("no_window_at_syn", "race.deadline_tick,race.same_pass", H, [(SYN_WINDOW, "", 1)]),
    # Pentest PN5 = Shielding Q4: step 8 reading the window FIRST, before its (slow) netlink lookup
    ("step8_window_first", "step8.fi", H,
     [("        r = self.refusal(c.taddr, c.port)              # H1 again on the connected address\n"
       "        if self.refusing():                            # W5a + staleness LAST before the OK (PN5 = Q4)\n"
       "            return self.reply_fail(c, ST_SCOPE, R_WINDOW, \"window_at_reply\")\n",
       "        if self.refusing():\n            return self.reply_fail(c, ST_SCOPE, R_WINDOW, \"window_at_reply\")\n"
       "        r = self.refusal(c.taddr, c.port)\n", 1)]),
    # RN1 = R1: the window read FIRST at the SYN, before the (slow) netlink lookup
    ("window_first_at_syn", "nlslow.fi", H, [(SYN_R + SYN_WINDOW, SYN_WINDOW + SYN_R, 1)]),
    # RN2: tick mode's select back to a fixed TICK_S
    ("tick_clamp_removed", "inflight.tick", H,
     [("            if not self.timers.fds:                  # tick mode: wake AT the next deadline (Pentest RN2)\n",
       "            if False:\n", 1)]),
    # Shielding N1 = Pentest PN1: e934786's filter, a passed instant dropped
    ("clamp_filter_old", "clamp.passed_unlatched", H,
     [("        ds = [d for d in ds if d < INF]\n", "        ds = [d for d in ds if t < d < INF]\n", 1)]),
    # Pentest PN2: e934786's wall conversion, at the high-water
    ("wall_at_highwater", "clamp.frozen_highwater", H,
     [("                wn = time.time()\n                w.wall_high(wn)          # Pentest PN6: this read raises the high-water too\n"
       "                ds.append(t + (w.wall_dl - wn))\n",
       "                ds.append(t + (w.wall_dl - max(w.high, time.time())))\n", 1)]),
    # the spin reading's positive control (Shielding spinctl): latched deadlines kept as well
    ("clamp_keeps_latched", "clamp.spin", H,
     [("        if w.latched is None and w.known:\n            ds.append(w.boot_dl)\n",
       "        if True:\n            ds.append(w.boot_dl)\n", 1)]),
    # Shielding N5: the clamp's exception no longer caught
    ("clamp_unguarded", "clamp.error", H,
     [("        except Exception as e:                       # Shielding N5: never leaves the loop\n",
       "        except ZeroDivisionError as e:\n", 1)]),
    ("no_timers", "tierb.t9", H,
     [("        if ctypes is None:\n            return\n        made = {}",
       "        if True:\n            return\n        made = {}", 1)]),
    ("no_staleness", "g1stale.stale_closes", H,
     [("        return self.last_refresh is not None and boot - self.last_refresh >= STALE_S",
       "        return False", 1)]),
    ("stale_latches", "g1stale.refresh_reopens", H,
     [("        return self.last_refresh is not None and boot - self.last_refresh >= STALE_S",
       "        if self.last_refresh is not None and boot - self.last_refresh >= STALE_S:\n"
       "            self.latch(\"stale\", boot)\n"
       "        return self.last_refresh is not None and boot - self.last_refresh >= STALE_S", 1)]),
    ("no_stale_exit", "g1exit.exit_stale", H,
     [("        if boot >= ref + EXIT_STALE_S:\n            return \"stale_exit\"",
       "        if False:\n            return \"stale_exit\"", 1)]),
    ("exit_from_start", "g1exit.exit_stale", H,
     [("        ref = w.last_refresh if w.last_refresh is not None else self.started\n"
       "        if boot >= ref + EXIT_STALE_S:",
       "        ref = self.started\n        if boot >= ref + EXIT_STALE_S:", 1)]),
    ("no_window_end_exit", "g1end.exit_window_end,g1end.closed_exit", H,
     [("        if w.expired_at is not None and boot >= w.expired_at + END_GRACE_S:\n            return \"window_end\"",
       "        if False:\n            return \"window_end\"", 1)]),
    ("eof_ignored", "g1eof.eof_exit", H,
     [("        if not b:\n            return self.shutdown(\"eof\")",
       "        if not b:\n            return self.sel.unregister(0)", 1)]),
    ("hup_ignored", "g1eof.hup_exit", H,
     [("        signal.signal(signal.SIGHUP, _sig)", "        signal.signal(signal.SIGHUP, signal.SIG_IGN)", 1)]),
    ("stale_300", "consts.hello", H, [("\nSTALE_S = 120.0 ", "\nSTALE_S = 300.0 ", 1)]),
    ("env_knob", "consts.no_knob", H,
     [("\nSTALE_S = 120.0 ", "\nSTALE_S = float(os.environ.get(\"SW_STALE_S\", \"120\")) ", 1)]),
    ("resolved_leaked", "frames.f11_zero_address", H,
     [("            return self.reply_fail(c, ST_SCOPE, R_SCOPE, \"denied_scope\")\n",
       "            c.taddr = cands[0]\n            return self.reply_fail(c, ST_SCOPE, R_SCOPE, \"denied_scope\")\n", 1),
      ("        c.cout = bytearray(swr2(self.key, c.chal, c.fnonce, c.seq, status, reason))",
       "        _b = (R_MAGIC + struct.pack(\">IBB\", c.seq, status, reason)\n"
       "              + (c.taddr.packed if c.taddr is not None else b\"\\0\\0\\0\\0\"))\n"
       "        c.cout = bytearray(_b + mac16(self.key, L_REP, c.chal, c.fnonce, _b))", 1)]),
    ("pipelined_parsed", "frames.f3_pipelined", H,
     [("        c.st = DRAIN                          # F3: nothing after a refused frame is parsed or forwarded",
       "        c.st, c.need, c.buf = FRAME, 4, bytearray()", 1)]),
    ("no_frame_deadline", "frames.slow_frame", H,
     [("            if c.st == FRAME:\n                self.counts[\"frame_deadline\"] += 1\n"
       "                self.close(c, \"frame_deadline\")",
       "            if c.st == FRAME:\n                pass", 1)]),
    ("atype_f0_lenient", "frames.rows", H,
     [("            if not ((atype == 1 and alen == 4) or (atype == 3 and 1 <= alen <= 253)):",
       "            if not ((atype in (1, 0xF0) and alen == 4) or (atype == 3 and 1 <= alen <= 253)):", 1),
      ("        if f[T_HEAD - 2] == 1:\n", "        if f[T_HEAD - 2] in (1, 0xF0):\n", 1)]),
    ("scope_keep_on_reject", "ctrl.bad_entry", H,
     [('            self.scope, self.scope_state = None, "invalid"', '            self.scope_state = "invalid"', 1)]),
    ("corrupt_ignored", "ctrl.corrupt", H,
     [('            return self.corrupt("unparseable")', '            return self.emit({"type": "REJECT"})', 1)]),
    ("local_cached", "local.added_after_start", H,
     [("    def is_local(self, a):\n        self.counts[\"local_checks\"] += 1\n",
       "    def is_local(self, a, _memo={}):\n        if a not in _memo:\n            _memo[a] = self._is_local(a)\n"
       "        return _memo[a]\n\n    def _is_local(self, a):\n        self.counts[\"local_checks\"] += 1\n", 1)]),
    ("no_local", "local.preexisting", H,
     [("        if local and self.local.is_local(a):\n            return R_LOCAL",
       "        if False:\n            return R_LOCAL", 1)]),
    ("policy_route_open", "local.policy_routes", H,
     [("                                self.counts[\"local_check_policy\"] += 1\n"
       "                                return True", "                                self.counts[\"local_check_policy\"] += 1\n"
       "                                return False", 1)]),
    ("no_refusal_at_syn", "local.at_syn", H, [(SYN_H1, "", 1)]),
    # Shielding N6 / Pentest Part B: the check order as it was at a61d9a6 (floor, LOCAL, lists;
    # the 16-cap before any filter): the locality oracle over an out-of-scope /24, and a
    # deny-listed local address disclosed as local
    ("old_order", "order.sweep,order.deny_local", H, [(REFUSAL_NEW, REFUSAL_OLD, 1), (CC_NEW, CC_OLD, 1)]),
    # Part B ruling 2: the 16-cap BEFORE the floor and the lists (the in-scope 17th answer lost)
    ("cap_before_filter", "order.many", H,
     [("        for a in cands:                                # 6a: floor + scope lists, pure, EVERY candidate\n",
       "        for a in cands[:MAX_CANDIDATES]:\n", 1)]),
    # RN4: no raw cap on the resolver thread
    ("raw_cap_removed", "order.raw_cap", H,
     [("        if len(out) >= RAW_CAP:                  # the raw cap: counted, never parsed\n",
       "        if False:\n", 1)]),
    ("no_recheck", "recheck.narrowed", H,
     [("        under H1 again; each failing one closes, reason scope_changed.\"\"\"\n",
       "        under H1 again; each failing one closes, reason scope_changed.\"\"\"\n        return\n", 1)]),
    ("no_data_cap", "caps.data_cap", H,
     [("        busy = self.n_live >= self.data_max         # Pentest F5: the data cap",
       "        busy = False", 1)]),
    # F-C: the pre-auth pool's eviction removed (the pool is unbounded; nothing is evicted)
    # R-4 / F-D: HELLO claims non-dumpable without reading it
    ("nondumpable_unread", "consts.dumpable", H,
     [('"preauth_max": PREAUTH_MAX, "nondumpable": _nondumpable(),', '"preauth_max": PREAUTH_MAX, "nondumpable": True,', 1)]),
    # R-4: the /proc ownership reading removed (prctl's answer alone, which a no-op prctl fakes)
    ("nondumpable_prctl_only", "consts.dumpable", H,
     [("            own = os.stat(\"/proc/self/fd\").st_uid != os.getuid()\n", "            own = None\n", 1)]),
    # FL-R3: the pre-auth pool no larger than the front's default cap
    ("preauth_at_front_cap", "consts.preauth_pair", H, [("\nPREAUTH_MAX = 576 ", "\nPREAUTH_MAX = 512 ", 1)]),
    ("no_preauth_evict", "caps.preauth", H,
     [("            if len(self.pre) >= PREAUTH_MAX:            # F-C: the oldest pre-auth connection goes\n"
       "                self.counts[\"preauth_evicted\"] += 1\n"
       "                self.close(next(iter(self.pre.values())), \"preauth_evicted\")\n",
       "", 1)]),
    ("no_dns_pool_cap", "caps.dns_pool", H,
     [("            if self.inflight >= DNS_THREADS + DNS_QUEUE_MAX:\n                return \"dns_pool_full\"",
       "            if False:\n                return \"dns_pool_full\"", 1)]),
    ("no_dns_rate", "caps.dns_rate", H,
     [("        if self.tokens < 1.0:\n            return \"dns_rate_limited\"",
       "        if False:\n            return \"dns_rate_limited\"", 1)]),
    ("no_nofile_raise", "caps.nofile", H,
     [("        if soft != resource.RLIM_INFINITY and soft < want:\n            try:\n"
       "                resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))",
       "        if False:\n            try:\n                resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))", 1)]),
    ("slow_attempt", "timing.filtered", H,
     [("\nCONNECT_ATTEMPT_S = 1.5 ", "\nCONNECT_ATTEMPT_S = 12.0 ", 1),
      ("\nCONNECT_TOTAL_S = 4.5 ", "\nCONNECT_TOTAL_S = 30.0 ", 1)]),
    ("boot_arm_gt", "diff.t21", H, [("        if boot >= self.boot_dl:", "        if boot > self.boot_dl:", 1)]),
    ("wall_arm_removed", "diff.t21", H,
     [("        if wh >= self.wall_dl:\n            self.latch(\"wall\", boot)",
       "        if False:\n            self.latch(\"wall\", boot)", 1)]),
    ("helper_no_deny", "diff.h1", H,
     [("        if any(a in n for n in FLOOR) or self.deny_r.has(x):",
       "        if any(a in n for n in FLOOR):", 1)]),
    # Pentest PN3: the bisection's boundary moved one place (a range's first address missed),
    # and the linear scan restored (e934786's admits)
    ("bisect_left_edge", "scope.bisect", H,
     [("        i = bisect.bisect_right(self.lo, x) - 1\n", "        i = bisect.bisect_left(self.lo, x) - 1\n", 1)]),
    ("linear_scan_restored", "scope.cost", H,
     [("        if not isinstance(a, ipaddress.IPv4Address):     # Shielding S2: refuse, never raise\n"
       "            return False\n        x = int(a)\n"
       "        if any(a in n for n in FLOOR) or self.deny_r.has(x):\n            return False\n"
       "        return self.allow_r.has(x) or (a, port) in self.infra\n",
       "        if any(a in n for n in FLOOR) or any(a in n for n in self.deny):\n            return False\n"
       "        return any(a in n for n in self.allow) or (a, port) in self.infra\n", 1)]),
    # Shielding S1: the merge joins ranges one address apart (a gap admitted)
    ("over_merge_gap1", "scope.bisect", H,
     [("            if hi and s <= hi[-1] + 1:\n", "            if hi and s <= hi[-1] + 2:\n", 1)]),
    # Shielding S1/S2: the IPv4Address guard removed (an IPv6 address read by its integer)
    ("no_version_check", "scope.bisect", H,
     [("        if not isinstance(a, ipaddress.IPv4Address):     # Shielding S2: refuse, never raise\n"
       "            return False\n", "", 1)]),
    # Pentest PN6: e934786..2f0c5f8's clamp, the realtime read NOT raising the high-water
    ("pn6_cure_removed", "clamp.oscillating", H,
     [("                wn = time.time()\n                w.wall_high(wn)          # Pentest PN6: this read raises the high-water too\n"
       "                ds.append(t + (w.wall_dl - wn))\n",
       "                ds.append(t + (w.wall_dl - time.time()))\n", 1)]),
    # Pentest L1 (H10): the request MAC no longer checked (a co-tenant without the key is served)
    ("no_request_mac", "auth.cotenant", H,
     [("        if not hmac.compare_digest(f[-MAC_LEN:], mac16(self.key, L_REQ, c.chal, f[:-MAC_LEN])):",
       "        if False:", 1)]),
    # L1: the challenge no longer fresh per connection (a request replays on another connection)
    ("chal_constant", "auth.replay_request", H,
     [("        self.chal = C_MAGIC + HELPER_NONCE + os.urandom(NONCE_LEN)",
       "        self.chal = C_MAGIC + HELPER_NONCE + bytes(NONCE_LEN)", 1)]),
    # L1: the no-key gate removed, with a built-in key (a helper that serves before its KEY arrives)
    ("no_key_gate", "auth.no_key", H,
     [("        if self.key is None:\n            return self.malformed(c, \"no_key\")\n", "", 1),
      ("        self.key = None                      # L1: set once by a KEY frame; never echoed",
       "        self.key = bytes(range(0x40, 0x60))", 1)]),
    ("key_replaceable", "auth.key_once", H,
     [("        if self.key is not None:\n            self.counts[\"key_rejected\"] += 1\n",
       "        if False:\n            self.counts[\"key_rejected\"] += 1\n", 1)]),
    ("key_echoed", "auth.key_not_echoed", H,
     [("        self.emit({\"type\": \"ACK\", \"of\": \"KEY\", \"ok\": True})",
       "        self.emit({\"type\": \"ACK\", \"of\": \"KEY\", \"ok\": True, \"k\": k})", 1)]),
    # F-5, FAULT INJECTION (2 edits, labelled): the listener NOT closed before BYE, and the exit
    # held 1.5 s after BYE so the reading is not a race with the process's own exit
    ("listener_outlives_bye", "imperson.port_after_bye", H,
     [("            self.lsock.close()\n", "            pass\n", 1),
      ("            except OSError:\n                break\n\n    def hello(self):",
       "            except OSError:\n                break\n        time.sleep(1.5)\n\n    def hello(self):", 1)]),
    # the FRONT's reply-MAC check removed: the impostor's forged ok is accepted and it captures the agent's bytes
    ("front_no_reply_mac", "imperson.impersonate", "front",
     [("        if not hmac.compare_digest(r[14:R_LEN], mac16(c.cred[\"key\"], L_REP, c.chal, c.fnonce, r[:14])):",
       "        if False:", 1)]),
    # sw-tunnel's WINDOW mapping: boot_left taken on ANY boot (a token that outlived its boot reads open)
    ("tunnel_boot_left_any_boot", "diff.t21", "tunnel",
     [('    boot_left = (tok["end_boot_ns"] - bn) / 1e9 if bid == tok["boot_id"] else 0.0\n',
       '    boot_left = (tok["end_boot_ns"] - bn) / 1e9\n', 1)]),
    ("floor_no_mcast_reserved", "diff.h1,diff.floors", H,
     [('"169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4"))', '"169.254.0.0/16"))', 1)]),
]


def build_mutant(name, target, edits):
    src = CLEAN if target == H else (CLEAN_TUNNEL if target == "tunnel" else CLEAN_FRONT)
    with open(src) as f:
        s = f.read()
    for old, new, n in edits:
        if s.count(old) != n:
            return None, "anchor_count=%d" % s.count(old)
        s = s.replace(old, new)
    d = os.path.join(M, name)
    os.makedirs(d, exist_ok=True)
    for fn in ("swwindow.py", "swcommon.py"):
        shutil.copyfile(os.path.join(G, fn), os.path.join(d, fn))
    p = os.path.join(d, os.path.basename(src))
    with open(p, "w") as f:
        f.write(s)
    for fn in os.listdir(d):
        if os.path.isfile(os.path.join(d, fn)):
            os.chmod(os.path.join(d, fn), 0o644)
    os.chmod(d, 0o755)
    return p, None


def judge(sub, got, want):
    if want is None:
        return DIFF_WANT[sub].match(got) is not None, DIFF_WANT[sub].pattern
    return got == want, want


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
            ok, wshow = judge(sub, got, want) if want is None else (got == want, want)
            arms += 1
            mism += 0 if ok else 1
            print('ARM %s.%s got="%s" want="%s" %s' % (g, sub, got, wshow, "ok" if ok else "MISMATCH"))
            sys.stdout.flush()
    for name, arm, target, edits in MUTANTS:
        subs = [a.split(".", 1)[1] for a in arm.split(",")]
        g = arm.split(",")[0].split(".", 1)[0]
        if ONLY and g not in ONLY:
            continue
        arms += 1
        p, why = build_mutant(name, target, edits)
        if p is None:
            mism += 1
            print("GORED %s arm=%s landed=NO reason=%s DOES-NOT-BITE" % (name, arm, why))
            continue
        STATE["runs"] = []
        STATE["tunnel_under_test"] = p if target == "tunnel" else None
        try:
            res = GROUPS[g](p, None) if target == H else GROUPS[g](CLEAN, p)
        except Exception as e:
            res = {s: ("error:%s:%s" % (type(e).__name__, str(e)[:100]), "") for s in subs}
        finally:
            stop_all()
        kind = "helper" if target == H else ("tunnel" if target == "tunnel" else "front")
        mine = [(path, b) for k, path, b in STATE["runs"] if k == kind]
        clean_sha = sha(CLEAN if target == H else (CLEAN_TUNNEL if target == "tunnel" else CLEAN_FRONT))
        STATE["tunnel_under_test"] = None
        landed = (bool(mine) and all(b is not None and b == sha(path) for path, b in mine)
                  and all(path.startswith(os.path.join(M, name) + "/") for path, _b in mine)
                  and all(b != clean_sha for _p, b in mine))
        pairs = []
        for x in subs:
            got = res.get(x, ("absent", ""))[0]
            pairs.append((got, clean.get("%s.%s" % (g, x), "?")))
        bites = gored_bites(landed, pairs)
        if g == "diff":                               # a differential bites when it now reports mismatches
            bites = bool(landed) and all(not degenerate(got) and not judge(x, got, None)[0]
                                         for (got, _c), x in zip(pairs, subs))
        mism += 0 if bites else 1
        print('GORED %s arm=%s landed=%s clean="%s" mutant="%s" %s' % (
            name, arm, "yes" if landed else "NO", " | ".join(c for _g, c in pairs),
            " | ".join(got for got, _c in pairs), "bites" if bites else "DOES-NOT-BITE"))
        sys.stdout.flush()
    print("TCP-HELPER-SMOKE verdict=%s arms=%d mismatches=%d" % ("PASS" if mism == 0 else "FAIL", arms, mism))
    sys.stdout.flush()
    return 0 if mism == 0 else 1


if __name__ == "__main__":
    rc = 1
    try:
        rc = main()
    finally:
        stop_all()
        if "sleeper" in STATE:
            stop(STATE["sleeper"])
    sys.exit(rc)

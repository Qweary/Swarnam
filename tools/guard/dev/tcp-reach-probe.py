#!/usr/bin/env python3
"""
tcp-reach-probe.py -- dev helper for tcp-reach-smoke.sh (s4e8 W1 fix). Not a
T-suite. Built on the Penetration Tester's W1 packet harness (scratchpad
pt-w1/bin: srv.py, cli.py, closeprobe.py) and Shielding's front-out probe
(shd-w1/p/fr), re-written here so the smoke owns its instrument.

    srv <proto:addr:port:tag>...           serve TCP (banner, ECHO, STREAM) and UDP (echo)
    probe <name:proto:addr:port>...        concurrent probes, one line each:
                                           P <name> OPEN <banner> | TIMEOUT | REFUSED | ERR <errno>
                                           (icmp: P <name> rc=<ping rc>)
    stream <addr> <port> <dir>             front-to-exec bytes across a flush (protocol below)
    orph <addr> <port> <close|kill> <dir>  the same, but the front CLOSES its socket (close),
                                           or the process holding it exits (kill), right
                                           after queueing data past the flush (Pentest R2)
    echo <addr> <port> <dir>               exec-to-front: one echo before, one after the flush
    ustream <addr> <port> <dir>            server-to-client UDP datagrams across a flush, on a
                                           flow the client opened (s4e8, Pentest R10)
    fence <guard-dir> <plan.json>          load sw-ns's DNS fence for the plan
    fill <guard-dir>                       give every reach set the close finds an element
    flush <guard-dir> <dir>                the close's flush (sw-guard's own set discovery
                                           and flush commands), then touch <dir>/flushed
    arr                                    stdin: `nft -j reset counters` output of the
                                           competition-side hosts; prints the packets that
                                           ARRIVED there: tcp=<n> udp=<n> icmp=<n>

    rhold <dir> <target> <infra>           exec side: hold three flows across the flush, a
                                           generic-protocol one (IP protocol 253) and a UDP one
                                           to <target>, a UDP one to <infra>, re-sent until
                                           <dir>/done (s4e8, Pentest PT-C1, PT-C2)
    rsink <dir> <target> <infra>           competition side: silent sinks for those flows;
                                           writes the peers it saw to <dir>/peer
    rsend <dir> <target> <router> <exec>   competition side: raw packets back at those flows
                                           (see "Return-path packets" below)
    rcnt                                   stdin: `nft -j reset counters` of exec's own
                                           counters; prints one name=<packets> per counter

Return-path packets (s4e8; built on the Penetration Tester's scratchpad
pt-w1close/bin/raw.py, re-written here). rhold opens the flows from exec;
rsink reads the address and ports the competition side sees them from (the
forward path masquerades them). rsend then sends, 3 packets each, written
with IP_HDRINCL from the competition namespace:
    g0 g1 g8   protocol 253 from <target> with 0, 1 and 8 payload bytes (a
               payload under 2 bytes is too short for a `th sport` match)
    ir         ICMP errors (fragmentation-needed and TTL-exceeded: 6 packets)
               from <router>, a competition host that is no allowed target,
               whose inner header names exec's UDP flow to <target>
    it         an ICMP port-unreachable from <target> itself about that flow
               (the tuple control: it is in allow4 while the window is open)
    ii         an ICMP port-unreachable from <router> about exec's UDP flow
               to <infra> (a flow whose destination is NOT in allow4)
    ix         an ICMP host-unreachable from <router> naming a flow that
               does not exist
    ie         an ICMP echo request from <router> to exec's own address
Exec's own nft counters, in its own namespace, count what ARRIVES there, by
source, protocol, length and ICMP type and code.

Stream protocol (Shielding's, shd-w1/p/fr): the client sends STREAM; the
server sends exactly BLOCK bytes, then waits for <dir>/flushed and sends for
SEND_S seconds more. The client reads BLOCK bytes (pre), writes <dir>/ready,
waits for <dir>/flushed, then counts every byte it receives for READ_S
seconds (post). Nothing the server sent before the flush is counted as post,
so post is what crossed the front-to-exec direction AFTER the flush.

Orphan protocol (Pentest R2, scratchpad pt-w1r/bin/orph.py): the client
sends ORPH <close|kill> <flag>; the server sends BLOCK bytes, waits for the
flag, queues data for ORPH_S seconds without blocking, then close()s the
socket (close) or exits the forked process that alone holds it (kill), so
what it queued is sent by the kernel with NO socket owner. The client counts
every byte after the flag for ORPH_READ_S seconds (post) and whether it saw
EOF.

UDP stream protocol (s4e8, Pentest R10: what a competition host sends on an
ESTABLISHED forwarded flow after the close): the client sends USTREAM
<flag>; the server answers one datagram at once (pre), waits for the flag,
then sends datagrams to the client's address for SEND_S seconds. The client
counts the bytes of the first answer (pre), writes <dir>/ready, waits for
<dir>/flushed and counts every byte for READ_S seconds (post).

Every probe prints exactly one line, so a missing line is visible.
"""

import importlib.machinery
import importlib.util
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

BLOCK = 65536
SEND_S = 2.5
READ_S = 3.0
ORPH_S = 1.0
ORPH_READ_S = 5.0


def orph_serve(c, mode, flag):
    """Server half of the orphan protocol, on an accepted socket c."""
    if mode == "kill":
        if os.fork():
            c.close()               # the child alone holds the socket now
            return
    try:
        c.sendall(b"a" * BLOCK)
        while not os.path.exists(flag):
            time.sleep(0.02)
        c.setblocking(False)
        t0 = time.time()
        while time.time() - t0 < ORPH_S:
            try:
                c.send(b"b" * 65536)
            except BlockingIOError:
                time.sleep(0.01)
            except OSError:
                break
        time.sleep(0.3)
    finally:
        if mode == "kill":
            os._exit(0)             # the process dies holding it: the kernel closes it
        c.close()


def serve(specs):
    def tcp(addr, port, tag):
        fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
        s = socket.socket(fam, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((addr, port))
        s.listen(64)

        def h(c, a):
            try:
                c.sendall(("%s-%s\n" % (tag, a[0])).encode())
                while True:
                    d = c.recv(65536)
                    if not d:
                        break
                    if d.startswith(b"ORPH"):
                        w = d.decode().split()
                        orph_serve(c, w[1], w[2])
                        return
                    if d.startswith(b"ECHO"):
                        c.sendall(d)
                    elif d.startswith(b"STREAM"):
                        d = d.split(b" ", 1)
                        flag = d[1].decode().strip() if len(d) > 1 else ""
                        c.sendall(b"a" * BLOCK)
                        while flag and not os.path.exists(flag):
                            time.sleep(0.02)
                        c.setblocking(False)
                        t0 = time.time()
                        while time.time() - t0 < SEND_S:
                            try:
                                c.send(b"b" * 65536)
                            except BlockingIOError:
                                time.sleep(0.01)
                            except OSError:
                                break
                        c.setblocking(True)
            except OSError:
                pass
            finally:
                c.close()
        while True:
            c, a = s.accept()
            threading.Thread(target=h, args=(c, a), daemon=True).start()

    def udp(addr, port, tag):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((addr, port))
        def later(a, flag):
            while not os.path.exists(flag):
                time.sleep(0.02)
            t0 = time.time()
            while time.time() - t0 < SEND_S:
                try:
                    s.sendto(b"v" * 1000, a)
                except OSError:
                    pass
                time.sleep(0.01)
        while True:
            d, a = s.recvfrom(2048)
            if d.startswith(b"USTREAM "):
                s.sendto(b"u" * 1000, a)
                threading.Thread(target=later, args=(a, d.split(b" ", 1)[1].decode().strip()),
                                 daemon=True).start()
                continue
            s.sendto(("%s-%s" % (tag, a[0])).encode(), a)
    signal.signal(signal.SIGCHLD, signal.SIG_IGN)     # reap the orphan protocol's kill children
    for sp in specs:
        proto, addr, port, tag = sp.split(":")
        threading.Thread(target=tcp if proto == "tcp" else udp, args=(addr, int(port), tag),
                         daemon=True).start()
    while True:
        time.sleep(3600)


def one(spec, out):
    name, proto, addr, port = spec.split(":", 3)
    try:
        if proto == "icmp":
            r = subprocess.run(["ping", "-c1", "-W1", addr], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=6)
            out[name] = "rc=%d" % r.returncode
            return
        src = os.environ.get("PROBE_SRC")
        if proto == "udp":
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(1.5)
            if src:
                s.bind((src, 0))
            s.sendto(b"q", (addr, int(port)))
            out[name] = "OPEN %s" % s.recv(200).decode().strip()
        else:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(1.5)
            if src:
                s.bind((src, 0))
            s.connect((addr, int(port)))
            s.settimeout(1.0)
            try:
                b = s.recv(200).decode().strip() or "nobanner"
            except socket.timeout:
                b = "nobanner"
            out[name] = "OPEN %s" % b
    except socket.timeout:
        out[name] = "TIMEOUT"
    except ConnectionRefusedError:
        out[name] = "REFUSED"
    except subprocess.TimeoutExpired:
        out[name] = "rc=timeout"
    except OSError as e:
        out[name] = "ERR %s" % e.errno


def probe(specs):
    out = {}
    ts = [threading.Thread(target=one, args=(sp, out)) for sp in specs]
    for t in ts:
        t.start()
    for t in ts:
        t.join(10)
    for sp in specs:
        n = sp.split(":", 1)[0]
        print("P %s %s" % (n, out.get(n, "NOLINE")))


def wait_for(path, limit=30.0):
    t0 = time.time()
    while not os.path.exists(path):
        if time.time() - t0 > limit:
            return False
        time.sleep(0.02)
    return True


def stream(addr, port, d):
    try:
        s = socket.create_connection((addr, int(port)), timeout=5)
    except OSError as e:
        # one line and the ready file even when the path is closed (a
        # go-red reads this; the smoke's wait loop does not stall on it)
        open(os.path.join(d, "ready"), "w").close()
        print("STREAM pre=0 post=ERR%s flush_seen=0" % (e.errno if e.errno else "TIMEOUT"))
        return
    s.recv(200)                                            # banner
    s.sendall(b"STREAM " + os.path.join(d, "flushed").encode())
    pre = 0
    while pre < BLOCK:
        b = s.recv(65536)
        if not b:
            break
        pre += len(b)
    open(os.path.join(d, "ready"), "w").close()
    ok = wait_for(os.path.join(d, "flushed"))
    post = 0
    s.settimeout(0.3)
    t0 = time.time()
    while time.time() - t0 < READ_S:
        try:
            b = s.recv(65536)
            if not b:
                break
            post += len(b)
        except socket.timeout:
            pass
        except OSError:
            break
    print("STREAM pre=%d post=%d flush_seen=%d" % (pre, post, int(ok)))


def ustream(addr, port, d):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3.0)
    pre = post = 0
    try:
        s.sendto(b"USTREAM " + os.path.join(d, "flushed").encode(), (addr, int(port)))
        pre = len(s.recv(2048))
    except OSError:
        pass
    open(os.path.join(d, "ready"), "w").close()
    ok = wait_for(os.path.join(d, "flushed"))
    s.settimeout(0.3)
    t0 = time.time()
    while time.time() - t0 < READ_S:
        try:
            post += len(s.recv(2048))
        except socket.timeout:
            pass
        except OSError:
            break
    print("USTREAM pre=%d post=%d flush_seen=%d" % (pre, post, int(ok)))


def orph(addr, port, mode, d):
    try:
        s = socket.create_connection((addr, int(port)), timeout=5)
        s.settimeout(5)
        buf = b""
        while b"\n" not in buf:
            b = s.recv(200)
            if not b:
                break
            buf += b
        s.sendall(("ORPH %s %s" % (mode, os.path.join(d, "flushed"))).encode())
        pre = len(buf.split(b"\n", 1)[1]) if b"\n" in buf else 0
        while pre < BLOCK:
            b = s.recv(65536)
            if not b:
                break
            pre += len(b)
    except OSError as e:
        open(os.path.join(d, "ready"), "w").close()
        print("ORPH mode=%s pre=0 post=ERR%s eof=0" % (mode, e.errno))
        return
    open(os.path.join(d, "ready"), "w").close()
    wait_for(os.path.join(d, "flushed"))
    post = eof = 0
    s.settimeout(0.3)
    t0 = time.time()
    while time.time() - t0 < ORPH_READ_S:
        try:
            b = s.recv(65536)
            if not b:
                eof = 1
                break
            post += len(b)
        except socket.timeout:
            pass
        except OSError:
            break
    print("ORPH mode=%s pre=%d post=%d eof=%d" % (mode, pre, post, eof))


def echo(addr, port, d):
    s = socket.create_connection((addr, int(port)), timeout=5)
    banner = s.recv(200).decode().strip()
    s.sendall(b"ECHO1")
    pre = s.recv(10).decode()
    open(os.path.join(d, "ready"), "w").close()
    wait_for(os.path.join(d, "flushed"))
    s.sendall(b"ECHO2")
    s.settimeout(2.5)
    try:
        post = s.recv(10).decode() or "EOF"
    except socket.timeout:
        post = "TIMEOUT"
    except OSError:
        post = "ERR"
    print("ECHO banner=%s pre=%s post=%s" % (banner, pre, post))


def load(name, path):
    ld = importlib.machinery.SourceFileLoader(name, path)
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, ld))
    ld.exec_module(m)
    return m


def nft(*args):
    return subprocess.run(["nft"] + list(args), capture_output=True, text=True)


def _guard(gd):
    sys.path.insert(0, gd)
    gen = load("trp_gen", os.path.join(gd, "sw-guard-gen.py"))
    ns = load("trp_ns", os.path.join(gd, "sw-ns.py"))
    g = load("trp_guard", os.path.join(gd, "sw-guard"))
    g.H.gen_module = lambda: gen
    g.H.ns_module = lambda: ns
    return gen, ns, g


def _found(g):
    """Every reach set the close finds, from sw-guard's own discovery
    functions over the kernel: [(family, table, set, n_elements)]."""
    ours = g._ours_fresh()
    found = [(f, t, "allow4", n) for f, t, n in g.allow4_sets(ours)]
    found += g.infra4_sets(ours) + g.dns_comp_sets()
    for k in g.reach_kinds_other():
        found += g.reach_other_sets(k, ours)
    return found


def _count(f, t, s):
    j = json.loads(nft("-j", "list", "set", f, t, s).stdout or '{"nftables": []}')["nftables"]
    return sum(len(x["set"].get("elem", []) or []) for x in j if "set" in x)


def fence(gd, plan):
    """Load sw-ns's DNS fence, rendered by sw-ns's own dns_egress_ruleset from
    the plan's DNS inputs (as fla-check.py does), exec's DNS uid 2501."""
    _gen, ns, _g = _guard(gd)
    d = json.load(open(plan))
    t = ns.dns_egress_ruleset({"agent": {"uid": 2500}, "exec": {"uid": 2501}}, {}, d["dns"]["upstreams"],
                              d["dns"]["zones"], True, d["internet_interface"])
    r = subprocess.run(["nft", "-f", "-"], input=t, capture_output=True, text=True)
    print("FENCE rc=%d" % r.returncode)


def fill(gd):
    """Every reach set the close would find gets an element: a set the mode
    leaves empty (front4 outside TCP-ONLY, exec's DNS set in TCP-ONLY) gets
    one of its type, and exec's DNS set always gets 203.0.113.20 (a
    competition-side address, so its reach is live and probed), so the flush
    is exercised on every set and every reach path is open before it."""
    _gen, _ns, g = _guard(gd)
    found = _found(g)
    items = json.loads(nft("-j", "list", "ruleset").stdout)["nftables"]
    types = {(x["set"]["family"], x["set"]["table"], x["set"]["name"]): x["set"].get("type")
             for x in items if "set" in x}
    sample = {"ipv4_addr": "203.0.113.20", ("ipv4_addr", "inet_service"): "169.254.73.1 . 1080",
              ("ipv4_addr", "inet_proto", "inet_service"): "198.51.100.200 . tcp . 443"}
    dns = g.dns_comp_names()
    filled = failed = 0
    for f, t, s, n in found:
        if n and (f, t, s) != dns:
            continue
        ty = types.get((f, t, s))
        el = sample.get(tuple(ty) if isinstance(ty, list) else ty)
        r = nft("add", "element", f, t, s, "{ %s }" % el) if el else None
        if r is None or (r.returncode and n == 0):
            failed += 1
            print("FILL failed %s %s %s type=%s" % (f, t, s, ty))
        else:
            filled += 1
    empty = sum(1 for f, t, s, _n in found if not _count(f, t, s))
    print("FILL sets=%d filled_now=%d failed=%d empty_after_fill=%d" % (len(found), filled, failed, empty))


def flush(gd, d):
    """The close's flush, as `sw-guard window-close` steps 1, 1b, 1d and 1e
    do it: the set lists from sw-guard's discovery functions, `nft flush set`
    on each, the leftovers re-read fresh (allow4_left, infra4_left, dns_left,
    reach_other_left), and FL-1 as expected_close_sets() against what was
    found. Then <d>/flushed is touched. Links, blackhole rules and the
    request cgroup (the rest of window_close_actions) are not run."""
    gen, _ns, g = _guard(gd)
    found = _found(g)
    bad = sum(nft("flush", "set", f, t, s).returncode != 0 for f, t, s, _n in found)
    open(os.path.join(d, "flushed"), "w").close()
    left = g.allow4_left() + g.infra4_left() + g.dns_left()
    for k in g.reach_kinds_other():
        left += g.reach_other_left(k)
    exp = g.expected_close_sets()
    dns = g.dns_comp_names()
    fa = {"%s %s" % (f, t) for f, t, s, _ in found if s == "allow4"}
    fi = {(f, t, s) for f, t, s, _ in found if gen.reach_kind(s) == "infra"}
    fd = {(f, t, s) for f, t, s, _ in found if (f, t, s) == dns}
    fo = {(f, t, s) for f, t, s, _ in found if gen.reach_kind(s) not in (None, "allow", "infra")
          and (f, t, s) != dns}
    mism = len(fa ^ exp[0]) + len(fi ^ exp[1]) + len(fd ^ exp[2]) + len(fo ^ exp[3])
    print("CLOSE sets=%d flush_failed=%d left=%d fl1_mismatch=%d" % (len(found), bad, left, mism))


def arr():
    """Sum the arrival counters (named a_tcp, a_udp, a_icmp) over every JSON
    document on stdin. A probe reads a ROUND TRIP; this reads DELIVERY, so a
    one-way path (packets reach the competition, replies cut) is not read
    as dropped."""
    n = {"a_tcp": 0, "a_udp": 0, "a_icmp": 0}
    docs = 0
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            items = json.loads(line)["nftables"]
        except (ValueError, KeyError):
            continue
        docs += 1
        for x in items:
            c = x.get("counter")
            if c and c.get("name") in n:
                n[c["name"]] += int(c.get("packets", 0))
    if not docs:
        print("ARR unreadable")
        return
    print("tcp=%d udp=%d icmp=%d" % (n["a_tcp"], n["a_udp"], n["a_icmp"]))


# ---- return-path packets (s4e8, Pentest PT-C1 and PT-C2) ----
RX_PROTO = 253                  # RFC 3692 experimental protocol number
RX_UDP = (40053, 5300)          # exec's source port, the target's sink port
RX_UDPI = (40054, 5301)         # the same for the infra flow
RX_NAMES = ("g0", "g1", "g8", "ir", "it", "ii", "ix", "ie")
# s4e8 (operator ruling G9; Pentest PT-R1 = Shielding A-1): ICMP errors forged
# with an OUTER source outside comp4, about the flow to the allowed target
# (fxt) and about the infra flow (fxi). Read on their own line (`rcnt x`).
RX_XNAMES = ("fxt", "fxi")


def rhold(d, target, infra):
    r = socket.socket(socket.AF_INET, socket.SOCK_RAW, RX_PROTO)
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind(("0.0.0.0", RX_UDP[0]))
    ui = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ui.bind(("0.0.0.0", RX_UDPI[0]))
    t0 = time.time()
    n = 0
    while not os.path.exists(os.path.join(d, "done")) and time.time() - t0 < 110:
        for s, dst, data in ((r, (target, 0), b"PING"), (u, (target, RX_UDP[1]), b"HOLD"),
                             (ui, (infra, RX_UDPI[1]), b"HOLD")):
            try:
                s.sendto(data, dst)
            except OSError:
                pass            # after the flush exec's own sends are dropped
        n += 1
        if n == 2:
            open(os.path.join(d, "held"), "w").write("held\n")
        time.sleep(0.3)
    print("RHOLD rounds=%d" % n)


def rsink(d, target, infra):
    # a raw socket on the protocol keeps the kernel from answering exec's
    # protocol-253 packets with an ICMP protocol-unreachable of its own
    r = socket.socket(socket.AF_INET, socket.SOCK_RAW, RX_PROTO)
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind((target, RX_UDP[1]))
    ui = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ui.bind((infra, RX_UDPI[1]))
    _, a = u.recvfrom(64)
    _, ai = ui.recvfrom(64)
    _, ar = r.recvfrom(256)
    tmp = os.path.join(d, "peer.tmp")
    open(tmp, "w").write("%s %d %s %d %s\n" % (a[0], a[1], ai[0], ai[1], ar[0]))
    os.rename(tmp, os.path.join(d, "peer"))
    while not os.path.exists(os.path.join(d, "done")):
        for s in (u, ui, r):
            s.settimeout(0.2)
            try:
                s.recvfrom(256)
            except OSError:
                pass


def _csum(b):
    if len(b) % 2:
        b += b"\0"
    t = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    t = (t >> 16) + (t & 0xffff)
    t += t >> 16
    return (~t) & 0xffff


def _ip(src, dst, proto, body, ident=0x5357):
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), ident, 0, 64, proto, 0,
                    socket.inet_aton(src), socket.inet_aton(dst))
    return h[:10] + struct.pack("!H", _csum(h)) + h[12:] + body


def _icmp(ty, code, rest, body):
    m = struct.pack("!BBHI", ty, code, 0, rest) + body
    return m[:2] + struct.pack("!H", _csum(m)) + m[4:]


def _icmp_err(ty, code, isrc, isport, idst, idport):
    """An ICMP error whose inner packet is the UDP datagram isrc:isport ->
    idst:idport (the first 8 bytes of its UDP header, as RFC 792 quotes)."""
    inner = _ip(isrc, idst, 17, struct.pack("!HHHH", isport, idport, 12, 0))[:28]
    return _icmp(ty, code, 1400 if (ty, code) == (3, 4) else 0, inner)


def rsend(d, target, router, exec_addr, outside=None):
    pa, up, pai, upi, _par = open(os.path.join(d, "peer")).read().split()
    up, upi = int(up), int(upi)
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    pk = [(_ip(target, pa, RX_PROTO, b"Z" * n), pa) for n in (0, 1, 8)]
    pk += [(_ip(router, pa, 1, _icmp_err(3, 4, pa, up, target, RX_UDP[1])), pa),
           (_ip(router, pa, 1, _icmp_err(11, 0, pa, up, target, RX_UDP[1])), pa),
           (_ip(target, pa, 1, _icmp_err(3, 3, pa, up, target, RX_UDP[1])), pa),
           (_ip(router, pai, 1, _icmp_err(3, 3, pai, upi, router, RX_UDPI[1])), pai),
           (_ip(router, pa, 1, _icmp_err(3, 1, pa, 1, target, 9)), pa),
           (_ip(router, exec_addr, 1, _icmp(8, 0, 0x53570001, b"echo")), exec_addr)]
    if outside:
        # the same two flows, the error's outer source outside comp4: a
        # time-exceeded about the flow to the allowed target, and a
        # port-unreachable about the infra flow
        pk += [(_ip(outside, pa, 1, _icmp_err(11, 0, pa, up, target, RX_UDP[1])), pa),
               (_ip(outside, pai, 1, _icmp_err(3, 3, pai, upi, router, RX_UDPI[1])), pai)]
    sent = 0
    for _ in range(3):
        for p, dst in pk:
            try:
                s.sendto(p, (dst, 0))
                sent += 1
            except OSError:
                pass
            time.sleep(0.01)
    print("RSEND sent=%d peer=%s:%d infra_peer=%s:%d" % (sent, pa, up, pai, upi))


def rcnt(which=""):
    """Exec's own arrival counters (one JSON document on stdin). Every name
    must be there: a missing table or counter is `unreadable`, never a 0.
    `rcnt x` prints the forged-outer-source counters instead."""
    try:
        got = {x["counter"]["name"]: int(x["counter"]["packets"])
               for x in json.loads(sys.stdin.read())["nftables"] if "counter" in x}
    except (ValueError, KeyError, TypeError):
        got = {}
    if any(k not in got for k in RX_NAMES + RX_XNAMES):
        print("RCNT unreadable")
        return
    print(" ".join("%s=%d" % (k, got[k]) for k in (RX_XNAMES if which == "x" else RX_NAMES)))


def main():
    cmd, args = sys.argv[1], sys.argv[2:]
    if cmd == "srv":
        serve(args)
    elif cmd == "probe":
        probe(args)
    elif cmd == "stream":
        stream(*args)
    elif cmd == "echo":
        echo(*args)
    elif cmd == "orph":
        orph(*args)
    elif cmd == "ustream":
        ustream(*args)
    elif cmd == "arr":
        arr()
    elif cmd == "rhold":
        rhold(*args)
    elif cmd == "rsink":
        rsink(*args)
    elif cmd == "rsend":
        rsend(*args)
    elif cmd == "rcnt":
        rcnt(*args)
    elif cmd == "fence":
        fence(*args)
    elif cmd == "fill":
        fill(*args)
    elif cmd == "flush":
        flush(*args)
    else:
        print("usage: see the docstring")
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())

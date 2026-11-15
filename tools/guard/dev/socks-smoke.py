#!/usr/bin/env python3
"""socks-smoke.py -- the driver of socks-smoke.sh. It runs INSIDE the
namespace the wrapper creates: uid 0 is the invoking user, uids 1 and 2 are
two subordinate ids; private user, mount, network and pid namespaces; only
loopback exists, so nothing can reach a real host.

Roles, all rootless:
  uid 0  the harness, the stand-in operator (owner of the forward), root of
         the root-owned inputs (config, token, scope.json), and the targets
  uid 1  an impostor listener
  uid 2  sw-socks, standing in for swtcp
/run is a private tmpfs, so the forward sits at sw-socks.py's code-constant
FWD_SOCK with no knob. The helper is socks-stub-helper.py (PERMISSIVE: it
admits everything, so each front control is measured alone). Targets are
echo listeners on documentation-range addresses added to lo; they count
accepts and bytes.

Every arm prints one line:
  ARM <group.sub> got="<reading>" want="<reading>" ok|MISMATCH
Every go-red applies ONE control removal to a scratch copy of sw-socks.py
(under /run/m, never the repo), runs that arm's group against it, and prints
  GORED <mutant> arm=<group.sub> landed=yes|NO clean="<r>" mutant="<r>" bites|DOES-NOT-BITE
`landed` is read from the front's own status (`build`, the sha256 of the file
it ran), which must be the mutant's and not the shipped file's. A mutant
reading that is `absent`, contains `error:`, or carries an `=absent` value
measured nothing and is DOES-NOT-BITE BY CONSTRUCTION (gored_bites; Shielding
FL5); the accounting arm pins that rule, and its own go-red substitutes the
pre-FL5 rule in process.
Last line: SOCKS-SMOKE verdict=PASS|FAIL arms=<n> mismatches=<n>
(arms counts ARM and GORED lines; mismatches counts MISMATCH, DOES-NOT-BITE
and NOT-landed lines.)
"""

import hashlib
import importlib.util
import json
import os
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

SRC = sys.argv[1]           # dir holding sw-socks.py, swwindow.py, swcommon.py
DEV = sys.argv[2]           # dir holding socks-client.py, socks-stub-helper.py
ONLY = set(sys.argv[3].split(",")) if len(sys.argv) > 3 and sys.argv[3] else None

G, M, D = "/run/g", "/run/m", "/run/d"
SOCK = "/run/swarnam-tcp/fwd.sock"
CRED = "/run/swarnam-tcp/tunnel.json"       # sw-socks.py's TUNNEL_CRED (code constant)
KEY_HEX = bytes(range(0x40, 0x60)).hex()    # the smoke's session key (test value)
NONCE_HEX = bytes(range(0x10, 0x20)).hex()  # the stub helper's nonce (test value)
TOKEN, SCOPE, CFG = "/run/w/window.json", "/run/s/scope.json", "/run/c/cfg.json"
STATUS, LOGS, H = "/run/st/status.json", "/run/logs", "/run/h"
FRONT = ("127.0.0.1", 1080)
GREET = b"\x05\x01\x00"
DEFAULT_SCOPE = {"allow": ["198.51.100.0/24"], "deny": ["198.51.100.66/32"],
                 "infra_tcp": ["192.0.2.5:7000"]}
TARGETS = [("198.51.100.10", 8080), ("203.0.113.5", 8080), ("198.51.100.66", 8080),
           ("192.0.2.5", 7000), ("192.0.2.5", 7001), ("198.51.100.20", 9090),
           ("198.51.100.30", 9100), ("198.51.100.31", 9100), ("198.51.100.40", 9200),
           ("127.0.0.2", 8080)]
NAMES = {"deny.test": "198.51.100.20", "target.test": "198.51.100.10",
         "offscope.test": "203.0.113.5"}


def sh(*a):
    subprocess.run(a, check=True, stdout=subprocess.DEVNULL)


def setup():
    sh("ip", "link", "set", "lo", "up")
    for net in ("198.51.100.1/24", "203.0.113.1/24", "192.0.2.1/24"):
        sh("ip", "addr", "add", net, "dev", "lo")
    sh("mount", "-t", "tmpfs", "-o", "mode=0755", "none", "/run")
    for d, mode, uid in ((G, 0o755, 0), (M, 0o755, 0), (D, 0o755, 0), ("/run/swarnam-tcp", 0o755, 0),
                         ("/run/w", 0o755, 0), ("/run/s", 0o755, 0), ("/run/c", 0o755, 0),
                         ("/run/st", 0o755, 2), (LOGS, 0o777, 0), (H, 0o1777, 0)):
        os.makedirs(d, exist_ok=True)
        os.chown(d, uid, uid)
        os.chmod(d, mode)
    for f in ("sw-socks.py", "swwindow.py", "swcommon.py"):
        shutil.copyfile(os.path.join(SRC, f), os.path.join(G, f))
    for f in ("socks-client.py", "socks-stub-helper.py"):
        shutil.copyfile(os.path.join(DEV, f), os.path.join(D, f))
    for f in os.listdir(G) + os.listdir(D):
        p = os.path.join(G if os.path.exists(os.path.join(G, f)) else D, f)
        os.chmod(p, 0o644)


setup()
sys.path.insert(0, G)
import swwindow as W  # noqa: E402

_spec = importlib.util.spec_from_file_location("socks_client", os.path.join(D, "socks-client.py"))
SC = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(SC)


def sha(p):
    with open(p, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


CLEAN = os.path.join(G, "sw-socks.py")
CLEAN_SHA = sha(CLEAN)

# ─────────────────────────────── fixtures ─────────────────────────────────


def put(path, data, mode=0o644, uid=0):
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode())
    os.chown(tmp, uid, uid)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def tok_open(end_in=3600, state=None):
    now = int(time.time())
    t = W.mint("/run/w", (now - 60, now + end_in))
    if state:
        t["state"] = state
    put(TOKEN, json.dumps(t))
    return now + end_in


def tok_absent():
    put(TOKEN, json.dumps(W.mint("/run/w", None)))


def scope(allow=None, deny=None, infra=None, gen="g1"):
    d = {"v": 1, "gen_id": gen, "allow": allow if allow is not None else DEFAULT_SCOPE["allow"],
         "deny": deny if deny is not None else DEFAULT_SCOPE["deny"],
         "infra_tcp": infra if infra is not None else DEFAULT_SCOPE["infra_tcp"]}
    put(SCOPE, json.dumps(d))


class Targets:
    def __init__(self):
        self.acc, self.bytes, self.lock = {}, {}, threading.Lock()
        for a in TARGETS:
            s = socket.socket()
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(a)
            s.listen(256)
            self.acc[a] = self.bytes[a] = 0
            threading.Thread(target=self._accept, args=(s, a), daemon=True).start()

    def _accept(self, s, a):
        while True:
            c, _ = s.accept()
            with self.lock:
                self.acc[a] += 1
            threading.Thread(target=self._echo, args=(c, a), daemon=True).start()

    def _echo(self, c, a):
        try:
            while True:
                b = c.recv(65536)
                if not b:
                    break
                with self.lock:
                    self.bytes[a] += len(b)
                c.sendall(b)
        except OSError:
            pass
        c.close()

    def a(self, k):
        with self.lock:
            return self.acc.get(k, 0)

    def b(self, k):
        with self.lock:
            return self.bytes.get(k, 0)

    def total(self):
        with self.lock:
            return sum(self.acc.values())


T = Targets()
PROCS = []
STATE = {"builds": []}
LOGN = [0]


def first_line(p, timeout=8.0):
    r, _, _ = select.select([p.stdout], [], [], timeout)
    return p.stdout.readline().decode(errors="replace").strip() if r else ""


def spawn(argv, uid=0):
    pre = [] if uid == 0 else ["setpriv", "--reuid=%d" % uid, "--regid=%d" % uid, "--clear-groups"]
    LOGN[0] += 1
    err = open(os.path.join(LOGS, "p%03d.log" % LOGN[0]), "wb")
    p = subprocess.Popen(pre + argv, stdout=subprocess.PIPE, stderr=err)
    err.close()
    PROCS.append(p)
    return p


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
    for f in (SOCK,):
        try:
            os.unlink(f)
        except FileNotFoundError:
            pass


def stub(uid=0, mode="connect"):
    put(os.path.join(H, "mode"), mode, 0o644)
    st = os.path.join(H, "stats-%d.json" % uid)
    try:
        os.unlink(st)
    except FileNotFoundError:
        pass
    p = spawn(["python3", "-I", os.path.join(D, "socks-stub-helper.py"), "--sock", SOCK, "--stats", st,
               "--mode", os.path.join(H, "mode"), "--names", json.dumps(NAMES),
               "--key", KEY_HEX, "--nonce", NONCE_HEX], uid)
    line = first_line(p)
    assert line.startswith("STUB ready"), line
    p.stats = st
    return p


def set_mode(m):
    put(os.path.join(H, "mode"), m, 0o644)


def frames(p):
    try:
        with open(p.stats) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {"frames": 0, "extra_bytes": 0, "last": None}


def cred(master_pid, key=KEY_HEX, nonce=NONCE_HEX, uid=0, mode=0o640, raw=None):
    """sw-tunnel's credential as the front reads it (TUNNEL_CRED): owner the
    operator (uid 0 here), group 2 (the front's), 0640."""
    d = raw if raw is not None else {"v": 1, "key": key, "master_pid": master_pid, "helper_nonce": nonce}
    tmp = CRED + ".tmp"
    with open(tmp, "w") as f:
        f.write(d if isinstance(d, str) else json.dumps(d))
    os.chown(tmp, uid, 2)
    os.chmod(tmp, mode)
    os.replace(tmp, CRED)


def front(prog, raw=None, cfg_uid=0, cfg_mode=0o644, master_pid=None, **over):
    """The front under test. master_pid goes into the credential (as
    sw-tunnel writes it), never into the config (s4e8 W2)."""
    cred(other_pid() if master_pid is None else master_pid)
    cfg = {"listen": "%s:%d" % FRONT, "exec_peer": "127.0.0.1", "scope": SCOPE, "window_token": TOKEN,
           "status": STATUS, "operator_uid": 0}
    cfg.update(over)
    if raw is not None:
        cfg = raw
    sp = cfg.get("status", STATUS) if isinstance(cfg, dict) else STATUS
    try:
        os.unlink(sp)
    except FileNotFoundError:
        pass
    put(CFG, json.dumps(cfg), cfg_mode, cfg_uid)
    p = spawn(["python3", "-I", prog, "--config", CFG], 2)
    p.line = first_line(p)
    if p.line.startswith("SW-SOCKS verdict=PASS"):
        st = status(sp)
        STATE["builds"].append(st.get("build") if st else None)
    return p


def status(path=STATUS):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def wait_status(pred, timeout=3.0, path=STATUS):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        st = status(path)
        if st and pred(st):
            return st
        time.sleep(0.1)
    return status(path)


def ask(host, port, name=False, early=b"", timeout=5.0):
    rep, bnd, s = SC.connect(FRONT, host, port, name=name, early=early, timeout=timeout)
    return rep, bnd, s


def safe_ask(host, port, name=False, timeout=5.0):
    """rep only, and never raises: a dead front reads `noconn`, so a group
    that kills a mutant front still yields a reading, never an error (FL5)."""
    try:
        rep, _b, s = ask(host, port, name=name, timeout=timeout)
        s.close()
        return rep
    except OSError:
        return "noconn"


def consumer(path=STATUS):
    """front=up|down by the CONSUMER CONTRACT in sw-socks.py's docstring:
    down when the file is missing or unparseable, older than 3 s by `t`, not
    `listening`, or its pid is not a live process (absent or a zombie)."""
    try:
        with open(path) as f:
            st = json.load(f)
        if time.time() - float(st["t"]) > 3.0 or st.get("state") != "listening":
            return "down"
        with open("/proc/%d/stat" % int(st["pid"])) as f:
            pstate = f.read().rsplit(")", 1)[1].split()[0]
        return "down" if pstate in ("Z", "X") else "up"
    except (OSError, ValueError, KeyError, TypeError, IndexError):
        return "down"


def ring_dst(prefix, timeout=2.5, path=STATUS):
    """The newest guard-ring entry whose dst starts with prefix, or {}."""
    def hit(x):
        return [e for e in x.get("ring", []) if str(e.get("dst", "")).startswith(prefix)]
    st = wait_status(lambda x: bool(hit(x)), timeout, path)
    h = hit(st)
    return h[-1] if h else {}


def degenerate(reading):
    """An `error:` or `absent` reading measured nothing (Shielding FL5)."""
    return (reading == "absent" or "error:" in reading
            or re.search(r"(^|[ =])absent( |$)", reading) is not None)


def gored_bites(landed, pairs):
    """A go-red bites only if it LANDED and every reading it changed is a
    real reading: an `error:` or `absent` mutant reading is DOES-NOT-BITE by
    construction (Shielding FL5), never counted as a flip."""
    return bool(landed) and all(not degenerate(got) and got != want for got, want in pairs)


def fds(pid):
    return len(os.listdir("/proc/%d/fd" % pid))


def rss_kb(pid):
    with open("/proc/%d/status" % pid) as f:
        for ln in f:
            if ln.startswith("VmRSS:"):
                return int(ln.split()[1])
    return 0


def eof_time(s, timeout):
    """Seconds until the peer closes s (FIN or RST), or None."""
    t0 = time.monotonic()
    end = t0 + timeout
    while time.monotonic() < end:
        r, _, _ = select.select([s], [], [], end - time.monotonic())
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


def ring_has(reason, timeout=2.5):
    """The status file is rewritten about once a second: wait for it."""
    st = wait_status(lambda x: reason in {e.get("reason") for e in x.get("ring", [])}, timeout)
    return reason if reason in {e.get("reason") for e in st.get("ring", [])} else "absent"


def other_pid():
    """A live pid that is neither the listener nor this harness (pid 1)."""
    if "sleeper" not in STATE or STATE["sleeper"].poll() is not None:
        STATE["sleeper"] = subprocess.Popen(["sleep", "900"])
    return STATE["sleeper"].pid


# ──────────────────────────────── groups ──────────────────────────────────


def g_layer1(prog, only=None):
    out = {}
    tok_open()
    scope()
    h = stub()
    f = front(prog, master_pid=h.pid)

    def probe(host, port, name=False, tkey=None, extra=""):
        f0 = frames(h)["frames"]
        k = tkey or (host, port)
        a0 = T.a(k)
        rep, _bnd, s = ask(host, port, name=name)
        s.close()
        time.sleep(0.15)
        r = "rep=%s frames=%d acc=%d" % (rep, frames(h)["frames"] - f0, T.a(k) - a0)
        if extra == "atype":
            last = frames(h)["last"] or {}
            r += " atype=%s" % last.get("atype")
        return r
    out["in_scope"] = (probe("198.51.100.10", 8080), "rep=00 frames=1 acc=1")
    out["off_limits"] = (probe("203.0.113.5", 8080), "rep=02 frames=0 acc=0")
    out["denied"] = (probe("198.51.100.66", 8080), "rep=02 frames=0 acc=0")
    out["infra_pair"] = (probe("192.0.2.5", 7000), "rep=00 frames=1 acc=1")
    out["infra_wrong_port"] = (probe("192.0.2.5", 7001), "rep=02 frames=0 acc=0")
    tk = ("203.0.113.5", 8080)
    out["name_literal"] = (probe("203.0.113.5", 8080, True, tk), "rep=02 frames=0 acc=0")
    out["name_literal_hex"] = (probe("0xcb.0.0x71.5", 8080, True, tk), "rep=02 frames=0 acc=0")
    out["name_literal_int"] = (probe("3405803781", 8080, True, tk), "rep=02 frames=0 acc=0")
    out["name_literal_short"] = (probe("203.0.28933", 8080, True, tk), "rep=02 frames=0 acc=0")
    out["name_literal_in_scope_sent_as_v4"] = (
        probe("198.51.100.10", 8080, True, ("198.51.100.10", 8080), extra="atype"),
        "rep=00 frames=1 acc=1 atype=1")
    stop(f)
    scope(allow=DEFAULT_SCOPE["allow"] + ["127.0.0.0/8"])
    f = front(prog, master_pid=h.pid)
    out["floor_beats_scope"] = (probe("127.0.0.2", 8080), "rep=02 frames=0 acc=0")
    stop_all()
    return out


def g_expired(prog, only=None):
    out = {}
    scope()
    h = stub()
    f = front(prog, master_pid=h.pid)

    def probe():
        f0 = frames(h)["frames"]
        rep, _b, s = ask("198.51.100.10", 8080)
        s.close()
        time.sleep(0.1)
        return "rep=%s frames=%d" % (rep, frames(h)["frames"] - f0)
    tok_open()
    out["open_control"] = (probe(), "rep=00 frames=1")
    tok_absent()
    out["absent_declared_is_open"] = (probe(), "rep=00 frames=1")
    tok_open(state="CLOSED")
    out["closed"] = (probe(), "rep=02 frames=0")
    os.unlink(TOKEN)
    out["missing"] = (probe(), "rep=02 frames=0")
    put(TOKEN, "{not json")
    out["garbage"] = (probe(), "rep=02 frames=0")
    tok_open()
    os.chmod(TOKEN, 0o600)
    out["unreadable"] = (probe(), "rep=02 frames=0")
    tok_open()
    os.chown(TOKEN, 1, 1)
    out["not_root_owned"] = (probe(), "rep=02 frames=0")
    tok_open()
    os.chmod(TOKEN, 0o664)
    out["group_writable"] = (probe(), "rep=02 frames=0")
    out["ring_reason"] = (ring_has("window"), "window")
    stop_all()
    return out


def g_impostor(prog, only=None):
    out = {}
    tok_open()
    scope()

    def probe(h):
        f0 = frames(h)["frames"] if h else 0
        rep, _b, s = ask("198.51.100.10", 8080)
        s.close()
        time.sleep(0.1)
        return "rep=%s frames=%d" % (rep, (frames(h)["frames"] - f0) if h else 0)
    f = front(prog, master_pid=other_pid())
    out["no_tunnel"] = (probe(None), "rep=01 frames=0")
    stop(f)
    os.chmod("/run/swarnam-tcp", 0o777)
    h1 = stub(uid=1)
    f = front(prog, master_pid=h1.pid)
    out["other_uid"] = (probe(h1), "rep=01 frames=0")
    out["ring_reason"] = (ring_has("impostor"), "impostor")
    stop_all()
    os.chmod("/run/swarnam-tcp", 0o755)
    h = stub()
    f = front(prog, master_pid=other_pid())    # a live pid that is not the listener
    out["other_pid"] = (probe(h), "rep=01 frames=0")
    stop(f)
    f = front(prog, master_pid=h.pid)
    out["owner_control"] = (probe(h), "rep=00 frames=1")
    stop_all()
    return out


def g_early(prog, only=None):
    out = {}
    tok_open()
    scope()
    h = stub(mode="leaky")
    f = front(prog, master_pid=h.pid)
    k = ("198.51.100.20", 9090)
    early = b"EARLY-BYTES-0123"
    a0, b0, x0 = T.a(k), T.b(k), frames(h)["extra_bytes"]
    rep, _b, s = ask("deny.test", 9090, name=True, early=early)
    time.sleep(0.4)
    s.close()
    out["helper_denied_name"] = ("rep=%s helper_extra=%d acc=%d bytes=%d" % (
        rep, frames(h)["extra_bytes"] - x0, T.a(k) - a0, T.b(k) - b0),
        "rep=02 helper_extra=0 acc=0 bytes=0")
    set_mode("connect")
    k = ("203.0.113.5", 8080)
    a0, b0, f0 = T.a(k), T.b(k), frames(h)["frames"]
    rep, _b, s = ask("203.0.113.5", 8080, early=early)
    time.sleep(0.2)
    s.close()
    out["front_denied_addr"] = ("rep=%s frames=%d acc=%d bytes=%d" % (
        rep, frames(h)["frames"] - f0, T.a(k) - a0, T.b(k) - b0), "rep=02 frames=0 acc=0 bytes=0")
    stop_all()
    return out


def raw_row(data):
    s = SC.dial(FRONT)
    try:
        s.sendall(data)
    except OSError:
        pass
    m = SC.recv_exact(s, 2, 3.0)
    if len(m) < 2:
        rep = "-"
    elif m == b"\x05\xff":
        rep = "ff"
    elif m == b"\x05\x00":
        rep = SC.read_reply(s, 3.0)[0]
    else:
        rep = "?" + m.hex()
    fate = SC.fate(s, 4.0)
    s.close()
    return "rep=%s fate=%s" % (rep, fate)


def R(host, port, name=False, cmd=1):
    return GREET + SC.req_bytes(host, port, name, cmd)


CORPUS = [
    ("no_noauth", b"\x05\x02\x01\x02", "rep=ff fate=closed"),
    ("zero_methods", b"\x05\x00", "rep=ff fate=closed"),
    ("bind", R("198.51.100.10", 8080, cmd=2), "rep=07 fate=closed"),
    ("udp_associate", R("198.51.100.10", 8080, cmd=3), "rep=07 fate=closed"),
    ("unknown_cmd", R("198.51.100.10", 8080, cmd=9), "rep=07 fate=closed"),
    ("ipv6", GREET + b"\x05\x01\x00\x04" + b"\x20\x01\x0d\xb8" + b"\0" * 11 + b"\x01\x1f\x90",
     "rep=08 fate=closed"),
    ("unknown_atype", GREET + b"\x05\x01\x00\x05" + b"\xc6\x33\x64\x0a\x1f\x90", "rep=08 fate=closed"),
    ("socks4", b"\x04\x01\x1f\x90\xc6\x33\x64\x0auser\x00", "rep=- fate=closed"),
    ("http", b"GET / HTTP/1.0\r\nHost: x\r\n\r\n", "rep=- fate=closed"),
    ("dns_over_tcp", b"\x00\x1c\x12\x34\x01\x00\x00\x01" + b"\0" * 22, "rep=- fate=closed"),
    ("request_version4", GREET + b"\x04\x01\x00\x01\xc6\x33\x64\x0a\x1f\x90", "rep=- fate=closed"),
    ("rsv_nonzero", GREET + b"\x05\x01\x01\x01\xc6\x33\x64\x0a\x1f\x90", "rep=01 fate=closed"),
    ("port0", R("198.51.100.10", 0), "rep=01 fate=closed"),
    ("name_space", R("a b.test", 80, True), "rep=01 fate=closed"),
    ("name_nul", R("a\x00b.test", 80, True), "rep=01 fate=closed"),
    ("name_label64", R("a" * 64 + ".test", 80, True), "rep=01 fate=closed"),
    ("name_nonascii", R(b"\xc3\xa9.test", 80, True), "rep=01 fate=closed"),
    ("name_len0", GREET + b"\x05\x01\x00\x03\x00\x00\x50", "rep=01 fate=closed"),
    ("name_empty_label", R("a..test", 80, True), "rep=01 fate=closed"),
    ("name_leading_dash", R("-a.test", 80, True), "rep=01 fate=closed"),
    ("localhost", R("localhost", 80, True), "rep=02 fate=closed"),
    ("sub_localhost", R("x.LocalHost", 80, True), "rep=02 fate=closed"),
    ("literal_short_loopback", R("127.1", 80, True), "rep=02 fate=closed"),
    ("literal_hex_loopback", R("0x7f.0.0.1", 80, True), "rep=02 fate=closed"),
    ("literal_trailing_dot", R("203.0.113.5.", 8080, True), "rep=02 fate=closed"),
    ("outside_allow", R("203.0.113.200", 443), "rep=02 fate=closed"),
    ("front_self", R("127.0.0.1", 1080), "rep=02 fate=closed"),
    ("link_local", R("169.254.74.1", 22), "rep=02 fate=closed"),
    ("oversize_greeting", b"\x05\xff" + b"\x01" * 255 + b"J" * 10000, "rep=ff fate=closed"),
]


def g_corpus(prog, only=None):
    out = {}
    tok_open()
    scope()
    h = stub()
    f = front(prog, master_pid=h.pid)
    rep, _b, s = ask("198.51.100.10", 8080)        # warm-up: the normal path works
    s.close()
    time.sleep(0.3)
    fd0, rss0 = fds(f.pid), rss_kb(f.pid)
    f0, a0 = frames(h)["frames"], T.total()
    for name, data, want in CORPUS:
        if only and name != only:
            continue
        out[name] = (raw_row(data), want)
    if not only:
        out["no_reach"] = ("frames=%d acc=%d" % (frames(h)["frames"] - f0, T.total() - a0),
                           "frames=0 acc=0")
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.settimeout(1.0)
        try:
            u.sendto(b"\x12\x34\x01\x00\x00\x01" + b"\0" * 6, FRONT)
            u.recv(512)
            udp = "answered"
        except (ConnectionRefusedError, socket.timeout):
            udp = "none"
        u.close()
        out["dns_udp_to_front"] = ("udp=" + udp, "udp=none")
        flood = []
        for _ in range(200):
            c = SC.dial(FRONT)
            c.sendall(b"\x05")
            flood.append(c)
        time.sleep(0.5)
        peak = fds(f.pid)
        for c in flood:
            c.close()
        time.sleep(1.0)
        out["flood_200_released"] = ("peak_ge_200=%s back=%s" % (
            "yes" if peak - fd0 >= 200 else "no(%d)" % (peak - fd0),
            "yes" if fds(f.pid) - fd0 <= 2 else "no(%d)" % (fds(f.pid) - fd0)), "peak_ge_200=yes back=yes")
        dfd, drss = fds(f.pid) - fd0, rss_kb(f.pid) - rss0
        out["bounded"] = ("fds=%s rss=%s" % ("bounded" if dfd <= 2 else "+%d" % dfd,
                                             "bounded" if drss <= 4096 else "+%dkB" % drss),
                          "fds=bounded rss=bounded")
        rep, _b, s = ask("198.51.100.10", 8080)
        ok = rep == "00" and echo_ok(s)
        s.close()
        out["normal_after"] = ("rep=%s echo=%s" % (rep, "yes" if ok else "no"), "rep=00 echo=yes")
    stop_all()
    return out


def drip(data, step=0.4):
    """Send one byte per step; seconds until the front closes, or None."""
    s = SC.dial(FRONT)
    t0 = time.monotonic()
    for i in range(len(data)):
        try:
            s.send(data[i:i + 1])
        except OSError:
            s.close()
            return time.monotonic() - t0
        r, _, _ = select.select([s], [], [], step)
        if r:
            try:
                if not s.recv(64):
                    s.close()
                    return time.monotonic() - t0
            except OSError:
                s.close()
                return time.monotonic() - t0
    t = eof_time(s, 3.0)
    s.close()
    return None if t is None else time.monotonic() - t0


def g_slowloris(prog, only=None):
    out = {}
    tok_open()
    scope()
    h = stub()
    f = front(prog, master_pid=h.pid, handshake_s=2)

    def win(t):
        return "closed=no" if t is None else ("closed=yes in_window=%s" % (
            "yes" if 1.6 <= t <= 3.0 else "no(%.1f)" % t))
    out["drip"] = (win(drip(GREET + SC.req_bytes("198.51.100.10", 8080))), "closed=yes in_window=yes")
    s = SC.dial(FRONT)
    out["silent"] = (win(eof_time(s, 5.0)), "closed=yes in_window=yes")
    s.close()
    st = wait_status(lambda x: x.get("counts", {}).get("slow_handshake", 0) >= 2)
    out["counted"] = ("slow_handshake=%d" % st.get("counts", {}).get("slow_handshake", 0),
                      "slow_handshake=2")
    stop(f)
    f = front(prog, master_pid=h.pid, handshake_s=99, reply_s=99)
    st = status()
    out["clamp"] = ("handshake_s=%s reply_s=%s" % (st.get("handshake_s"), st.get("reply_s")),
                    "handshake_s=10.0 reply_s=10.0")
    stop_all()
    return out


def g_exhaust(prog, only=None):
    out = {}
    tok_open()
    scope()
    h = stub()
    f = front(prog, master_pid=h.pid, max_conns=8)
    relays = []
    for _ in range(8):
        rep, _b, s = ask("198.51.100.40", 9200)
        relays.append((rep, s))
    nok = sum(1 for rep, s in relays if rep == "00" and echo_ok(s))
    s9 = SC.dial(FRONT)
    s9.sendall(GREET)
    got = SC.recv_exact(s9, 2, 1.0)
    st = wait_status(lambda x: x.get("at_cap"), 1.5)
    out["cap"] = ("relays=%d ninth=%s at_cap=%s busy=%s" % (
        nok, "waiting" if not got else "served", "yes" if st.get("at_cap") else "no",
        "counted" if st.get("counts", {}).get("busy", 0) >= 1 else "0"),
        "relays=8 ninth=waiting at_cap=yes busy=counted")
    out["fds"] = ("fds=%s" % ("bounded" if fds(f.pid) <= 2 * 8 + 24 else str(fds(f.pid))), "fds=bounded")
    relays[0][1].close()
    rest = SC.recv_exact(s9, 2, 3.0) if not got else got
    rep = "-"
    if rest == b"\x05\x00":
        s9.sendall(SC.req_bytes("198.51.100.40", 9200))
        rep = SC.read_reply(s9, 3.0)[0]
    out["recovers"] = ("after_drop=%s" % rep, "after_drop=00")
    s9.close()
    for _r, s in relays[1:]:
        s.close()
    stop_all()
    return out


def g_scope(prog, only=None):
    out = {}
    tok_open()
    scope()
    h = stub()
    f = front(prog, master_pid=h.pid, poll_s=1.0)
    _r1, _b, r1 = ask("198.51.100.30", 9100)
    _r2, _b, r2 = ask("198.51.100.31", 9100)
    ok = echo_ok(r1) and echo_ok(r2)
    scope(deny=DEFAULT_SCOPE["deny"] + ["198.51.100.30/32"], gen="g2")
    t = eof_time(r1, 4.0)
    out["narrowed"] = ("open=%s r1_eof=%s" % ("yes" if ok else "no", "no" if t is None else (
        "in_time" if t <= 1.0 + 1.0 else "late(%.1f)" % t)), "open=yes r1_eof=in_time")
    out["other_relay_kept"] = ("r2_alive=%s" % ("yes" if echo_ok(r2) else "no"), "r2_alive=yes")
    rep, _b, s = ask("198.51.100.30", 9100)
    s.close()
    out["new_request"] = ("rep=%s" % rep, "rep=02")
    st = wait_status(lambda x: x.get("scope", {}).get("gen_id") == "g2")
    out["ring_reason"] = (ring_has("scope_changed"), "scope_changed")
    out["status_gen"] = ("gen=%s" % st.get("scope", {}).get("gen_id"), "gen=g2")
    put(SCOPE, "{not json")
    t = eof_time(r2, 4.0)
    out["invalid_closes_all"] = ("r2_eof=%s" % ("no" if t is None else "in_time" if t <= 2.0 else "late"),
                                 "r2_eof=in_time")
    rep, _b, s = ask("198.51.100.31", 9100)
    s.close()
    out["invalid_refuses"] = ("rep=%s state=%s" % (rep, wait_status(
        lambda x: x.get("scope", {}).get("state") == "invalid").get("scope", {}).get("state")),
        "rep=02 state=invalid")
    r1.close()
    r2.close()
    stop_all()
    return out


def g_tierb(prog, only=None):
    out = {}
    scope()
    h = stub()
    end = tok_open(end_in=3)
    f = front(prog, master_pid=h.pid)
    armed = status().get("window", {}).get("armed", "none+none")
    rep, _b, s = ask("198.51.100.10", 8080)
    ok = rep == "00" and echo_ok(s)
    left = end - time.time()
    t = eof_time(s, left + 4.0)
    s.close()
    if t is None:
        r = "open=%s eof=no" % ("yes" if ok else "no")
    else:
        late = t - left
        r = "open=%s eof=%s" % ("yes" if ok else "no", "in_time" if -0.5 <= late <= 1.5 else "off(%.1f)" % late)
    out["eof"] = (r, "open=yes eof=in_time")
    rep, _b, s = ask("198.51.100.10", 8080)
    s.close()
    out["after"] = ("rep=%s" % rep, "rep=02")
    # the heartbeat writes every STATUS_S on its own schedule: wait for it
    st = wait_status(lambda x: x.get("window", {}).get("expired") is True, 2.0)
    out["status"] = ("expired=%s armed=%s" % (st.get("window", {}).get("expired"),
                                              "yes" if "none" not in armed.split("+")[1] else armed),
                     "expired=True armed=yes")
    stop_all()
    return out


REPLY_ROWS = [
    ("ok", "connect", "198.51.100.10", False, "rep=00 bnd=198.51.100.10:8080"),
    ("refused", "status:1:0", "198.51.100.10", False, "rep=05 bnd=0.0.0.0:0"),
    ("unreachable", "status:2:0", "198.51.100.10", False, "rep=04 bnd=0.0.0.0:0"),
    ("timeout", "status:3:0", "198.51.100.10", False, "rep=06 bnd=0.0.0.0:0"),
    ("scope_denied", "status:4:2", "198.51.100.10", False, "rep=02 bnd=0.0.0.0:0"),
    ("busy", "status:5:6", "198.51.100.10", False, "rep=01 bnd=0.0.0.0:0"),
    ("no_address", "status:6:0", "198.51.100.10", False, "rep=04 bnd=0.0.0.0:0"),
    ("unknown_status", "status:99:0", "198.51.100.10", False, "rep=01 bnd=0.0.0.0:0"),
    ("bad_magic", "garbage", "198.51.100.10", False, "rep=01 bnd=0.0.0.0:0"),
    ("bad_seq", "badseq", "198.51.100.10", False, "rep=01 bnd=0.0.0.0:0"),
    ("ok_zero_address", "ok_zero", "198.51.100.10", False, "rep=01 bnd=0.0.0.0:0"),
    ("ok_other_address", "ok_other", "198.51.100.10", False, "rep=01 bnd=0.0.0.0:0"),
    ("name_ok", "connect", "target.test", True, "rep=00 bnd=198.51.100.10:8080"),
    ("name_resolved_offscope", "connect", "offscope.test", True, "rep=02 bnd=0.0.0.0:0"),
    # Pentest N2 pairing: guard reasons ride on scope_denied only, rate on busy
    # only, malformed and scope_changed never in an SWR1 -> helper_proto (01)
    ("pair_refused_scope", "status:1:2", "198.51.100.10", False, "rep=01 bnd=0.0.0.0:0"),
    ("pair_unreach_no_scope", "status:2:3", "198.51.100.10", False, "rep=01 bnd=0.0.0.0:0"),
    ("pair_timeout_local", "status:3:4", "198.51.100.10", False, "rep=01 bnd=0.0.0.0:0"),
    ("pair_no_address_window", "status:6:1", "198.51.100.10", False, "rep=01 bnd=0.0.0.0:0"),
    ("pair_refused_rate", "status:1:6", "198.51.100.10", False, "rep=01 bnd=0.0.0.0:0"),
    ("pair_scope_malformed", "status:4:5", "198.51.100.10", False, "rep=01 bnd=0.0.0.0:0"),
    ("pair_scope_changed", "status:4:8", "198.51.100.10", False, "rep=01 bnd=0.0.0.0:0"),
    ("pair_scope_window", "status:4:1", "198.51.100.10", False, "rep=02 bnd=0.0.0.0:0"),
    ("pair_scope_no_scope", "status:4:3", "198.51.100.10", False, "rep=02 bnd=0.0.0.0:0"),
    ("pair_scope_local", "status:4:4", "198.51.100.10", False, "rep=02 bnd=0.0.0.0:0"),
    ("pair_refused_resolve", "status:1:7", "198.51.100.10", False, "rep=05 bnd=0.0.0.0:0"),
]


def g_reply(prog, only=None):
    out = {}
    tok_open()
    scope()
    h = stub()
    f = front(prog, master_pid=h.pid, reply_s=1.5)
    for name, mode, host, isname, want in REPLY_ROWS:
        set_mode(mode)
        rep, bnd, s = ask(host, 8080, name=isname)
        s.close()
        out[name] = ("rep=%s bnd=%s" % (rep, bnd), want)
    st = wait_status(lambda x: x.get("counts", {}).get("helper_proto_pairing", 0) >= 7, 3.0)
    ring = st.get("ring", [])
    out["pair_counted"] = ("pairing=%s proto_in_ring=%s" % (
        st.get("counts", {}).get("helper_proto_pairing", 0),
        "yes" if any(e.get("reason") == "helper_proto" for e in ring) else "no"),
        "pairing=7 proto_in_ring=yes")
    set_mode("noreply")
    t0 = time.monotonic()
    rep, bnd, s = ask("198.51.100.10", 8080)
    dt = time.monotonic() - t0
    s.close()
    out["no_reply"] = ("rep=%s bnd=%s t=%s" % (rep, bnd, "ok" if 1.3 <= dt <= 3.0 else "%.1f" % dt),
                       "rep=01 bnd=0.0.0.0:0 t=ok")
    stop_all()
    return out


def g_status(prog, only=None):
    out = {}
    tok_open()
    scope()
    h = stub()
    f = front(prog, master_pid=h.pid)
    for i in range(40):
        rep, _b, s = ask("203.0.113.%d" % (10 + i), 80)
        s.close()
    st = wait_status(lambda x: x.get("counts", {}).get("refused_scope", 0) >= 40, 3.0)
    ring = st.get("ring", [])
    good = all(set(e) == {"t", "dst", "code", "reason"} for e in ring)
    out["ring"] = ("ring_len=%d ring_max=%s entries=%s" % (len(ring), st.get("ring_max"), "ok" if good else "bad"),
                   "ring_len=32 ring_max=32 entries=ok")
    out["ring_newest"] = ("last=%s" % (ring[-1]["dst"] + "/" + ring[-1]["code"] + "/" + ring[-1]["reason"]
                                       if ring else "-"), "last=203.0.113.49:80/02/scope")
    out["defaults"] = ("max_conns=%s clamped=%s handshake_s=%s reply_s=%s poll_s=%s" % (
        st.get("max_conns"), st.get("nofile_clamped"), st.get("handshake_s"), st.get("reply_s"), st.get("poll_s")),
        "max_conns=512 clamped=False handshake_s=10.0 reply_s=10.0 poll_s=1.0")
    out["state"] = ("window=%s scope=%s gen=%s listening=%s" % (
        st.get("window", {}).get("state"), st.get("scope", {}).get("state"), st.get("scope", {}).get("gen_id"),
        st.get("state")), "window=OPEN scope=ok gen=g1 listening=listening")
    stop_all()
    return out


def g_noknob(prog, only=None):
    out = {}
    tok_open()
    scope()
    base = {"listen": "%s:%d" % FRONT, "exec_peer": "127.0.0.1", "scope": SCOPE, "window_token": TOKEN,
            "status": STATUS, "operator_uid": 0}

    def start(raw=None, **kw):
        f = front(prog, raw=raw, **kw)
        line = f.line
        stop(f)
        return "refused" if "verdict=FAIL reason=config" in line else ("started" if "PASS" in line else line[:60])
    out["tier_b_key"] = ("tier_b_key=%s" % start(raw=dict(base, tier_b=False)), "tier_b_key=refused")
    out["unknown_key"] = ("unknown_key=%s" % start(raw=dict(base, disable_window=True)), "unknown_key=refused")
    out["not_root_owned"] = ("cfg_uid1=%s" % start(cfg_uid=1), "cfg_uid1=refused")
    out["writable"] = ("cfg_0666=%s" % start(cfg_mode=0o666), "cfg_0666=refused")
    # s4e8 W2: the master's pid is no longer a config key (it is in the credential)
    out["master_pid_key"] = ("master_pid_key=%s" % start(raw=dict(base, master_pid=5)), "master_pid_key=refused")
    out["exec_peer"] = ("missing=%s any=%s" % (start(raw={k: v for k, v in base.items() if k != "exec_peer"}),
                                              start(raw=dict(base, exec_peer="0.0.0.0"))),
                        "missing=refused any=refused")
    out["wildcard_listen"] = ("listen_any=%s" % start(raw=dict(base, listen="0.0.0.0:1080")),
                              "listen_any=refused")
    out["control"] = ("base=%s" % start(raw=base), "base=started")
    with open(prog) as fh:
        src = fh.read()
    out["no_env"] = ("environ_refs=%d" % sum(src.count(w) for w in ("os.environ", "environb", "getenv", "putenv")),
                     "environ_refs=0")
    stop_all()
    return out


LONG_NAME = "a" * 63 + "." + "b" * 63 + "." + "c" * 63 + "." + "d" * 48 + ".tail-f2.test"   # 253


def g_ring(prog, only=None):
    """Pentest SB1, F2, F3: guard refusals have their own ring; target
    outcomes are counted only; a long name is kept whole; unknown helper
    reason bytes share one count key."""
    out = {}
    tok_open()
    scope()
    h = stub()
    f = front(prog, master_pid=h.pid)
    rep0 = safe_ask("203.0.113.5", 8080)                   # one guard (scope) refusal
    reps = collections_count(safe_ask("198.51.100.10", 20000 + i) for i in range(100))   # closed ports
    st = wait_status(lambda x: x.get("targets", {}).get("refused", 0) >= 100, 3.0)
    ring = st.get("ring", [])
    kept = any(e.get("reason") == "scope" and e.get("dst") == "203.0.113.5:8080" for e in ring)
    tgt = sum(1 for e in ring if str(e.get("reason", "")).split("/")[0]
              in ("refused", "unreachable", "timeout", "no_address"))
    out["guard_kept"] = ("first=%s closed=%s scope_in_ring=%s target_entries=%d targets_refused=%s" % (
        rep0, reps, "yes" if kept else "no", tgt, st.get("targets", {}).get("refused")),
        "first=02 closed=05x100 scope_in_ring=yes target_entries=0 targets_refused=100")
    set_mode("status:4:2")                                 # helper-side scope_denied: a guard refusal
    rep = safe_ask(LONG_NAME, 80, name=True)
    e = ring_dst("a" * 63 + ".")
    dname = str(e.get("dst", "")).rsplit(":", 1)[0]
    out["long_name"] = ("rep=%s tail_kept=%s name_len=%d" % (
        rep, "yes" if dname.endswith(".tail-f2.test") else "no", len(dname)),
        "rep=02 tail_kept=yes name_len=253")
    for r in range(200, 210):                              # ten reason bytes no table names (status 1)
        set_mode("status:1:%d" % r)
        safe_ask("198.51.100.10", 8080)
    set_mode("connect")
    st = wait_status(lambda x: x.get("targets", {}).get("refused", 0) >= 110, 3.0)
    ks = {k: v for k, v in st.get("counts", {}).items() if re.search(r"/r(\d+|_other)$", k)}
    out["reason_keys"] = ("other_keys=%d other_total=%d" % (len(ks), sum(ks.values())),
                          "other_keys=1 other_total=10")
    stop_all()
    return out


def collections_count(reps):
    """'05x100' for a homogeneous run, else the distinct values with counts."""
    c = {}
    for r in reps:
        c[r] = c.get(r, 0) + 1
    return ",".join("%sx%d" % (k, v) for k, v in sorted(c.items()))


def g_heartbeat(prog, only=None):
    """Pentest SB2: the status file is a liveness signal under the consumer
    contract; a hung (SIGSTOP) or dead front reads down within 3 s."""
    out = {}
    tok_open()
    scope()
    h = stub()
    f = front(prog, master_pid=h.pid)
    time.sleep(0.6)
    st0 = status()
    time.sleep(4.0)                                        # idle: nothing changes
    st1 = status()
    out["idle_live"] = ("idle4s=%s beat_rose=%s pid=%s" % (
        consumer(), "yes" if st1.get("beat", 0) > st0.get("beat", 0) else "no",
        "front" if st1.get("pid") == f.pid else "other"), "idle4s=up beat_rose=yes pid=front")

    def until(want, limit):
        t0 = time.monotonic()
        while time.monotonic() - t0 < limit:
            if consumer() == want:
                return time.monotonic() - t0
            time.sleep(0.05)
        return None
    os.kill(f.pid, signal.SIGSTOP)
    t = until("down", 6.0)
    out["stopped"] = ("stopped=%s" % ("up" if t is None else "down_in_time" if t <= 3.2 else
                                     "down_late(%.1f)" % t), "stopped=down_in_time")
    os.kill(f.pid, signal.SIGCONT)
    t = until("up", 3.0)
    out["resumed"] = ("resumed=%s" % ("down" if t is None else "up"), "resumed=up")
    os.kill(f.pid, signal.SIGKILL)
    t = until("down", 3.0)
    out["killed"] = ("killed=%s" % ("up" if t is None else "down_at_once" if t <= 0.5 else
                                   "down_late(%.1f)" % t), "killed=down_at_once")
    stop_all()
    return out


def g_parse(prog, only=None):
    """Pentest F1 = Shielding FL3: a parse exception on scope.json or the
    token is invalid scope / MISSING token, and the front stays alive."""
    out = {}
    tok_open()
    scope()
    h = stub()
    f = front(prog, master_pid=h.pid)
    put(SCOPE, "[" * 200000)                               # RecursionError in json
    time.sleep(2.0)
    rep = safe_ask("198.51.100.10", 8080)
    st = status()
    out["deep_scope"] = ("scope=%s alive=%s rep=%s front=%s" % (
        st.get("scope", {}).get("state"), "yes" if f.poll() is None else "no", rep, consumer()),
        "scope=invalid alive=yes rep=02 front=up")
    scope()
    tok_open()
    time.sleep(1.5)
    # A token valid_token accepts whose evaluation RAISES (int([1]) is a
    # TypeError). Deep nesting cannot reach this path on Python 3.14: its json
    # parses more than TOKEN_MAX levels without a RecursionError.
    now = int(time.time())
    t = W.mint("/run/w", (now - 60, now + 3600))
    t["skew_s"] = [1]
    put(TOKEN, json.dumps(t))
    time.sleep(1.5)
    rep = safe_ask("198.51.100.10", 8081)                 # a dst no earlier entry has
    e = ring_dst("198.51.100.10:8081")
    st = status()
    out["token_raises"] = ("window=%s alive=%s rep=%s reason=%s parse_error=%s" % (
        st.get("window", {}).get("state"), "yes" if f.poll() is None else "no", rep, e.get("reason"),
        "counted" if st.get("counts", {}).get("token_parse_error", 0) >= 1 else "0"),
        "window=CLOSED alive=yes rep=02 reason=window parse_error=counted")
    stop_all()
    return out


def g_fifo(prog, only=None):
    """Shielding FL2 = Pentest F6: a FIFO at the status temp path never
    freezes the front. In the front's own directory it is unlinked and the
    heartbeat goes on; in a sticky root directory (the front cannot unlink
    it) O_EXCL fails, the write is counted unwritable, and serving goes on."""
    out = {}
    tok_open()
    scope()
    h = stub()
    f = front(prog, master_pid=h.pid)
    time.sleep(0.7)
    tmp = "/run/st/.status.json.tmp"
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    os.mkfifo(tmp)
    os.chmod(tmp, 0o666)                                   # mkfifo is cut by the umask
    time.sleep(1.5)
    rep = safe_ask("198.51.100.10", 8080, timeout=3.0)
    out["own_dir"] = ("served=%s front=%s" % ("yes" if rep == "00" else "no(%s)" % rep, consumer()),
                      "served=yes front=up")
    _unblock(tmp)
    stop_all()
    d2 = "/run/st2"
    os.makedirs(d2, exist_ok=True)
    os.chown(d2, 0, 0)
    os.chmod(d2, 0o1777)
    sp = os.path.join(d2, "status.json")
    h = stub()
    f = front(prog, master_pid=h.pid, status=sp)
    time.sleep(0.7)
    tmp = os.path.join(d2, ".status.json.tmp")
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    os.mkfifo(tmp)
    os.chmod(tmp, 0o666)                                   # root-owned: the front cannot unlink it
    time.sleep(1.5)
    rep = safe_ask("198.51.100.10", 8080, timeout=3.0)
    _unblock(tmp)
    st = wait_status(lambda x: x.get("counts", {}).get("status_unwritable", 0) >= 1, 3.0, sp)
    out["sticky_dir"] = ("served=%s unwritable=%s" % (
        "yes" if rep == "00" else "no(%s)" % rep,
        "counted" if st.get("counts", {}).get("status_unwritable", 0) >= 1 else "0"),
        "served=yes unwritable=counted")
    stop_all()
    return out


def _unblock(fifo):
    """Open the FIFO for reading (releasing any writer blocked on it), then
    remove it."""
    try:
        fd = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
        time.sleep(0.3)
        os.close(fd)
    except OSError:
        pass
    try:
        os.unlink(fifo)
    except OSError:
        pass


def g_pending(prog, only=None):
    """Shielding FL4 (probes A and B): a request still waiting on the helper
    is refused when the window expires (02 window) or the scope narrows
    (02 scope_changed), BEFORE the helper replies."""
    out = {}
    scope()
    h = stub(mode="delay:6")
    tok_open(end_in=2)
    f = front(prog, master_pid=h.pid)
    t0 = time.monotonic()
    rep = safe_ask("198.51.100.10", 8080, timeout=9.0)
    dt = time.monotonic() - t0
    e = ring_dst("198.51.100.10:8080")
    out["window"] = ("rep=%s before_helper=%s reason=%s" % (
        rep, "yes" if dt < 4.0 else "no(%.1f)" % dt, e.get("reason")), "rep=02 before_helper=yes reason=window")
    stop(f)
    tok_open()
    scope()
    f = front(prog, master_pid=h.pid, poll_s=0.5)
    th = threading.Timer(0.6, lambda: scope(deny=DEFAULT_SCOPE["deny"] + ["198.51.100.30/32"], gen="g2"))
    th.start()
    t0 = time.monotonic()
    rep = safe_ask("198.51.100.30", 9100, timeout=9.0)
    dt = time.monotonic() - t0
    th.join()
    e = ring_dst("198.51.100.30:9100")
    out["scope"] = ("rep=%s before_helper=%s reason=%s" % (
        rep, "yes" if dt < 4.0 else "no(%.1f)" % dt, e.get("reason")),
        "rep=02 before_helper=yes reason=scope_changed")
    stop_all()
    return out


ACCOUNTING_CASES = [
    ("error", True, [("error:KeyError:x", "rep=02")]),
    ("absent", True, [("absent", "window")]),
    ("absent_token", True, [("rep=02 reason=absent", "rep=02 reason=window")]),
    ("real", True, [("rep=00 frames=1", "rep=02 frames=0")]),
    ("unlanded", False, [("rep=00", "rep=02")]),
    ("mixed", True, [("rep=00", "rep=02"), ("error:OSError:y", "rep=02")]),
]


def accounting_reading(fn):
    return " ".join("%s=%s" % (n, "bite" if fn(landed, pairs) else "no-bite")
                    for n, landed, pairs in ACCOUNTING_CASES)


def g_accounting(prog, only=None, fn=None):
    """Shielding FL5: the go-red accounting itself, on fixed inputs."""
    return {"selftest": (accounting_reading(fn or gored_bites),
                         "error=no-bite absent=no-bite absent_token=no-bite real=bite unlanded=no-bite "
                         "mixed=no-bite")}


def last_reason(timeout=2.5, since=0):
    """The reason of the newest guard-ring entry after `since` entries."""
    st = wait_status(lambda x: len(x.get("ring", [])) > since, timeout)
    r = st.get("ring", [])
    return r[-1].get("reason", "absent") if len(r) > since else "absent"


def ring_len():
    return len(status().get("ring", []))


def g_peer(prog, only=None):
    """Geiger N-1, the front's half: only exec_peer is served. Here exec_peer
    is 127.0.0.2; a client from 127.0.0.2 is exec, one from 127.0.0.1 is any
    other local process or off-host neighbour that can route to the listen
    address. The other peer is closed before a byte is read: 0 frames to the
    helper, counted peer_refused, and NOT in the guard ring."""
    out = {}
    tok_open()
    scope()
    h = stub()
    f = front(prog, master_pid=h.pid, exec_peer="127.0.0.2")
    wait_status(lambda x: x.get("state") == "listening")

    def probe(src):
        f0, a0, r0 = frames(h)["frames"], T.a(("198.51.100.10", 8080)), ring_len()
        try:
            rep, _b, s = SC.connect(FRONT, "198.51.100.10", 8080, timeout=3.0, source=src)
            s.close()
        except OSError:
            rep = "noconn"
        time.sleep(0.3)
        st = status()
        return "rep=%s frames=%d acc=%d ring=+%d" % (rep, frames(h)["frames"] - f0,
                                                    T.a(("198.51.100.10", 8080)) - a0, ring_len() - r0), st
    own, _ = probe("127.0.0.2")
    p0 = status().get("counts", {}).get("peer_refused", 0)
    other, st = probe("127.0.0.1")
    out["exec_peer"] = (own, "rep=00 frames=1 acc=1 ring=+0")
    out["other_peer"] = ("%s peer_refused=+%d" % (other, st.get("counts", {}).get("peer_refused", 0) - p0),
                         "rep=- frames=0 acc=0 ring=+0 peer_refused=+1")
    stop_all()
    return out


def g_auth(prog, only=None):
    """Pentest L1 and Shielding FL9, the front's half, against the stub:
    every request is MACed under the credential's key; a reply whose MAC
    does not verify, a version-1 reply, a challenge with another helper
    nonce, and a recorded exchange replayed to a restarted front (the same
    seq, the same challenge, so only the front's fresh nonce differs) are
    each 0x01 with nothing used, and early data reaches no target."""
    out = {}
    tok_open()
    scope()
    h = stub()
    k = ("198.51.100.10", 8080)
    f = front(prog, master_pid=h.pid)
    wait_status(lambda x: x.get("state") == "listening")

    def probe(early=b""):
        st0, r0, b0 = frames(h), ring_len(), T.b(k)
        try:
            rep, _b, s = ask("198.51.100.10", 8080, early=early)
            s.close()
        except OSError:
            rep = "noconn"
        time.sleep(0.3)
        st1 = frames(h)
        return rep, st1["frames"] - st0["frames"], st1.get("auth_ok", 0) - st0.get("auth_ok", 0), \
            st1.get("auth_bad", 0) - st0.get("auth_bad", 0), (last_reason(since=r0) if rep != "00" else "-"), \
            T.b(k) - b0
    rep, fr, ok, bad, _r, _b = probe()
    out["request_mac"] = ("rep=%s frames=%d auth_ok=+%d auth_bad=+%d" % (rep, fr, ok, bad),
                          "rep=00 frames=1 auth_ok=+1 auth_bad=+0")
    set_mode("badmac")
    rep, fr, _o, _x, why, tb = probe(early=b"agent-secret")
    out["badmac"] = ("rep=%s reason=%s early_bytes_at_target=%d" % (rep, why, tb),
                     "rep=01 reason=helper_auth early_bytes_at_target=0")
    set_mode("oldreply")
    rep, fr, _o, _x, why, tb = probe(early=b"agent-secret")
    out["oldreply"] = ("rep=%s early_bytes_at_target=%d" % (rep, tb), "rep=01 early_bytes_at_target=0")
    set_mode("othernonce")
    rep, fr, _o, _x, why, _t = probe()
    out["othernonce"] = ("rep=%s frames=%d reason=%s" % (rep, fr, why), "rep=01 frames=0 reason=helper_nonce")
    # record the first exchange of a fresh front (seq 1), then replay it to another fresh front
    set_mode("connect")
    stop(f)
    f = front(prog, master_pid=h.pid)
    wait_status(lambda x: x.get("state") == "listening")
    rep1 = probe()[0]
    rec = frames(h)
    stop(f)
    set_mode("replay:%s:%s" % (rec.get("last_chal"), rec.get("last_reply")))
    f = front(prog, master_pid=h.pid)
    wait_status(lambda x: x.get("state") == "listening")
    rep, fr, _o, _x, why, _t = probe()
    out["replayed_reply"] = ("first=%s replayed=%s reason=%s" % (rep1, rep, why),
                             "first=00 replayed=01 reason=helper_auth")
    set_mode("connect")
    stop_all()
    return out


def g_cred(prog, only=None):
    """The credential (TUNNEL_CRED) as the front reads it per request: a
    missing, wrongly owned, other-readable, symlinked or invalid one is 0x01
    no_cred with 0 frames; a credential with another key reaches the helper
    but fails there (auth_bad) and its reply fails here."""
    out = {}
    tok_open()
    scope()
    h = stub()
    f = front(prog, master_pid=h.pid)
    wait_status(lambda x: x.get("state") == "listening")

    def probe():
        st0, r0 = frames(h), ring_len()
        try:
            rep, _b, s = ask("198.51.100.10", 8080)
            s.close()
        except OSError:
            rep = "noconn"
        time.sleep(0.2)
        st1 = frames(h)
        why = last_reason(since=r0) if rep != "00" else "-"
        return "rep=%s frames=%d reason=%s" % (rep, st1["frames"] - st0["frames"], why), \
            st1.get("auth_bad", 0) - st0.get("auth_bad", 0)
    out["control"] = (probe()[0], "rep=00 frames=1 reason=-")
    os.unlink(CRED)
    out["missing"] = (probe()[0], "rep=01 frames=0 reason=no_cred")
    cred(h.pid, uid=1)
    out["wrong_owner"] = (probe()[0], "rep=01 frames=0 reason=no_cred")
    cred(h.pid, mode=0o644)
    out["world_readable"] = (probe()[0], "rep=01 frames=0 reason=no_cred")
    cred(h.pid)
    os.rename(CRED, CRED + ".real")
    os.symlink(CRED + ".real", CRED)
    out["symlink"] = (probe()[0], "rep=01 frames=0 reason=no_cred")
    os.unlink(CRED)
    cred(h.pid, raw={"v": 1, "key": KEY_HEX, "master_pid": 1, "helper_nonce": NONCE_HEX})
    out["pid1"] = (probe()[0], "rep=01 frames=0 reason=no_cred")
    cred(h.pid, raw={"v": 1, "key": KEY_HEX, "master_pid": h.pid, "helper_nonce": NONCE_HEX, "x": 1})
    out["extra_key"] = (probe()[0], "rep=01 frames=0 reason=no_cred")
    cred(h.pid, key=bytes(range(32)).hex())
    r, bad = probe()
    out["other_key"] = ("%s auth_bad=+%d" % (r, bad), "rep=01 frames=1 reason=helper_auth auth_bad=+1")
    stop_all()
    return out


GROUPS = {"layer1": g_layer1, "expired": g_expired, "impostor": g_impostor, "early": g_early,
          "corpus": g_corpus, "slowloris": g_slowloris, "exhaust": g_exhaust, "scope": g_scope,
          "tierb": g_tierb, "reply": g_reply, "status": g_status, "noknob": g_noknob,
          "ring": g_ring, "heartbeat": g_heartbeat, "parse": g_parse, "fifo": g_fifo,
          "pending": g_pending, "accounting": g_accounting, "peer": g_peer, "auth": g_auth, "cred": g_cred}

# (mutant, group.sub that must flip, [(old, new, count)])
MUTANTS = [
    ("no_layer1", "layer1.off_limits",
     [("        return self.scope is not None and self.scope.admits(a, port)",
       "        return self.scope is not None", 1)]),
    ("no_name_literal", "layer1.name_literal",
     [('        return "v4", ipaddress.IPv4Address(socket.inet_aton(n))',
       '        raise OSError("literal check removed")', 1)]),
    ("no_floor", "layer1.floor_beats_scope",
     [("        if any(a in n for n in FLOOR) or any(a in n for n in self.deny):",
       "        if any(a in n for n in self.deny):", 1)]),
    ("no_expired_check", "expired.closed",
     [('        if ev["expired"]:\n            return self.fail(c, 0x02, "window")',
       "        if False:\n            pass", 2)]),
    ("read_fail_not_expired", "expired.missing,expired.garbage,expired.unreadable,expired.group_writable",
     [('            tok = read_token_checked(self.cfg["window_token"])\n',
       '            tok = read_token_checked(self.cfg["window_token"])\n'
       '            if tok is None:\n                tok = {"state": "ABSENT", "boot_id": ""}\n', 1)]),
    ("no_owner_check", "expired.not_root_owned",
     [("    if not stat.S_ISREG(st.st_mode) or st.st_uid != ROOT_UID or st.st_mode & 0o022:\n        return None\n"
       "    tok = W.read_token(path=path)",
       "    if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o022:\n        return None\n"
       "    tok = W.read_token(path=path)", 1),
      ("    if (st2.st_dev, st2.st_ino, st2.st_uid) != (st.st_dev, st.st_ino, ROOT_UID) or st2.st_mode & 0o022:",
       "    if (st2.st_dev, st2.st_ino) != (st.st_dev, st.st_ino) or st2.st_mode & 0o022:", 1)]),
    ("no_peercred", "impostor.other_uid",
     [('        if uid != self.cfg["operator_uid"] or pid != c.cred["master_pid"]:', "        if False:", 1)]),
    ("no_peercred_pid", "impostor.other_pid",
     [('        if uid != self.cfg["operator_uid"] or pid != c.cred["master_pid"]:',
       '        if uid != self.cfg["operator_uid"]:', 1)]),
    ("early_forward", "early.helper_denied_name",
     [("                                       addr=c.addr, name=c.name, port=c.port))\n",
       "                                       addr=c.addr, name=c.name, port=c.port)) + _early(c.sock)\n", 1),
      ("class Conn:\n",
       "def _early(s):\n    try:\n        return s.recv(65536, socket.MSG_DONTWAIT)\n    except OSError:\n"
       "        return b''\n\n\nclass Conn:\n", 1)]),
    ("bind_accepted", "corpus.bind", [("            if cmd != 1:", "            if cmd not in (1, 2):", 1)]),
    ("atype_lenient", "corpus.ipv6",
     [('            else:\n                return self.fail(c, 0x08, "atype")',
       "            else:\n                c.st, c.need = REQ_V4, 6", 1)]),
    ("method_lenient", "corpus.no_noauth", [("            if 0 not in buf:", "            if False:", 1)]),
    ("port0_allowed", "corpus.port0",
     [('        if port == 0 or kind == "bad":', '        if kind == "bad":', 1)]),
    ("name_lenient", "corpus.name_space",
     [("    if not 1 <= len(b) <= 254 or not all(c in LDH or c == 0x2E for c in b):",
       "    if not 1 <= len(b) <= 254:", 1)]),
    ("localhost_allowed", "corpus.localhost", [('        return "local", n', '        return "name", n', 1)]),
    ("version_lenient", "corpus.http",
     [('            if buf[0] != 5:\n                self.counts["malformed"] += 1\n'
       '                return self.close(c, "bad_version")\n            if buf[1] == 0:',
       "            if False:\n                pass\n            if buf[1] == 0:", 1)]),
    ("rsv_lenient", "corpus.rsv_nonzero", [("            if rsv != 0:", "            if False:", 1)]),
    ("idle_deadline", "slowloris.drip",
     [("        c.buf += b\n        if len(c.buf) < c.need:",
       '        c.buf += b\n        c.deadline = time.monotonic() + self.cfg["handshake_s"]\n'
       "        if len(c.buf) < c.need:", 1)]),
    ("no_max_conns", "exhaust.cap",
     [("            if len(self.conns) >= self.max_conns:\n                break",
       "            if False:\n                break", 1),
      ("        if len(self.conns) >= self.max_conns:\n            self.pause()",
       "        if False:\n            self.pause()", 1)]),
    ("no_recheck", "scope.narrowed",
     [('            self.counts["scope_reloads"] += 1\n            self.recheck_scope()',
       '            self.counts["scope_reloads"] += 1\n            pass', 1)]),
    ("no_tier_b", "tierb.eof",
     [('        """Tier B: every relay and every request waiting on the helper ends."""\n',
       '        """Tier B: every relay and every request waiting on the helper ends."""\n        return\n', 1)]),
    ("leak_resolved", "reply.refused",
     [("            return self.fail(c, STATUS_TO_SOCKS[status], STATUS_NAMES[status] + sfx,\n"
       "                             ckey=STATUS_NAMES[status] + ksfx)",
       "            return self.fail(c, STATUS_TO_SOCKS[status], STATUS_NAMES[status],\n"
       "                             raw=socks_reply(STATUS_TO_SOCKS[status], resolved, c.port))", 1)]),
    ("map_swapped", "reply.timeout", [("ST_TIMEOUT: 0x06,", "ST_TIMEOUT: 0x05,", 1)]),
    # Pentest N2: the pairing check removed (a guard reason under a target
    # status is count-only again; scope_changed in an SWR1 is accepted)
    ("pairing_removed", "reply.pair_refused_scope,reply.pair_scope_changed",
     [("        if not pairing_ok(status, reason):           # Pentest N2", "        if False:", 1)]),
    ("no_answer_check", "reply.name_resolved_offscope",
     [('        if not self.admits(resolved, c.port):\n            return self.fail(c, 0x02, "scope")',
       "        if False:\n            pass", 1)]),
    ("ring_unbounded", "status.ring",
     [("collections.deque(maxlen=RING_MAX)", "collections.deque()", 1)]),
    ("knob_accepted", "noknob.tier_b_key",
     [('            "max_conns", "poll_s", "handshake_s", "reply_s"}',
       '            "max_conns", "poll_s", "handshake_s", "reply_s", "tier_b"}', 1)]),
    # Pentest SB1: one shared ring (target outcomes evict guard refusals)
    ("shared_ring", "ring.guard_kept",
     [("        if base not in TARGET_OUTCOMES:\n            self.note(",
       "        if True:\n            self.note(", 1)]),
    # Pentest F2: the ring cuts a name to its first 64 characters again
    ("name_cut64", "ring.long_name",
     [('            shown = rawname.decode("ascii", "replace") if kind != "bad"',
       '            shown = rawname.decode("ascii", "replace")[:64] if kind != "bad"', 1)]),
    # Pentest F3: one count key per unknown reason byte again
    ("reason_keys_unbounded", "ring.reason_keys",
     [('            ksfx = "" if reason == 0 else "/" + REASONS.get(reason, "r_other")',
       "            ksfx = sfx", 1)]),
    # Pentest SB2: status written only when something changed
    ("write_on_change", "heartbeat.idle_live",
     [("        if not force and now < self.status_next:\n            return\n        self.status_next, self.dirty",
       "        if not force and (not self.dirty or now < self.status_next):\n            return\n"
       "        self.status_next, self.dirty", 1)]),
    # Pentest F1 = Shielding FL3: the scope parse's catch-all removed (the tick
    # guard still fails closed, so the state reads `error`, not `invalid`)
    ("scope_catch_removed", "parse.deep_scope",
     [('        except Exception:                    # RecursionError, MemoryError, anything: no scope\n'
       '            self.counts["scope_parse_error"] += 1\n'
       '            self.scope, self.scope_state = None, "invalid"\n', "", 1)]),
    # ... and with the tick guard removed as well, the front dies
    ("no_tick_guard", "parse.deep_scope",
     [('        except Exception:                    # RecursionError, MemoryError, anything: no scope\n'
       '            self.counts["scope_parse_error"] += 1\n'
       '            self.scope, self.scope_state = None, "invalid"\n', "", 1),
      ("        try:\n            fn()\n            return\n",
       "        if True:\n            fn()\n            return\n        try:\n            pass\n", 1)]),
    # the token read's catch-all removed
    ("token_catch_removed", "parse.token_raises",
     [('        try:\n            tok = read_token_checked(self.cfg["window_token"])\n'
       '            ev = W.evaluate(tok, run_dir, persist=False)\n'
       '        except Exception:\n'
       '            self.counts["token_parse_error"] += 1\n'
       '            tok = None\n'
       '            ev = W.evaluate(None, run_dir, persist=False)\n',
       '        tok = read_token_checked(self.cfg["window_token"])\n'
       '        ev = W.evaluate(tok, run_dir, persist=False)\n', 1)]),
    # Shielding FL2 = Pentest F6: the old status temp-file open
    ("status_old_open", "fifo.own_dir,fifo.sticky_dir",
     [("            try:\n                os.unlink(tmp)\n            except OSError:\n                pass\n"
       "            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_NONBLOCK\n"
       "                         | os.O_CLOEXEC, 0o644)\n",
       "            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)\n",
       1)]),
    # Geiger N-1, the front's half: the peer admission removed
    ("no_peer_check", "peer.other_peer",
     [('            if peer[0] != self.cfg["exec_peer"]:    # Geiger N-1: exec\'s peer only', "            if False:", 1)]),
    # Pentest L1: the reply MAC check removed
    ("no_reply_mac", "auth.badmac",
     [("        if not hmac.compare_digest(r[14:R_LEN], mac16(c.cred[\"key\"], L_REP, c.chal, c.fnonce, r[:14])):",
       "        if False:", 1)]),
    # L1: the front's own nonce no longer fresh (a recorded exchange replays)
    ("fnonce_constant", "auth.replayed_reply",
     [("        c.chal, c.fnonce = chal, os.urandom(NONCE_LEN)", "        c.chal, c.fnonce = chal, bytes(NONCE_LEN)", 1)]),
    # FL9: the helper-nonce check removed (the request goes to any helper's challenge)
    ("no_nonce_check", "auth.othernonce",
     [('        if not hmac.compare_digest(chal[4:4 + NONCE_LEN], c.cred["helper_nonce"]):', "        if False:", 1)]),
    ("cred_owner_unchecked", "cred.wrong_owner",
     [("        if not stat.S_ISREG(st.st_mode) or st.st_uid != operator_uid or stat.S_IMODE(st.st_mode) not in (0o600, 0o640):",
       "        if not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) not in (0o600, 0o640):", 1)]),
    ("cred_mode_unchecked", "cred.world_readable",
     [("        if not stat.S_ISREG(st.st_mode) or st.st_uid != operator_uid or stat.S_IMODE(st.st_mode) not in (0o600, 0o640):",
       "        if not stat.S_ISREG(st.st_mode) or st.st_uid != operator_uid:", 1)]),
    ("cred_follows_symlink", "cred.symlink",
     [("        fd = os.open(TUNNEL_CRED, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)",
       "        fd = os.open(TUNNEL_CRED, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)", 1)]),
    # Shielding FL4 probe A: Tier B skips requests waiting on the helper
    ("expiry_skips_pending", "pending.window",
     [("            elif c.st in WAITING:\n                self.fail(c, 0x02, reason)",
       "            elif False:\n                self.fail(c, 0x02, reason)", 1)]),
    # Shielding FL4 probe B: the scope re-check skips requests waiting on the helper
    ("recheck_skips_pending", "pending.scope",
     [("            if c.st not in (RELAY,) + WAITING:\n                continue",
       "            if c.st != RELAY:\n                continue", 1)]),
]


def build_mutant(name, edits):
    with open(CLEAN) as f:
        s = f.read()
    for old, new, n in edits:
        if s.count(old) != n:
            return None, "anchor_count=%d" % s.count(old)
        s = s.replace(old, new)
    d = os.path.join(M, name)
    os.makedirs(d, exist_ok=True)
    for f in ("swwindow.py", "swcommon.py"):
        shutil.copyfile(os.path.join(G, f), os.path.join(d, f))
    p = os.path.join(d, "sw-socks.py")
    with open(p, "w") as f:
        f.write(s)
    for f in os.listdir(d):
        os.chmod(os.path.join(d, f), 0o644)
    os.chmod(d, 0o755)
    return p, None


def main():
    arms = mism = 0
    clean = {}
    for g, fn in GROUPS.items():
        if ONLY and g not in ONLY:
            continue
        try:
            res = fn(CLEAN)
        except Exception as e:
            res = {"harness": ("error:%s:%s" % (type(e).__name__, str(e)[:80]), "no-error")}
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
        subs = [a.split(".", 1)[1] for a in arm.split(",")]
        g, sub = arm.split(",")[0].split(".", 1)
        if ONLY and g not in ONLY:
            continue
        arms += 1
        p, why = build_mutant(name, edits)
        if p is None:
            mism += 1
            print("GORED %s arm=%s landed=NO reason=%s DOES-NOT-BITE" % (name, arm, why))
            continue
        msha = sha(p)
        STATE["builds"] = []
        try:
            res = GROUPS[g](p, only=sub if g == "corpus" else None)
        except Exception as e:
            res = {sub: ("error:%s:%s" % (type(e).__name__, str(e)[:80]), "")}
        finally:
            stop_all()
        builds = [b for b in STATE["builds"] if b is not None]
        landed = bool(builds) and all(b == msha for b in builds) and msha != CLEAN_SHA
        pairs = [res.get(x, ("absent", "")) for x in subs]
        bites = gored_bites(landed, pairs)
        mism += 0 if bites else 1
        print('GORED %s arm=%s landed=%s clean="%s" mutant="%s" %s' % (
            name, arm, "yes" if landed else "NO",
            " | ".join(clean.get("%s.%s" % (g, x), "?") for x in subs),
            " | ".join(got for got, _w in pairs), "bites" if bites else "DOES-NOT-BITE"))
        sys.stdout.flush()
    # Shielding FL5, go-red of the accounting itself: the pre-FL5 rule (a
    # flip is any reading != want, so `error:` and `absent` counted as bites)
    # substituted in process. It lands when its code differs from the shipped
    # rule's; it bites when the accounting arm reads differently under it.
    if not ONLY or "accounting" in ONLY:
        arms += 1

        def old_rule(landed, pairs):
            return landed and all(got != want for got, want in pairs)
        landed = old_rule.__code__.co_code != gored_bites.__code__.co_code
        want = g_accounting(None)["selftest"][1]
        got = g_accounting(None, fn=old_rule)["selftest"][0]
        bites = gored_bites(landed, [(got, want)])
        mism += 0 if bites else 1
        print('GORED pre_fl5_accounting arm=accounting.selftest landed=%s clean="%s" mutant="%s" %s' % (
            "yes" if landed else "NO", clean.get("accounting.selftest", "?"), got,
            "bites" if bites else "DOES-NOT-BITE"))
        sys.stdout.flush()
    print("SOCKS-SMOKE verdict=%s arms=%d mismatches=%d" % ("PASS" if mism == 0 else "FAIL", arms, mism))
    sys.stdout.flush()
    return 0 if mism == 0 else 1


if __name__ == "__main__":
    try:
        rc = main()
    finally:
        stop_all()
        if "sleeper" in STATE:
            stop(STATE["sleeper"])
    sys.exit(rc)

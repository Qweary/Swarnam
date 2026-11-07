#!/usr/bin/env python3
"""
sw-runner.py -- the s4e operator-owned runner (unit C4, slice 1).

The agent never gets a login shell. It talks to this runner over one AF_UNIX
SOCK_SEQPACKET socket (the `sw` client, the MCP relay); the runner RECORDS
every byte it is given to the sink BEFORE acting on it, then executes as the
request's principal (default `swexec`) inside that principal's namespaces by
the C3 join path (`sw-ns.py exec-join`, A1.4 fixed order), each request in its
own cgroup from birth (`spawn_into_cgroup`, clone3 CLONE_INTO_CGROUP, A1.2).

Request types (versioned and registered; unknown types are refused, so a new
verb is an addition, addendum C item 4):
  run/1            command, cwd, timeout, labels, stdin body; one START, one
                   INPUT for stdin, OUTPUT-MARKs (stream `out`), one END.
  session.start/1  the same as a long job; survives client disconnect.
  session.send/1   INPUT (src=send) recorded, a mark closes the output so far,
                   then the bytes are delivered.
  session.close/1  close stdin, signal the session cgroup, END when it exits.
  sessions.list/1  sessions with state.
  read/1           byte cursor, long-poll with wait and idle; returns the new
                   cursor (the client implements --until and --text).
  segments/1       stored output segments idx a..b (A6.3).
  put/1            INPUT (src=put) recorded with its body, then a dropped
                   child writes it beneath the workspace (openat2 BENEATH,
                   NO_SYMLINKS, NO_XDEV, O_EXCL; K5).
  fetch/1          a dropped child reads a workspace regular file the same way.
  call/1           generic body-in/body-out (addendum C item 2): `call` record
                   (request body by digest, stored) BEFORE forwarding, then the
                   response as chained segments (stream `resp`, P4-3), then END.
                   The destination comes from the channel table, never from the
                   request. MCP is channel `mcp`; s4f adds `c2:<adapter>` rows.
  mcp.get/1        a call's stored request or response body (A6.4).
  signal/1         signal the cgroup of the client's own request (N11).
  paste/1          `paste_issued` with the full text, recorded before the
                   client may show the block to the operator.
  status/1         the SW-STATUS fields for /start-ops.

Write-or-refuse (D8-A, FIB-R3-2, FIB-A-7): every input-bearing request (run,
session start and send, put, call, paste) is recorded first. If the record
lands in the sink or the spool the request proceeds (spooled = run + warn
`SW-LOG-DEGRADED spool=<n>`). Only when it can be written NOWHERE is the
request refused (`SW-LOG-REFUSED`, client exit 75) with zero side effects.
The runner never considers anything but its own record path in that test.

Input capture (s4e2 r2, Pentest B1, Shielding F2): agent-supplied input
(stdin, send, put, call request) up to the inline cap (16 KiB) travels IN the
record (`input_inline`, with `input_len`, `input_sha256`, `input_cap`), so no
body quota can turn it into a digest. Above the cap it goes to the input store,
whose quota output cannot consume; if even that cannot keep it, the request
still runs with `input_body_dropped=1` recorded and the agent warned (D8-A);
verify grades that over-cap drop DEGRADED, and an at-or-under-cap input with
no inline bytes FAIL (`input_unrecorded`).
The runner stamps `client` from the peer uid. Fields are filled where the
schema registry declares them; any it lacks are named in `sw status`
`schema_unbound`.

Storage (design 5.5, FIB-A-5, BLK-R2-2): <store>/state (writer state file,
durable rseq, in-place gap counter), <store>/spool (bounded, FIFO once
anything is spooled), <store>/bodies (output segments, content-addressed,
under body_quota_bytes, never below the metadata reserve; a body that does
not fit is recorded `body_stored=false`, DEGRADED), <store>/inputs (input
bodies, under input_quota_bytes), <store>/req (small per-request index used
for restart and re-reads). Hold queue and sink suspicion: PROTOCOL.md 5a.

Clients and principals (Shielding F7): a principal row's `clients` list says
which clients may run as it; without one, every client that is not a channel
client may. A channel client (the relay) reaches a principal only through its
channel (`call`, and one channel server session). Reads (`read`, `segments`,
`mcp.get`) serve only the requesting client's own requests.

Restart (N-R2-3, N-R3-3): at start the runner writes `runner_start` (with the
previous rseq high-water), kills every surviving request cgroup and writes
its END with cause `runner-restart`, so INCOMPLETE has one cause, a host
crash. Sessions ended this way are named in `sw status`.

The runner never opens a workspace path with its own authority (K5): every
workspace operation is a dropped child in the exec view. It holds no
capability beyond what spawning needs; the sink admits it by its exact
(uid, leaf cgroup), and every request cgroup is a different leaf, so no exec
process can write the sink (S-FIB-5).

Engagement window (s4e3 W3, PROTOCOL section 14): with `window_token` in the
config, every run/session gets effective deadline = min(requested, window end)
(swwindow.admit), START carries window_end / window_clamped / window_absent, a
request the window ends carries END cause `window-close`, and the ONE refusal
is a recurring or persistent request (a session, or a run with no timeout)
while the window is CLOSED: START, END `refused-window-closed`, `refused`
why=window_closed (D8-A's shape). A bounded one-shot is never refused. Tier B:
two timerfds (boottime, realtime with CANCEL_ON_SET) on the selector; the
runner writes window_close / window_extend from the token's blocks.

Value-free: no addresses, hostnames or tokens.
Exit codes: 0 clean stop, 1 startup FAIL (one `SW-RUNNER verdict=FAIL` line).
"""

import argparse
import errno
import hashlib
import importlib.util
import json
import os
import re
import secrets
import select
import selectors
import signal
import socket
import stat
import struct
import sys
import time
from collections import deque

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, HERE)
import swcommon as C  # noqa: E402
# swwindow is imported only when the config names a window token (Runner
# __init__): a runner given a token path without the module dies at start
# (fail closed), and a harness that never configures one needs no new file.
W = None

VERSION = "s4e2-1"
EXIT_REFUSED = 75
SEG_MAX = 64 * 1024          # A6.1: a mark every 64 KiB ...
SEG_S = 10.0                 # ... or 10 s of output, whichever first
CHUNK = 40 * 1024            # raw bytes per data frame (base64 stays under FRAME_MAX)
HELD_MAX_FRAMES = 20000      # records held in memory while NOTHING durable is writable
HELD_MAX_BYTES = 32 << 20
REQ_KEEP = 200               # ended requests kept in memory ...
REQ_KEEP_S = 3600            # ... beyond that, forgotten after an hour
CACHE_PER_STREAM = 8 << 20   # recent output kept in memory for live reads (stored or not: F2)
ERR_CAP = 4 << 20            # stderr window kept for reading; digest covers all of it (F4)
INLINE_CAP = 16384           # input bytes carried inline in the record (B1, Shielding F2)
CMD_CAP = 16384              # START cmd (schema cap)
CWD_CAP = 4096
PASTE_CAP = 32768
PROBE_MIN, PROBE_MAX = 0.25, 2.0    # sink re-probe backoff while suspect (F1)
PROBE_TIMEOUT = 0.25         # one drain attempt is bounded by this ...
DRAIN_BUDGET = 0.4           # ... and one drain pass by this (the loop never stalls on the sink)
WS_MAX = 4                   # concurrent workspace children (put, fetch); more are queued (N4)
WS_TIMEOUT = 120
SAFE_PATH = C.SPAWN_PATH          # PROTOCOL 4b F8: the placement environment is swcommon's
SIGNALS = {"TERM": signal.SIGTERM, "KILL": signal.SIGKILL, "INT": signal.SIGINT,
           "HUP": signal.SIGHUP, "QUIT": signal.SIGQUIT, "USR1": signal.SIGUSR1,
           "USR2": signal.SIGUSR2, "STOP": signal.SIGSTOP, "CONT": signal.SIGCONT}
EMPTY = C.sha256_hex(b"")
O_PATH = getattr(os, "O_PATH", 0o10000000)

# Request frame registry: type -> (allowed keys, required keys). Closed sets.
REQ_TYPES = {
    "run/1": ({"t", "cmd", "cwd", "timeout_s", "labels", "minion_claim", "principal",
               "run_id", "batch_id", "body_len"}, {"t", "cmd"}),
    "session.start/1": ({"t", "cmd", "cwd", "timeout_s", "labels", "minion_claim", "principal",
                         "run_id", "batch_id", "name", "body_len", "channel"}, {"t", "cmd"}),
    "session.send/1": ({"t", "req_id", "body_len"}, {"t", "req_id", "body_len"}),
    "session.close/1": ({"t", "req_id", "sig", "grace_s"}, {"t", "req_id"}),
    "sessions.list/1": ({"t"}, {"t"}),
    "read/1": ({"t", "req_id", "stream", "cursor", "wait_ms", "idle_ms", "max"}, {"t", "req_id"}),
    "segments/1": ({"t", "req_id", "stream", "from", "to"}, {"t", "req_id", "from", "to"}),
    "put/1": ({"t", "path", "body_len", "replace", "mode"}, {"t", "path", "body_len"}),
    "fetch/1": ({"t", "path", "max"}, {"t", "path"}),
    "call/1": ({"t", "channel", "tool", "body_len", "minion_claim"}, {"t", "channel", "tool", "body_len"}),
    "mcp.get/1": ({"t", "req_id", "which"}, {"t", "req_id", "which"}),
    "signal/1": ({"t", "req_id", "sig"}, {"t", "req_id", "sig"}),
    "paste/1": ({"t", "body_len"}, {"t", "body_len"}),
    "status/1": ({"t"}, {"t"}),
}
INPUT_BEARING = {"run/1", "session.start/1", "session.send/1", "put/1", "call/1", "paste/1"}

# Workspace operations, run by a DROPPED child inside the exec view (K5).
# Every path is resolved from the workspace directory fd with openat2
# RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV.
WSOP = C.WSOP     # PROTOCOL 4b F1: one definition, in swcommon (verify rebuilds from it)


def log(msg):
    sys.stderr.write("SW-RUNNER " + msg + "\n")
    sys.stderr.flush()


def die(reason):
    print("SW-RUNNER verdict=FAIL reason=%s" % str(reason).replace(" ", "_")[:160])
    sys.stdout.flush()
    sys.exit(1)


def load_ns(path):
    """The C3 module, loaded by file path (its name has a dash)."""
    spec = importlib.util.spec_from_file_location("sw_ns", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def printable(s, n):
    return isinstance(s, str) and len(s) <= n and all(0x20 <= ord(c) < 0x7f for c in s)


def fsync_dir(d):
    fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def read_all(fd, n):
    """Exactly n bytes from fd (a memfd positioned by the caller), or fewer at EOF."""
    out = bytearray()
    while len(out) < n:
        b = os.read(fd, n - len(out))
        if not b:
            break
        out += b
    return bytes(out)


def write_durable(path, data):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    fsync_dir(os.path.dirname(path))


# ─────────────────────────────── configuration ─────────────────────────────

CFG_KEYS = {"socket", "socket_mode", "sink_socket", "store", "ns_run", "ns_tool", "workspace",
            "req_parent", "principals", "clients", "channels", "mode", "callback_addr",
            "internet_routable_targets", "hb_s", "body_quota_bytes", "reserve_bytes",
            "spool_max_bytes", "max_body_bytes", "max_fetch_bytes", "tasks_max", "memory_max",
            "default_timeout_s", "sink_timeout_s", "tracer", "input_quota_bytes", "input_inline_cap",
            "window_token", "python"}
MODES = {"DIRECT", "L3", "TCP-ONLY"}


def load_config(path):
    with open(path, "rb") as f:
        cfg = json.loads(f.read().decode("utf-8"))
    if not isinstance(cfg, dict):
        die("config_not_a_mapping")
    extra = sorted(set(cfg) - CFG_KEYS)
    if extra:
        die("config_unknown_key:" + extra[0])
    for k in ("socket", "sink_socket", "store", "ns_run", "workspace", "req_parent"):
        if not isinstance(cfg.get(k), str) or not cfg[k].startswith("/"):
            die("config_bad_path:" + k)
    # s4e3 W3: the window token path. Absent key = an apply that predates the
    # window (reads ABSENT); present = this apply minted one, so a MISSING
    # token file is expired (fail closed, swwindow).
    wt = cfg.setdefault("window_token", None)
    if wt is not None and not (isinstance(wt, str) and wt.startswith("/")):
        die("config_bad_path:window_token")
    cfg.setdefault("ns_tool", os.path.join(HERE, "sw-ns.py"))
    cfg.setdefault("socket_mode", "666")
    cfg.setdefault("mode", "DIRECT")
    if cfg["mode"] not in MODES:
        die("config_bad_mode")
    pr = cfg.get("principals")
    if not isinstance(pr, dict) or "swexec" not in pr:
        die("config_principals_missing_swexec")
    cl = cfg.get("clients")
    if not isinstance(cl, dict) or not cl or not all(
            C.valid_label(n) and isinstance(u, int) for n, u in cl.items()):
        die("config_bad_clients")
    if len(set(cl.values())) != len(cl):
        die("config_duplicate_client_uid")
    for name, row in pr.items():
        if not C.valid_label(name) or not isinstance(row, dict) \
                or not ({"uid", "gid"} <= set(row) <= {"uid", "gid", "clients"}) \
                or not all(isinstance(row[x], int) for x in ("uid", "gid")) \
                or ("clients" in row and not (isinstance(row["clients"], list)
                                             and all(c in cl for c in row["clients"]))):
            die("config_bad_principal:" + str(name)[:20])
    ch = cfg.setdefault("channels", {})
    for name, row in ch.items():
        if not printable(name, 64) or not isinstance(row, dict) \
                or set(row) != {"principal", "host", "port", "clients", "timeout_s"} \
                or row["principal"] not in pr or not isinstance(row["port"], int) \
                or not printable(row["host"], 64) \
                or not all(c in cl for c in row["clients"]):
            die("config_bad_channel:" + str(name)[:20])
    # F7: which clients may run as which principal. An explicit `clients`
    # list on the principal row is authoritative. Without one the set is
    # DERIVED from data already declared: every client that is not a channel
    # client (a channel client, e.g. the relay, reaches a principal only
    # through its own channel). Never a name list.
    chan_clients = {c for row in ch.values() for c in row["clients"]}
    cfg["_principal_clients"] = {
        name: (set(row["clients"]) if "clients" in row else set(cl) - chan_clients)
        for name, row in pr.items()}
    cfg["_principal_clients_src"] = "explicit" if all("clients" in r for r in pr.values()) else "derived"
    defaults = {"hb_s": 30, "body_quota_bytes": 4 << 30, "reserve_bytes": 256 << 20,
                "spool_max_bytes": 512 << 20, "max_body_bytes": 256 << 20,
                "max_fetch_bytes": 256 << 20, "tasks_max": None, "memory_max": None,
                "default_timeout_s": 0, "sink_timeout_s": 2, "callback_addr": None,
                "internet_routable_targets": None, "tracer": "ABSENT",
                "input_quota_bytes": 1 << 30, "input_inline_cap": INLINE_CAP,
                # PROTOCOL 4b F1: the join's interpreter (apply writes it, so verify
                # rebuilds every placement from the root-written config)
                "python": sys.executable}
    for k, v in defaults.items():
        cfg.setdefault(k, v)
    if not isinstance(cfg["input_inline_cap"], int) or not 0 <= cfg["input_inline_cap"] <= INLINE_CAP:
        die("config_bad_input_inline_cap")
    return cfg


# ─────────────────────────────── storage ───────────────────────────────────

class Store:
    """<store>/{state,spool,bodies,inputs,req}. Content-addressed bodies in
    two classes with SEPARATE quotas (B1, Shielding F2): `bodies` holds
    output segments, `inputs` holds agent-supplied input (stdin, send, put,
    call request). Output can never consume the input quota. Each class
    stores only while (used + size <= its quota) and (free - size > reserve)."""

    def __init__(self, root, quota, reserve, in_quota):
        self.root, self.quota, self.reserve, self.in_quota = root, quota, reserve, in_quota
        for d in ("state", "spool", "bodies", "inputs", "req"):
            os.makedirs(os.path.join(root, d), mode=0o700, exist_ok=True)
        os.chmod(root, 0o700)
        self.bodies = os.path.join(root, "bodies")
        self.inputs = os.path.join(root, "inputs")
        self.used = self._du(self.bodies)
        self.in_used = self._du(self.inputs)
        self.dropped = 0
        self.in_dropped = 0

    @staticmethod
    def _du(d):
        n = 0
        for x in os.listdir(d):
            try:
                n += os.lstat(os.path.join(d, x)).st_size
            except OSError:
                pass
        return n

    def free(self):
        try:
            st = os.statvfs(self.root)
            return st.f_bavail * st.f_frsize
        except OSError:
            return 0

    def body_path(self, digest):
        """The stored copy of `digest` in either class, or None."""
        for d in (self.inputs, self.bodies):
            p = os.path.join(d, digest)
            if os.path.exists(p):
                return p
        return None

    def has(self, digest):
        return self.body_path(digest) is not None

    def put(self, digest, data=None, fd=None, size=None, cls="out"):
        """Store bytes (data) or a memfd's contents (fd, size). Returns bool."""
        size = len(data) if data is not None else size
        if self.has(digest):
            return True
        inp = cls == "in"
        used, quota = (self.in_used, self.in_quota) if inp else (self.used, self.quota)
        if used + size > quota or self.free() - size <= self.reserve:
            if inp:
                self.in_dropped += 1
            else:
                self.dropped += 1
            return False
        dst = os.path.join(self.inputs if inp else self.bodies, digest)
        tmp = dst + ".tmp%d" % os.getpid()
        try:
            out = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                if data is not None:
                    mv = memoryview(data)
                    while mv:
                        mv = mv[os.write(out, mv):]
                else:
                    os.lseek(fd, 0, os.SEEK_SET)
                    left = size
                    while left:
                        b = os.read(fd, min(left, 1 << 20))
                        if not b:
                            break
                        os.write(out, b)
                        left -= len(b)
                os.fsync(out)
            finally:
                os.close(out)
            os.replace(tmp, dst)
            if inp:
                self.in_used += size
            else:
                self.used += size
            return True
        except OSError:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            if inp:
                self.in_dropped += 1
            else:
                self.dropped += 1
            return False

    def read_body(self, digest, off=0, n=None):
        p = self.body_path(digest)
        if p is None:
            raise FileNotFoundError(digest)
        with open(p, "rb") as f:
            f.seek(off)
            return f.read() if n is None else f.read(n)


class Spool:
    """Bounded spool of exact frame bytes, FIFO (PROTOCOL.md section 5)."""

    def __init__(self, d, max_bytes, store):
        self.d, self.max, self.store = d, max_bytes, store
        names = [n for n in os.listdir(d) if C.SPOOL_RE.match(n)]
        names.sort(key=lambda n: (os.lstat(os.path.join(d, n)).st_mtime_ns, n))
        self.q = deque(names)
        self.bytes = sum(os.lstat(os.path.join(d, n)).st_size for n in names)

    def __len__(self):
        return len(self.q)

    def write(self, name, frame, reserve_ok):
        if self.bytes + len(frame) > self.max:
            return False
        floor = 0 if reserve_ok else self.store.reserve
        if self.store.free() - len(frame) - 4096 <= floor:
            return False
        p = os.path.join(self.d, name)
        try:
            write_durable(p, frame)
        except OSError:
            return False
        self.q.append(name)
        self.bytes += len(frame)
        return True

    def head(self):
        name = self.q[0]
        with open(os.path.join(self.d, name), "rb") as f:
            return name, f.read()

    def pop(self, name, keep_as=None):
        p = os.path.join(self.d, name)
        try:
            sz = os.lstat(p).st_size
            if keep_as:
                os.replace(p, p + keep_as)
            else:
                os.unlink(p)
            self.bytes -= sz
        except OSError:
            pass
        self.q.popleft()


# ─────────────────────────────── the recorder ──────────────────────────────

class FixedCounter:
    """A small durable counter updated IN PLACE (pwrite + fsync into a file
    preallocated at its fixed width), so a full filesystem cannot stop it:
    overwriting allocated bytes needs no new block (Detection FIX-3). The
    file is opened per update (no writable descriptor is held between
    updates). The content stays one canonical JSON line padded with spaces,
    so a reader that does json.loads on the file reads it unchanged."""

    WIDTH = 64

    def __init__(self, path, key):
        self.path, self.key, self.value, self.failed = path, key, 0, 0
        try:
            with open(path, "rb") as f:
                self.value = int(json.loads(f.read().decode("ascii"))[key])
        except (OSError, ValueError, KeyError, TypeError):
            self.value = 0
        self._write(create=True)

    def _write(self, create=False):
        line = C.canon({self.key: self.value})
        buf = line + b" " * (self.WIDTH - 1 - len(line)) + b"\n"
        fd = None
        try:
            fd = os.open(self.path, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC
                         | (os.O_CREAT if create else 0), 0o600)
            if os.pwrite(fd, buf, 0) != len(buf):
                raise OSError(errno.EIO, "short pwrite")
            if create:
                os.ftruncate(fd, len(buf))
            os.fsync(fd)
        except OSError:
            self.failed += 1
        finally:
            if fd is not None:
                os.close(fd)

    def set(self, v):
        self.value = v
        self._write()


class Recorder:
    """Writes runner records: sink first, spool when the sink cannot take
    them, FIFO once anything is spooled. record() returns 'sink', 'spool',
    'held' or None (written nowhere).

    F1: the record path never waits on a sink more than once. The first
    timeout or connection failure marks the sink SUSPECT; while suspect (or
    while anything is queued) records go straight to the spool with no
    synchronous send, and the event loop's tick drains the queue with a
    bounded attempt (PROBE_TIMEOUT), a bounded pass (DRAIN_BUDGET) and a
    backoff between failed probes (PROBE_MIN..PROBE_MAX)."""

    def __init__(self, cfg, store):
        self.cfg, self.store = cfg, store
        self.state = C.WriterState(os.path.join(store.root, "state", "runner.state"), "runner")
        self.spool = Spool(os.path.join(store.root, "spool"), cfg["spool_max_bytes"], store)
        self.sc = None
        self.held = deque()
        self.held_bytes = 0
        self.gapc = FixedCounter(os.path.join(store.root, "state", "runner.gap"), "gap")
        self.state_persist_failed = 0
        self.defects = 0
        self.last_where = "sink"
        self.sink_admission = "unknown"
        self.held_refused = False
        self.suspect = bool(len(self.spool))
        self.next_probe = 0.0
        self.backoff = PROBE_MIN
        self.timeouts = 0

    @property
    def gap(self):
        return self.gapc.value

    @gap.setter
    def gap(self, v):
        self.gapc.set(v)

    def persist_failed(self):
        """Every durable-anchor write that failed (state file, gap counter);
        carried in the heartbeat (Detection FIX-3, FIX-6c)."""
        return (self.state_persist_failed + int(getattr(self.state, "persist_failed", 0) or 0)
                + self.gapc.failed)

    def _send(self, frame, timeout):
        """(reply or None, maybe_delivered). Bounded by `timeout` per step."""
        maybe = False
        for attempt in (1, 2):
            try:
                if self.sc is None:
                    self.sc = C.SinkClient(self.cfg["sink_socket"], timeout=timeout)
                self.sc.s.settimeout(timeout)
                try:
                    self.sc.s.send(frame)
                except socket.timeout:
                    raise
                except OSError:
                    self._drop()
                    continue                     # stale connection: reconnect once
                maybe = True
                raw = self.sc.s.recv(C.FRAME_MAX)
                if not raw:
                    raise ConnectionError("closed")
                return json.loads(raw.decode("ascii")), True
            except socket.timeout:
                self.timeouts += 1
                self._drop()
                return None, maybe               # a stalled sink is never waited on twice
            except (OSError, ValueError, ConnectionError):
                self._drop()
                if maybe:
                    return None, True
        return None, maybe

    def _drop(self):
        if self.sc is not None:
            try:
                self.sc.close()
            except OSError:
                pass
        self.sc = None

    @staticmethod
    def _classify(reply):
        if reply is None:
            return "retry"
        if reply.get("t") == "ack/1":
            return "ok"
        why = reply.get("why", "")
        if why in ("reserve", "io_error"):
            return "retry"
        if why == "admission":
            return "admission"
        return "defect"

    def _send_classified(self, frame, timeout=None):
        reply, maybe = self._send(frame, self.cfg["sink_timeout_s"] if timeout is None else timeout)
        c = self._classify(reply)
        if c == "ok":
            self.sink_admission = "ok"
        elif c == "admission":
            self.sink_admission = "refused"
        elif c == "defect":
            self.defects += 1
            log("defect frame refused by sink: %s" % json.dumps(reply)[:120])
        if c in ("retry", "admission"):
            self._mark_suspect()
        return c, maybe

    def _mark_suspect(self):
        if not self.suspect:
            self.suspect = True
            self.backoff = PROBE_MIN
            self.next_probe = time.monotonic() + PROBE_MIN

    def _hold_to_spool(self):
        """Held frames are older than anything spooled after them: move them
        into the spool first, in order, whenever it can take them."""
        while self.held:
            name, frame, reserve = self.held[0]
            if not self.spool.write(name, frame, reserve):
                return False
            self.held.popleft()
            self.held_bytes -= len(frame)
        return True

    def drain(self, budget=DRAIN_BUDGET, timeout=PROBE_TIMEOUT):
        """FIFO: held frames, then the spool. Bounded: each attempt by
        `timeout`, the pass by `budget`. Returns 'done', 'budget' or 'fail'."""
        t_end = time.monotonic() + budget
        while self.held:
            if time.monotonic() >= t_end:
                return "budget"
            name, frame, _r = self.held[0]
            c, _ = self._send_classified(frame, timeout)
            if c not in ("ok", "defect"):
                self._hold_to_spool()
                return "fail"
            self.held.popleft()
            self.held_bytes -= len(frame)
            if c == "defect":
                self.gap += 1
        while len(self.spool):
            if time.monotonic() >= t_end:
                return "budget"
            name, frame = self.spool.head()
            c, _ = self._send_classified(frame, timeout)
            if c == "ok":
                self.spool.pop(name)
            elif c == "defect":
                self.spool.pop(name, keep_as=".rejected")
            else:
                return "fail"
        return "done"

    def queued(self):
        return bool(self.held) or bool(len(self.spool))

    def tick(self, now):
        """Called from the event loop. Re-probe a suspect sink with backoff."""
        if self.held:
            self._hold_to_spool()
        if not self.queued():
            self.suspect = False
            return
        if now < self.next_probe:
            return
        r = self.drain()
        if r == "done":
            self.suspect, self.backoff = False, PROBE_MIN
        elif r == "budget":
            self.next_probe = time.monotonic()            # progress: continue at the next tick
        else:
            self.suspect = True
            self.backoff = min(self.backoff * 2, PROBE_MAX)
            self.next_probe = time.monotonic() + self.backoff

    def next_timer(self, now):
        if not self.queued():
            return None
        return max(0.0, self.next_probe - now)

    def _hold(self, name, frame, reserve):
        if len(self.held) >= HELD_MAX_FRAMES or self.held_bytes + len(frame) > HELD_MAX_BYTES:
            return False
        self.held.append((name, frame, reserve))
        self.held_bytes += len(frame)
        return True

    def record(self, kind, fields, req_id=None, input_bearing=False):
        """Returns 'sink', 'spool', 'held' (non-input records only: memory,
        retried in order) or None (written nowhere)."""
        sch = C.schema_for("runner", kind)
        bad = C.validate_fields("runner", kind, fields)
        if bad:
            raise ValueError("runner record defect %s: %s" % (kind, bad))
        try:
            rseq = self.state.next_rseq()
        except OSError:
            # The in-memory high-water moved; the record can still land in
            # the sink. Verify reads the file as a floor, never a ceiling.
            rseq = self.state.rseq_high
            self.state_persist_failed += 1
        if kind == "heartbeat":
            fields = dict(fields, rseq_high=rseq)
        frame = C.make_frame(self.state.epoch, rseq, kind, fields, req_id)
        name = C.spool_name("runner", self.state.epoch, rseq)
        reserve = sch["reserve"]
        where, maybe = None, False
        if self.held:
            self._hold_to_spool()
        if self.held:
            pass                                          # older frames only in memory: FIFO
        elif self.suspect or len(self.spool):             # FIFO through the spool, no send (F1)
            if self.spool.write(name, frame, reserve):
                where = "spool"
        else:
            c, maybe = self._send_classified(frame)
            if c == "ok":
                where = "sink"
            elif c != "defect" and self.spool.write(name, frame, reserve):
                where = "spool"
        self.held_refused = False
        if where is None and (maybe or (not input_bearing and kind != "heartbeat")):
            # The frame may already be in the sink (sent, no reply), or it is
            # a record about work already done (END, OUTPUT-MARK): hold it in
            # memory and resend it in order; the sink's (writer, epoch, rseq)
            # dedupe makes a resend of a frame that did land a dup, not a loss.
            if self._hold(name, frame, reserve):
                where = "held"
        if where is None:
            # Nothing exists anywhere under this rseq and nothing holds it.
            # An input-bearing record is refused (nothing runs) and a skipped
            # heartbeat is a liveness gap: the rseq is given back, so verify
            # reads no hole claiming a command record was lost. Anything else
            # (the hold queue overflowed) is a real loss: the rseq stays
            # burned and verify grades it `lost` (FAIL).
            if (kind == "heartbeat" or input_bearing) and not maybe and rseq == self.state.rseq_high:
                self.state.rseq_high -= 1
                try:
                    self.state._persist()
                except OSError:
                    pass
            if not input_bearing:
                self.gap += 1           # carried in every later heartbeat
        if input_bearing and where == "held":
            where = None                # may exist, but nothing durable: refuse
            self.held_refused = True    # the caller writes a closing record behind it
        self.last_where = where or "none"
        return where

    def write_state(self):
        if self.gap or self.persist_failed() or self.defects or self.held:
            return "degraded"
        if len(self.spool):
            return "spooling"
        return "ok"


# ─────────────────────────────── output streams ────────────────────────────

class Seg:
    __slots__ = ("idx", "off", "len", "digest", "stored", "data")


class Stream:
    """A chained-checkpoint output stream (A6.1, PROTOCOL.md section 8)."""

    def __init__(self, runner, req, name):
        self.r, self.req, self.name = runner, req, name
        self.segs = []
        self.pending = bytearray()
        self.pending_t = None
        self.off = 0                  # flushed offset
        self.h = C.GENESIS
        self.total = hashlib.sha256()
        self.cached = 0
        self.ci = 0                   # first segment that may still hold cached data

    @property
    def end_off(self):
        return self.off + len(self.pending)

    def feed(self, data):
        if not data:
            return
        self.total.update(data)
        if not self.pending:
            self.pending_t = time.monotonic()
        self.pending += data
        while len(self.pending) >= SEG_MAX:
            self.flush(SEG_MAX)

    def due(self, now):
        return self.pending and now - self.pending_t >= SEG_S

    def flush(self, n=None):
        if not self.pending:
            return
        n = len(self.pending) if n is None else n
        data = bytes(self.pending[:n])
        del self.pending[:n]
        self.pending_t = time.monotonic() if self.pending else None
        s = Seg()
        s.idx, s.off, s.len = len(self.segs) + 1, self.off, len(data)
        s.digest = C.sha256_hex(data)
        s.stored = self.r.store.put(s.digest, data=data)
        s.data = data
        self.h = hashlib.sha256(bytes.fromhex(self.h) + bytes.fromhex(s.digest)).hexdigest()
        self.r.rec.record("output_mark", {
            "seg_idx": s.idx, "seg_off": s.off, "seg_len": s.len, "seg_digest": s.digest,
            "h": self.h, "body_stored": s.stored, "stream": self.name}, req_id=self.req.id)
        self.off += s.len
        self.segs.append(s)
        self.cached += s.len
        # F2: memory is bounded whether or not the store kept the segment.
        # Beyond the per-stream cache a segment keeps only its digest and
        # length; a stored one is re-read from the store, an unstored one
        # reads as `dropped` (the client prints the not-stored line).
        while self.cached > CACHE_PER_STREAM and self.ci < len(self.segs):
            sg = self.segs[self.ci]
            if sg.data is not None:
                self.cached -= sg.len
                sg.data = None
            self.ci += 1
        self.req.index({"seg": [self.name, s.idx, s.off, s.len, s.digest, s.stored]})

    def read(self, cursor, n):
        """(bytes, next_cursor, dropped_bytes) from cursor."""
        out, dropped, c = bytearray(), 0, cursor
        for s in self.segs:
            if len(out) >= n:
                break
            if s.off + s.len <= c:
                continue
            lo = c - s.off
            take = min(s.len - lo, n - len(out))
            if s.data is not None:
                out += s.data[lo:lo + take]
            elif s.stored:
                try:
                    out += self.r.store.read_body(s.digest, lo, take)
                except OSError:
                    dropped += take
            else:
                dropped += take
            c += take
        if len(out) < n and c >= self.off and c < self.end_off:
            lo = c - self.off
            take = min(len(self.pending) - lo, n - len(out))
            out += self.pending[lo:lo + take]
            c += take
        return bytes(out), c, dropped


class ErrBuf:
    """stderr of a run (F4). A sliding window of the last ERR_CAP bytes is
    kept for reading, so a client that streams while the command runs sees
    every byte; a reader that falls behind the window is told how many
    bytes it missed and the limit (never a silent cut). The digest and byte
    count in END cover all of it."""

    PAUSE_READER_S = 2.0

    def __init__(self):
        self.buf, self.total, self.n, self.base = bytearray(), hashlib.sha256(), 0, 0
        self.rcur, self.rt = 0, -1e9         # the attached reader's cursor and last read time

    def should_pause(self, now):
        """Backpressure only for a reader that is attached right now (read
        within PAUSE_READER_S) and is about to fall out of the window; with
        no live reader the window slides and the command never blocks."""
        return now - self.rt < self.PAUSE_READER_S and self.n - self.rcur >= ERR_CAP - 65536

    @property
    def end_off(self):
        return self.n

    def feed(self, data):
        self.total.update(data)
        self.n += len(data)
        self.buf += data
        over = len(self.buf) - ERR_CAP
        if over > 0:
            del self.buf[:over]
            self.base += over

    def whole(self):
        return bytes(self.buf) if self.base == 0 else None

    def read(self, cursor, n):
        dropped = 0
        if cursor < self.base:
            dropped, cursor = self.base - cursor, self.base
        lo = cursor - self.base
        b = bytes(self.buf[lo:lo + n])
        return b, cursor + len(b), dropped


# ─────────────────────────────── requests ──────────────────────────────────

class Req:
    def __init__(self, runner, rid, mode, owner, principal):
        self.r, self.id, self.mode, self.owner, self.principal = runner, rid, mode, owner, principal
        self.name = rid
        self.cgroup = os.path.join(runner.cfg["req_parent"], rid)
        self.pid = self.pidfd = None
        self.out = Stream(runner, self, "resp" if mode == "call" else "out")
        self.err = ErrBuf()
        self.in_w = None
        self.in_q = deque()
        self.in_closing = False
        self.in_idx = 0
        self.stdin = hashlib.sha256()
        self.stdin_n = 0
        self.t0 = time.monotonic()
        self.deadline = None
        self.flag = None
        self.win_clamped = False        # s4e3 W3: the window end is this request's deadline
        self.win_bound = False          # recurring/persistent and carrying a window deadline
        self.win_after_close = False    # admitted after the window closed (bounded one-shot)
        self.before = None
        self.ended = False
        self.end = None
        self.fds = []
        self.waiters = []
        self.kill_at = None
        self.channel = None
        self.req_digest = None
        self.req_stored = None
        self.limits_unapplied = 0
        self.err_fd = None
        self.err_paused = None          # stderr fd while a live reader catches up (F4)

    def index(self, obj):
        try:
            with open(os.path.join(self.r.store.root, "req", self.id + ".idx"), "ab") as f:
                f.write(C.canon(obj) + b"\n")
        except OSError:
            pass


# Fields this build fills when the schema registry carries them (coordinator-
# fixed names, s4e2 r2): agent-supplied input inline (B1), the runner-stamped
# client (Detection FIX-6b), heartbeat accounting (Detection FIX-3/6c) and
# unapplied per-request limits (Shielding F6).
INPUT_FIELDS = ("input_inline", "input_len", "input_sha256", "input_cap", "input_body_dropped")
WANT_FIELDS = {"input": INPUT_FIELDS + ("client",), "call": INPUT_FIELDS + ("client",),
               "start": ("client", "window_end", "window_clamped", "window_absent"),
               "paste_issued": ("client",), "refused": ("client",),
               "heartbeat": ("held", "persist_failed", "refused_unwritable", "window_state",
                             "window_end", "window_remaining_s", "bound", "window_clock_disagree",
                             "window_timer"),
               "end": ("limits_unapplied",)}


class WsOp:
    """One workspace child (put or fetch), run asynchronously (N4)."""

    def __init__(self, rid, argv, stdin_fd, stdout_fd, done):
        self.rid, self.argv, self.stdin_fd, self.stdout_fd, self.done = rid, argv, stdin_fd, stdout_fd, done
        self.cg = self.pid = self.pidfd = self.er = self.status = None
        self.errb, self.killed, self.deadline = b"", False, None


def new_req_id():
    return "q" + secrets.token_hex(8)


# ─────────────────────────────── connections ───────────────────────────────

class Conn:
    def __init__(self, sock, uid, client):
        self.s, self.uid, self.client = sock, uid, client
        self.out = deque()
        self.src = None            # (fd, left, after) streaming source
        self.body = None           # (frame, memfd, left, hash)
        self.closed = False


class Runner:
    def __init__(self, cfg):
        self.cfg = cfg
        self.ns = load_ns(cfg["ns_tool"])
        # PROTOCOL 4b (R-TR-1 cure): under sw-runner-fence.py this process holds
        # no capability; children are created by the fence's spawner, which
        # keeps CAP_SETUID/SETGID and enforces the principal set (SW_SPAWN_FD).
        self.spawner = None
        if os.environ.get("SW_SPAWN_FD"):
            fence = load_ns(os.path.join(HERE, "sw-runner-fence.py"))
            self.spawner = fence.SpawnClient(int(os.environ["SW_SPAWN_FD"]))
        self.store = Store(cfg["store"], cfg["body_quota_bytes"], cfg["reserve_bytes"],
                           cfg["input_quota_bytes"])
        self.rec = Recorder(cfg, self.store)
        self.reqs = {}
        self.sel = selectors.DefaultSelector()
        self.uids = {u: n for n, u in cfg["clients"].items()}
        self.counts = {"refused_unwritable": 0, "refused_framing": 0, "refused_peers": 0,
                       "oom_kill": 0, "tasks_max": 0, "mcp_ambiguous": 0, "spawn_fallback": 0,
                       "limits_unapplied": 0, "spawn_failed": 0, "input_body_dropped": 0}
        self.ws_live, self.ws_queue, self.cg_reap = [], deque(), []
        # Schema binding (swcommon is the executable statement of every
        # record). Fields this runner fills only where the registry has them;
        # anything this build would fill but the registry lacks is named in
        # `sw status` as schema_unbound, never silently skipped.
        self.unbound = sorted(
            "%s.%s" % (k, f) for k, fs in WANT_FIELDS.items() for f in fs
            if not self.has_field(k, f))
        sch = C.schema_for("runner", "input") or {}
        spec = sch.get("f", {}).get("input_inline")
        self.inline_cap = min(cfg["input_inline_cap"],
                              spec[1] if spec and isinstance(spec[1], int) else cfg["input_inline_cap"])
        self.ended_on_restart = []
        self.mcp_state = "none" if "mcp" not in cfg["channels"] else "idle"
        self.mcp_live = set()
        self.limits = None
        self.limits_ctl = "unset"
        self.next_hb = 0
        self.stop = False
        # s4e3 W3: engagement window (swwindow is the ONE predicate)
        self.win_path = cfg.get("window_token")
        global W
        if self.win_path and W is None:
            import swwindow as W  # noqa: F811
        self.win_timers = W.Timers() if self.win_path else None
        self.win_armed_key = None
        self.win_ev = {"expired": False, "state": "ABSENT", "arms": [], "end_wall": None,
                       "remaining_s": None, "disagree": False}
        self.win_tok = None
        self.win_was_expired = False
        self.win_disagree = 0
        self.win_disagree_latched = False
        self.win_next = 0.0
        self.win_recorded_path = os.path.join(cfg["store"], "state", "window.recorded")
        try:
            with open(self.win_recorded_path) as f:
                self.win_recorded = set(f.read().split())
        except OSError:
            self.win_recorded = set()

    def has_field(self, kind, field):
        sch = C.schema_for("runner", kind)
        return bool(sch) and field in sch["f"]

    def shape(self, kind, fields):
        """The fields this build fills, cut to what the registry declares."""
        sch = C.schema_for("runner", kind)["f"]
        return {k: v for k, v in fields.items() if k in sch}

    def record(self, kind, fields, req_id=None, input_bearing=False, client=None):
        if client is not None:
            fields = dict(fields, client=client)
        return self.rec.record(kind, self.shape(kind, fields), req_id=req_id,
                               input_bearing=input_bearing)

    def _capture(self, c, verb, mfd, digest, n, rid):
        """B1 / Shielding F2: agent-supplied input is captured BEFORE it is
        acted on. Up to the inline cap the bytes travel IN the record itself
        (never subject to any body quota); above it they go to the input
        store, whose quota output can never consume. If the input store
        cannot take an over-cap body the request still RUNS (D8-A: refuse
        only when no record can be written anywhere): the record carries the
        digest and length with `input_body_dropped=1` and the agent is warned;
        verify grades that over-cap drop DEGRADED, so capability is kept and
        the loss is visible. An input at or under the cap whose inline bytes
        are missing (dropped or absent) is what verify grades FAIL
        (`input_unrecorded`); this runner always carries them inline when
        the registry declares the field. Returns the record fields (never
        refuses)."""
        cap = self.inline_cap if not any(u.startswith("input.input_inline") for u in self.unbound) else 0
        data = read_all(mfd, n) if (n and n <= cap) else b""
        stored = self.store.put(digest, fd=mfd, size=n, cls="in") if n else True
        dropped = 1 if (n > cap and not stored) else 0
        if dropped:
            self.counts["input_body_dropped"] += 1
            log("input body dropped %s verb=%s bytes=%d (input store full)" % (rid, verb, n))
        if n:
            os.lseek(mfd, 0, os.SEEK_SET)
        return {"input_inline": C.b64(data) if n <= cap else None, "input_len": n,
                "input_sha256": digest, "input_cap": cap, "input_body_dropped": dropped,
                "body_stored": stored}

    # ── start, restart handling ──
    def start(self):
        try:
            lim = self.ns.host_limits(self.cfg["tasks_max"], self.cfg["memory_max"],
                                      log_reserve=self.cfg["reserve_bytes"])
            self.limits = lim
        except (OSError, ValueError):
            self.limits = None
        self.limits_ctl = self._enable_controllers() if self.limits else "unset"
        prev = self.rec.state.rseq_high
        survivors = self._surviving()
        w = self.rec.record("runner_start", {"prev_rseq_high": prev,
                                             "ended_on_restart": len(survivors),
                                             "version": VERSION, "hb_s": self.cfg["hb_s"]})
        for rid, meta in survivors:
            self._end_restart(rid, meta)
        self._window_refresh(force=True)
        self.ended_on_restart = [(rid, meta.get("owner"), meta.get("mode") or "run")
                                 for rid, meta in survivors]
        try:
            os.unlink(self.cfg["socket"])
        except FileNotFoundError:
            pass
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        old = os.umask(0o777 ^ int(self.cfg["socket_mode"], 8))
        try:
            self.srv.bind(self.cfg["socket"])
        finally:
            os.umask(old)
        self.srv.listen(64)
        self.srv.setblocking(False)
        self.sel.register(self.srv, selectors.EVENT_READ, ("accept", None))
        self.next_hb = time.monotonic() + self.cfg["hb_s"]
        print("SW-RUNNER verdict=PASS state=listening first_record=%s ended_on_restart=%d "
              "epoch=%s rseq_high=%d spool=%d limits=%s"
              % (w or "none", len(survivors), self.rec.state.epoch, self.rec.state.rseq_high,
                 len(self.rec.spool),
                 ("tasks_max:%d,memory_max:%d" % (self.limits["tasks_max"], self.limits["memory_max"]))
                 if self.limits else "unset"))
        sys.stdout.flush()

    def _enable_controllers(self):
        """P4-5: the per-request pids and memory limits can only exist if the
        request parent hands those controllers to its children. Enable them
        at start (idempotent; the request parent holds no process). The
        result is shown as limits_ctl; a limit that still cannot be written
        is counted per request (limits_unapplied), never claimed."""
        p = os.path.join(self.cfg["req_parent"], "cgroup.subtree_control")
        try:
            with open(p) as f:
                have = set(f.read().split())
        except OSError:
            return "unreadable"
        want = {"pids", "memory"} - have
        if want:
            try:
                with open(p, "w") as f:
                    f.write(" ".join("+" + x for x in sorted(want)))
            except OSError as e:
                log("cannot enable %s on the request parent: %s" % (",".join(sorted(want)), e))
                return "missing:" + ",".join(sorted(want))
            return "enabled"
        return "ok"

    def _surviving(self):
        """Requests from a previous runner life with no END: their cgroups are
        killed and removed; their index files name them."""
        out, seen = [], set()
        rp = self.cfg["req_parent"]
        try:
            names = os.listdir(rp)
        except OSError:
            names = []
        for n in names:
            p = os.path.join(rp, n)
            if not (os.path.isdir(p) and C.REQ_ID_RE.match(n)):
                continue
            self._kill_cgroup(p)
            seen.add(n)
        rd = os.path.join(self.store.root, "req")
        for n in sorted(os.listdir(rd)):
            if n.endswith(".meta"):
                rid = n[:-5]
                meta = self._read_index(rid)
                if not meta.get("ended"):
                    out.append((rid, meta))
                    seen.discard(rid)
        return out

    def _kill_cgroup(self, p):
        try:
            with open(os.path.join(p, "cgroup.kill"), "w") as f:
                f.write("1")
        except OSError:
            try:
                with open(os.path.join(p, "cgroup.procs")) as f:
                    for pid in f.read().split():
                        try:
                            os.kill(int(pid), signal.SIGKILL)
                        except OSError:
                            pass
            except OSError:
                pass
        for _ in range(100):
            try:
                os.rmdir(p)
                return True
            except OSError:
                time.sleep(0.05)
        return False

    def _read_index(self, rid):
        meta = {"segs": {}}
        rd = os.path.join(self.store.root, "req")
        try:
            with open(os.path.join(rd, rid + ".meta"), "rb") as f:
                for line in f.read().split(b"\n"):
                    if line:
                        meta.update(json.loads(line.decode("ascii")))
        except (OSError, ValueError):
            pass
        try:
            with open(os.path.join(rd, rid + ".idx"), "rb") as f:
                for line in f.read().split(b"\n"):
                    if line:
                        o = json.loads(line.decode("ascii"))
                        if "seg" in o:
                            meta["segs"].setdefault(o["seg"][0], []).append(o["seg"][1:])
        except (OSError, ValueError):
            pass
        return meta

    def _meta(self, rid, obj):
        try:
            with open(os.path.join(self.store.root, "req", rid + ".meta"), "ab") as f:
                f.write(C.canon(obj) + b"\n")
        except OSError:
            pass

    def _end_restart(self, rid, meta):
        segs = meta["segs"].get("resp" if meta.get("mode") == "call" else "out", [])
        h, n, whole = hashlib.sha256(), 0, True
        for _idx, _off, ln, dg, stored in segs:
            n += ln
            if stored and self.store.has(dg):
                h.update(self.store.read_body(dg))
            else:
                whole = False
        self.record("end", {
            "rc": None, "signal": "runner-restart", "cause": "runner-restart",
            "stdout_digest": h.hexdigest() if whole else EMPTY, "stdout_bytes": n,
            "stderr_digest": EMPTY, "stderr_bytes": 0,
            "stdin_digest": meta.get("stdin_digest", EMPTY), "stdin_bytes": meta.get("stdin_bytes", 0),
            "dur_ms": 0, "detached": 0, "limits_unapplied": 0}, req_id=rid)
        self._meta(rid, {"ended": True, "cause": "runner-restart"})

    # ── event loop ──
    def loop(self):
        def _stop(_s, _f):
            self.stop = True
        wr, wk = socket.socketpair()
        wr.setblocking(False)
        wk.setblocking(False)
        signal.set_wakeup_fd(wk.fileno())
        self.sel.register(wr, selectors.EVENT_READ, ("wake", None))
        signal.signal(signal.SIGTERM, _stop)
        signal.signal(signal.SIGINT, _stop)
        while not self.stop:
            now = time.monotonic()
            tmo = max(0.0, min([self.next_hb - now, 1.0] + self._next_timers(now)))
            try:
                events = self.sel.select(tmo)
            except InterruptedError:
                continue
            for key, mask in events:
                what, arg = key.data
                try:
                    if what == "wake":
                        try:
                            wr.recv(64)
                        except OSError:
                            pass
                    elif what == "accept":
                        self._accept()
                    elif what == "conn":
                        if mask & selectors.EVENT_READ:
                            self._conn_read(arg)
                        if not arg.closed and mask & selectors.EVENT_WRITE:
                            self._conn_flush(arg)
                    elif what in ("out", "err"):
                        self._pipe(arg, what)
                    elif what == "pidfd":
                        self._exited(arg)
                    elif what == "stdin":
                        self._stdin_flush(arg)
                    elif what in ("wserr", "wspid"):
                        self._ws_event(arg, what)
                    elif what == "window":
                        self._window_timer(arg)
                except Exception as e:          # one bad request never stops the runner
                    log("handler %s error %s: %s" % (what, type(e).__name__, str(e)[:120]))
            self._tick()
        self._shutdown()

    def _next_timers(self, now):
        t = []
        for r in self.reqs.values():
            if r.ended:
                continue
            if r.out.pending:
                t.append(r.out.pending_t + SEG_S - now)
            if r.deadline:
                t.append(r.deadline - now)
            if r.kill_at:
                t.append(r.kill_at - now)
        for r in self.reqs.values():
            for w in r.waiters:
                t.append(w["deadline"] - now)
        d = self.rec.next_timer(now)
        if d is not None:
            t.append(d)
        for op in self.ws_live:
            t.append(op.deadline - now)
            if op.pidfd is None or op.pidfd < 0:
                t.append(0.05)
        return t

    def _tick(self):
        now = time.monotonic()
        self.rec.tick(now)
        self._ws_tick(now)
        self._window_refresh()
        for r in list(self.reqs.values()):
            if not r.ended:
                if r.out.due(now):
                    r.out.flush()
                if r.deadline and now >= r.deadline and not r.flag:
                    r.flag = "window-close" if r.win_clamped else "timeout"
                    self._signal_cgroup(r, signal.SIGKILL)
                if r.kill_at and now >= r.kill_at:
                    r.kill_at = None
                    self._signal_cgroup(r, signal.SIGKILL)
                if r.err_paused is not None:
                    self._err_resume(r, now)          # the reader went away: slide again
            self._serve_waiters(r)
        if now >= self.next_hb:
            self.next_hb = now + self.cfg["hb_s"]
            self.record("heartbeat", {"rseq_high": 0, "write_state": self.rec.write_state(),
                                      "spool": len(self.rec.spool), "gap": self.rec.gap,
                                      "hb_s": self.cfg["hb_s"], "held": len(self.rec.held),
                                      "persist_failed": self.rec.persist_failed(),
                                      "refused_unwritable": self.counts["refused_unwritable"],
                                      **self._window_hb()})
            self._reap_detached()
            self._evict(now)

    # ── engagement window (s4e3 W3; design 3.3 tier B, 3.4) ──
    def _window_refresh(self, force=False):
        """Re-read the token at most once a second (and at once on a timer
        event): evaluate it with the ONE predicate, re-arm the Tier B timers
        when the token changed, write any close/extend the root commands
        left in it, and act on the open->expired edge."""
        now = time.monotonic()
        if not force and now < self.win_next:
            return
        self.win_next = now + 1.0
        if not self.win_path:                      # apply predates the window: ABSENT
            return
        tok = W.read_token(path=self.win_path)
        self.win_tok = tok
        ev = W.evaluate(tok, os.path.dirname(self.win_path), persist=False)
        self.win_ev = ev
        if ev["disagree"] and not self.win_disagree_latched:
            self.win_disagree += 1                 # one per episode, never per tick
        self.win_disagree_latched = ev["disagree"]
        key = None if tok is None else (tok.get("window_id"), tok.get("end_wall"), tok.get("state"))
        if key != self.win_armed_key:
            for fd in self.win_timers.fds():
                try:
                    self.sel.unregister(fd)
                except (KeyError, ValueError):
                    pass
            for fd in self.win_timers.arm(tok if not ev["expired"] else None):
                self.sel.register(fd, selectors.EVENT_READ, ("window", fd))
            self.win_armed_key = key
        if tok is not None:
            self._window_records(tok)
        if ev["expired"] and not self.win_was_expired:
            self._window_closed()
        self.win_was_expired = ev["expired"]

    def _window_timer(self, fd):
        what = self.win_timers.ready(fd)
        if what == "cancelled":
            # TFD_TIMER_CANCEL_ON_SET: the realtime clock was set
            # discontinuously. Counted (verify grades it DEGRADED) and the
            # predicate is re-evaluated against wall_high at once (FM2).
            self.win_disagree += 1
            self.win_armed_key = None              # re-arm the wall timer
        if what is not None:
            self._window_refresh(force=True)

    def _window_records(self, tok):
        """The runner is the ONE writer of its epoch, so window_close and
        window_extend are written here from the block the root command put
        in the token (never by a second process bumping this anchor)."""
        for blk, kind in (("close", "window_close"), ("extend", "window_extend")):
            b = tok.get(blk)
            if not isinstance(b, dict) or not isinstance(b.get("id"), str) \
                    or b["id"] in self.win_recorded or C.schema_for("runner", kind) is None:
                continue
            if kind == "window_close":
                f = {"closed_by": b.get("by"), "end_wall": tok.get("end_wall"),
                     "killed": b.get("killed", 0), "allow4_flushed": b.get("allow4_flushed", 0),
                     "veths_down": b.get("veths_down", 0), "rc": b.get("rc", 0)}
            else:
                f = {"old_end": b.get("old_end"), "new_end": b.get("new_end"), "by": b.get("by")}
                if b.get("high_rebased_from") is not None:      # FM2 recovery (FBA-9)
                    f["high_rebased_from"] = b["high_rebased_from"]
            if C.validate_fields("runner", kind, f) is not None:
                continue
            if self.record(kind, f) is None:
                continue                               # retried at the next refresh
            self.win_recorded.add(b["id"])
            try:
                with open(self.win_recorded_path, "a") as fh:
                    fh.write(b["id"] + "\n")
            except OSError:
                pass

    def _window_closed(self):
        """The open->expired edge: every live request ends with cause
        window-close. Requests admitted AFTER the close (bounded one-shots)
        are never touched by this; their own deadline bounds them."""
        for r in list(self.reqs.values()):
            if not r.ended and r.mode != "call":
                r.flag = r.flag or "window-close"
                self._signal_cgroup(r, signal.SIGKILL)
        log("window closed (%s): live requests ended" % ",".join(self.win_ev["arms"]) or "-")

    def _window_admit(self, tmo, recurring):
        if not self.win_path:                  # no token configured: ABSENT, loud, never refused
            return {"refuse": False, "deadline_s": float(tmo) if tmo else None,
                    "fields": {"window_end": None, "window_clamped": False, "window_absent": True}}
        self._window_refresh(force=True)
        return W.admit(self.win_ev, tmo, recurring, wired=True)

    def _window_hb(self):
        if not self.win_path:
            return {"window_state": "ABSENT", "window_end": None, "window_remaining_s": None,
                    "bound": 0, "window_clock_disagree": 0, "window_timer": "none+none"}
        ev = self.win_ev
        rem = ev["remaining_s"]
        return {"window_state": W.state_of(ev),
                "window_end": W.fmt_utc(ev["end_wall"]) if ev["end_wall"] is not None else None,
                "window_remaining_s": int(rem) if rem is not None else None,
                "bound": sum(1 for r in self.reqs.values() if not r.ended and r.win_bound),
                "window_clock_disagree": self.win_disagree,
                "window_timer": self.win_timers.label()}

    def _shutdown(self):
        for r in list(self.reqs.values()):
            if not r.ended:
                r.out.flush()
        self.rec.record("runner_stop", {"rseq_high": self.rec.state.rseq_high + 1})
        print("SW-RUNNER verdict=PASS state=stopped rseq_high=%d spool=%d gap=%d"
              % (self.rec.state.rseq_high, len(self.rec.spool), self.rec.gap))
        sys.stdout.flush()

    # ── connections ──
    def _accept(self):
        try:
            s, _ = self.srv.accept()
        except BlockingIOError:
            return
        cred = s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", cred)
        client = self.uids.get(uid)
        if client is None:
            self.counts["refused_peers"] += 1
            try:
                s.send(C.canon({"t": "err/1", "why": "admission"}))
            except OSError:
                pass
            s.close()
            return
        s.setblocking(False)
        c = Conn(s, uid, client)
        self.sel.register(s, selectors.EVENT_READ, ("conn", c))

    def _close(self, c):
        if c.closed:
            return
        c.closed = True
        try:
            self.sel.unregister(c.s)
        except (KeyError, ValueError):
            pass
        c.s.close()
        if c.body:
            os.close(c.body[1])
            c.body = None
        if c.src:
            os.close(c.src[0])
            c.src = None
        for r in self.reqs.values():
            r.waiters = [w for w in r.waiters if w["conn"] is not c]

    def send(self, c, obj):
        if c.closed:
            return
        c.out.append(C.canon(obj))
        self._conn_flush(c)

    def _conn_flush(self, c):
        while not c.closed:
            if not c.out and c.src:
                fd, left, after = c.src
                b = os.read(fd, min(CHUNK, left)) if left else b""
                if b:
                    c.out.append(C.canon({"t": "data/1", "b": C.b64(b)}))
                    c.src = (fd, left - len(b), after)
                else:
                    os.close(fd)
                    c.src = None
                    c.out.append(C.canon(after))
            if not c.out:
                break
            try:
                c.s.send(c.out[0])
                c.out.popleft()
            except BlockingIOError:
                break
            except OSError:
                self._close(c)
                return
        if not c.closed:
            ev = selectors.EVENT_READ | (selectors.EVENT_WRITE if (c.out or c.src) else 0)
            self.sel.modify(c.s, ev, ("conn", c))

    def _conn_read(self, c):
        try:
            raw = c.s.recv(C.FRAME_MAX + 1)
        except BlockingIOError:
            return
        except OSError:
            raw = b""
        if not raw:
            self._close(c)
            return
        if len(raw) > C.FRAME_MAX or b"\x00" in raw:
            self._refuse_framing(c, "frame", "frame_too_big" if len(raw) > C.FRAME_MAX else "nul")
            return
        try:
            fr = json.loads(raw.decode("ascii"))
        except (ValueError, UnicodeDecodeError):
            self._refuse_framing(c, "frame", "not_json")
            return
        if not isinstance(fr, dict):
            self._refuse_framing(c, "frame", "not_object")
            return
        if c.body:
            self._body_chunk(c, fr)
            return
        t = fr.get("t")
        spec = REQ_TYPES.get(t)
        if spec is None:
            self._refuse_framing(c, "frame", "unknown_type")
            return
        allowed, required = spec
        extra = set(fr) - allowed
        if extra or not required <= set(fr):
            self._refuse_framing(c, t.split("/")[0], "unknown_key" if extra else "missing_key",
                                 key=sorted(extra or (required - set(fr)))[0][:32])
            return
        bl = fr.get("body_len", 0)
        if not isinstance(bl, int) or isinstance(bl, bool) or bl < 0:
            self._refuse_framing(c, t.split("/")[0], "body_len")
            return
        if bl > self.cfg["max_body_bytes"]:
            self._refuse_framing(c, t.split("/")[0], "body_too_long", limit=self.cfg["max_body_bytes"],
                                 use="split the body, or put the file in parts")
            return
        if bl:
            mfd = os.memfd_create("swbody", os.MFD_CLOEXEC)
            c.body = (fr, mfd, bl, hashlib.sha256())
            return
        self._dispatch(c, fr, None, EMPTY, 0)

    def _body_chunk(self, c, fr):
        frame, mfd, left, h = c.body
        if set(fr) != {"t", "b"} or fr.get("t") != "chunk/1":
            os.close(mfd)
            c.body = None
            self._refuse_framing(c, "chunk", "bad_chunk")
            return
        try:
            b = C.unb64(fr["b"])
        except (ValueError, TypeError):
            b = None
        if b is None or len(b) > left:
            os.close(mfd)
            c.body = None
            self._refuse_framing(c, "chunk", "bad_chunk")
            return
        os.write(mfd, b)
        h.update(b)
        left -= len(b)
        if left:
            c.body = (frame, mfd, left, h)
            return
        c.body = None
        n = os.lseek(mfd, 0, os.SEEK_CUR)
        os.lseek(mfd, 0, os.SEEK_SET)
        try:
            self._dispatch(c, frame, mfd, h.hexdigest(), n)
        finally:
            os.close(mfd)

    def _refuse_framing(self, c, verb, why, rid=None, **extra):
        """R18 / N12: refused requests are recorded (small, reserve-eligible);
        nothing they carry is executed. F8: the reply names the limit and
        the next step where there is one."""
        self.counts["refused_framing"] += 1
        self.record("refused", {"verb": verb[:16], "why": why[:64]}, req_id=rid,
                    client=c.client if c else None)
        o = {"t": "err/1", "why": why}
        o.update(extra)
        self.send(c, o)

    def _refuse_unwritable(self, c, verb, rid=None, idx=None):
        if rid and self.rec.held_refused:
            # Detection FIX-10: the refused record may still land from the
            # hold queue. Close it: a START or call gets an END that says it
            # never ran, and every verb gets a `refused` record carrying the
            # req_id (and the input idx), so a landed input reads as not
            # delivered.
            if verb in ("run", "session", "call"):
                self._finish_unstarted(Req(self, rid, "run", c.client, "swexec"), "refused-unwritable")
            why = "held_unwritable" + ("" if idx is None else ":idx=%d" % idx)
            self.record("refused", {"verb": verb[:16], "why": why}, req_id=rid, client=c.client)
        self.counts["refused_unwritable"] += 1
        self.send(c, {"t": "refused/1", "why": "no_record_writable", "verb": verb, "req_id": rid,
                      "use": "nothing ran; the operator restores the log store or the sink",
                      "exit": EXIT_REFUSED})

    def _refuse_window(self, c, verb, rid):
        """s4e3 W3, the ONE window refusal (design 3.4): the window is CLOSED
        and the request is recurring or persistent, so there is no deadline to
        attach and it cannot be bound. Shaped exactly like D8-A's unwritable
        refusal: START is already recorded, an END says it never ran
        (`refused-window-closed`), a `refused` record carries the req_id.
        A bounded one-shot never reaches here. Un-block: the operator's own
        `sudo sw-guard window-extend` (no runner verb exists for it)."""
        self._finish_unstarted(Req(self, rid, verb, c.client, "swexec"), "refused-window-closed")
        self.record("refused", {"verb": verb[:16], "why": "window_closed"}, req_id=rid,
                    client=c.client)
        self.counts["refused_window_closed"] = self.counts.get("refused_window_closed", 0) + 1
        self.send(c, {"t": "refused/1", "why": "window_closed", "verb": verb, "req_id": rid,
                      "use": "the engagement window is closed; a bounded run (--timeout) still "
                             "runs; only the operator can extend (sudo sw-guard window-extend)",
                      "exit": EXIT_REFUSED})

    def _receipt(self, c, rid, where, extra=None):
        o = {"t": "receipt/1", "req_id": rid, "rseq": self.rec.state.rseq_high,
             "where": where, "write_state": self.rec.write_state(), "spool": len(self.rec.spool)}
        o.update(extra or {})
        self.send(c, o)

    # ── dispatch ──
    def _dispatch(self, c, fr, mfd, digest, n):
        t = fr["t"]
        h = {"run/1": self._run, "session.start/1": self._run, "session.send/1": self._send_input,
             "session.close/1": self._sclose, "sessions.list/1": self._slist, "read/1": self._read,
             "segments/1": self._segments, "put/1": self._put, "fetch/1": self._fetch,
             "call/1": self._call, "mcp.get/1": self._mcp_get, "signal/1": self._signal,
             "paste/1": self._paste, "status/1": self._status}[t]
        try:
            h(c, fr, mfd, digest, n)
        except Exception as e:                  # the client is answered, never left hanging
            log("request %s error %s: %s" % (t, type(e).__name__, str(e)[:120]))
            self.send(c, {"t": "err/1", "why": "internal", "detail": type(e).__name__})

    def _own(self, c, rid):
        r = self.reqs.get(rid) if isinstance(rid, str) else None
        if r is None:
            self.send(c, {"t": "err/1", "why": "unknown_req"})
            return None
        if r.owner != c.client:
            self.send(c, {"t": "err/1", "why": "not_owner"})
            return None
        return r

    def _owner_ok(self, c, rid):
        """Ownership for reads (Pentest N1, Shielding N1): a client reads only
        its own requests' output, live or from the index."""
        r = self.reqs.get(rid)
        owner = r.owner if r is not None else self._read_index(rid).get("owner")
        if owner != c.client:
            self.send(c, {"t": "err/1", "why": "not_owner" if owner else "unknown_req"})
            return False
        return True

    def _principal_for(self, c, fr, session):
        """F7: (principal, channel) or (None, (why, extra))."""
        ch = fr.get("channel") if session else None
        if ch is not None:
            row = self.cfg["channels"].get(ch) if isinstance(ch, str) else None
            if row is None or c.client not in row["clients"]:
                return None, ("channel_not_permitted", {})
            if fr.get("principal") not in (None, row["principal"]):
                return None, ("principal_not_permitted", {"allowed": row["principal"]})
            if any(r.channel == ch and r.mode == "session" and not r.ended for r in self.reqs.values()):
                return None, ("channel_session_live", {})
            return row["principal"], ch
        p = fr.get("principal", "swexec")
        allowed = sorted(x for x, cs in self.cfg["_principal_clients"].items() if c.client in cs)
        if p not in self.cfg["principals"] or c.client not in self.cfg["_principal_clients"][p]:
            return None, ("principal_not_permitted", {"allowed": ",".join(allowed) or "none"})
        return p, None

    def _bytes_field(self, fr, k, default, cap):
        """(bytes, None) or (None, reason) with reason bad_base64 | too_long."""
        v = fr.get(k)
        if v is None:
            return default.encode(), None
        try:
            b = C.unb64(v)
        except (ValueError, TypeError):
            return None, "bad_base64"
        return (b, None) if len(b) <= cap else (None, "too_long")

    def _run(self, c, fr, mfd, digest, n):
        session = fr["t"] == "session.start/1"
        verb = "session" if session else "run"
        cmd, why = self._bytes_field(fr, "cmd", "", CMD_CAP)
        if cmd is None:
            return self._refuse_framing(c, verb, "cmd_" + why, limit=CMD_CAP,
                                        use="sw put FILE x.sh, then sw run -- bash x.sh")
        cwd, why = self._bytes_field(fr, "cwd", ".", CWD_CAP)
        if cwd is None:
            return self._refuse_framing(c, verb, "cwd_" + why, limit=CWD_CAP)
        if b"\x00" in cmd or b"\x00" in cwd:
            return self._refuse_framing(c, verb, "nul", use="no NUL bytes in cmd or cwd")
        labels = fr.get("labels", "")
        claim = fr.get("minion_claim")
        tmo = fr.get("timeout_s", self.cfg["default_timeout_s"])
        name = fr.get("name")
        bad = [k for k, ok in (
            ("labels", printable(labels, 512)), ("minion_claim", claim is None or printable(claim, 64)),
            ("timeout_s", isinstance(tmo, int) and not isinstance(tmo, bool) and tmo >= 0),
            ("run_id", fr.get("run_id") is None or printable(fr.get("run_id"), 128)),
            ("batch_id", fr.get("batch_id") is None or printable(fr.get("batch_id"), 128)),
            ("name", name is None or C.valid_label(name))) if not ok]
        if bad:
            return self._refuse_framing(c, verb, "bad_field:" + bad[0],
                                        use="printable ASCII; name is [A-Za-z0-9._-], at most 48")
        principal, chx = self._principal_for(c, fr, session)
        if principal is None:
            return self._refuse_framing(c, verb, chx[0], **chx[1])
        channel = chx
        if not self._cwd_ok(cwd):
            return self._refuse_framing(c, verb, "bad_cwd", use="a relative path beneath the workspace, no ..")
        rid = new_req_id()
        inp = None
        if n:
            inp = self._capture(c, verb, mfd, digest, n, rid)
            if inp is None:
                return
        start = {"mode": "session" if session else "run", "cmd": C.b64(cmd), "cwd": C.b64(cwd),
                 "labels": labels, "minion_claim": claim, "principal": principal,
                 "timeout_s": tmo, "run_id": fr.get("run_id"), "batch_id": fr.get("batch_id"),
                 "session": (name or rid) if session else None}
        # s4e3 W3: effective deadline = min(requested, window end), decided
        # once in swwindow.admit. Recurring or persistent = a session, or a
        # run with no timeout. The clamp fields ride on START.
        recurring = session or not tmo
        wa = self._window_admit(tmo, recurring)
        start.update(wa["fields"])
        # PROTOCOL 4b: the exact argument area this request hands to execve,
        # so the tracer's view of its placement is compared byte for byte.
        # Built by swcommon's one constructor FROM THESE FIELDS (review F1):
        # verify rebuilds the same bytes from the record and the config.
        start["spawn_digest"] = C.argv_area_digest(C.placement_argv(self.cfg, "start", start))
        where = self.record("start", start, req_id=rid, input_bearing=True, client=c.client)
        if where is None:
            return self._refuse_unwritable(c, verb, rid)
        if wa["refuse"]:
            return self._refuse_window(c, verb, rid)
        r = Req(self, rid, "session" if session else "run", c.client, principal)
        r.name = name or rid
        r.channel = channel
        r.win_clamped = bool(wa["fields"]["window_clamped"])
        r.win_bound = recurring and wa["deadline_s"] is not None and not wa["fields"]["window_absent"]
        r.win_after_close = bool(self.win_ev["expired"]) and bool(self.win_path)
        self._meta(rid, {"mode": r.mode, "owner": c.client, "principal": principal, "name": r.name})
        if n:
            w2 = self.record("input", dict(inp, idx=0, src="stdin", digest=digest, bytes=n, path=None),
                             req_id=rid, input_bearing=True, client=c.client)
            if w2 is None:
                self._finish_unstarted(r, "input-unwritable")
                return self._refuse_unwritable(c, verb, rid, idx=0)
            r.in_idx = 1
            r.stdin_n = n
            r.stdin_digest_fixed = digest
            os.lseek(mfd, 0, os.SEEK_SET)
        argv = C.placement(self.cfg, "start", start)[1]
        if wa["deadline_s"] is not None:
            r.deadline = time.monotonic() + wa["deadline_s"]
        err = self._spawn(r, argv, stdin_fd=mfd if (n and not session) else None,
                          session=session, merge_err=session)
        self.reqs[rid] = r
        if session and n and not err:
            os.lseek(mfd, 0, os.SEEK_SET)
            r.in_q.append(read_all(mfd, n))
            r.stdin.update(r.in_q[-1])
            self._stdin_flush(r)
        if err:
            self.counts["spawn_failed"] += 1
            self._end(r, rc=127, sig="spawn-failed", cause="exit")
        self._receipt(c, rid, where, {"session": r.name if session else None,
                                      "spawn": "failed" if err else "ok",
                                      "input_body_dropped": inp["input_body_dropped"] if inp else 0})

    def _finish_unstarted(self, r, why):
        self._meta(r.id, {"ended": True, "cause": why})
        self.record("end", {"rc": None, "signal": why[:32], "cause": "exit",
                            "stdout_digest": EMPTY, "stdout_bytes": 0, "stderr_digest": EMPTY,
                            "stderr_bytes": 0, "stdin_digest": EMPTY, "stdin_bytes": 0,
                            "dur_ms": 0, "detached": 0, "limits_unapplied": 0}, req_id=r.id)

    def _cwd_ok(self, cwd):
        if cwd.startswith(b"/") or len(cwd) > 4096:
            return False
        return all(p not in (b"..",) for p in cwd.split(b"/"))

    # PROTOCOL 4b (review F1, F8): the argv and environment constructors are
    # swcommon's, the one definition the spawner and verify also use.
    def _shell_argv(self, cmd, cwd):
        return C.shell_argv(self.cfg, cmd, cwd)

    def _env(self, principal):
        return C.spawn_env(self.cfg, principal)

    def _mkcgroup(self, rid):
        """(cgroup path, number of limit writes that failed). Shielding F6:
        a failed write is counted and reported (status, heartbeat-adjacent
        counters, END where the schema carries it), never claimed."""
        cg = os.path.join(self.cfg["req_parent"], rid)
        os.mkdir(cg, 0o755)
        failed = 0
        if self.limits:
            for fn, v in (("pids.max", self.limits["tasks_max"]), ("memory.max", self.limits["memory_max"])):
                try:
                    with open(os.path.join(cg, fn), "w") as f:
                        f.write(str(v))
                    with open(os.path.join(cg, fn)) as f:          # applied means read back
                        got = f.read().strip()
                    if got != str(v) and not (fn == "memory.max" and got.isdigit()):
                        failed += 1
                except OSError:
                    failed += 1
        if failed:
            self.counts["limits_unapplied"] += 1
        return cg, failed

    def _spawn_child(self, principal, argv, cgroup, stdio):
        """A child in its request cgroup from birth. Through the fence's
        spawner when there is one (it builds the same join argv and env from
        the same config, so spawn_digest holds), else directly."""
        if self.spawner is not None:
            return self.spawner.spawn(principal, argv, cgroup, stdio)
        return self.ns.spawn_into_cgroup(self._join_argv(principal, argv), cgroup,
                                         env=self._env(principal), stdio=stdio)

    def _join_argv(self, principal, argv):
        return C.join_argv(self.cfg, principal, argv)

    def _spawn(self, r, argv, stdin_fd=None, session=False, merge_err=False):
        """Child in its own cgroup from birth; returns an error string or None.
        Shielding F4: ANY failure before the child exists (spawn error,
        encoding, cgroup) is returned, so the caller writes the END."""
        opened = []
        try:
            _cg, r.limits_unapplied = self._mkcgroup(r.id)
            r.before = self.ns.cgroup_counters(r.cgroup)
            if stdin_fd is not None:
                sin, sin_close = stdin_fd, None
            elif session:
                sin, w = os.pipe2(os.O_CLOEXEC)
                opened += [sin, w]
                r.in_w, sin_close = w, sin
                os.set_blocking(w, False)
            else:
                sin = os.open(os.devnull, os.O_RDONLY | os.O_CLOEXEC)
                opened.append(sin)
                sin_close = sin
            ro, wo = os.pipe2(os.O_CLOEXEC)
            opened += [ro, wo]
            if merge_err:
                re_, we = None, wo
            else:
                re_, we = os.pipe2(os.O_CLOEXEC)
                opened += [re_, we]
            pid, pidfd, how = self._spawn_child(r.principal, argv, r.cgroup, (sin, wo, we))
        except Exception as e:
            log("spawn failed %s: %s: %s" % (r.id, type(e).__name__, str(e)[:100]))
            for fd in opened:
                try:
                    os.close(fd)
                except OSError:
                    pass
            r.in_w = None
            try:
                os.rmdir(r.cgroup)
            except OSError:
                pass
            return "spawn"
        for fd in {sin_close, wo, we} - {None}:
            os.close(fd)
        r.pid, r.pidfd, r.how = pid, pidfd, how
        if how != "clone3":
            self.counts["spawn_fallback"] += 1      # N19 window existed: shown in status
        r.err_fd = re_
        for fd, kind in ((ro, "out"), (re_, "err")):
            if fd is None:
                continue
            os.set_blocking(fd, False)
            r.fds.append(fd)
            self.sel.register(fd, selectors.EVENT_READ, (kind, (r, fd)))
        if pidfd is not None and pidfd >= 0:
            self.sel.register(pidfd, selectors.EVENT_READ, ("pidfd", r))
        else:
            r.poll_exit = True
        return None

    def _pipe(self, arg, kind):
        r, fd = arg
        try:
            b = os.read(fd, 65536)
        except BlockingIOError:
            return
        except OSError:
            b = b""
        if not b:
            self.sel.unregister(fd)
            os.close(fd)
            r.fds.remove(fd)
            if r.mode == "call" and kind == "out":
                self.mcp_live.discard(r.id)      # N-R3-1: the window closes with the response
            return
        (r.out if kind == "out" else r.err).feed(b)
        if kind == "err" and r.mode == "call" and b"SWOP-EOF\n" in b:
            self.mcp_live.discard(r.id)
        self._serve_waiters(r)
        if kind == "err" and r.err.should_pause(time.monotonic()):
            self.sel.unregister(fd)          # F4: a live reader is a window behind: let it catch up
            r.err_paused = fd

    def _err_resume(self, r, now):
        if r.err_paused is not None and not r.err.should_pause(now):
            self.sel.register(r.err_paused, selectors.EVENT_READ, ("err", (r, r.err_paused)))
            r.err_paused = None

    def _pump(self, r):
        """Read a request's output pipes now, up to EAGAIN or EOF, so state
        that is already true (a response that has ended) is seen before a
        decision that depends on it (N-R3-1)."""
        for fd in list(r.fds):
            if fd == r.err_paused:
                continue
            kind = "err" if fd == r.err_fd else "out"
            for _ in range(256):
                if fd not in r.fds:
                    break
                try:
                    b = os.read(fd, 65536)
                except BlockingIOError:
                    break
                except OSError:
                    b = b""
                if not b:
                    self.sel.unregister(fd)
                    os.close(fd)
                    r.fds.remove(fd)
                    if r.mode == "call" and kind == "out":
                        self.mcp_live.discard(r.id)
                    break
                (r.out if kind == "out" else r.err).feed(b)
                if kind == "err" and r.mode == "call" and b"SWOP-EOF\n" in b:
                    self.mcp_live.discard(r.id)
            self._serve_waiters(r)

    def _drain_pipes(self, r):
        for fd in list(r.fds):
            kind = "err" if fd == r.err_fd else "out"
            while True:
                try:
                    b = os.read(fd, 65536)
                except (BlockingIOError, OSError):
                    break
                if not b:
                    break
                (r.out if kind == "out" else r.err).feed(b)
            if fd != r.err_paused:
                self.sel.unregister(fd)
            os.close(fd)
        r.fds, r.err_paused = [], None

    def _exited(self, r):
        try:
            wpid, status = os.waitpid(r.pid, os.WNOHANG)
        except ChildProcessError:
            wpid, status = r.pid, 0
        if wpid == 0:
            return
        self.sel.unregister(r.pidfd)
        os.close(r.pidfd)
        r.pidfd = None
        self._drain_pipes(r)
        if os.WIFSIGNALED(status):
            sig = signal.Signals(os.WTERMSIG(status)).name
            rc = 128 + os.WTERMSIG(status)
        else:
            rc, sig = os.WEXITSTATUS(status), None
        after = self.ns.cgroup_counters(r.cgroup)
        lim = self.ns.end_cause(r.before or {"oom_kill": 0, "pids_max": 0}, after)
        if r.flag in ("timeout", "client-signal", "window-close"):
            cause = r.flag
        elif sig and self.win_path and not r.win_after_close and W.evaluate(
                W.read_token(path=self.win_path), os.path.dirname(self.win_path),
                persist=False)["expired"]:
            cause = "window-close"         # window-close's cgroup.kill won the race to the tick
        elif lim in ("oom_kill", "tasks_max"):
            cause = lim
            self.counts[lim] += 1
        elif sig:
            cause = "signal"
        else:
            cause = "exit"
        self._end(r, rc=rc, sig=sig, cause=cause)

    def _end(self, r, rc, sig, cause):
        if r.ended:
            return
        r.out.flush()
        detached = 0
        try:
            with open(os.path.join(r.cgroup, "cgroup.procs")) as f:
                detached = len(f.read().split())
        except OSError:
            pass
        if r.in_w is not None:
            try:
                self.sel.unregister(r.in_w)
            except (KeyError, ValueError):
                pass
            os.close(r.in_w)
            r.in_w = None
        err_digest = r.err.total.hexdigest()
        if r.err.n and r.err.whole() is not None:
            self.store.put(err_digest, data=r.err.whole())
        sd = getattr(r, "stdin_digest_fixed", None)
        stdin_digest = sd if (sd and r.mode != "session") else (
            r.req_digest if r.mode == "call" else r.stdin.hexdigest())
        end = {"rc": rc, "signal": sig, "cause": cause,
               "stdout_digest": r.out.total.hexdigest(), "stdout_bytes": r.out.end_off,
               "stderr_digest": err_digest, "stderr_bytes": r.err.n,
               "stdin_digest": stdin_digest or EMPTY, "stdin_bytes": r.stdin_n,
               "dur_ms": int((time.monotonic() - r.t0) * 1000), "detached": detached,
               "limits_unapplied": r.limits_unapplied}
        self.record("end", end, req_id=r.id)
        r.ended, r.end, r.ended_t = True, end, time.monotonic()
        self._meta(r.id, {"ended": True, "cause": cause})
        if detached == 0:
            try:
                os.rmdir(r.cgroup)
            except OSError:
                pass
        if r.mode == "call":
            self.mcp_live.discard(r.id)
            if r.channel == "mcp":
                self.mcp_state = "ok" if rc == 0 else "error"
        self._serve_waiters(r)

    def _evict(self, now):
        """Bounded memory: an ended request's cached output is released once
        its segments are in the body store; ended requests beyond the most
        recent REQ_KEEP are forgotten after REQ_KEEP_S (their stored segments
        and index stay readable by `segments` and `mcp.get`)."""
        ended = sorted((r for r in self.reqs.values() if r.ended and not r.waiters),
                       key=lambda r: r.ended_t)
        for r in ended:
            if now - r.ended_t > 30:
                for sg in r.out.segs:
                    if sg.data is not None:        # F2: stored or not
                        r.out.cached -= sg.len
                        sg.data = None
        for r in ended[:max(0, len(ended) - REQ_KEEP)]:
            if now - r.ended_t > REQ_KEEP_S:
                del self.reqs[r.id]

    def _reap_detached(self):
        for r in self.reqs.values():
            if r.ended and r.end and r.end.get("detached"):
                try:
                    os.rmdir(r.cgroup)
                    r.end["detached_gone"] = True
                except OSError:
                    pass

    def _signal_cgroup(self, r, sig):
        """N11: signal acts on the request's cgroup, never on an agent pid."""
        if sig == signal.SIGKILL:
            try:
                with open(os.path.join(r.cgroup, "cgroup.kill"), "w") as f:
                    f.write("1")
                return
            except OSError:
                pass
        try:
            with open(os.path.join(r.cgroup, "cgroup.procs")) as f:
                pids = [int(p) for p in f.read().split()]
        except OSError:
            pids = []
        for p in pids:
            try:
                os.kill(p, sig)
            except OSError:
                pass

    # ── sessions ──
    def _send_input(self, c, fr, mfd, digest, n):
        r = self._own(c, fr.get("req_id"))
        if r is None:
            return
        if r.mode != "session" or r.ended or r.in_w is None:
            return self.send(c, {"t": "err/1", "why": "session_not_open"})
        r.out.flush()                                   # a mark at each send (A6.1)
        inp = self._capture(c, "send", mfd, digest, n, r.id)
        if inp is None:
            return
        idx = r.in_idx
        where = self.record("input", dict(inp, idx=idx, src="send", digest=digest, bytes=n, path=None),
                            req_id=r.id, input_bearing=True, client=c.client)
        if where is None:
            if self.rec.held_refused:
                r.in_idx += 1          # FIX-10: the idx is burned, a later send never reuses it
            return self._refuse_unwritable(c, "send", r.id, idx=idx)
        r.in_idx += 1
        os.lseek(mfd, 0, os.SEEK_SET)
        data = read_all(mfd, n)
        r.stdin.update(data)
        r.stdin_n += n
        r.in_q.append(data)
        self._stdin_flush(r)
        self._receipt(c, r.id, where, {"idx": idx, "cursor": r.out.end_off,
                                       "input_body_dropped": inp["input_body_dropped"]})

    def _stdin_flush(self, r):
        while r.in_q and r.in_w is not None:
            try:
                k = os.write(r.in_w, r.in_q[0])
            except BlockingIOError:
                break
            except OSError:
                r.in_q.clear()
                break
            if k < len(r.in_q[0]):
                r.in_q[0] = r.in_q[0][k:]
                break
            r.in_q.popleft()
        if r.in_w is None:
            return
        want = bool(r.in_q)
        reg = r.in_w in self.sel.get_map()
        if want and not reg:
            self.sel.register(r.in_w, selectors.EVENT_WRITE, ("stdin", r))
        elif not want and reg:
            self.sel.unregister(r.in_w)
        if not r.in_q and r.in_closing:
            if reg or r.in_w in self.sel.get_map():
                self.sel.unregister(r.in_w)
            os.close(r.in_w)
            r.in_w = None

    def _sclose(self, c, fr, mfd, digest, n):
        r = self._own(c, fr.get("req_id"))
        if r is None:
            return
        if r.ended:
            return self.send(c, {"t": "ok/1", "req_id": r.id, "ended": True})
        r.in_closing = True
        self._stdin_flush(r)
        sig = fr.get("sig", "TERM")
        if sig not in SIGNALS and sig != "NONE":
            return self.send(c, {"t": "err/1", "why": "bad_signal"})
        if sig != "NONE":
            r.flag = r.flag or "client-signal"
            self._signal_cgroup(r, SIGNALS[sig])
            g = fr.get("grace_s", 3)
            r.kill_at = time.monotonic() + (g if isinstance(g, (int, float)) and 0 <= g <= 60 else 3)
        self.send(c, {"t": "ok/1", "req_id": r.id, "ended": False})

    def _slist(self, c, fr, mfd, digest, n):
        """F3: the client's own sessions (any state) and its live runs."""
        rows = []
        for r in self.reqs.values():
            if r.owner != c.client or r.mode not in ("session", "run"):
                continue
            if r.mode == "run" and r.ended:
                continue
            rows.append({"req_id": r.id, "mode": r.mode, "name": r.name, "owner": r.owner,
                         "state": "ended" if r.ended else "live", "out_bytes": r.out.end_off,
                         "rc": r.end["rc"] if r.end else None,
                         "cause": r.end["cause"] if r.end else None,
                         "age_s": int(time.monotonic() - r.t0)})
        for rid, owner, mode in self.ended_on_restart:
            if owner == c.client:
                rows.append({"req_id": rid, "mode": mode, "name": rid, "owner": owner, "state": "ended",
                             "out_bytes": None, "rc": None, "cause": "runner-restart", "age_s": None})
        self.send(c, {"t": "ok/1", "sessions": rows})

    def _read(self, c, fr, mfd, digest, n):
        r = self._own(c, fr.get("req_id"))
        if r is None:
            return
        stream = fr.get("stream", "out")
        cur, wait, idle = fr.get("cursor", 0), fr.get("wait_ms", 0), fr.get("idle_ms", 0)
        mx = fr.get("max", CHUNK)
        if stream not in ("out", "err") or not all(isinstance(x, int) and x >= 0 for x in (cur, wait, idle, mx)):
            return self.send(c, {"t": "err/1", "why": "bad_field"})
        w = {"conn": c, "stream": stream, "cursor": cur, "max": min(mx, CHUNK),
             "deadline": time.monotonic() + min(wait, 600000) / 1000.0, "idle": idle / 1000.0,
             "seen": None, "seen_t": time.monotonic()}
        r.waiters.append(w)
        self._serve_waiters(r)

    def _serve_waiters(self, r):
        if not r.waiters:
            return
        now = time.monotonic()
        keep = []
        for w in r.waiters:
            st = r.out if w["stream"] == "out" else r.err
            avail = st.end_off > w["cursor"]
            if avail and w["idle"] and not r.ended:
                if w["seen"] != st.end_off:
                    w["seen"], w["seen_t"] = st.end_off, now
                if now - w["seen_t"] < w["idle"] and now < w["deadline"]:
                    keep.append(w)
                    continue
            if not avail and not r.ended and now < w["deadline"]:
                keep.append(w)
                continue
            b, nxt, dropped = st.read(w["cursor"], w["max"])
            if w["stream"] == "err":
                r.err.rcur, r.err.rt = max(r.err.rcur, nxt), now
            ended = r.ended and nxt >= st.end_off
            o = {"t": "rd/1", "req_id": r.id, "stream": w["stream"], "off": w["cursor"],
                 "b": C.b64(b), "next": nxt, "dropped": dropped, "ended": ended,
                 "end": r.end if ended else None}
            if w["stream"] == "err" and dropped:
                o["why"], o["limit"] = "stderr_window", ERR_CAP        # F4: stated, never silent
            elif dropped:
                o["why"] = "body_quota"
            self.send(w["conn"], o)
        r.waiters = keep
        if r.err_paused is not None:
            self._err_resume(r, now)

    def _segments(self, c, fr, mfd, digest, n):
        rid, a, b = fr.get("req_id"), fr.get("from"), fr.get("to")
        stream = fr.get("stream", "out")
        if not (isinstance(rid, str) and C.REQ_ID_RE.match(rid)):
            return self.send(c, {"t": "err/1", "why": "bad_field"})
        if not self._owner_ok(c, rid):
            return
        r = self.reqs.get(rid)
        if r is not None:
            segs = [(s.idx, s.off, s.len, s.digest, s.stored) for s in
                    (r.out.segs if r.out.name == stream else [])]
        else:
            segs = [tuple(x) for x in self._read_index(rid)["segs"].get(stream, [])]
        if not (isinstance(a, int) and isinstance(b, int) and 1 <= a <= b <= len(segs)):
            return self.send(c, {"t": "err/1", "why": "bad_range", "have": len(segs)})
        want = segs[a - 1:b]
        miss = [s[0] for s in want if not (s[4] and self.store.has(s[3]))]
        if miss:
            return self.send(c, {"t": "err/1", "why": "cited_body_dropped", "segments": miss})
        mf = os.memfd_create("swseg", os.MFD_CLOEXEC)
        total = 0
        for s in want:
            data = self.store.read_body(s[3])
            os.write(mf, data)
            total += len(data)
        os.lseek(mf, 0, os.SEEK_SET)
        c.src = (mf, total, {"t": "eof/1", "bytes": total,
                             "segments": [{"idx": s[0], "off": s[1], "len": s[2], "digest": s[3]} for s in want]})
        self._conn_flush(c)

    def _ws_submit(self, op):
        """N4: put and fetch children run asynchronously from the event loop
        (their stderr pipe and pidfd are selector events), at most WS_MAX at
        a time; the rest queue in order. The loop never waits on one."""
        if len(self.ws_live) >= WS_MAX:
            self.ws_queue.append(op)
        else:
            self._ws_start(op)

    def _ws_start(self, op):
        opened, er = [], None
        try:
            op.cg, _f = self._mkcgroup(op.rid)
            er, ew = os.pipe2(os.O_CLOEXEC)
            opened.append(ew)
            sin = op.stdin_fd
            if sin is None:
                sin = os.open(os.devnull, os.O_RDONLY | os.O_CLOEXEC)
                opened.append(sin)
            sout = op.stdout_fd
            if sout is None:
                sout = os.open(os.devnull, os.O_WRONLY | os.O_CLOEXEC)
                opened.append(sout)
            pid, pidfd, _how = self._spawn_child("swexec", op.argv, op.cg, (sin, sout, ew))
        except Exception as e:
            log("ws spawn failed %s: %s" % (op.rid, type(e).__name__))
            for fd in opened + ([er] if er is not None else []):
                os.close(fd)
            self._ws_release(op)
            if op.cg:
                self._rmdir_later(op.cg)
            op.done(255, {"ok": False, "why": "spawn_failed"})
            return self._ws_next()
        for fd in opened:
            os.close(fd)
        if op.stdin_fd is not None:
            os.close(op.stdin_fd)
            op.stdin_fd = None
        op.pid, op.pidfd, op.er = pid, pidfd, er
        op.deadline = time.monotonic() + WS_TIMEOUT
        os.set_blocking(er, False)
        self.sel.register(er, selectors.EVENT_READ, ("wserr", op))
        if pidfd is not None and pidfd >= 0:
            self.sel.register(pidfd, selectors.EVENT_READ, ("wspid", op))
        self.ws_live.append(op)

    def _ws_release(self, op):
        if op.stdin_fd is not None:
            os.close(op.stdin_fd)
            op.stdin_fd = None

    def _ws_next(self):
        while self.ws_queue and len(self.ws_live) < WS_MAX:
            self._ws_start(self.ws_queue.popleft())

    def _ws_drain(self, op):
        while op.er is not None:
            try:
                b = os.read(op.er, 65536)
            except BlockingIOError:
                return
            except OSError:
                b = b""
            if not b:
                self.sel.unregister(op.er)
                os.close(op.er)
                op.er = None
                return
            if len(op.errb) < 65536:
                op.errb += b

    def _ws_event(self, op, what):
        if what == "wserr":
            self._ws_drain(op)
        elif op.status is None:                          # wspid or poll
            try:
                wpid, status = os.waitpid(op.pid, os.WNOHANG)
            except ChildProcessError:
                wpid, status = op.pid, 255 << 8
            if wpid:
                op.status = status
                if op.pidfd is not None and op.pidfd >= 0:
                    self.sel.unregister(op.pidfd)
                    os.close(op.pidfd)
                    op.pidfd = None
        if op.status is None or op not in self.ws_live:
            return
        self._ws_drain(op)                               # what the exited child left
        if op.er is not None:                            # a straggler holds the pipe: end it
            self.sel.unregister(op.er)
            os.close(op.er)
            op.er = None
        self.ws_live.remove(op)
        st = op.status
        rc = os.WEXITSTATUS(st) if os.WIFEXITED(st) else 128 + os.WTERMSIG(st)
        try:
            os.rmdir(op.cg)
        except OSError:
            self._rmdir_later(op.cg)
        res = {"ok": False, "why": "timeout" if op.killed else "no_result"}
        for line in op.errb.split(b"\n"):
            if line.startswith(b"SWOP "):
                try:
                    res = json.loads(line[5:].decode("ascii", "replace"))
                except ValueError:
                    pass
        try:
            op.done(rc, res)
        finally:
            self._ws_next()

    def _rmdir_later(self, cg):
        try:
            with open(os.path.join(cg, "cgroup.kill"), "w") as f:
                f.write("1")
        except OSError:
            pass
        self.cg_reap.append(cg)

    def _ws_tick(self, now):
        for op in list(self.ws_live):
            if not op.killed and now >= op.deadline:
                op.killed = True
                try:
                    with open(os.path.join(op.cg, "cgroup.kill"), "w") as f:
                        f.write("1")
                except OSError:
                    pass
            if op.pidfd is None or op.pidfd < 0:
                self._ws_event(op, "poll")
        keep = []
        for cg in self.cg_reap:
            try:
                os.rmdir(cg)
            except FileNotFoundError:
                pass
            except OSError:
                keep.append(cg)
        self.cg_reap = keep

    # ── workspace ops (K5: dropped child, beneath-only) ──
    def _rel_ok(self, b):
        return b and not b.startswith(b"/") and b"\x00" not in b and len(b) <= 4096

    def _put(self, c, fr, mfd, digest, n):
        path, why = self._bytes_field(fr, "path", "", 4096)
        mode = fr.get("mode", 0o644)
        replace = fr.get("replace", False)
        if not path or not self._rel_ok(path) or not isinstance(mode, int) or not 0 <= mode <= 0o777 \
                or not isinstance(replace, bool):
            return self._refuse_framing(c, "put", "bad_field",
                                        use="a relative workspace path, mode 0..0777")
        rid = new_req_id()
        own = mfd is None
        if own:
            mfd = os.memfd_create("swbody", os.MFD_CLOEXEC)
        try:
            inp = self._capture(c, "put", mfd, digest, n, rid)
            if inp is None:
                return
            # PROTOCOL 4b F1: mode and replace are recorded, so the record alone
            # (plus the config) determines the argv; built by the one constructor
            rf = dict(inp, idx=0, src="put", digest=digest, bytes=n, path=C.b64(path),
                      mode=mode, replace=replace)
            _pr, ws_argv = C.placement(self.cfg, "input", rf)
            rf["spawn_digest"] = C.argv_area_digest(C.placement_argv(self.cfg, "input", rf))
            where = self.record("input", rf, req_id=rid, input_bearing=True, client=c.client)
            if where is None:
                return self._refuse_unwritable(c, "put", rid, idx=0)
            fd = os.dup(mfd)
            os.lseek(fd, 0, os.SEEK_SET)
        finally:
            if own:
                os.close(mfd)
        stored = inp["body_stored"]

        def done(rc, res):
            ok = res.get("ok") is True and res.get("digest") == digest
            self.send(c, {"t": "ok/1" if ok else "err/1", "req_id": rid, "where": where,
                          "digest": digest, "bytes": n, "written_digest": res.get("digest"),
                          "why": None if ok else res.get("why", "put_failed"), "errno": res.get("errno"),
                          "write_state": self.rec.write_state(), "spool": len(self.rec.spool),
                          "body_stored": stored, "inline": inp.get("input_inline") is not None,
                          "input_body_dropped": inp["input_body_dropped"]})
        self._ws_submit(WsOp(rid, ws_argv, fd, None, done))

    def _fetch(self, c, fr, mfd, digest, n):
        path, why = self._bytes_field(fr, "path", "", 4096)
        cap = fr.get("max", self.cfg["max_fetch_bytes"])
        if not path or not self._rel_ok(path) or not isinstance(cap, int) or cap < 0:
            return self._refuse_framing(c, "fetch", "bad_field", use="a relative workspace path")
        cap = min(cap, self.cfg["max_fetch_bytes"])
        # PROTOCOL 4b: a fetch spawns a child too, so it is recorded before
        # the spawn like every other verb that does (written or refused).
        rid = new_req_id()
        rf = {"path": C.b64(path), "max": cap}
        _pr, ws_argv = C.placement(self.cfg, "fetch", rf)          # PROTOCOL 4b F1: from the record
        rf["spawn_digest"] = C.argv_area_digest(C.placement_argv(self.cfg, "fetch", rf))
        where = self.record("fetch", rf, req_id=rid, input_bearing=True, client=c.client)
        if where is None:
            return self._refuse_unwritable(c, "fetch", rid)
        out = os.memfd_create("swfetch", os.MFD_CLOEXEC)

        def done(rc, res):
            if res.get("ok") is not True or c.closed:
                os.close(out)
                return self.send(c, {"t": "err/1", "why": res.get("why", "fetch_failed"),
                                     "errno": res.get("errno"), "limit": cap})
            size = os.lseek(out, 0, os.SEEK_END)
            os.lseek(out, 0, os.SEEK_SET)
            c.src = (out, size, {"t": "eof/1", "bytes": size, "digest": res.get("digest")})
            self._conn_flush(c)
        self._ws_submit(WsOp(rid, ws_argv, None, out, done))

    # ── generic call (addendum C item 2; MCP is channel mcp) ──
    def _call(self, c, fr, mfd, digest, n):
        ch, tool, claim = fr.get("channel"), fr.get("tool"), fr.get("minion_claim")
        row = self.cfg["channels"].get(ch) if isinstance(ch, str) else None
        if row is None or c.client not in row["clients"]:
            return self._refuse_framing(c, "call", "channel_not_permitted",
                                        allowed=",".join(sorted(k for k, v in self.cfg["channels"].items()
                                                                if c.client in v["clients"])) or "none")
        if not printable(tool, 128) or (claim is not None and not printable(claim, 64)):
            return self._refuse_framing(c, "call", "bad_field", use="tool: printable ASCII, at most 128")
        rid = new_req_id()
        mfd_own = None
        if mfd is None:
            mfd = mfd_own = os.memfd_create("swbody", os.MFD_CLOEXEC)
        where = None
        try:
            inp = self._capture(c, "call", mfd, digest, n, rid)
            if inp is None:
                return
            stored = inp.pop("body_stored")
            rf = dict(inp, channel=ch, tool=tool, req_digest=digest, req_bytes=n,
                      req_stored=stored, rc=None)
            _pr, argv = C.placement(self.cfg, "call", rf)          # PROTOCOL 4b F1: from the record
            rf["spawn_digest"] = C.argv_area_digest(C.placement_argv(self.cfg, "call", rf))
            where = self.record("call", rf, req_id=rid, input_bearing=True, client=c.client)
            if where is None:
                return self._refuse_unwritable(c, "call", rid)
            r = Req(self, rid, "call", c.client, row["principal"])
            r.channel, r.req_digest, r.req_stored, r.stdin_n = ch, digest, stored, n
            self._meta(rid, {"mode": "call", "owner": c.client, "principal": row["principal"],
                             "channel": ch, "tool": tool, "req_digest": digest, "req_bytes": n,
                             "stdin_digest": digest, "stdin_bytes": n})
            if ch == "mcp":
                for lr in [self.reqs.get(x) for x in list(self.mcp_live)]:
                    if lr is not None:
                        self._pump(lr)                 # a response already complete closes its window now
            if self.mcp_live and ch == "mcp":
                self.counts["mcp_ambiguous"] += 1      # N-R3-1: truly overlapping windows only
            if ch == "mcp":
                self.mcp_live.add(rid)
            r.deadline = time.monotonic() + row["timeout_s"] if row["timeout_s"] else None
            os.lseek(mfd, 0, os.SEEK_SET)
            self.reqs[rid] = r
            if self._spawn(r, argv, stdin_fd=mfd):
                self.counts["spawn_failed"] += 1
                self._end(r, rc=127, sig="spawn-failed", cause="exit")
        finally:
            if mfd_own is not None:
                os.close(mfd_own)
        if where is not None:
            self._receipt(c, rid, where, {"input_body_dropped": inp["input_body_dropped"]})

    def _mcp_get(self, c, fr, mfd, digest, n):
        rid, which = fr.get("req_id"), fr.get("which")
        if not (isinstance(rid, str) and C.REQ_ID_RE.match(rid)) or which not in ("req", "resp"):
            return self.send(c, {"t": "err/1", "why": "bad_field"})
        meta = self._read_index(rid)
        if meta.get("mode") != "call":
            return self.send(c, {"t": "err/1", "why": "not_a_call"})
        if not self._owner_ok(c, rid):
            return
        if which == "req":
            d = meta.get("req_digest")
            p = self.store.body_path(d) if d else None
            if not p:
                return self.send(c, {"t": "err/1", "why": "cited_body_dropped"})
            fd = os.open(p, os.O_RDONLY | os.O_CLOEXEC)
            size = os.fstat(fd).st_size
            c.src = (fd, size, {"t": "eof/1", "bytes": size, "digest": d})
            return self._conn_flush(c)
        segs = meta["segs"].get("resp", [])
        if not segs:
            return self.send(c, {"t": "eof/1", "bytes": 0, "segments": []})
        self._segments(c, {"req_id": rid, "stream": "resp", "from": 1, "to": len(segs)}, None, EMPTY, 0)

    def _signal(self, c, fr, mfd, digest, n):
        r = self._own(c, fr.get("req_id"))
        if r is None:
            return
        sig = fr.get("sig")
        if sig not in SIGNALS:
            return self.send(c, {"t": "err/1", "why": "bad_signal"})
        if r.ended:
            return self.send(c, {"t": "err/1", "why": "ended"})
        r.flag = r.flag or "client-signal"
        self._signal_cgroup(r, SIGNALS[sig])
        self.send(c, {"t": "ok/1", "req_id": r.id})

    def _paste(self, c, fr, mfd, digest, n):
        if mfd is None or n > PASTE_CAP:
            return self._refuse_framing(c, "paste", "paste_too_long" if mfd else "paste_empty",
                                        limit=PASTE_CAP, use="split the block into several pastes")
        os.lseek(mfd, 0, os.SEEK_SET)
        text = read_all(mfd, n)
        rid = new_req_id()
        where = self.record("paste_issued", {"text": C.b64(text)}, req_id=rid, input_bearing=True,
                            client=c.client)
        if where is None:
            return self._refuse_unwritable(c, "paste", rid)
        self._receipt(c, rid, where, {"digest": digest})

    def _tracer_status(self):
        """What `sw status` says about the tracer (PROTOCOL 4b). The config
        names the status file sw-tracer.py rewrites at every heartbeat (root,
        0644); a fresh one reads its method (EBPF), a stale or missing one
        ABSENT. A display only: verify's `tracer` presence is the evidence.
        A config from before this carries a literal, shown as it is."""
        t = self.cfg.get("tracer")
        if not (isinstance(t, str) and t.startswith("/")):
            return t
        try:
            with open(t) as f:
                st = json.load(f)
            age = time.time() - float(st["wall"])
            if 0 <= age <= 3 * int(st["hb_s"]) and st.get("method") in ("EBPF", "PROC"):
                return st["method"]
        except (OSError, ValueError, KeyError, TypeError):
            pass
        return "ABSENT"

    def _status(self, c, fr, mfd, digest, n):
        m = self.cfg["mode"]
        tcp = m == "TCP-ONLY"
        live = sum(1 for r in self.reqs.values() if r.mode == "session" and not r.ended)
        runs = sum(1 for r in self.reqs.values() if r.mode == "run" and not r.ended)
        self.send(c, {"t": "ok/1", "status": {
            "mode": m, "callback": self.cfg.get("callback_addr") or "none",
            "raw": "n" if tcp else "y", "udp": "n" if tcp else "y", "icmp": "n" if tcp else "y",
            "inbound": "unprivileged" if tcp else "any", "scan_reliable": "n" if tcp else "y",
            "log": self.rec.write_state(), "sink": self.rec.last_where,
            "sink_admission": self.rec.sink_admission, "tracer": self._tracer_status(),
            "sink_suspect": "y" if self.rec.suspect else "n", "sink_timeouts": self.rec.timeouts,
            "mcp": self.mcp_state,
            "internet_routable_targets": self.cfg["internet_routable_targets"]
            if self.cfg["internet_routable_targets"] is not None else "n/a",
            "spool": len(self.rec.spool), "held": len(self.rec.held), "gap": self.rec.gap,
            "persist_failed": self.rec.persist_failed(),
            "sessions": live, "runs": runs,
            "ended_on_restart": len(self.ended_on_restart),
            "limit_hits": "oom_kill:%d,tasks_max:%d" % (self.counts["oom_kill"], self.counts["tasks_max"]),
            "limits": ("tasks_max:%d,memory_max:%d" % (self.limits["tasks_max"], self.limits["memory_max"]))
            if self.limits else "unset",
            "limits_unapplied": self.counts["limits_unapplied"], "limits_ctl": self.limits_ctl,
            "bodies_dropped": self.store.dropped, "inputs_dropped": self.store.in_dropped,
            "input_inline_cap": self.inline_cap,
            "mcp_ambiguous": self.counts["mcp_ambiguous"], "mcp_live": len(self.mcp_live),
            "refused_unwritable": self.counts["refused_unwritable"],
            "input_body_dropped": self.counts["input_body_dropped"],
            "refused_peers": self.counts["refused_peers"],
            "spawn_fallback": self.counts["spawn_fallback"], "spawn_failed": self.counts["spawn_failed"],
            "ws": "%d/%d" % (len(self.ws_live), len(self.ws_queue)),
            "principal_clients": self.cfg["_principal_clients_src"],
            "schema_unbound": ",".join(self.unbound) or "none",
            "remote": "none", "feed": "OFF"}})

def main(argv=None):
    p = argparse.ArgumentParser(prog="sw-runner.py")
    p.add_argument("--config", required=True)
    a = p.parse_args(argv)
    try:
        cfg = load_config(a.config)
    except (OSError, ValueError) as e:
        die("config_unreadable:%s" % type(e).__name__)
    try:
        r = Runner(cfg)
        r.start()
    except (OSError, ValueError) as e:
        die("startup:%s:%s" % (type(e).__name__, str(e)[:80]))
    r.loop()
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""
swcommon.py -- shared definitions for the s4e guard units (C1 gen, C2 sink,
C5 verify) and the reference writer client used by the runner and recorders.

Everything a second unit must agree on lives here, once:
  * canonical JSON serialization and the line hash (AF6);
  * the record schema registry: writers, kinds, fields, which fields the feed
    projection carries, which kinds may use the metadata reserve;
  * the identity-label validator (FIB-A-4);
  * the writer-side client (state file, rseq, frame, ack) that PROTOCOL.md
    describes, so the runner author binds to code and prose that agree.

Value-free: no addresses, hostnames or tokens. The wire protocol is stated in
tools/guard/PROTOCOL.md; where this file and that document disagree, it is a
defect in one of them.
"""

import base64
import binascii
import errno
import hashlib
import json
import os
import re
import secrets
import socket
import time

FORMAT_V = 1                       # record format version (FIB-A-3 `v`)
FRAME_MAX = 65536                  # one SOCK_SEQPACKET frame, both directions
GENESIS = "0" * 64                 # `prev` of line 1
EPOCH_RE = re.compile(r"^[0-9a-f]{32}\Z")      # 128-bit random, hex
HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
REQ_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}\Z")
# Identity labels (necromancer_id, machine_label, swarm, launch session).
# Positive allowlist: they become RFC 5424 HOSTNAME / SD-PARAM values, server
# directory names and viewer labels. 48 characters is inside every one of
# those field limits. No leading dot, no slash, no space, quote, backslash or
# closing bracket can occur because none is in the class.
LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,47}\Z")
SO_PEERPIDFD = getattr(socket, "SO_PEERPIDFD", 77)


# ───────────────────────────── canonical bytes ─────────────────────────────

def canon(obj):
    """The one serialization. Sorted keys, no whitespace, ASCII only."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def line_hash_of(proj, rest):
    """AF6: line_hash = H(H(canon(proj)) || H(canon(rest))).

    A feed event carries `proj` and `rh`; a viewer recomputes ph and then the
    line hash, so the displayed fields are bound to the chained hash."""
    ph = hashlib.sha256(canon(proj)).digest()
    rh = hashlib.sha256(canon(rest)).digest()
    return ph.hex(), rh.hex(), hashlib.sha256(ph + rh).hexdigest()


def render_line(proj, rest):
    """The canonical chain line (bytes, newline excluded)."""
    ph, rh, lh = line_hash_of(proj, rest)
    return canon({"line_hash": lh, "ph": ph, "proj": proj, "rest": rest, "rh": rh}), lh


def utc_now():
    t = time.time()
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + ".%06dZ" % int((t % 1) * 1e6)


def boot_id():
    try:
        with open("/proc/sys/kernel/random/boot_id") as f:
            return f.read().strip()[:36]
    except OSError:
        return "unknown"


def valid_label(s):
    return isinstance(s, str) and bool(LABEL_RE.match(s))


# ─────────────────────────────── field grammar ─────────────────────────────
# A field spec is (type, arg). Types:
#   int        non-negative integer, arg = maximum (None = 2**63)
#   sint       signed integer or null
#   bool
#   hex64      lowercase sha256 hex
#   hex64n     hex64 or null
#   str        printable ASCII, arg = max length
#   strn       str or null
#   enum       arg = frozenset of allowed strings
#   bytes      base64 of raw bytes, arg = max DECODED length
#   bytesn     bytes or null

def _printable(s):
    return all(0x20 <= ord(c) < 0x7f for c in s)


def check_field(spec, v):
    """True if `v` matches `spec`. Strings never carry NUL or control bytes;
    raw bytes travel base64-encoded so they are carried exactly."""
    t, arg = spec
    if t == "int":
        return isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= (arg or 2 ** 63)
    if t == "sint":
        return v is None or (isinstance(v, int) and not isinstance(v, bool) and abs(v) < 2 ** 63)
    if t == "bool":
        return isinstance(v, bool)
    if t == "hex64":
        return isinstance(v, str) and bool(HEX64_RE.match(v))
    if t == "hex64n":
        return v is None or (isinstance(v, str) and bool(HEX64_RE.match(v)))
    if t in ("str", "strn"):
        if v is None:
            return t == "strn"
        return isinstance(v, str) and len(v) <= arg and _printable(v)
    if t == "enum":
        return isinstance(v, str) and v in arg
    if t in ("bytes", "bytesn"):
        if v is None:
            return t == "bytesn"
        if not isinstance(v, str) or len(v) > (arg * 4) // 3 + 4:
            return False
        try:
            raw = base64.b64decode(v, validate=True)
        except (binascii.Error, ValueError):
            return False
        return len(raw) <= arg and base64.b64encode(raw).decode("ascii") == v
    return False


def b64(data):
    return base64.b64encode(data).decode("ascii")


def unb64(s):
    return base64.b64decode(s, validate=True)


def argv_area(argv):
    """The argument area execve builds from `argv` (str or bytes items): each
    argument followed by one NUL. This is exactly what the kernel puts
    between mm->arg_start and mm->arg_end, so the runner's `spawn_digest`
    and the tracer's `argv` are the same bytes (PROTOCOL 4b)."""
    return b"".join((a if isinstance(a, bytes) else os.fsencode(a)) + b"\0" for a in argv)


def argv_area_digest(argv):
    return sha256_hex(argv_area(argv))


def argv_split(area):
    """Arguments of an argument area (inverse of argv_area). A truncated area
    has no final NUL: its last item is the partial argument."""
    parts = area.split(b"\0")
    if parts and parts[-1] == b"":
        parts.pop()
    return parts


# ───────────── placement constructors (PROTOCOL 4b, review F1, F4, F8) ─────────────
# ONE definition of every argument area and environment a runner placement is
# exec'd with, built from an opening record's OWN fields plus the root-written
# runner config, and of the runner unit's start chain, built from the shipped
# unit's ExecStart. The runner spawns and records through these, the fence's
# spawner builds the join prefix and the environment through them, the fence
# computes its exec of the runner through `fence_runner_argv`, and verify
# REBUILDS each expected area from the record (or the unit) and requires byte
# equality with what the kernel read. spawn_digest is a redundant witness only.
# Workspace operations, run by a DROPPED child inside the exec view (K5).
# Every path is resolved from the workspace directory fd with openat2
# RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV.
WSOP = r'''
import ctypes, hashlib, json, os, socket, stat, sys
libc = ctypes.CDLL(None, use_errno=True)
class How(ctypes.Structure):
    _fields_ = [("flags", ctypes.c_uint64), ("mode", ctypes.c_uint64), ("resolve", ctypes.c_uint64)]
RES = 0x01 | 0x02 | 0x04 | 0x08
O_PATH = getattr(os, "O_PATH", 0o10000000)
def oat2(dfd, path, flags, mode=0):
    h = How(flags | os.O_CLOEXEC, mode, RES)
    fd = libc.syscall(437, dfd, os.fsencode(path), ctypes.byref(h), ctypes.sizeof(h))
    if fd < 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))
    return fd
def say(**k):
    os.write(2, b"SWOP " + json.dumps(k, sort_keys=True).encode() + b"\n")
def wall(fd, b):
    mv = memoryview(b)
    while mv:
        mv = mv[os.write(fd, mv):]
op, ws = sys.argv[1], sys.argv[2]
try:
    if op == "tcp":
        s = socket.create_connection((ws, int(sys.argv[3])), timeout=float(sys.argv[4]))
        s.settimeout(None)
        while True:
            b = os.read(0, 65536)
            if not b:
                break
            s.sendall(b)
        s.shutdown(socket.SHUT_WR)
        while True:
            b = s.recv(65536)
            if not b:
                break
            wall(1, b)
        s.close()
        os.write(2, b"SWOP-EOF\n")      # the response is complete: the call window closes (N-R3-1)
        sys.exit(0)
    wfd = os.open(ws, O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    if op == "cd":
        d = oat2(wfd, sys.argv[3], O_PATH | os.O_DIRECTORY)
        os.fchdir(d)
        argv = sys.argv[5:]
        os.execvp(argv[0], argv)
    elif op == "put":
        rel, mode, replace = sys.argv[3], int(sys.argv[4], 8), sys.argv[5] == "1"
        parent, name = os.path.split(rel)
        if name in ("", ".", ".."):
            raise OSError(22, "bad file name")
        pfd = oat2(wfd, parent or ".", O_PATH | os.O_DIRECTORY)
        tmp = (".sw-put-%d" % os.getpid()) if replace else name
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode, dir_fd=pfd)
        h, n = hashlib.sha256(), 0
        while True:
            b = os.read(0, 1 << 20)
            if not b:
                break
            h.update(b); n += len(b); wall(fd, b)
        os.fchmod(fd, mode); os.fsync(fd); os.close(fd)
        if replace:
            os.rename(tmp, name, src_dir_fd=pfd, dst_dir_fd=pfd)
        say(ok=True, digest=h.hexdigest(), bytes=n)
    elif op == "get":
        rel, cap = sys.argv[3], int(sys.argv[4])
        fd = oat2(wfd, rel, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(21, "not a regular file")
        if st.st_size > cap:
            raise OSError(27, "file larger than the fetch cap")
        os.set_blocking(fd, True)
        h, n = hashlib.sha256(), 0
        while True:
            b = os.read(fd, 1 << 20)
            if not b:
                break
            n += len(b)
            if n > cap:
                raise OSError(27, "file grew past the fetch cap")
            h.update(b); wall(1, b)
        say(ok=True, digest=h.hexdigest(), bytes=n)
    else:
        raise OSError(22, "unknown op")
except OSError as e:
    say(ok=False, errno=e.errno or 0, why=(e.strerror or str(e))[:60])
    sys.exit(3)
'''
SPAWN_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
WS_PRINCIPAL = "swexec"          # workspace reads and writes run as the exec principal (K5)


class PlacementUnderivable(ValueError):
    """The expected area cannot be built. `side` says whose input is missing:
    "record" (a runner-written field absent or not in the config: the runner
    chose it, so verify grades it FAIL) or "config" (the root-written config
    lacks a key the constructor needs: verify grades it unmeasured)."""

    def __init__(self, side, why):
        ValueError.__init__(self, "%s:%s" % (side, why))
        self.side = side


def _cfg(cfg, k):
    if not isinstance(cfg, dict) or cfg.get(k) in (None, ""):
        raise PlacementUnderivable("config", k)
    return cfg[k]


def join_argv(cfg, principal, tail):
    """`sw-ns.py exec-join` for `principal`, then the tail. The interpreter is
    the config's `python` (apply writes it; the runner defaults it to its own
    interpreter), never a process-local value, so verify rebuilds it."""
    pr = _cfg(cfg, "principals")
    row = pr.get(principal) if isinstance(pr, dict) and isinstance(principal, str) else None
    if not isinstance(row, dict):
        raise PlacementUnderivable("record", "principal")
    tail, beneath = list(tail), []
    if len(tail) > 3 and tail[0] == CWD_TAIL and tail[2] == "--":
        beneath, tail = ["--cwd-beneath=" + tail[1]], tail[3:]
    return [_cfg(cfg, "python"), "-I", _cfg(cfg, "ns_tool"), "exec-join", "--run", _cfg(cfg, "ns_run"),
            "--principal", principal, "--uid", str(row["uid"]), "--gid", str(row["gid"]),
            "--cwd", _cfg(cfg, "workspace")] + beneath + ["--"] + tail


# A START tail that begins [CWD_TAIL, <dir>, "--"] asks join_argv for
# `exec-join --cwd-beneath=<dir>`: exec-join's own dropped child resolves the
# directory (beneath the workspace, no symlinks) and execs the command itself.
# No second interpreter runs between exec-join and the command. (The `cd` op
# of WSOP did this step before; it stays in WSOP, unused by any constructor.)
CWD_TAIL = "sw:cwd-beneath"


def shell_argv(cfg, cmd, cwd):
    """START's tail: bash over the command, from a workspace subdirectory when
    cwd is not the workspace itself. cmd and cwd are the record's bytes."""
    sh = ["bash", "--norc", "--noprofile", "-c", os.fsdecode(cmd)]
    if cwd in (b".", b""):
        return sh
    return [CWD_TAIL, os.fsdecode(cwd), "--"] + sh          # START cwd: resolved inside exec-join


def ws_argv(cfg, op, *args):
    return ["python3", "-I", "-c", WSOP, op] + list(args)


def spawn_env(cfg, principal):
    """The environment every placement is exec'd with, in a fixed order (the
    environment area is these strings in this order)."""
    env = {"PATH": SPAWN_PATH, "HOME": _cfg(cfg, "workspace"), "LANG": "C.UTF-8",
           "TERM": "dumb", "NMAP_PRIVILEGED": "1", "SW_PRINCIPAL": principal,
           "PYTHONUNBUFFERED": "1"}            # F7: interpreter prompts are not block-buffered
    if cfg.get("callback_addr"):
        env["SW_CALLBACK_ADDR"] = cfg["callback_addr"]
    return env


def env_area(env):
    """The environment area execve builds from `env` (a dict, in order)."""
    return b"".join(os.fsencode(k) + b"=" + os.fsencode(v) + b"\0" for k, v in env.items())


def _rec(f, k, typ):
    v = (f or {}).get(k)
    if not isinstance(v, typ) or (typ is int and isinstance(v, bool)):
        raise PlacementUnderivable("record", k)
    return v


def _rec_bytes(f, k):
    try:
        return unb64(_rec(f, k, str))
    except (ValueError, binascii.Error):
        raise PlacementUnderivable("record", k)


def placement(cfg, kind, f):
    """(principal, tail) of the child an opening record spawns, from the
    record's own fields and the config. kind: start, fetch, call, or input
    (src put). Raises PlacementUnderivable."""
    if kind == "start":
        return _rec(f, "principal", str), shell_argv(cfg, _rec_bytes(f, "cmd"), _rec_bytes(f, "cwd"))
    if kind == "fetch":
        return WS_PRINCIPAL, ws_argv(cfg, "get", _cfg(cfg, "workspace"), os.fsdecode(_rec_bytes(f, "path")),
                                     str(_rec(f, "max", int)))
    if kind == "input" and (f or {}).get("src") == "put":
        mode, replace = _rec(f, "mode", int), _rec(f, "replace", bool)
        return WS_PRINCIPAL, ws_argv(cfg, "put", _cfg(cfg, "workspace"), os.fsdecode(_rec_bytes(f, "path")),
                                     "%o" % mode, "1" if replace else "0")
    if kind == "call":
        chs = _cfg(cfg, "channels")
        row = chs.get(_rec(f, "channel", str)) if isinstance(chs, dict) else None
        if not isinstance(row, dict):
            raise PlacementUnderivable("record", "channel")
        return row["principal"], ws_argv(cfg, "tcp", row["host"], str(row["port"]),
                                         str(min(row["timeout_s"] or 30, 30)))
    raise PlacementUnderivable("record", "kind")


def placement_argv(cfg, kind, f):
    p, tail = placement(cfg, kind, f)
    return join_argv(cfg, p, tail)


def fence_runner_argv(start):
    """The runner exec the credential fence makes, from the argv it was
    started with (the unit's ExecStart): the same interpreter invocation
    (everything before the fence script) over the tail after `--config CFG
    --`. None when `start` is not a fence invocation (an unfenced unit)."""
    start = list(start or [])
    for i in range(1, len(start) - 2):
        if start[i] == "--config" and start[i + 2] == "--" and i + 3 < len(start):
            return start[:i - 1] + start[i + 3:]
    return None


def runner_start_chain(start):
    """The runner unit's start chain, in order: the ExecStart exec, then (for a
    fence invocation) the fence's exec of the runner by the same process."""
    nxt = fence_runner_argv(start)
    return [list(start)] + ([nxt] if nxt else [])


_UNIT_UNSAFE = re.compile(r'["\'\\%$;\t]')


def execstart_argv(unit_text):
    """argv of the one `ExecStart=` line of a unit file, or None when it cannot
    be read without systemd's own parser (no line or several, a prefix
    character, quoting, escapes, specifiers, variables, several commands).
    Inside that domain systemd splits on whitespace exactly as this does."""
    lines = [l.strip()[len("ExecStart="):] for l in unit_text.splitlines()
             if l.strip().startswith("ExecStart=")]
    if len(lines) != 1 or not lines[0] or lines[0][0] in "@-:+!|" or _UNIT_UNSAFE.search(lines[0]):
        return None
    argv = lines[0].split()
    return argv if argv and argv[0].startswith("/") else None


# ───────────────────────────── schema registry ─────────────────────────────
# Default-deny: a writer may send only the kinds listed for it, each kind only
# the fields listed for it. Unknown kind, unknown field, wrong type: refused.
# Each kind entry: {"req": bool (req_id required), "f": {field: spec},
#   "feed": set of fields carried in the feed projection,
#   "argv": set of byte fields whose text goes to the projection only when
#           feed_argv=full (their digest and length always do),
#   "opt": set of fields that may be absent (fields ADDED inside v=1, so a
#          writer built before the addition stays admissible; every other
#          field is required; a field may never be absent AND unknown),
#   "reserve": bool (may use the metadata reserve)}
# Verify grades the absence of an optional field wherever the absence would
# hide evidence (input_unrecorded), so optional is never silently weaker.

_I = ("int", None)
_B = ("bool", None)
_H = ("hex64", None)
_Hn = ("hex64n", None)
_UTC = ("str", 40)


def _e(*xs):
    return ("enum", frozenset(xs))


_COUNTER = {"rseq_high": _I}
_HEARTBEAT = {"rseq_high": _I, "write_state": _e("ok", "spooling", "degraded"),
              "spool": _I, "gap": _I, "hb_s": _I}
# Runner heartbeat accounting (Detection FIX-3, FIX-6c): frames held in memory
# now, failed durable-anchor writes and requests refused as unwritable since
# start. Verify grades any of them > 0 DEGRADED (runner_write_state).
_RUNNER_HB = dict(_HEARTBEAT, held=_I, persist_failed=_I, refused_unwritable=_I)
_RUNNER_HB_OPT = {"held", "persist_failed", "refused_unwritable"}
# Engagement window (s4e3 W3/W6, design 3.5; PROTOCOL section 3a). Added
# inside v=1, all optional. `bound`: recurring or persistent requests alive now
# that carry a window deadline. `window_clock_disagree`: clock-step events
# (TFD_TIMER_CANCEL_ON_SET) plus arm disagreements beyond skew_s, since start.
# `window_timer`: which Tier B clocks are armed (`<boot>+<wall>`).
# `foreign_recurring` (D-E2-B) is RESERVED: one bare count, written only by
# sw-end (not built); nothing in s4e3 writes it, so it is absent, never 0.
_WINDOW_STATE = _e("OPEN", "CLOSING", "CLOSED", "ABSENT")
_WINDOW_HB = {"window_state": _WINDOW_STATE, "window_end": ("strn", 32),
              "window_remaining_s": ("sint", None), "bound": _I,
              "window_clock_disagree": _I, "window_timer": ("str", 64),
              "foreign_recurring": _I}
_RUNNER_HB.update(_WINDOW_HB)
_RUNNER_HB_OPT = _RUNNER_HB_OPT | set(_WINDOW_HB)
_WINDOW_START = {"window_end": ("strn", 32), "window_clamped": _B, "window_absent": _B}
# Agent-supplied input carried IN the record up to the inline cap (Pentest B1,
# Shielding F2, Detection FIX-6a). input_inline is null above the cap;
# input_body_dropped=1 means an over-cap body the input store could not keep.
INLINE_CAP = 16384
_INPUT = {"input_inline": ("bytesn", INLINE_CAP), "input_len": _I, "input_sha256": _H,
          "input_cap": ("int", INLINE_CAP), "input_body_dropped": ("int", 1)}
_CLIENT = {"client": ("str", 64)}                 # runner-stamped from the peer uid (FIX-6b)
_INPUT_OPT = set(_INPUT) | {"client"}

RUNNER_KINDS = {
    "runner_start": {"req": False, "f": {"prev_rseq_high": _I, "ended_on_restart": _I,
                                         "version": ("str", 32), "hb_s": _I},
                     "feed": "*", "reserve": True},
    "runner_stop": {"req": False, "f": {"rseq_high": _I}, "feed": "*", "reserve": True},
    "start": {"req": True,
              "f": {"mode": _e("run", "session"), "cmd": ("bytes", 16384),
                    "cwd": ("bytes", 4096), "labels": ("str", 512),
                    "minion_claim": ("strn", 64), "principal": ("str", 32),
                    "timeout_s": _I, "run_id": ("strn", 128), "batch_id": ("strn", 128),
                    "session": ("strn", 64), **_CLIENT, **_WINDOW_START},
              "feed": {"mode", "principal", "minion_claim", "session", "run_id", "client",
                       "window_end", "window_clamped", "window_absent"},
              "argv": {"cmd"}, "opt": {"client"} | set(_WINDOW_START), "reserve": True},
    "input": {"req": True,
              "f": {"idx": _I, "src": _e("stdin", "send", "put"), "digest": _H,
                    "bytes": _I, "body_stored": _B, "path": ("bytesn", 4096),
                    **_INPUT, **_CLIENT},
              "feed": {"client", "input_len", "input_sha256"}, "argv": {"input_inline"},
              "opt": _INPUT_OPT, "reserve": True},
    "output_mark": {"req": True,                         # FIB-A-5: reserve-eligible
                    "f": {"seg_idx": _I, "seg_off": _I, "seg_len": _I, "seg_digest": _H,
                          "h": _H, "body_stored": _B, "stream": _e("out", "resp")},
                    "feed": set(), "reserve": True},
    "end": {"req": True,
            "f": {"rc": ("sint", None), "signal": ("strn", 32),
                  "cause": _e("exit", "signal", "timeout", "oom_kill", "tasks_max",
                              "runner-restart", "client-signal", "window-close"),
                  "stdout_digest": _H, "stdout_bytes": _I, "stderr_digest": _H,
                  "stderr_bytes": _I, "stdin_digest": _H, "stdin_bytes": _I,
                  "dur_ms": _I, "detached": _I,
                  "limits_unapplied": _I},                 # Shielding F6
            "feed": "*", "opt": {"limits_unapplied"}, "reserve": True},
    "call": {"req": True,                                   # section C item 2
             "f": {"channel": ("str", 64), "tool": ("str", 128), "req_digest": _H,
                   "req_bytes": _I, "req_stored": _B, "rc": ("sint", None),
                   **_INPUT, **_CLIENT},
             "feed": {"channel", "tool", "req_digest", "rc", "client"},
             "argv": {"input_inline"}, "opt": _INPUT_OPT, "reserve": True},
    "paste_issued": {"req": True, "f": {"text": ("bytes", 32768), **_CLIENT},
                     "feed": set(), "argv": {"text"}, "opt": {"client"}, "reserve": False},
    "refused": {"req": False, "f": {"verb": ("str", 16), "why": ("str", 64), **_CLIENT},
                "feed": "*", "opt": {"client"}, "reserve": True},
    "heartbeat": {"req": False, "f": _RUNNER_HB, "feed": "*", "opt": _RUNNER_HB_OPT,
                  "reserve": True},
    # Engagement window (s4e3 W2, design 3.5). Written by the runner from the
    # close/extend block that `sw-guard window-close` / `window-extend` (root)
    # put in the token, so there is one writer of the runner epoch and no
    # second process ever bumps the runner's anchor. `rc` is the close's own
    # exit status (FM1: verify reads it from here, never re-derives it).
    "window_close": {"req": False,
                     "f": {"closed_by": _e("timer", "operator", "watchdog", "restart_expired"),
                           "end_wall": ("strn", 32), "killed": _I, "allow4_flushed": _I,
                           "veths_down": _I, "rc": _I, "foreign_recurring": _I},
                     "feed": "*", "opt": {"foreign_recurring"}, "reserve": True},
    "window_extend": {"req": False,
                      "f": {"old_end": ("strn", 32), "new_end": ("str", 32),
                            "by": _e("operator"),
                            # FM2 recovery (FBA-9): the high-water the extend re-based from
                            "high_rebased_from": ("strn", 32)},
                      "feed": "*", "opt": {"high_rebased_from"}, "reserve": True},
}

TRACER_KINDS = {
    "tracer_start": {"req": False, "f": {"method": _e("EBPF", "PROC"), "hb_s": _I,
                                         "version": ("str", 32)},
                     "feed": "*", "reserve": True},
    "tracer_stop": {"req": False, "f": _COUNTER, "feed": "*", "reserve": True},
    "exec": {"req": False,
             "f": {"attr": _e("request", "session", "detached"),
                   "exe": ("bytes", 4096), "argv": ("bytes", 16384),
                   "argv_source": _e("ebpf", "proc"), "argv_truncated": _B,
                   "argv_unread": _B, "dev": _I, "ino": _I, "exe_digest": _Hn,
                   "pid": _I, "cgroup_id": _I, "count": _I, "first_ts": _UTC,
                   "last_ts": _UTC},
             "feed": {"attr", "exe", "count", "first_ts", "last_ts"},
             "argv": {"argv"}, "reserve": True},
    "tracer_counts": {"req": False,
                      "f": {"events_dropped": _I, "exec_unresolved": _I,
                            "recorder_dropped": _I},
                      "feed": "*", "reserve": True},
    "heartbeat": {"req": False, "f": _HEARTBEAT, "feed": "*", "reserve": True},
}

# s4e3 tracer join (PROTOCOL 4b). Fields ADDED inside v=1, every one `opt`,
# applied here rather than inside the literals above so the window lane's
# edits to the same kinds and this block never touch one line.
#   exec: where the kernel saw it (cg_rel relative to the runner unit, level),
#     the placement it descends from (place_pid + place_ns = that process's
#     start time), whether this process IS the placed one (entry), where the
#     placement came from (origin), and whether the placed process had forked
#     before this exec (forked).
#   tracer_counts: emitted (kernel-side per-CPU numbering, summed) and
#     through_ts (every matching exec before it is in the chain or counted in
#     events_dropped).
#   start / call / input(put) / fetch: spawn_digest, sha256 of the argument
#     area the runner hands to execve (argv_area_digest).
_TRACER_EXEC_ADD = {"cg_rel": ("str", 255), "cg_level": _I, "place_pid": _I, "place_ns": _I,
                    "origin": _e("inside", "outside", "unknown"), "entry": _B, "forked": _B}
TRACER_KINDS["exec"]["f"].update(_TRACER_EXEC_ADD)
TRACER_KINDS["exec"]["opt"] = set(TRACER_KINDS["exec"].get("opt", ())) | set(_TRACER_EXEC_ADD)
_TRACER_COUNTS_ADD = {"emitted": _I, "through_ts": ("strn", 40)}
TRACER_KINDS["tracer_counts"]["f"].update(_TRACER_COUNTS_ADD)
TRACER_KINDS["tracer_counts"]["opt"] = (set(TRACER_KINDS["tracer_counts"].get("opt", ()))
                                        | set(_TRACER_COUNTS_ADD))
# s4e3 detection-review cures (S4E3-REVIEW-DETECTION-TRACER F5, F6, F7), opt:
#   exec.argv capacity EXEC_ARGV_CAP: the record's cap, at or above the
#     tracer's read cap (sw-tracer.py ARGV_MAX). The read cap is at least the
#     largest placement area an honest runner can build inside this schema's
#     own caps (START cmd 16384, cwd 4096, plus the root-written prefix), so an
#     honest placement is never truncated (dev/tracer-smoke.sh measures it).
#   exec.argv_len: the full argument-area length the kernel saw (arg_end -
#     arg_start), so truncation is a fact verify recomputes, not only a flag.
#   tracer_counts.received: exec events the wrapper received (verify checks
#     the chain's exec count against it); exec_lost: exec events whose record
#     landed nowhere; bpf_errors: helper/runtime errors the kernel side
#     reported (a lineage-map update that failed among them).
EXEC_ARGV_CAP = 32768
TRACER_KINDS["exec"]["f"]["argv"] = ("bytes", EXEC_ARGV_CAP)
TRACER_KINDS["exec"]["f"]["argv_len"] = _I
TRACER_KINDS["exec"]["opt"] = TRACER_KINDS["exec"]["opt"] | {"argv_len"}
_TRACER_COUNTS_ADD2 = {"received": _I, "exec_lost": _I, "bpf_errors": _I}
TRACER_KINDS["tracer_counts"]["f"].update(_TRACER_COUNTS_ADD2)
TRACER_KINDS["tracer_counts"]["opt"] = TRACER_KINDS["tracer_counts"]["opt"] | set(_TRACER_COUNTS_ADD2)
_SPAWN_ADD = {"spawn_digest": _Hn}
for _k in ("start", "call", "input"):
    RUNNER_KINDS[_k]["f"].update(_SPAWN_ADD)
    RUNNER_KINDS[_k]["opt"] = set(RUNNER_KINDS[_k].get("opt", ())) | set(_SPAWN_ADD)
# PROTOCOL 4b review F1: a put's mode and replace flag, so verify rebuilds its
# argument area from the record alone (plus the root-written config). opt:
# present on every put a current runner writes; absent on stdin/send inputs.
_PUT_ADD = {"mode": ("int", 0o777), "replace": _B}
RUNNER_KINDS["input"]["f"].update(_PUT_ADD)
RUNNER_KINDS["input"]["opt"] = set(RUNNER_KINDS["input"].get("opt", ())) | set(_PUT_ADD)
# PROTOCOL 4b review F8, opt: what the exec'ing task held at the exec (kernel
# ids from its cred, the effective capability mask, the user-namespace level
# of its cred) and, for a placed process's own exec, its environment area as
# the kernel read it (its full length and the sha256 of the bytes read).
_TRACER_CRED_ADD = {"uid": _I, "euid": _I, "gid": _I, "egid": _I, "cap_eff": _I,
                    "userns_level": _I, "env_len": _I, "env_digest": _Hn}
TRACER_KINDS["exec"]["f"].update(_TRACER_CRED_ADD)
TRACER_KINDS["exec"]["opt"] = TRACER_KINDS["exec"]["opt"] | set(_TRACER_CRED_ADD)
# A workspace read: the one runner spawn that had no record (PROTOCOL 4b).
RUNNER_KINDS["fetch"] = {"req": True,
                         "f": {"path": ("bytes", 4096), "max": _I, **_SPAWN_ADD, **_CLIENT},
                         "feed": {"client"}, "opt": {"client"} | set(_SPAWN_ADD),
                         "reserve": True}

FLOWLOG_KINDS = {
    "flowlog_start": {"req": False, "f": {"hb_s": _I, "version": ("str", 32)},
                      "feed": "*", "reserve": True},
    "flowlog_stop": {"req": False, "f": _COUNTER, "feed": "*", "reserve": True},
    "flow": {"req": False,
             "f": {"dst": ("str", 45), "dport": ("int", 65535),
                   "proto": _e("tcp", "udp", "icmp", "other"), "bytes_out": _I,
                   "bytes_in": _I, "first_ts": _UTC, "last_ts": _UTC, "count": _I},
             "feed": set(), "reserve": False},
    "flowlog_counts": {"req": False, "f": {"recorder_dropped": _I}, "feed": "*", "reserve": True},
    "heartbeat": {"req": False, "f": _HEARTBEAT, "feed": "*", "reserve": True},
}

DNSLOG_KINDS = {
    "dnslog_start": {"req": False, "f": {"hb_s": _I, "version": ("str", 32)},
                     "feed": "*", "reserve": True},
    "dnslog_stop": {"req": False, "f": _COUNTER, "feed": "*", "reserve": True},
    "dns": {"req": False,
            "f": {"qname": ("bytes", 255), "qtype": ("str", 16), "rcode": ("str", 16),
                  "count": _I, "first_ts": _UTC, "last_ts": _UTC},
            "feed": set(), "reserve": False},
    "dns_counts": {"req": False, "f": {"agent_queries": _I, "recorder_dropped": _I},
                   "feed": "*", "reserve": True},
    "heartbeat": {"req": False, "f": _HEARTBEAT, "feed": "*", "reserve": True},
}

# Records the sink writes about itself (writer "sink"); never accepted on the wire.
SINK_KINDS = {
    "sink_start": {"req": False,
                   "f": {"admission": _e("pidfd", "peercred"), "writers_digest": _H,
                         "prior_lineno": _I, "torn_tail": _B, "hb_s": _I,
                         "version": ("str", 32)},
                   "feed": "*", "reserve": True},
    "sink_heartbeat": {"req": False,
                       "f": {"dup_suppressed": _I, "altered_dup": _I, "refused_peers": _I,
                             "refused_frames": _I, "reserve_refused": _I, "hb_s": _I,
                             "io_errors": _I,
                             # s4e3 W3: the sink's own Tier B view of the window
                             "window_state": _WINDOW_STATE, "window_clock_disagree": _I,
                             "window_timer": ("str", 64)},
                       "feed": "*", "opt": {"io_errors", "window_state", "window_clock_disagree",
                                           "window_timer"}, "reserve": True},
    # Detection FIX-5: a short write (ENOSPC partway through a line) left an
    # unterminated fragment. The sink terminates it and writes this record
    # directly behind it; verify grades the pair `incomplete` (DEGRADED).
    "sink_torn": {"req": False, "f": {"after_lineno": _I, "fragment_bytes": _I},
                  "feed": "*", "reserve": True},
    "sink_stop": {"req": False, "f": {}, "feed": "*", "reserve": True},
}

# Kinds named by the design but not built in slice 1: refused on the wire
# with nak `reserved_kind`, so adding them later is an addition (A3).
RESERVED_KINDS = frozenset(["callback_accept"])

WRITERS = {"runner": RUNNER_KINDS, "tracer": TRACER_KINDS,
           "flowlog": FLOWLOG_KINDS, "dnslog": DNSLOG_KINDS}
ALL_SCHEMAS = dict(WRITERS, sink=SINK_KINDS)

FRAME_TYPES = frozenset(["rec/1"])          # versioned, registered (section C item 4)


def schema_for(writer, kind):
    return ALL_SCHEMAS.get(writer, {}).get(kind)


def validate_fields(writer, kind, fields):
    """Returns None if valid, else a short reason token."""
    sch = schema_for(writer, kind)
    if sch is None:
        return "kind_not_permitted"
    if not isinstance(fields, dict):
        return "bad_fields"
    for k, v in fields.items():
        spec = sch["f"].get(k)
        if spec is None:
            return "unknown_field:" + str(k)[:32]
        if not check_field(spec, v):
            return "bad_field:" + str(k)[:32]
    opt = sch.get("opt", ())
    missing = [k for k in sch["f"] if k not in fields and k not in opt]
    if missing:
        return "missing_field:" + missing[0][:32]
    return None


def split_projection(writer, kind, fields, feed_argv):
    """(feed_fields, rest_fields) for the canonical line (AF6).

    Byte fields in the kind's `argv` set always put `<f>_digest` and
    `<f>_bytes` in the projection; their text goes to the projection only
    under feed_argv=full, otherwise to rest."""
    sch = schema_for(writer, kind)
    feed = sch.get("feed", set())
    argv = sch.get("argv", set())
    proj, rest = {}, {}
    for k, v in fields.items():
        if k in argv:
            raw = unb64(v) if v is not None else b""
            proj[k + "_digest"] = sha256_hex(raw)
            proj[k + "_bytes"] = len(raw)
            (proj if feed_argv == "full" else rest)[k] = v
        elif feed == "*" or k in feed:
            proj[k] = v
        else:
            rest[k] = v
    return proj, rest


# ───────────────────────── writer state file (A5.3) ────────────────────────

class WriterState:
    """Per-writer durable (epoch, rseq_high). PROTOCOL.md section 4.

    The writer bumps rseq_high durably BEFORE the frame leaves, so the state
    file is always >= every rseq that exists anywhere. Verify reads it as the
    writer's high-water anchor (FIB-A-6), so a whole-record tail cut FAILs.

    Detection FIX-3: the anchor is PREALLOCATED at a fixed width and updated
    IN PLACE (pwrite + fsync), never by temp file and rename, so a full
    filesystem cannot stop the bump: overwriting allocated bytes needs no new
    block. Two slots: `<path>.alt` is written first, then `<path>`; each holds
    a write sequence `seq` and a checksum `ck`, so a write torn by a crash
    leaves the other slot whole. `<path>` stays one canonical JSON object
    padded with spaces, so a reader doing json.loads on it reads it unchanged.
    Files are opened per update (no writable descriptor is held between
    updates). A failed `.alt` write is counted in `persist_failed` (the
    anchor still moved); a failed `<path>` write raises OSError."""

    WIDTH = 192

    def __init__(self, path, writer):
        self.path, self.writer = path, writer
        self.alt = path + ".alt"
        self.persist_failed = 0
        self.seq = 0
        if os.path.exists(path):
            epoch, hi, seq, fixed = _read_slots(path, writer)
            self.epoch, self.rseq_high, self.seq = epoch, hi, seq
            if not fixed:
                self._create()             # legacy or externally written: preallocate
        else:
            self.epoch, self.rseq_high = secrets.token_hex(16), 0
            self._create()

    def _slot(self):
        body = {"epoch": self.epoch, "rseq_high": self.rseq_high, "seq": self.seq,
                "writer": self.writer}
        line = canon(dict(body, ck=_slot_ck(body)))
        if len(line) > self.WIDTH - 1:
            raise ValueError("writer state slot exceeds its fixed width")
        return line + b" " * (self.WIDTH - 1 - len(line)) + b"\n"

    def _create(self):
        """Allocate both slots at full width (temp, fsync, rename, fsync dir).
        Only at creation or when converting a legacy file."""
        self.seq += 1
        buf = self._slot()
        for p in (self.alt, self.path):
            tmp = p + ".tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            try:
                if os.write(fd, buf) != len(buf):
                    raise OSError(errno.EIO, "short write")
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp, p)
        dfd = os.open(os.path.dirname(os.path.abspath(self.path)), os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)

    def _pwrite(self, p, buf):
        fd = os.open(p, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            if os.fstat(fd).st_size != len(buf):
                raise OSError(errno.EINVAL, "writer state slot is not preallocated")
            if os.pwrite(fd, buf, 0) != len(buf):
                raise OSError(errno.EIO, "short pwrite")
            os.fsync(fd)
        finally:
            os.close(fd)

    def _persist(self):
        self.seq += 1
        buf = self._slot()
        try:
            self._pwrite(self.alt, buf)
        except OSError:
            self.persist_failed += 1
        self._pwrite(self.path, buf)

    def next_rseq(self):
        self.rseq_high += 1
        self._persist()
        return self.rseq_high


def _slot_ck(body):
    return sha256_hex(canon(body))[:16]


def _parse_slot(raw, writer):
    """(epoch, rseq_high, seq, fixed) or None. A slot without `ck` is a
    whole-file legacy or external write (seq -1, not fixed)."""
    try:
        st = json.loads(raw.decode("ascii"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(st, dict) or st.get("writer") != writer \
            or not EPOCH_RE.match(str(st.get("epoch", ""))):
        return None
    hi = st.get("rseq_high")
    if not isinstance(hi, int) or isinstance(hi, bool) or hi < 0:
        return None
    if "ck" not in st:
        return st["epoch"], hi, -1, False
    body = {k: st.get(k) for k in ("epoch", "rseq_high", "seq", "writer")}
    if st["ck"] != _slot_ck(body) or not isinstance(st.get("seq"), int):
        return None
    return st["epoch"], hi, st["seq"], len(raw) == WriterState.WIDTH


def _read_slots(path, writer, reads=None):
    """(epoch, rseq_high, seq, fixed) from the two slots: the whole slot with
    the higher write sequence wins. A primary written by a whole-file writer
    (no `ck`) wins outright: it was written after any in-place update. Raises
    ValueError when no slot is whole and belongs to `writer`."""
    got = []
    for p in (path, path + ".alt"):
        try:
            with open(p, "rb") as f:
                raw = f.read(WriterState.WIDTH * 4)
        except OSError:
            continue
        if reads is not None:
            reads.saw(p)                  # both slots: either one sets the anchor
        r = _parse_slot(raw, writer)
        if r is not None:
            got.append((p, r))
    if not got:
        raise ValueError("writer state file does not belong to " + writer)
    if got[0][0] == path and got[0][1][2] == -1:
        return got[0][1]
    epoch = got[0][1][0]
    same = [r for _p, r in got if r[0] == epoch and r[2] >= 0]
    best = max(same or [got[0][1]], key=lambda r: r[2])
    fixed = all(r[3] for _p, r in got) and len(got) == 2
    return best[0], best[1], best[2], fixed


def read_anchor(path, writer, reads=None):
    """Verify's reader of a writer anchor: (epoch, rseq_high). Raises
    ValueError when unreadable. With `reads`, every slot actually opened is
    collected as a record path."""
    e, hi, _seq, _fixed = _read_slots(path, writer, reads)
    return e, hi


def make_frame(epoch, rseq, kind, fields, req_id=None):
    fr = {"t": "rec/1", "epoch": epoch, "rseq": rseq, "kind": kind, "f": fields}
    if req_id is not None:
        fr["req_id"] = req_id
    return canon(fr)


class SinkClient:
    """Reference writer client (PROTOCOL.md section 3). One connection; one
    frame out, one reply in. Raises OSError when the sink is unreachable, so
    the caller spools (PROTOCOL.md section 5)."""

    def __init__(self, sock_path, timeout=5.0):
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.s.settimeout(timeout)
        self.s.connect(sock_path)

    def send_frame(self, frame):
        self.s.send(frame)
        reply = self.s.recv(FRAME_MAX)
        if not reply:
            raise ConnectionError("sink closed the connection (admission refused?)")
        return json.loads(reply.decode("ascii"))

    def close(self):
        self.s.close()


def spool_name(writer, epoch, rseq):
    return "%s-%s-%020d.frame" % (writer, epoch, rseq)


# Derived from the writer registry, never spelled again: a writer that is not
# registered has no admissible records, so it can have no spool frames, and a
# writer added to the registry gets its spool frames recognised with no second
# edit here. A hand-written alternation would be a name list that drifts.
SPOOL_RE = re.compile(r"^(" + "|".join(sorted(WRITERS)) + r")-([0-9a-f]{32})-(\d{20})\.frame\Z")


class Reads:
    """The paths a verifier READ a registered writer's records from, collected
    BY THE READERS THEMSELVES as they read.

    This exists so that the set of paths whose write permissions decide
    whether the record can be trusted is derived from the act of reading the
    record, not from a list someone maintains beside it. A path can only
    reach the verdict by being read here as a registered writer's record, and
    that same act puts it in the protected set; a record store added later is
    therefore covered by construction, and one that is never read cannot
    affect the verdict and does not need covering.

    `saw` takes a file; `saw_dir` takes a directory that was read AS a record
    store (listed for a writer's frames, or given as a writer's state
    directory), so an empty one is still covered: deleting a pending frame
    from it is a loss even though there is no file to stat.

    What this deliberately does NOT collect is the agent's own ev ledger.
    That exclusion is structural rather than an omission: ev has no writer in
    the schema registry, and the agent must be able to write it."""

    def __init__(self):
        self.files, self.dirs = [], []

    def saw(self, path):
        self.files.append(path)
        return path

    def saw_dir(self, path):
        self.dirs.append(path)
        return path

    def record_paths(self):
        """(files, directories): every collected file, and every collected
        directory plus the directory that directly contains each file. A
        directory's write bit decides who may replace or unlink a record in
        it, so it carries the same claim as the record."""
        files = list(dict.fromkeys(self.files))
        dirs = list(dict.fromkeys(
            self.dirs + [os.path.dirname(os.path.abspath(f)) for f in files]))
        return files, dirs

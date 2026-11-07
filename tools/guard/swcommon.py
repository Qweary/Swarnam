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
                    "session": ("strn", 64), **_CLIENT},
              "feed": {"mode", "principal", "minion_claim", "session", "run_id", "client"},
              "argv": {"cmd"}, "opt": {"client"}, "reserve": True},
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
                              "runner-restart", "client-signal"),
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
                             "io_errors": _I},
                       "feed": "*", "opt": {"io_errors"}, "reserve": True},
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

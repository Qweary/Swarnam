#!/usr/bin/env python3
"""
swwindow.py -- the engagement window (s4e3 W1, W2, W3; design
S4E-DESIGN-ENGAGEMENT-END.md sections 3.1 to 3.4).

ONE implementation of the window predicate. Every Swarnam process that needs
to know whether the window is closed calls `evaluate()` / `expired()` here and
computes nothing of its own (sw-guard apply, window-close, window-extend,
status, watchdog and verify facts as root; the runner and the sink in their
own units). Nothing inside the exec or agent views ever reads the token: it is
bound into no view (FM5); exec learns its deadline only from its START record
and from the cgroup it is in.

The token is `/run/swarnam/window.json`, root-owned 0644, minted by apply from
the operator's `site.yaml` (`window_start`, `window_end`; D-E6-A: one source of
truth, roe-lint stays frozen). `end_wall` is ABSOLUTE, never a duration, so a
re-apply after a reboot re-mints the same end and cannot move it.

States: OPEN, CLOSING, CLOSED, and ABSENT (D-E1-A: no window declared; loud,
never refused). A MISSING or UNPARSEABLE token file is not ABSENT: it is
expired (fail closed). ABSENT is a token apply wrote on purpose, saying the
operator declared nothing.

    expired(token) :=
        token is missing or unparseable                                  # fail closed
     or token.state == "CLOSED"
     or wall_high() >= token.end_wall                                    # wall arm, monotonised
     or (boot_id() == token.boot_id and boottime_ns() >= token.end_boot_ns)  # boottime arm
     or boot_id() != token.boot_id                                       # token outlived its boot

`skew_s` bounds REPORTING only (D-E4-A): a disagreement between the two arms
beyond it is counted (`window_clock_disagree`) and the close still follows
whichever arm says expired. There is no knob that can postpone a close.

`wall_high()` is a monotone high-water of the realtime clock, kept in
`/run/swarnam/window.high` in exactly the two-slot, fixed-width, written-in-
place form `swcommon.WriterState` already uses (the value rides in the
`rseq_high` slot, writer label `window_high`). No second durable-counter
format exists.

Value-free: no addresses, hostnames or tokens.
"""

import calendar
import ctypes
import datetime
import errno
import json
import os
import re
import secrets
import time

import swcommon as C

TOKEN_NAME = "window.json"
HIGH_NAME = "window.high"
HIGH_WRITER = "window_high"           # writer label inside the WriterState slots
STATES = ("OPEN", "CLOSING", "CLOSED", "ABSENT")
SKEW_S = 120
TOKEN_MAX = 8192
UTC_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z\Z")


class WindowError(Exception):
    pass


# ─────────────────────────────── time forms ────────────────────────────────

def parse_utc(v, field="window"):
    """Epoch seconds from an absolute UTC instant. Accepted: a string in the
    one form `YYYY-MM-DDTHH:MM:SSZ`, or the timezone-aware UTC datetime YAML
    makes of that same unquoted text. A naive datetime (no zone) or any other
    offset is refused, so a local time can never be read as UTC."""
    if isinstance(v, datetime.datetime):
        off = v.utcoffset()
        if off is None:
            raise WindowError("%s has no zone; write it as UTC with a literal Z" % field)
        if off != datetime.timedelta(0):
            raise WindowError("%s is not UTC; write it with a literal Z" % field)
        if v.microsecond:
            raise WindowError("%s must be second precision" % field)
        return calendar.timegm(v.utctimetuple())
    if not isinstance(v, str):
        raise WindowError("%s must be a UTC instant YYYY-MM-DDTHH:MM:SSZ" % field)
    m = UTC_RE.match(v)
    if not m:
        raise WindowError("%s %r is not YYYY-MM-DDTHH:MM:SSZ (UTC, Z suffix only)" % (field, v[:40]))
    try:
        dt = datetime.datetime(*(int(x) for x in m.groups()))
    except ValueError:
        raise WindowError("%s %r is not a real instant" % (field, v[:40]))
    return calendar.timegm(dt.utctimetuple())


def fmt_utc(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(t)))


def fmt_remaining(s):
    if s is None:
        return "n/a"
    if s <= 0:
        return "EXPIRED"
    s = int(s)
    return "%dh%02dm" % (s // 3600, (s % 3600) // 60)


def declared(site):
    """(start, end) epoch seconds from a loaded site.yaml mapping, or None when
    the operator declared no window (both keys absent or null). Raises
    WindowError for a half-declared or malformed window: a typo must not read
    as 'no window' (the key-closed rule, applied to values)."""
    s, e = site.get("window_start"), site.get("window_end")
    if s is None and e is None:
        return None
    if s is None or e is None:
        raise WindowError("window_start and window_end are declared together or not at all")
    start, end = parse_utc(s, "window_start"), parse_utc(e, "window_end")
    if end <= start:
        raise WindowError("window_end must be later than window_start")
    return start, end


# ──────────────────────────────── clocks ───────────────────────────────────

def boottime_ns():
    """CLOCK_BOOTTIME: counts suspended time (CLOCK_MONOTONIC does not)."""
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def boot_id():
    return C.boot_id()


# In-process high-water: never observed backwards. Keyed by the durable
# record's WriterState epoch, so the operator's re-base (window-extend after a
# forward clock step, FM2; `rebase_high`) is honoured by a long-lived process
# once the token it evaluates names the new epoch, and by nothing else.
_SEEN_HIGH = {"epoch": None, "val": 0}


def high_path(run_dir):
    return os.path.join(run_dir, HIGH_NAME)


def read_high_rec(run_dir, reads=None):
    """(epoch, value) of the durable high-water; (None, 0) when it is absent
    or unreadable. `reads` (a swcommon.Reads) collects every slot opened."""
    try:
        e, hi, _s, _f = C._read_slots(high_path(run_dir), HIGH_WRITER, reads)
        return e, hi
    except (OSError, ValueError):
        return None, 0


def read_high(run_dir, reads=None):
    return read_high_rec(run_dir, reads)[1]


def wall_high(run_dir, now=None, persist=True, base_epoch=None, reads=None):
    """max(realtime now, the greatest realtime ever observed). Setting the
    clock back therefore cannot un-expire a window. The durable high-water is
    raised in place (WriterState) when this process may write it; a process
    that may not (the runner, the sink) still folds the durable value and its
    own in-process high-water, so it never observes time going backwards.

    base_epoch: the `high_epoch` of the token being evaluated. Only when it
    names the durable record's CURRENT epoch, and this process's memory was
    taken under another epoch, is that memory dropped: the operator re-based
    the high-water (`rebase_high`, window-extend only) and minted this token
    under the new base. A deleted or rewritten high-water file alone changes
    nothing here; the durable value is always folded."""
    t = int(time.time() if now is None else now)
    e, durable = read_high_rec(run_dir, reads)
    if base_epoch is not None and e == base_epoch and _SEEN_HIGH["epoch"] != e:
        _SEEN_HIGH["val"] = 0
    if e is not None:
        _SEEN_HIGH["epoch"] = e
    val = max(t, durable, _SEEN_HIGH["val"])
    _SEEN_HIGH["val"] = val
    if persist and t > durable:
        try:
            ws = C.WriterState(high_path(run_dir), HIGH_WRITER)
            if t > ws.rseq_high:
                ws.rseq_high = t
                ws._persist()
            if e is None:
                _SEEN_HIGH["epoch"] = ws.epoch      # created just now: mint names it
            os.chmod(high_path(run_dir), 0o644)
            os.chmod(high_path(run_dir) + ".alt", 0o644)
        except (OSError, ValueError):
            pass                              # read-only for this uid: folded above
    return val


def rebase_high(run_dir, now=None):
    """FM2's recovery (Shielding FBA-9): the operator's window-extend, a root
    act, re-bases the high-water to the realtime clock NOW, as a NEW WriterState
    epoch (both slots rewritten whole). Returns (old_value, new_epoch). Called
    by nothing else: a clock set back still cannot un-expire anything, because
    no other path lowers the durable value and `wall_high` drops a process's
    memory only for a token minted under the new epoch. It never delays a
    close (D-E4-A): the window it serves is minted right after, from the end
    the operator declared, against this same base."""
    t = int(time.time() if now is None else now)
    _oe, old = read_high_rec(run_dir)
    ws = C.WriterState(high_path(run_dir), HIGH_WRITER)
    ws.epoch, ws.rseq_high = secrets.token_hex(16), t
    ws._create()
    for p in (high_path(run_dir), high_path(run_dir) + ".alt"):
        os.chmod(p, 0o644)
    _SEEN_HIGH.update(epoch=ws.epoch, val=t)
    return old, ws.epoch


def high_ahead_s(run_dir, now=None):
    """How far the durable high-water leads the realtime clock, in seconds,
    when that lead exceeds SKEW_S (a forward step absorbed: FM2's cause, shown
    on the apply and status lines); 0 otherwise. Reporting only."""
    t = time.time() if now is None else now
    lead = int(read_high(run_dir) - t)
    return lead if lead > SKEW_S else 0


# ──────────────────────────────── token ────────────────────────────────────

def token_path(run_dir):
    return os.path.join(run_dir, TOKEN_NAME)


def paths(run_dir):
    """The token and the two high-water slots, for the cross-uid walk roots
    and the ns_join probe (FM5: present inside no view). NOT the set verify
    grades for who may move the leash: that set is DERIVED from the paths the
    readers below actually open (`reads`, a swcommon.Reads), plus each one's
    directory, and graded with the record_perms predicate (Shielding FBA-3)."""
    return [token_path(run_dir), high_path(run_dir), high_path(run_dir) + ".alt"]


def mint(run_dir, decl, now=None, source="site.yaml"):
    """The token dict for a declared window (decl = (start, end)) or None for
    ABSENT. Not written here (the caller writes it as root, 0644)."""
    wh = wall_high(run_dir, now)
    bn = boottime_ns()
    tok = {"window_id": secrets.token_hex(16), "apply_wall": fmt_utc(wh), "apply_boot_ns": bn,
           "boot_id": boot_id(), "skew_s": SKEW_S, "source": source,
           # the high-water base this token was minted under (wall_high)
           "high_epoch": _SEEN_HIGH["epoch"]}
    if decl is None:
        tok.update(state="ABSENT", start_wall=None, end_wall=None, end_boot_ns=None)
        return tok
    start, end = decl
    tok.update(start_wall=fmt_utc(start), end_wall=fmt_utc(end),
               end_boot_ns=bn + max(0, end - wh) * 1000000000,
               state="CLOSED" if end <= wh else "OPEN")
    return tok


def valid_token(tok):
    if not isinstance(tok, dict) or tok.get("state") not in STATES:
        return False
    if not isinstance(tok.get("boot_id"), str):
        return False
    if tok["state"] == "ABSENT":
        return True
    if tok["state"] == "CLOSED" and tok.get("end_wall") is None:
        return True                       # a close written over a missing token
    try:
        parse_utc(tok.get("end_wall"), "end_wall")
    except WindowError:
        return False
    eb = tok.get("end_boot_ns")
    return isinstance(eb, int) and not isinstance(eb, bool) and eb >= 0


def read_token(run_dir=None, path=None, reads=None):
    """The token dict, or None when missing or unparseable (fail closed).
    `reads` collects the path when it was opened."""
    p = path or token_path(run_dir)
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        if reads is not None:
            reads.saw(p)
        try:
            raw = os.read(fd, TOKEN_MAX + 1)
        finally:
            os.close(fd)
        if len(raw) > TOKEN_MAX:
            return None
        tok = json.loads(raw.decode("ascii"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    return tok if valid_token(tok) else None


def evaluate(tok, run_dir, now=None, persist=True, reads=None):
    """The window predicate, with its reasons. Returns a dict:
      expired: bool        (THE answer; every process acts on this)
      state:   OPEN|CLOSING|CLOSED|ABSENT|MISSING
      arms:    the clauses that fired (missing, closed, wall, boottime, boot_changed)
      end_wall: epoch seconds or None
      remaining_s: seconds to end_wall by wall_high (None when no end)
      disagree: True when both arms are computable and differ by more than skew_s
    skew_s never changes `expired`."""
    if tok is None:
        return {"expired": True, "state": "MISSING", "arms": ["missing"], "end_wall": None,
                "remaining_s": None, "disagree": False}
    if tok["state"] == "ABSENT":
        return {"expired": False, "state": "ABSENT", "arms": [], "end_wall": None,
                "remaining_s": None, "disagree": False}
    if tok.get("end_wall") is None:       # CLOSED with no known end (valid_token)
        return {"expired": True, "state": "CLOSED", "arms": ["closed"], "end_wall": None,
                "remaining_s": None, "disagree": False}
    end = parse_utc(tok["end_wall"], "end_wall")
    wh = wall_high(run_dir, now, persist, base_epoch=tok.get("high_epoch"), reads=reads)
    arms = []
    if tok["state"] == "CLOSED":
        arms.append("closed")
    if wh >= end:
        arms.append("wall")
    same_boot = boot_id() == tok["boot_id"]
    disagree = False
    if same_boot:
        bn = boottime_ns()
        if bn >= tok["end_boot_ns"]:
            arms.append("boottime")
        wall_left = end - wh
        boot_left = (tok["end_boot_ns"] - bn) / 1e9
        disagree = abs(wall_left - boot_left) > int(tok.get("skew_s", SKEW_S))
    else:
        arms.append("boot_changed")
    return {"expired": bool(arms), "state": tok["state"], "arms": arms, "end_wall": end,
            "remaining_s": end - wh, "disagree": disagree}


def expired(tok, run_dir, now=None):
    return evaluate(tok, run_dir, now)["expired"]


def state_of(ev):
    """The one word a heartbeat or a status line carries."""
    if ev["state"] in ("ABSENT",):
        return "ABSENT"
    if ev["expired"]:
        return "CLOSED"
    return ev["state"] if ev["state"] in STATES else "CLOSED"


# ─────────────────────────── runner admission (W3) ─────────────────────────

def admit(ev, tmo_s, recurring, wired=True):
    """What the runner does with one run/session request, decided here once.

    ev: evaluate() result (ignored when wired is False: a runner config with
        no token path, i.e. an apply that predates the window, reads ABSENT).
    tmo_s: requested timeout in seconds; 0 means unbounded.
    recurring: the request is recurring or persistent (a session, or an
        unbounded run).
    Returns {"refuse": bool, "deadline_s": float|None (relative), "fields":
    START fields}. The ONE refusal (design 3.4): the window is closed and the
    request is recurring or persistent. A bounded one-shot is never refused
    and is never clamped to an end that has already passed."""
    if not wired or ev["state"] == "ABSENT":
        return {"refuse": False, "deadline_s": float(tmo_s) if tmo_s else None,
                "fields": {"window_end": None, "window_clamped": False, "window_absent": True}}
    end_s = fmt_utc(ev["end_wall"]) if ev["end_wall"] is not None else None
    if ev["expired"]:
        if recurring:
            return {"refuse": True, "deadline_s": None,
                    "fields": {"window_end": end_s, "window_clamped": False, "window_absent": False}}
        return {"refuse": False, "deadline_s": float(tmo_s),
                "fields": {"window_end": end_s, "window_clamped": False, "window_absent": False}}
    remaining = max(0.0, float(ev["remaining_s"]))
    requested = float(tmo_s) if tmo_s else float("inf")
    eff = min(requested, remaining)
    return {"refuse": False, "deadline_s": eff,
            "fields": {"window_end": end_s, "window_clamped": eff < requested, "window_absent": False}}


# ───────────────────────── Tier B timerfds (ctypes) ────────────────────────
# Python's stdlib has no timerfd binding. CLOCK_*_ALARM needs CAP_WAKE_ALARM;
# measured on this kernel as an unprivileged process both return EPERM, and
# neither the runner (CAP_SETUID, CAP_SETGID) nor the sink (no capability)
# holds it. So each arm falls back to the non-ALARM clock of the same base
# (BOOTTIME still counts suspended time and fires on resume; it does not WAKE
# the machine, which only PID 1's sw-window.timer can). Which clock is armed is
# reported (`armed`), never assumed.

CLOCK_REALTIME, CLOCK_BOOTTIME, CLOCK_REALTIME_ALARM, CLOCK_BOOTTIME_ALARM = 0, 7, 8, 9
TFD_TIMER_ABSTIME, TFD_TIMER_CANCEL_ON_SET = 1, 2


class _ts(ctypes.Structure):
    _fields_ = [("tv_sec", ctypes.c_long), ("tv_nsec", ctypes.c_long)]


class _its(ctypes.Structure):
    _fields_ = [("it_interval", _ts), ("it_value", _ts)]


_libc = None


def _lib():
    global _libc
    if _libc is None:
        _libc = ctypes.CDLL(None, use_errno=True)
    return _libc


def _create(clocks):
    """(fd, name) for the first clock that can be created, else (None, 'none')."""
    for cid, name in clocks:
        fd = _lib().timerfd_create(cid, os.O_CLOEXEC | os.O_NONBLOCK)
        if fd >= 0:
            return fd, name
    return None, "none"


def _arm(fd, ns_abs, flags):
    its = _its(_ts(0, 0), _ts(int(ns_abs // 1000000000), int(ns_abs % 1000000000)))
    if _lib().timerfd_settime(fd, flags, ctypes.byref(its), None) != 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))


class Timers:
    """The two Tier B timers of one long-lived Swarnam process. `fds()` go on
    the process's own selector; `ready(fd)` returns 'fired', 'cancelled'
    (TFD_TIMER_CANCEL_ON_SET: the realtime clock was set discontinuously; the
    caller counts it in window_clock_disagree and re-evaluates), or None.
    `alarm=False` skips the ALARM clocks (a test aid; production tries them
    first and reports which one it got)."""

    def __init__(self, alarm=True, cancel_on_set=True):
        self.alarm, self.cancel_on_set = alarm, cancel_on_set
        self.boot_fd = self.wall_fd = None
        self.armed = {"boot": "none", "wall": "none"}
        self.cancelled = 0

    def _clocks(self, base):
        if base == "boot":
            cl = [(CLOCK_BOOTTIME, "boottime")]
            if self.alarm:
                cl.insert(0, (CLOCK_BOOTTIME_ALARM, "boottime_alarm"))
        else:
            cl = [(CLOCK_REALTIME, "realtime")]
            if self.alarm:
                cl.insert(0, (CLOCK_REALTIME_ALARM, "realtime_alarm"))
        return cl

    def close(self):
        for fd in (self.boot_fd, self.wall_fd):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
        self.boot_fd = self.wall_fd = None
        self.armed = {"boot": "none", "wall": "none"}

    def arm(self, tok):
        """Arm both timers from a token. Returns the new fds (the caller
        re-registers them). An ABSENT or missing token arms nothing."""
        self.close()
        if tok is None or tok.get("state") == "ABSENT":
            return []
        try:
            end = parse_utc(tok["end_wall"], "end_wall")
        except WindowError:
            return []
        if boot_id() == tok.get("boot_id"):
            self.boot_fd, self.armed["boot"] = _create(self._clocks("boot"))
            if self.boot_fd is not None:
                try:
                    _arm(self.boot_fd, tok["end_boot_ns"], TFD_TIMER_ABSTIME)
                except OSError:
                    os.close(self.boot_fd)
                    self.boot_fd, self.armed["boot"] = None, "none"
        self.wall_fd, self.armed["wall"] = _create(self._clocks("wall"))
        if self.wall_fd is not None:
            fl = TFD_TIMER_ABSTIME | (TFD_TIMER_CANCEL_ON_SET if self.cancel_on_set else 0)
            try:
                _arm(self.wall_fd, end * 1000000000, fl)
            except OSError:
                os.close(self.wall_fd)
                self.wall_fd, self.armed["wall"] = None, "none"
        return self.fds()

    def fds(self):
        return [fd for fd in (self.boot_fd, self.wall_fd) if fd is not None]

    def ready(self, fd):
        try:
            os.read(fd, 8)
            return "fired"
        except BlockingIOError:
            return None
        except OSError as e:
            if e.errno == errno.ECANCELED:
                self.cancelled += 1
                return "cancelled"
            raise

    def label(self):
        """One token for a heartbeat: '<boot clock>+<wall clock>'."""
        return "%s+%s" % (self.armed["boot"], self.armed["wall"])

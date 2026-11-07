#!/usr/bin/env python3
"""
sw-sinkd.py -- the s4e command-log sink (unit C2).

The sink is the only process that writes the chain. Writers (runner, tracer,
flow logger, DNS logger) connect over an AF_UNIX SOCK_SEQPACKET socket and are
ADMITTED BY WHO THEY ARE, not by what they say: the peer's uid AND its exact
leaf cgroup must match one row of the writers table (S-FIB-5, FIB-R3-1). The
cgroup is read through the peer pidfd (SO_PEERPIDFD), and the pidfd is
re-checked live after the read, so a pid reused between the two reads cannot
be admitted. The liveness check polls the pidfd (readable once the process
has exited), which needs no permission over the peer, so a sink running as
its own account (swsink) admits writers of other uids (Shielding F3); a
signal-0 check would get EPERM across uids and admit nobody. A process in a child cgroup of an admitted writer (every runner
child) is NOT admitted: the match is exact, never a prefix.

For every admitted frame the sink:
  1. validates it against the closed schema in swcommon.py (default-deny:
     unknown frame type, kind or field is refused);
  2. re-serializes it into the canonical line, stamping the identity fields
     itself (necromancer, minion, writer, chain_id, lineno, prev, ts, v);
     a writer cannot supply any of them;
  3. splits the line into the feed projection and the local rest, hashed
     separately (AF6), and chains it by `prev`;
  4. appends with one write(), fsyncs, and only then acks.
Idempotent on (writer, epoch, rseq) (A5.4): an identical re-arrival is
acked with dup=1 and counted; different bytes under a seen key are appended
and flagged altered_dup=1, which verify grades FAIL.

Storage (D8-A, FIB-A-5): when free space on the log filesystem would fall
below the metadata reserve, only reserve-eligible kinds are appended; the rest
get nak `reserve` so the writer counts or spools them. The sink never refuses
an admitted writer's reserve-eligible record while a byte can be written.

Wire protocol: tools/guard/PROTOCOL.md. Exit codes: 0 clean stop, 1 startup
FAIL (one `SW-SINK verdict=FAIL ...` line), 3 usage.
"""

import argparse
import errno
import json
import os
import select
import selectors
import signal
import socket
import struct
import sys
import time

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, HERE)
import swcommon as C  # noqa: E402

VERSION = "s4e2-1"
CHAIN = "chain.jsonl"
SINK_STATE = "sink.state"


def die(reason):
    print("SW-SINK verdict=FAIL reason=%s" % reason.replace(" ", "_")[:160])
    sys.stdout.flush()
    sys.exit(1)


# ─────────────────────────────── configuration ─────────────────────────────

def load_config(path):
    with open(path, "rb") as f:
        cfg = json.loads(f.read().decode("utf-8"))
    if not isinstance(cfg, dict):
        die("config_not_a_mapping")
    allowed = {"necromancer_id", "machine_label", "swarm", "launch_session",
               "launch_state_path", "feed_argv", "hb_s", "reserve_bytes", "writers",
               "window_token"}
    extra = sorted(set(cfg) - allowed)
    if extra:
        die("config_unknown_key:" + extra[0])
    for k in ("necromancer_id", "machine_label", "swarm"):
        if not C.valid_label(cfg.get(k)):              # FIB-A-4
            die("config_bad_label:" + k)
    if "launch_session" in cfg and not C.valid_label(cfg["launch_session"]):
        die("config_bad_label:launch_session")
    if cfg.get("feed_argv", "digest") not in ("full", "digest"):
        die("config_bad_feed_argv")
    wt = cfg.get("window_token")
    if wt is not None and not (isinstance(wt, str) and wt.startswith("/")):
        die("config_bad_window_token")
    writers = cfg.get("writers")
    if not isinstance(writers, list) or not writers:
        die("config_no_writers")
    table = {}
    for w in writers:
        if not isinstance(w, dict) or set(w) != {"name", "uid", "cgroup"}:
            die("config_bad_writer_row")
        if w["name"] not in C.WRITERS:
            die("config_unknown_writer:" + str(w["name"])[:20])
        if not isinstance(w["uid"], int) or not isinstance(w["cgroup"], str) \
                or not w["cgroup"].startswith("/"):
            die("config_bad_writer_row:" + w["name"])
        key = (w["uid"], w["cgroup"])
        if key in table:
            die("config_duplicate_writer_identity")
        table[key] = w["name"]
    cfg["_table"] = table
    cfg["_writers_digest"] = C.sha256_hex(C.canon(sorted(
        [[n, u, g] for (u, g), n in table.items()])))
    return cfg


# ─────────────────────────────── peer admission ────────────────────────────

def _pid_from_pidfd(pidfd):
    with open("/proc/self/fdinfo/%d" % pidfd) as f:
        for line in f:
            if line.startswith("Pid:"):
                return int(line.split()[1])
    return -1


def _leaf_cgroup(pid):
    with open("/proc/%d/cgroup" % pid) as f:
        for line in f:
            if line.startswith("0::"):
                return line[3:].strip()
    return None


def pidfd_alive(pidfd):
    """True while the process the pidfd names has not exited. poll(2) on a
    pidfd reports POLLIN once it exits; unlike pidfd_send_signal(fd, 0) it
    needs no permission over the target, so it holds across uids (F3)."""
    p = select.poll()
    p.register(pidfd, select.POLLIN)
    for fd, ev in p.poll(0):
        if fd == pidfd and ev & (select.POLLIN | select.POLLHUP | select.POLLERR | select.POLLNVAL):
            return False
    return True


def peer_identity(conn):
    """(uid, leaf_cgroup, method) or raises. pidfd path first; the peercred
    fallback re-reads the pid's start state to narrow the reuse race and is
    labelled in sink_start so a reader knows which held."""
    cred = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    pid, uid, _gid = struct.unpack("3i", cred)
    try:
        pidfd = conn.getsockopt(socket.SOL_SOCKET, C.SO_PEERPIDFD)
    except OSError:
        pidfd = None
    if pidfd is not None and pidfd >= 0:
        try:
            ppid = _pid_from_pidfd(pidfd)
            if ppid <= 0:
                raise PermissionError("peer exited before admission")
            cg = _leaf_cgroup(ppid)
            # Liveness re-check: the pidfd pins the process identity; it is
            # still alive (so the cgroup read above was of the peer, not of a
            # pid reused after it exited) exactly when it is not readable.
            if not pidfd_alive(pidfd):
                raise PermissionError("peer exited during admission")
            return uid, cg, "pidfd"
        finally:
            os.close(pidfd)
    with open("/proc/%d/stat" % pid) as f:
        start1 = f.read().rsplit(")", 1)[1].split()[19]
    cg = _leaf_cgroup(pid)
    with open("/proc/%d/stat" % pid) as f:
        start2 = f.read().rsplit(")", 1)[1].split()[19]
    if start1 != start2:
        raise PermissionError("peer pid reused during admission")
    return uid, cg, "peercred"


# ─────────────────────────────────── chain ─────────────────────────────────

class Chain:
    """Append-only canonical chain in <log_dir>/chain.jsonl."""

    def __init__(self, log_dir, cfg):
        self.dir, self.cfg = log_dir, cfg
        self.path = os.path.join(log_dir, CHAIN)
        self.lineno, self.head, self.torn = 0, C.GENESIS, False
        self.unterminated = 0   # bytes of a fragment a short write left (FIX-5)
        self.seen = {}          # (writer, epoch, rseq) -> writer-payload digest
        self.chain_id = None
        self._load_state()
        self._scan()
        self.fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o640)
        if self.torn:
            # A crash between write() and fsync left a partial line. Never
            # truncate: terminate it, and say so in sink_start (verify grades
            # it `incomplete`, DEGRADED, not a chain break).
            os.write(self.fd, b"\n")
            os.fsync(self.fd)
        self.own = C.WriterState(os.path.join(log_dir, SINK_STATE + ".writer"), "sink")
        self.counts = {"dup_suppressed": 0, "altered_dup": 0, "refused_peers": 0,
                       "refused_frames": 0, "reserve_refused": 0, "io_errors": 0}

    def _load_state(self):
        p = os.path.join(self.dir, SINK_STATE)
        if os.path.exists(p):
            with open(p, "rb") as f:
                st = json.loads(f.read().decode("ascii"))
            if not C.EPOCH_RE.match(str(st.get("chain_id", ""))):
                die("sink_state_bad_chain_id")
            self.chain_id = st["chain_id"]
        else:
            if os.path.exists(self.path) and os.path.getsize(self.path) > 0:
                die("chain_present_without_sink_state")
            self.chain_id = C.secrets.token_hex(16)          # FIB-A-3: 128-bit random
            tmp = p + ".tmp"
            # 0600: the sink is the only reader, and nothing in the log
            # directory is world readable by default (GEIGER GF-2 sweep).
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            try:
                os.write(fd, C.canon({"chain_id": self.chain_id}) + b"\n")
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp, p)

    def _scan(self):
        if not os.path.exists(self.path):
            return
        with open(self.path, "rb") as f:
            data = f.read()
        if data and not data.endswith(b"\n"):
            self.torn = True
        for raw in data.split(b"\n"):
            if not raw:
                continue
            try:
                rec = json.loads(raw.decode("ascii"))
                proj, rest = rec["proj"], rec["rest"]
                _, _, lh = C.line_hash_of(proj, rest)
                if lh != rec["line_hash"]:
                    continue        # verify reports it; the sink keeps extending
            except (ValueError, KeyError, UnicodeDecodeError):
                continue
            self.lineno = max(self.lineno, int(proj.get("lineno", 0)))
            self.head = rec["line_hash"]
            key = (proj.get("writer"), proj.get("epoch"), proj.get("rseq"))
            if "wd" in rest:
                self.seen.setdefault(key, rest["wd"])

    def _minion(self):
        sess = self.cfg.get("launch_session", "none")
        p = self.cfg.get("launch_state_path")
        if p:
            try:
                with open(p) as f:
                    s = f.read(128).strip()
                sess = s if C.valid_label(s) else "invalid"
            except OSError:
                sess = "none"
        return "%s/%s/%s" % (self.cfg["swarm"], self.cfg["machine_label"], sess)

    def _line(self, writer, epoch, rseq, kind, req_id, fields, altered, wd):
        fp, fr = C.split_projection(writer, kind, fields, self.cfg.get("feed_argv", "digest"))
        lineno = self.lineno + 1
        proj = {"v": C.FORMAT_V, "chain_id": self.chain_id, "lineno": lineno,
                "prev": self.head, "necromancer": self.cfg["necromancer_id"],
                "minion": self._minion(), "writer": writer, "epoch": epoch, "rseq": rseq,
                "req_id": req_id, "kind": kind, "ts": C.utc_now(),
                "feed_argv": self.cfg.get("feed_argv", "digest"), "f": fp}
        if altered:
            proj["altered_dup"] = True
        rest = {"f": fr, "wd": wd, "mono_ns": time.monotonic_ns(), "boot": C.boot_id()}
        line, lh = C.render_line(proj, rest)
        return lineno, lh, line + b"\n"

    def _write_line(self, data, terminates=False):
        """One write(). A short write (ENOSPC partway through the line)
        leaves a fragment, remembered in `unterminated`; `terminates` says
        the data begins with the newline that ends an earlier fragment."""
        n = os.write(self.fd, data)
        if n != len(data):
            if n > 0:
                self.unterminated = (n - 1) if terminates else self.unterminated + n
            raise OSError(errno.ENOSPC, "short write")

    def _sync(self):
        """fsync once, retry once; a failure is counted, never un-advances a
        line that is already in the file (Detection FIX-5)."""
        for _ in (1, 2):
            try:
                os.fsync(self.fd)
                return True
            except OSError:
                self.counts["io_errors"] += 1
        return False

    def _terminate_fragment(self):
        """FIX-5: a short write left an unterminated fragment. Terminate it
        and write `sink_torn` directly behind it in the same write(), so
        verify reads the pair as `incomplete`, never a chain break."""
        r = self.own.next_rseq()
        fields = {"after_lineno": self.lineno, "fragment_bytes": self.unterminated}
        wd = C.sha256_hex(C.canon({"kind": "sink_torn", "req_id": None, "f": fields}))
        lineno, lh, data = self._line("sink", self.own.epoch, r, "sink_torn", None, fields, False, wd)
        try:
            self._write_line(b"\n" + data, terminates=True)
        except OSError:
            self._give_back(r)
            raise
        self.unterminated = 0
        self.lineno, self.head = lineno, lh
        self.seen.setdefault(("sink", self.own.epoch, r), wd)
        self._sync()

    def append(self, writer, epoch, rseq, kind, req_id, fields, altered=False):
        if self.unterminated:
            self._terminate_fragment()
        wd = C.sha256_hex(C.canon({"kind": kind, "req_id": req_id, "f": fields}))
        lineno, lh, data = self._line(writer, epoch, rseq, kind, req_id, fields, altered, wd)
        self._write_line(data)
        # The whole line is in the file: advance now, whatever fsync says, so a
        # resend after io_error is a dup of this line, never a second line
        # under the same lineno (Detection FIX-5).
        self.lineno, self.head = lineno, lh
        self.seen.setdefault((writer, epoch, rseq), wd)
        if not self._sync():
            raise OSError(errno.EIO, "fsync failed after a complete write")
        return lineno, lh, len(data)

    def _give_back(self, r):
        """A sink record that landed nowhere gives its rseq back, so verify
        reads no hole claiming a record was lost (the runner does the same
        for a heartbeat). Only the latest rseq can be given back."""
        if r == self.own.rseq_high and ("sink", self.own.epoch, r) not in self.seen:
            self.own.rseq_high -= 1
            try:
                self.own._persist()
            except OSError:
                pass

    def own_record(self, kind, fields):
        if self.unterminated:
            self._terminate_fragment()
        r = self.own.next_rseq()
        try:
            return self.append("sink", self.own.epoch, r, kind, None, fields)
        except OSError:
            self._give_back(r)
            raise

    def free_bytes(self):
        st = os.statvfs(self.dir)
        return st.f_bavail * st.f_frsize


# ─────────────────────────────── frame handling ────────────────────────────

def nak(why, fr=None):
    out = {"t": "nak/1", "why": why}
    if isinstance(fr, dict):
        for k in ("epoch", "rseq"):
            if k in fr and isinstance(fr[k], (str, int)):
                out[k] = fr[k]
    return C.canon(out)


def handle_frame(chain, writer, raw):
    """Returns reply bytes. Never raises on client input."""
    if len(raw) >= C.FRAME_MAX:
        return nak("frame_too_big")
    if b"\x00" in raw:
        return nak("nul")
    try:
        fr = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return nak("not_json")
    if not isinstance(fr, dict):
        return nak("not_object")
    if fr.get("t") not in C.FRAME_TYPES:
        return nak("unknown_type", fr)
    extra = set(fr) - {"t", "epoch", "rseq", "kind", "req_id", "f"}
    if extra:
        return nak("unknown_frame_key:" + sorted(extra)[0][:32], fr)
    epoch, rseq, kind = fr.get("epoch"), fr.get("rseq"), fr.get("kind")
    if not isinstance(epoch, str) or not C.EPOCH_RE.match(epoch):
        return nak("bad_epoch", fr)
    if not isinstance(rseq, int) or isinstance(rseq, bool) or rseq < 1:
        return nak("bad_rseq", fr)
    if kind in C.RESERVED_KINDS:
        return nak("reserved_kind", fr)
    sch = C.schema_for(writer, kind)
    if sch is None:
        return nak("kind_not_permitted", fr)
    req_id = fr.get("req_id")
    if req_id is not None and not (isinstance(req_id, str) and C.REQ_ID_RE.match(req_id)):
        return nak("bad_req_id", fr)
    if sch["req"] and req_id is None:
        return nak("missing_req_id", fr)
    fields = fr.get("f", {})
    bad = C.validate_fields(writer, kind, fields)
    if bad:
        return nak(bad, fr)
    key = (writer, epoch, rseq)
    wd = C.sha256_hex(C.canon({"kind": kind, "req_id": req_id, "f": fields}))
    altered = False
    if key in chain.seen:
        if chain.seen[key] == wd:
            chain.counts["dup_suppressed"] += 1
            return C.canon({"t": "ack/1", "epoch": epoch, "rseq": rseq, "dup": 1})
        chain.counts["altered_dup"] += 1
        altered = True
    reserve = int(chain.cfg.get("reserve_bytes", 0))
    try:
        free = chain.free_bytes()
        if free - 2 * len(raw) - 1024 < reserve and not sch["reserve"]:
            chain.counts["reserve_refused"] += 1
            return nak("reserve", fr)
        lineno, lh, _ = chain.append(writer, epoch, rseq, kind, req_id, fields, altered)
    except OSError:
        return nak("io_error", fr)
    return C.canon({"t": "ack/1", "epoch": epoch, "rseq": rseq, "dup": 0,
                    "lineno": lineno, "line_hash": lh})


# ───────────────────────────────── main loop ───────────────────────────────

def serve(args, cfg):
    os.makedirs(args.log_dir, mode=0o750, exist_ok=True)
    chain = Chain(args.log_dir, cfg)
    try:
        os.unlink(args.socket)
    except FileNotFoundError:
        pass
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    old = os.umask(0o777 ^ int(args.socket_mode, 8))
    try:
        srv.bind(args.socket)
    finally:
        os.umask(old)
    srv.listen(64)
    srv.setblocking(False)
    # Admission method probe: the method actually available on this kernel.
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        fd = a.getsockopt(socket.SOL_SOCKET, C.SO_PEERPIDFD)
        os.close(fd)
        method = "pidfd"
    except OSError:
        method = "peercred"
    a.close()
    b.close()
    hb_s = int(cfg.get("hb_s", 30))
    chain.own_record("sink_start", {"admission": method,
                                    "writers_digest": cfg["_writers_digest"],
                                    "prior_lineno": chain.lineno, "torn_tail": chain.torn,
                                    "hb_s": hb_s, "version": VERSION})
    print("SW-SINK verdict=PASS state=listening admission=%s chain_id=%s lineno=%d writers=%d"
          % (method, chain.chain_id, chain.lineno, len(cfg["_table"])))
    sys.stdout.flush()

    sel = selectors.DefaultSelector()
    sel.register(srv, selectors.EVENT_READ, None)
    stop = {"now": False}

    def _stop(_s, _f):
        stop["now"] = True
    # A wakeup fd makes a signal end the select at once (PEP 475 would
    # otherwise resume it until the heartbeat timeout).
    wr, wk = socket.socketpair()
    wr.setblocking(False)
    wk.setblocking(False)
    signal.set_wakeup_fd(wk.fileno())
    sel.register(wr, selectors.EVENT_READ, WAKE)
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    # s4e3 W3, Tier B: the sink's own view of the window. It only STAMPS
    # what it sees into its heartbeat; it never stops recording at a close,
    # because the close's own records (and every END the close causes) must
    # still land. A clock step (TFD_TIMER_CANCEL_ON_SET) is counted.
    W = None
    if cfg.get("window_token"):                 # imported only when configured
        import swwindow as W
    win = {"path": cfg.get("window_token"), "timers": W.Timers() if W else None, "key": None,
           "disagree": 0, "latched": False, "state": "ABSENT"}

    def _win_eval():
        if not win["path"]:
            return
        tok = W.read_token(path=win["path"])
        ev = W.evaluate(tok, os.path.dirname(win["path"]), persist=False)
        if ev["disagree"] and not win["latched"]:
            win["disagree"] += 1
        win["latched"] = ev["disagree"]
        win["state"] = W.state_of(ev)
        key = None if tok is None else (tok.get("window_id"), tok.get("end_wall"), tok.get("state"))
        if key != win["key"]:
            for fd in win["timers"].fds():
                try:
                    sel.unregister(fd)
                except (KeyError, ValueError):
                    pass
            for fd in win["timers"].arm(tok if not ev["expired"] else None):
                sel.register(fd, selectors.EVENT_READ, ("window", fd))
            win["key"] = key

    def _win_fields():
        if not win["path"]:
            return {}
        return {"window_state": win["state"], "window_clock_disagree": win["disagree"],
                "window_timer": win["timers"].label()}
    _win_eval()
    next_hb = time.monotonic() + hb_s
    while not stop["now"]:
        timeout = max(0.0, next_hb - time.monotonic())
        try:
            events = sel.select(timeout)
        except InterruptedError:
            continue
        for key, _ in events:
            if key.data is WAKE:
                try:
                    wr.recv(64)
                except OSError:
                    pass
                continue
            if isinstance(key.data, tuple) and key.data[0] == "window":
                if win["timers"].ready(key.data[1]) == "cancelled":
                    win["disagree"] += 1
                    win["key"] = None             # re-arm
                _win_eval()
                continue
            if key.data is None:
                try:
                    conn, _ = srv.accept()
                except BlockingIOError:
                    continue
                try:
                    uid, cg, _m = peer_identity(conn)
                    writer = cfg["_table"].get((uid, cg))
                except (OSError, PermissionError, ValueError):
                    writer = None
                if writer is None:
                    # Refused: nothing it sends is parsed. Wait for its first
                    # frame only so the refusal reaches it as a readable nak
                    # rather than a connection reset, then close.
                    chain.counts["refused_peers"] += 1
                    conn.setblocking(False)
                    sel.register(conn, selectors.EVENT_READ, REFUSED)
                    continue
                conn.setblocking(False)
                sel.register(conn, selectors.EVENT_READ, writer)
            else:
                conn, writer = key.fileobj, key.data
                if writer is REFUSED:
                    sel.unregister(conn)
                    try:
                        conn.recv(C.FRAME_MAX)
                        conn.send(nak("admission"))
                    except OSError:
                        pass
                    conn.close()
                    continue
                try:
                    raw = conn.recv(C.FRAME_MAX)
                except BlockingIOError:
                    continue
                except OSError:
                    raw = b""
                if not raw:
                    sel.unregister(conn)
                    conn.close()
                    continue
                reply = handle_frame(chain, writer, raw)
                # Canonical JSON sorts the keys, so a nak carrying `epoch`
                # and `rseq` does NOT start with its type: a prefix test here
                # counted only the naks that carry neither, and the counter
                # read 0 while the sink was refusing frames (found by the
                # GF-1 counter arm in dev/sink-smoke.sh).
                if b'"t":"nak/1"' in reply:
                    chain.counts["refused_frames"] += 1
                try:
                    conn.send(reply)
                except OSError:
                    sel.unregister(conn)
                    conn.close()
        if time.monotonic() >= next_hb:
            next_hb = time.monotonic() + hb_s
            try:
                _win_eval()
                chain.own_record("sink_heartbeat", dict(chain.counts, hb_s=hb_s, **_win_fields()))
            except OSError:
                pass
        if args.max_seconds and time.monotonic() - START > args.max_seconds:
            break
    try:
        chain.own_record("sink_stop", {})
    except OSError:
        pass
    print("SW-SINK verdict=PASS state=stopped lineno=%d dup_suppressed=%d altered_dup=%d "
          "refused_peers=%d refused_frames=%d reserve_refused=%d"
          % ((chain.lineno,) + tuple(chain.counts[k] for k in (
              "dup_suppressed", "altered_dup", "refused_peers", "refused_frames",
              "reserve_refused"))))
    return 0


START = time.monotonic()
REFUSED = object()
WAKE = object()


def main(argv=None):
    p = argparse.ArgumentParser(prog="sw-sinkd.py")
    p.add_argument("--config", required=True, help="sink config JSON (PROTOCOL.md section 6)")
    p.add_argument("--log-dir", required=True)
    p.add_argument("--socket", required=True)
    p.add_argument("--socket-mode", default="660", help="octal file mode of the socket")
    p.add_argument("--max-seconds", type=float, default=0, help="test aid: stop after N s")
    try:
        args = p.parse_args(argv)
    except SystemExit as e:
        if e.code:
            print("SW-SINK verdict=USAGE")
            sys.exit(3)
        raise
    try:
        cfg = load_config(args.config)
    except (OSError, ValueError) as e:
        die("config_unreadable:%s" % type(e).__name__)
    return serve(args, cfg)


if __name__ == "__main__":
    sys.exit(main())

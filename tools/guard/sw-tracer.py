#!/usr/bin/env python3
"""
sw-tracer.py -- the s4e exec tracer (unit C6, PROTOCOL.md section 4b).

A root service in its own leaf cgroup (sink writer `tracer`). It owns one
`bpftrace` child whose kernel side keeps ONLY tasks inside the runner unit's
cgroup subtree, so no operator process ever leaves the kernel (the filter is
in the BPF program; there is no user-space filtering of all execs, and if
the ancestry walk cannot be expressed the program does not load and this
unit exits FAIL instead of falling back). For each exec in the subtree it
records the argument area read from the new image at the tracepoint, the
cgroup path relative to the runner unit, the placement lineage the join
in sw-verify needs (PROTOCOL 4b (e)), the task's credentials (uid, euid,
gid, egid, effective capabilities, user-namespace level) and, on a placed
process's own exec, its environment area, read in the same buffer directly
after the argument area (review F8).

Exact drop count (addendum A4.2): the kernel side numbers every matching
exec per CPU BEFORE it outputs it; this wrapper counts what arrived. Per CPU
the numbers arrive in order, so a gap is a drop; a tail drop is caught at the
next counter snapshot, evaluated one snapshot late so an event in flight is
never miscounted. events_dropped = emitted - received, with no reliance on
any lost-event message.

Untrusted input: argv, filename and cgroup names are runner- and agent-
chosen bytes. The kernel side emits every one hex-encoded (`%rx`), they are
decoded only into base64 record fields, and nothing interprets them. A line
that does not parse is not an event: its number then shows as a gap and is
counted dropped (fail-closed).

Records (writer `tracer`, swcommon.TRACER_KINDS): tracer_start once the first
counter snapshot has arrived (every probe is attached by then), exec,
tracer_counts at every heartbeat with through_ts (every matching exec before
it is in the chain or counted), heartbeat, tracer_stop. Non-entry execs with
the same identity inside --coalesce-s are one record with count, first_ts and
last_ts (A4.4); an entry exec (a placement) is never coalesced.

Durability is swcommon's: WriterState (rseq durable before the frame
leaves), SinkClient, spool_name/make_frame. The spool is this store's own
directory (`<store>/spool`, root 0700, files 0600), FIFO once anything is
spooled, bounded by --spool-max (non-exec records get COUNTER_RESERVE more);
a record that fits nowhere is dropped BEFORE an rseq is assigned, so it is
never a false `lost`, and counted: an exec record by its events into
exec_lost (FAIL row exec_records_lost, review F6), any other into
recorder_dropped (DEGRADED). tracer_counts also carries `received`, which
verify holds the chain's exec count to, and `bpf_errors`, the helper/runtime
errors bpftrace reported (FAIL row tracer_bpf_errors, review F7). The verdict
line is PASS only when nothing was lost on either hop and no error came.

Dev and test (rootless): --child-cmd runs a stand-in for bpftrace whose
stdout is parsed the same way; --frames-out FILE writes frames there instead
of to the sink; --print-program prints the BPF program and exits.

Value-free. Exit: 0 clean stop, 1 startup FAIL or child died (one
`SW-TRACER verdict=` line on stdout either way).
"""

import argparse
import json
import os
import re
import select
import signal
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, HERE)
import swcommon as C  # noqa: E402

VERSION = "s4e3-1"
UNIT_NAME_RE = re.compile(r"^[A-Za-z0-9@._-]{1,128}\Z")
ORIGIN = {1: "inside", 2: "outside", 3: "unknown"}
NAME_LEVELS = 3            # cgroup names read below the unit: req/<id> needs two

# The BPF program. Parameters are integers and one name checked against
# UNIT_NAME_RE, so nothing runner- or agent-chosen is ever spliced into it.
#   AL / AID : level and cgroup id of the runner unit's PARENT (system.slice)
#   UL / UNIT: level and name of the runner unit (its id changes per restart)
# Lineage maps (keyed by tid; PROTOCOL 4b (e)):
#   @born[tid]  cgroup id of the parent at fork (only forks inside the subtree)
#   @lcg/@lpid/@lns/@lorg[tid]  the placement this task descends from
#   @forked[place pid]  the placed process itself has forked
PROGRAM = r'''
config = {
    max_map_keys = %(maps)d;
    max_strlen = %(strlen)d;
    perf_rb_pages = %(rb_pages)d;
    print_maps_on_exit = 0;
}

BEGIN
{
    @t0[0] = nsecs;
    printf("B\t%%llu\n", nsecs);
}

tracepoint:sched:sched_process_fork
{
    $cg = curtask->cgroups->dfl_cgrp;
    if ($cg->level >= %(ul)d) {
    if ($cg->ancestors[%(al)d]->kn->id == %(aid)d) {
    if (str($cg->ancestors[%(ul)d]->kn->name, 130) == "%(unit)s") {
        $c = (uint64)args.child_pid;
        $p = (uint64)curtask->pid;
        $id = (uint64)$cg->kn->id;
        @born[$c] = $id;
        $own = 0;
        if (has_key(@lcg, $p)) {
            if (@lcg[$p] == $id) {
                $own = 1;
            }
        }
        if ($own == 0) {
            // The parent is in a cgroup its lineage does not name: it got here
            // without an exec (clone into a cgroup, a cgroup.procs write). It
            // IS a placement, so it is recorded as one on the parent before
            // its child inherits it (review F2: otherwise the child's exec
            // read `unknown`). Origin as at exec: born inside the subtree,
            // born after attach outside it, or older than the attach.
            $o = (uint64)3;
            if (has_key(@born, $p)) {
                $o = (uint64)1;
            } else {
                if ((uint64)curtask->group_leader->start_time >= @t0[0]) {
                    $o = (uint64)2;
                }
            }
            @lcg[$p] = $id;
            @lpid[$p] = (uint64)curtask->tgid;
            @lns[$p] = (uint64)curtask->group_leader->start_time;
            @lorg[$p] = $o;
        }
        @lcg[$c] = @lcg[$p];
        @lpid[$c] = @lpid[$p];
        @lns[$c] = @lns[$p];
        @lorg[$c] = @lorg[$p];
        if (@lpid[$p] == (uint64)curtask->tgid) {
            @forked[@lpid[$p]] = 1;
        }
    }
    }
    }
}

tracepoint:sched:sched_process_exit
{
    $cg = curtask->cgroups->dfl_cgrp;
    if ($cg->level >= %(ul)d) {
    if ($cg->ancestors[%(al)d]->kn->id == %(aid)d) {
        $t = (uint64)curtask->pid;
        delete(@born[$t]);
        delete(@lcg[$t]);
        delete(@lpid[$t]);
        delete(@lns[$t]);
        delete(@lorg[$t]);
        if ((uint64)curtask->pid == (uint64)curtask->tgid) {
            delete(@forked[$t]);
        }
    }
    }
}

tracepoint:sched:sched_process_exec
{
    $cg = curtask->cgroups->dfl_cgrp;
    if ($cg->level >= %(ul)d) {
    if ($cg->ancestors[%(al)d]->kn->id == %(aid)d) {
    if (str($cg->ancestors[%(ul)d]->kn->name, 130) == "%(unit)s") {
        $id = (uint64)$cg->kn->id;
        $tid = (uint64)args.old_pid;
        $tg = (uint64)curtask->tgid;
        $st = (uint64)curtask->start_time;
        $org = (uint64)3;
        $pp = $tg;
        $pn = $st;
        $inherit = 0;
        if (has_key(@lcg, $tid)) {
            if (@lcg[$tid] == $id) {
                $inherit = 1;
            }
        }
        if ($inherit == 1) {
            $org = @lorg[$tid];
            $pp = @lpid[$tid];
            $pn = @lns[$tid];
        } else {
            if (has_key(@born, $tid)) {
                if (@born[$tid] != $id) {
                    $org = (uint64)1;
                }
            } else {
                if ($st >= @t0[0]) {
                    $org = (uint64)2;
                }
            }
        }
        @lcg[$tg] = $id;
        @lpid[$tg] = $pp;
        @lns[$tg] = $pn;
        @lorg[$tg] = $org;
        if ($tid != $tg) {
            delete(@lcg[$tid]);
            delete(@lpid[$tid]);
            delete(@lns[$tid]);
            delete(@lorg[$tid]);
            delete(@born[$tid]);
        }
        $fk = 0;
        if (has_key(@forked, $pp)) {
            $fk = 1;
        }
        @seq[cpu] = @seq[cpu] + 1;
        $s = @seq[cpu];
        $mm = curtask->mm;
        $as = (uint64)$mm->arg_start;
        $ae = (uint64)$mm->arg_end;
        $len = (uint64)0;
        $tr = 0;
        if ($ae > $as) {
            $len = $ae - $as;
        }
        $full = $len;
        if ($full > %(argv_max)d) {
            $tr = 1;
        }
        // Review F8: what the task holds at the exec (the new image's creds
        // are committed before this tracepoint) and, for the placed process's
        // own exec, its environment area. On ELF the environment strings sit
        // directly after the argument strings (env_start == arg_end), so ONE
        // read of [arg_start, env_end) carries both and no second buffer is
        // needed; any other layout reads no environment (env_len 0).
        $cr = curtask->cred;
        $es = (uint64)$mm->env_start;
        $ee = (uint64)$mm->env_end;
        $ef = (uint64)0;
        if ($pp == $tg) {
            if ($es == $ae) {
                if ($ee > $es) {
                    $ef = $ee - $es;
                }
            }
        }
        $len = $full + $ef;
        if ($len > %(argv_max)d) {
            $len = (uint64)%(argv_max)d;
        }
        $ino = (uint64)$mm->exe_file->f_inode->i_ino;
        $dev = (uint64)$mm->exe_file->f_inode->i_sb->s_dev;
        $k1 = (uint64)0;
        $k2 = (uint64)0;
        $k3 = (uint64)0;
        if ($cg->level >= %(ul1)d) {
            $k1 = (uint64)$cg->ancestors[%(ul1)d]->kn->name;
        }
        if ($cg->level >= %(ul2)d) {
            $k2 = (uint64)$cg->ancestors[%(ul2)d]->kn->name;
        }
        if ($cg->level >= %(ul3)d) {
            $k3 = (uint64)$cg->ancestors[%(ul3)d]->kn->name;
        }
        printf("E\t%%u\t%%llu\t%%llu\t%%llu\t%%llu\t%%llu\t%%d\t%%llu\t%%llu\t%%llu\t%%d\t%%d\t%%llu\t%%llu\t%%llu\t%%llu\t%%llu\t%%llu\t%%llu\t%%llu\t%%llu\t%%llu\t%%llu\t%%rx\t%%rx\t%%rx\t%%rx\t%%rx\n",
               cpu, $s, nsecs, $tg, $tid, $id, $cg->level, $org, $pp, $pn, $fk, $tr, $len,
               $full, $dev, $ino,
               (uint64)$cr->uid.val, (uint64)$cr->euid.val, (uint64)$cr->gid.val,
               (uint64)$cr->egid.val, (uint64)$cr->cap_effective.val,
               (uint64)$cr->user_ns->level, $ef,
               buf(str(args.filename, 256), 256),
               buf(str((int8 *)$k1, 72), 72),
               buf(str((int8 *)$k2, 72), 72),
               buf(str((int8 *)$k3, 72), 72),
               buf(uptr($as), $len));
    }
    }
    }
}

interval:s:%(snap_s)d
{
    printf("S\t%%llu\n", nsecs);
    print(@seq);
    printf("T\n");
}

END
{
    printf("S\t%%llu\n", nsecs);
    print(@seq);
    printf("T\n");
    printf("X\n");
    clear(@born);
    clear(@lcg);
    clear(@lpid);
    clear(@lns);
    clear(@lorg);
    clear(@forked);
    clear(@t0);
    clear(@seq);
}
'''


# Review F5: bpftrace sizes a variable-length buf() from max_strlen (default
# 1024), and on 0.27 the buffer type spends 4 bytes of it on its length
# header, so with no max_strlen the argv read stopped at 1020 bytes and every
# longer area became a counted drop with no record. max_strlen is now derived
# from argv_max: the next power of two at or above argv_max + BUF_HDR (sizes
# in between can exceed the BPF stack at codegen on 0.27: 16388 and 32772
# fail, every power of two from 1024 to 65536 compiles; measured).
# dev/tracer-smoke.sh compiles the program with the installed bpftrace and
# measures the argv buffer's capacity in the emitted IR
# (program.argv_buffer_holds_argv_max), so a version that spends the header
# differently fails there, rootless, instead of truncating on a host.
BUF_HDR = 4
ARGV_MAX = C.EXEC_ARGV_CAP - BUF_HDR   # read cap; the record's cap is EXEC_ARGV_CAP (swcommon)
MAP_KEYS = 131072


def strlen_for(argv_max):
    n = 1024
    while n < argv_max + BUF_HDR:
        n *= 2
    return n


def program(al, aid, ul, unit, argv_max=ARGV_MAX, rb_pages=4096, snap_s=5, maps=MAP_KEYS,
            strlen=None):
    if not UNIT_NAME_RE.match(unit):
        raise ValueError("unit name outside [A-Za-z0-9@._-]")
    strlen = strlen_for(argv_max) if strlen is None else strlen
    for v in (al, aid, ul, argv_max, rb_pages, snap_s, maps, strlen):
        if not isinstance(v, int) or isinstance(v, bool) or v < 0:
            raise ValueError("program parameters are non-negative integers")
    return PROGRAM % {"al": al, "aid": aid, "ul": ul, "ul1": ul + 1, "ul2": ul + 2, "ul3": ul + 3,
                      "unit": unit, "argv_max": argv_max, "rb_pages": rb_pages, "snap_s": snap_s,
                      "maps": maps, "strlen": strlen}


def anchor_of(cgroup_root, unit_path):
    """(anchor level, anchor id, unit level, unit name) for the runner unit's
    cgroup path, e.g. /system.slice/sw-runner.service. The anchor is the
    unit's PARENT, whose id is stable for the boot; the unit's own id is not
    (PROTOCOL 4b (d))."""
    parts = [x for x in unit_path.split("/") if x]
    if len(parts) < 2 or any(x in (".", "..") for x in parts):
        raise ValueError("unit cgroup must be /<parent>/.../<unit>")
    parent = os.path.join(cgroup_root, *parts[:-1])
    st = os.stat(parent)
    return len(parts) - 1, st.st_ino, len(parts), parts[-1]


def unhex(s):
    """`%rx` output: `\\xNN` pairs (or bare hex). Raises ValueError otherwise."""
    if s.startswith("\\x"):
        body = s.replace("\\x", "")
        if len(body) * 2 != len(s):
            raise ValueError("not a \\x hex buffer")
        s = body
    if len(s) % 2 or re.search(r"[^0-9a-fA-F]", s):
        raise ValueError("not hex")
    return bytes.fromhex(s)


BPF_ERROR_TYPES = ("helper_error", "runtime_error")     # bpftrace -f json message types


def _component(b):
    """(text, printable) for one cgroup name."""
    try:
        t = b.decode("ascii")
    except UnicodeDecodeError:
        return C.b64(b), False
    if C._printable(t) and "/" not in t:
        return t, True
    return C.b64(b), False


def cstr(b):
    i = b.find(b"\0")
    return b if i < 0 else b[:i]


# ─────────────────────────────── drop accounting ───────────────────────────

class Drops:
    """Per-CPU numbering against what arrived (A4.2). Numbers on one CPU
    arrive in order, so `accounted[cpu]` (highest number received or counted
    lost) moves only forward: a gap is a drop at once; a tail is caught when
    a counter snapshot is evaluated, one snapshot late, so an event whose
    number was taken just before the snapshot but which had not yet reached
    the ring buffer is never counted lost."""

    def __init__(self):
        self.accounted, self.received, self.dropped, self.emitted = {}, 0, 0, 0
        self.pending = None           # (snapshot ns, {cpu: n}) awaiting evaluation
        self.through_ns = None        # every event numbered before this is accounted

    def event(self, cpu, s):
        a = self.accounted.get(cpu, 0)
        if s <= a:
            return False              # a number seen twice: not a new event
        self.dropped += s - a - 1
        self.accounted[cpu] = s
        self.received += 1
        return True

    def snapshot(self, ns, counts):
        self.emitted = max(self.emitted, sum(counts.values()))
        if self.pending is not None:
            self._evaluate(*self.pending)
        self.pending = (ns, dict(counts))

    def final(self):
        """At end of stream nothing is in flight: evaluate the last snapshot."""
        if self.pending is not None:
            self._evaluate(*self.pending)
            self.pending = None

    def _evaluate(self, ns, counts):
        for cpu, n in counts.items():
            a = self.accounted.get(cpu, 0)
            if n > a:
                self.dropped += n - a
                self.accounted[cpu] = n
        self.through_ns = ns if self.through_ns is None else max(self.through_ns, ns)


def map_counts(obj):
    """{cpu: n} from a bpftrace JSON `map` message for @seq, whatever nesting
    the version uses ({"@seq": {"0": 5}} or a list of key/value pairs)."""
    d = obj.get("data")
    if isinstance(d, dict) and "@seq" in d:
        d = d["@seq"]
    out = {}
    if isinstance(d, dict):
        for k, v in d.items():
            try:
                out[int(k)] = int(v)
            except (TypeError, ValueError):
                raise ValueError("bad @seq entry")
    elif isinstance(d, list):
        for kv in d:
            out[int(kv[0] if isinstance(kv, list) else kv["key"])] = int(
                kv[1] if isinstance(kv, list) else kv["value"])
    elif d not in (None, {}):
        raise ValueError("bad @seq message")
    return out


# ────────────────────────────── writer (swcommon) ──────────────────────────

COUNTER_RESERVE = 1024      # spool slots beyond --spool-max for non-exec records (review F6)

class Writer:
    """swcommon.WriterState + SinkClient + this store's spool (PROTOCOL 4, 5)."""

    def __init__(self, store, sink_path, spool_max, frames_out=None):
        self.state_dir = os.path.join(store, "state")
        self.spool_dir = os.path.join(store, "spool")
        for d in (store, self.state_dir, self.spool_dir):
            os.makedirs(d, mode=0o700, exist_ok=True)
            os.chmod(d, 0o700)
        self.state = C.WriterState(os.path.join(self.state_dir, "tracer.state"), "tracer")
        self.sink_path, self.spool_max, self.frames_out = sink_path, spool_max, frames_out
        self.cli = None
        self.recorder_dropped = 0     # non-exec records that landed nowhere (DEGRADED)
        self.exec_lost = 0            # exec EVENTS whose record landed nowhere (FAIL, review F6)
        self.suspect_until = 0.0

    def spooled(self):
        return sorted(n for n in os.listdir(self.spool_dir) if C.SPOOL_RE.match(n))

    def _send(self, frame):
        if self.frames_out is not None:
            with open(self.frames_out, "ab") as f:
                f.write(frame + b"\n")
            return True
        if time.monotonic() < self.suspect_until:
            return False
        try:
            if self.cli is None:
                self.cli = C.SinkClient(self.sink_path, timeout=2.0)
            rep = self.cli.send_frame(frame)
        except (OSError, ValueError):
            self._drop_cli()
            return False
        if rep.get("t") == "ack/1":
            return True
        if rep.get("why") in ("reserve", "io_error"):
            return False
        return None                   # any other nak is a defect: the rseq is burned (`lost`)

    def _lost(self, kind, fields):
        """A record that landed nowhere. An exec record carries exec events
        whose loss would let an unclaimed exec vanish with it, so it counts
        by the events it carried into exec_lost, a FAIL row (review F6); any
        other record into recorder_dropped."""
        if kind == "exec":
            n = (fields or {}).get("count", 1)
            self.exec_lost += n if isinstance(n, int) and n > 0 else 1
        else:
            self.recorder_dropped += 1

    def _lost_frame(self, frame):
        try:
            fr = json.loads(frame)
            self._lost(fr.get("kind"), fr.get("f"))
        except (ValueError, AttributeError):
            self.recorder_dropped += 1

    def _drop_cli(self):
        if self.cli is not None:
            try:
                self.cli.close()
            except OSError:
                pass
        self.cli = None
        self.suspect_until = time.monotonic() + 2.0

    def drain(self):
        for n in self.spooled():
            p = os.path.join(self.spool_dir, n)
            with open(p, "rb") as f:
                frame = f.read()
            r = self._send(frame)
            if r is False:
                return False
            if r is None:
                self._lost_frame(frame)
            os.unlink(p)
        return True

    def record(self, kind, fields):
        """Durable rseq first, then the frame; spooled when the sink cannot
        take it. A record that fits nowhere is dropped BEFORE an rseq is
        assigned (never a false `lost`) and counted (`_lost`). Exec records
        are the one kind whose volume the runner drives; every other record is
        written by this process at its own cadence, so those may use
        COUNTER_RESERVE slots beyond --spool-max: the counts that say what was
        lost still land when execs have filled the spool. A spool write that
        fails (ENOSPC) after the rseq is durable is counted the same way and
        shows in the chain as `lost`; it no longer kills the process."""
        cap = self.spool_max + (0 if kind == "exec" else COUNTER_RESERVE)
        backlog = self.spooled()
        if backlog and not self.drain():
            if len(self.spooled()) >= cap:
                self._lost(kind, fields)
                return "dropped"
        rseq = self.state.next_rseq()
        frame = C.make_frame(self.state.epoch, rseq, kind, fields)
        if not self.spooled():
            r = self._send(frame)
            if r is True:
                return "sink"
            if r is None:
                self._lost(kind, fields)
                return "dropped"
        path = os.path.join(self.spool_dir, C.spool_name("tracer", self.state.epoch, rseq))
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                os.write(fd, frame)
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError:
            try:
                os.unlink(path)
            except OSError:
                pass
            self._lost(kind, fields)
            return "dropped"
        return "spool"


# ─────────────────────────────────── tracer ────────────────────────────────

def wall(ns, off=None):
    """Kernel CLOCK_MONOTONIC ns (bpf_ktime_get_ns) to a sink-form UTC ts."""
    if off is None:
        off = time.time() - time.monotonic()
    t = ns / 1e9 + off
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + ".%06dZ" % (int(t * 1e6) % 1000000)


class Tracer:
    def __init__(self, a, writer, unit_level):
        self.a, self.w, self.ul = a, writer, unit_level
        self.drops = Drops()
        self.started = False
        self.early = []               # exec records seen before tracer_start
        self.coalesce = {}            # key -> [fields, deadline]
        self.snap_ns = None
        self.snap_counts = None
        self.bad_lines = 0
        self.lost_msgs = 0
        self.bpf_errors = 0           # helper/runtime errors the kernel side reported (review F7)
        self.ended = False
        self.next_hb = time.monotonic() + a.hb_s

    # -- parsing --
    def line(self, raw):
        try:
            obj = json.loads(raw.decode("utf-8", "surrogateescape"))
        except ValueError:
            self.bad_lines += 1
            return
        if not isinstance(obj, dict):
            self.bad_lines += 1
            return
        t = obj.get("type")
        if t == "printf":
            self.printf(obj.get("data"))
        elif t == "map":
            if self.snap_ns is not None:
                try:
                    self.snap_counts = map_counts(obj)
                except (ValueError, TypeError, KeyError, IndexError):
                    self.bad_lines += 1
        elif t == "lost_events":
            self.lost_msgs += 1               # informational only (A4.2)
        elif t in BPF_ERROR_TYPES:
            self.bpf_errors += 1

    def err_line(self, raw):
        """A line of bpftrace's stderr. In JSON mode bpftrace reports a BPF
        helper that failed (a map update refused because the map is full
        among them) as a typed message; whichever stream carries it, it is
        counted (review F7). Anything else on stderr is kept only as the
        tail digest."""
        try:
            obj = json.loads(raw.decode("utf-8", "surrogateescape"))
        except ValueError:
            return
        if isinstance(obj, dict) and obj.get("type") in BPF_ERROR_TYPES:
            self.bpf_errors += 1

    def printf(self, data):
        if not isinstance(data, str):
            self.bad_lines += 1
            return
        for ln in data.split("\n"):
            if not ln:
                continue
            f = ln.split("\t")
            if f[0] == "E":
                self.exec_line(f)
            elif f[0] == "S" and len(f) == 2 and f[1].isdigit():
                self.snap_ns, self.snap_counts = int(f[1]), {}
            elif f[0] == "T" and self.snap_ns is not None:
                self.drops.snapshot(self.snap_ns, self.snap_counts or {})
                self.snap_ns = None
                if not self.started:
                    self.start()
            elif f[0] == "X":
                self.ended = True
            elif f[0] == "B":
                pass
            else:
                self.bad_lines += 1

    def exec_line(self, f):
        try:
            if len(f) != 29:
                raise ValueError("field count")
            (cpu, s, ns, tg, _tid, cgid, lvl, org, pp, pn, fk, tr, alen, full, dev, ino,
             uid, euid, gid, egid, cap, nsl, ef) = (int(x) for x in f[1:24])
            exe, n1, n2, n3, area = (unhex(x) for x in f[24:29])
            # the kernel side states the length it read (the argument area's
            # full length plus, on a placed process's own exec, the
            # environment's: review F8); a printer that pads the buffer to its
            # maximum is cut back to it, a short one is not an event
            if org not in ORIGIN or len(area) < alen or full + ef < alen or (ef and pp != tg):
                raise ValueError("field value")
            area = area[:alen]
        except ValueError:
            self.bad_lines += 1               # not an event: its number becomes a counted gap
            return
        if not self.drops.event(cpu, s):
            return
        names = [cstr(x) for x in (n1, n2, n3)]
        depth = lvl - self.ul
        rel_parts = names[:max(0, min(depth, NAME_LEVELS))]
        # per component: an unprintable name is base64 and the path is marked,
        # so it can never read as req/<id>, while a printable `req` above it
        # stays `req` (an unclaimed req/* is exec_unclaimed whatever its
        # origin, review F3)
        enc = [_component(x) for x in rel_parts]
        rel = "/".join(c for c, _ok in enc)
        if not all(ok for _c, ok in enc):
            rel += "/+unprintable"
        if depth > NAME_LEVELS:
            rel += "/+deep"
        rel = rel[:255]
        ts = wall(ns)
        exe = cstr(exe)[:4096]
        argv = area[:min(full, C.EXEC_ARGV_CAP)]
        envb = area[full:] if ef else b""
        # truncated is a fact (the full length exceeds what is recorded), not
        # only the kernel side's flag; the record carries the full length and
        # the bytes read, so a reader recomputes both (review F5)
        trunc = bool(tr) or full > len(argv)
        rec = {"attr": "request" if rel.startswith("req/") else "detached",
               "exe": C.b64(exe), "argv": C.b64(argv), "argv_source": "ebpf",
               "argv_truncated": trunc, "argv_unread": alen == 0, "argv_len": full,
               "dev": dev, "ino": ino, "exe_digest": None, "pid": tg, "cgroup_id": cgid,
               "count": 1, "first_ts": ts, "last_ts": ts, "cg_rel": rel, "cg_level": lvl,
               "place_pid": pp, "place_ns": pn, "origin": ORIGIN[org],
               "entry": pp == tg, "forked": bool(fk),
               # review F8: the exec'ing task's credentials, and the
               # environment the placed process was exec'd with (its full
               # length, and the digest of the bytes read; a short read is a
               # digest of a prefix, which never equals the expected one)
               "uid": uid, "euid": euid, "gid": gid, "egid": egid, "cap_eff": cap,
               "userns_level": nsl, "env_len": ef,
               "env_digest": C.sha256_hex(envb) if ef else None}
        if rec["entry"] or self.a.coalesce_s <= 0:
            self.emit(rec)
            return
        key = (cgid, rel, pp, pn, org, exe, argv, full, dev, ino, trunc, bool(fk),
               uid, euid, gid, egid, cap, nsl)
        cur = self.coalesce.get(key)
        if cur is None:
            self.coalesce[key] = [rec, time.monotonic() + self.a.coalesce_s]
        else:
            cur[0]["count"] += 1
            cur[0]["last_ts"] = ts

    # -- output --
    def emit(self, rec):
        if not self.started:
            self.early.append(rec)
            return
        self.w.record("exec", rec)

    def flush_coalesced(self, force=False):
        now = time.monotonic()
        for k in [k for k, v in self.coalesce.items() if force or v[1] <= now]:
            self.emit(self.coalesce.pop(k)[0])

    def status_file(self, live):
        """`sw status` reads this (runner config `tracer`); a display only."""
        p = self.a.status_file
        if not p:
            return
        try:
            if not live:
                os.unlink(p)
                return
            tmp = p + ".tmp"
            with open(tmp, "w") as f:
                json.dump({"method": "EBPF", "hb_s": self.a.hb_s, "wall": time.time()}, f)
            os.chmod(tmp, 0o644)
            os.replace(tmp, p)
        except OSError:
            pass

    def start(self):
        self.started = True
        self.w.record("tracer_start", {"method": "EBPF", "hb_s": self.a.hb_s, "version": VERSION})
        self.status_file(True)
        for rec in self.early:
            self.w.record("exec", rec)
        self.early = []

    def counts(self):
        self.flush_coalesced(force=True)
        d = self.drops
        th = wall(d.through_ns) if d.through_ns is not None else None
        # received: every exec event that arrived is, after the flush above,
        # in an exec record written before this one (its `count`), so verify
        # holds the chain to it exactly (review F6); exec_lost and bpf_errors
        # are FAIL rows, recorder_dropped stays DEGRADED (non-exec records)
        self.w.record("tracer_counts", {"events_dropped": d.dropped, "exec_unresolved": 0,
                                        "recorder_dropped": self.w.recorder_dropped,
                                        "emitted": d.emitted, "through_ts": th,
                                        "received": d.received, "exec_lost": self.w.exec_lost,
                                        "bpf_errors": self.bpf_errors})

    def heartbeat(self):
        self.status_file(True)
        sp = len(self.w.spooled())
        self.w.record("heartbeat", {"rseq_high": self.w.state.rseq_high + 1,
                                    "write_state": "spooling" if sp else "ok", "spool": sp,
                                    "gap": 0, "hb_s": self.a.hb_s})

    def tick(self):
        self.flush_coalesced()
        if self.w.spooled():
            self.w.drain()
        if self.started and time.monotonic() >= self.next_hb:
            self.next_hb = time.monotonic() + self.a.hb_s
            self.counts()
            self.heartbeat()

    def stop(self):
        self.status_file(False)
        self.drops.final()
        if not self.started:
            if not self.early and not self.coalesce:
                return                        # never attached: the tracer stays ABSENT
            self.start()
        self.counts()
        self.w.record("tracer_stop", {"rseq_high": self.w.state.rseq_high + 1})
        self.w.drain()


def run_child(a, prog):
    if a.child_cmd:
        argv = a.child_cmd
    else:
        argv = [a.bpftrace, "-f", "json", "-B", "line", "-q", "-e", prog]
    return subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, close_fds=True, start_new_session=True)


def main(argv=None):
    p = argparse.ArgumentParser(prog="sw-tracer.py")
    p.add_argument("--sink", default="/run/swarnam/sink/sink.sock")
    p.add_argument("--store", default="/var/lib/swarnam/tracer")
    p.add_argument("--unit-cgroup", default="/system.slice/sw-runner.service")
    p.add_argument("--cgroup-root", default="/sys/fs/cgroup")
    p.add_argument("--hb-s", type=int, default=10)
    p.add_argument("--snapshot-s", type=int, default=5)
    p.add_argument("--coalesce-s", type=float, default=2.0)
    p.add_argument("--argv-max", type=int, default=ARGV_MAX)
    p.add_argument("--map-keys", type=int, default=MAP_KEYS,
                   help="lineage map size (test: a small map makes overflow measurable)")
    p.add_argument("--rb-pages", type=int, default=4096)
    p.add_argument("--spool-max", type=int, default=100000)
    p.add_argument("--bpftrace", default="/usr/bin/bpftrace")
    p.add_argument("--status-file", default="/run/swarnam/tracer.status",
                   help="written at start and every heartbeat, removed at stop; '' for none")
    p.add_argument("--print-program", action="store_true")
    p.add_argument("--anchor", metavar="LEVEL:ID",
                   help="dev: anchor level and id instead of stat'ing the unit's parent")
    p.add_argument("--frames-out", help="dev: write frames to FILE instead of the sink")
    p.add_argument("--child-cmd", nargs=argparse.REMAINDER,
                   help="dev: run this instead of bpftrace (must be last)")
    a = p.parse_args(argv)
    a.argv_max = max(0, min(a.argv_max, C.EXEC_ARGV_CAP))   # the exec record's argv cap
    try:
        if a.anchor:
            lv, aid = (int(x) for x in a.anchor.split(":"))
            parts = [x for x in a.unit_cgroup.split("/") if x]
            al, ul, unit = lv, lv + 1, parts[-1]
        else:
            al, aid, ul, unit = anchor_of(a.cgroup_root, a.unit_cgroup)
        prog = program(al, aid, ul, unit, a.argv_max, a.rb_pages, a.snapshot_s, a.map_keys)
    except (OSError, ValueError) as e:
        print("SW-TRACER verdict=FAIL reason=anchor:%s" % type(e).__name__)
        return 1
    if a.print_program:
        sys.stdout.write(prog)
        return 0
    try:
        w = Writer(a.store, a.sink, a.spool_max, a.frames_out)
    except (OSError, ValueError) as e:
        print("SW-TRACER verdict=FAIL reason=store:%s" % type(e).__name__)
        return 1
    tr = Tracer(a, w, ul)
    child = run_child(a, prog)
    stopping = {"sig": None}

    def _stop(sig, _f):
        stopping["sig"] = sig
        try:
            os.killpg(child.pid, signal.SIGINT)   # bpftrace runs END on SIGINT
        except OSError:
            pass
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    out, err = child.stdout, child.stderr
    os.set_blocking(out.fileno(), False)
    os.set_blocking(err.fileno(), False)
    buf, errtail, ebuf = b"", b"", b""
    while True:
        try:
            r, _, _ = select.select([out, err], [], [], 0.5)
        except InterruptedError:
            r = []
        eof = False
        for f in r:
            try:
                data = os.read(f.fileno(), 1 << 20)
            except BlockingIOError:
                continue
            if f is err:
                errtail = (errtail + data)[-4096:]
                ebuf += data
                while b"\n" in ebuf:
                    ln, ebuf = ebuf.split(b"\n", 1)
                    tr.err_line(ln)
                ebuf = ebuf[-65536:]
                continue
            if not data:
                eof = True
                continue
            buf += data
            while b"\n" in buf:
                ln, buf = buf.split(b"\n", 1)
                if ln.strip():
                    tr.line(ln)
        tr.tick()
        if eof:
            break
    if buf.strip():
        tr.line(buf)
    rc = child.wait()
    try:                                      # the rest of stderr, counted before the last counts
        os.set_blocking(err.fileno(), True)
        rest = err.read() or b""
    except (OSError, ValueError):
        rest = b""
    errtail = (errtail + rest)[-4096:]
    for ln in (ebuf + rest).split(b"\n"):
        if ln.strip():
            tr.err_line(ln)
    tr.stop()
    clean = tr.ended and stopping["sig"] is not None
    if a.child_cmd and tr.ended:
        clean = True                          # dev stand-in: its END marker is the clean stop
    # PASS only when nothing was lost on either hop and the kernel side
    # reported no error: an exec the chain does not hold is never a PASS
    # (review F6, F7), whatever the stop was like.
    lost = [k for k, n in (("events_dropped", tr.drops.dropped), ("exec_lost", w.exec_lost),
                           ("recorder_dropped", w.recorder_dropped),
                           ("bpf_errors", tr.bpf_errors)) if n]
    why = ([] if clean else ["child_exit:%d" % rc]) + lost
    reason = "" if not why else " reason=%s" % ",".join(why)
    if not clean:
        reason += " stderr_tail=%s" % C.sha256_hex(errtail)[:16]
    ok = clean and not lost
    print("SW-TRACER verdict=%s received=%d emitted=%d events_dropped=%d exec_lost=%d "
          "recorder_dropped=%d bpf_errors=%d bad_lines=%d%s" % (
              "PASS" if ok else "FAIL", tr.drops.received, tr.drops.emitted, tr.drops.dropped,
              w.exec_lost, w.recorder_dropped, tr.bpf_errors, tr.bad_lines, reason))
    sys.stdout.flush()
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""
sw-verify.py -- after-event verifier for the s4e command log (unit C5).

Grades the chain, the writers' high-water anchors, the spool, the ev ledger
join and the host facts into one verdict:

    PASS 0      every check ran and none failed or degraded
    DEGRADED 2  something could not be measured, or measured a soft loss
    FAIL 1      a FAIL row is non-zero (forged, lost, chain break, ...)

The verdict line is RENDERED MECHANICALLY from the grade table ROWS below
(FIB-R3-3): one token per row, in table order, then one presence token per
input or recorder. A count whose producer is absent renders `n/a`, never 0
(FIB-A-1); the absent producer's presence token says why, and every
degrading cause is named in `degraded_by=` (FIB-A-2). There is no flag that
reclassifies an absent recorder as PASS.

Before grading anything it runs its own three-arm self-test (fixtures built
from scratch through the real sink code): clean must grade PASS, spool-only
DEGRADED, forged FAIL, in that order; then every FAIL row is driven by its
own mutated fixture and must FAIL with that row non-zero (N-R3-4). Any
deviation prints `verdict=FAIL selftest=<arm>` and stops.

Input formats are stated in tools/guard/PROTOCOL.md sections 4 to 8.
The integrity requirement this serves is scoped to commands that touch
competition boxes: they are captured, and an agent cannot change the record.
"""

import argparse
import calendar
import hashlib
import importlib.util
import ipaddress
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, HERE)
import swcommon as C  # noqa: E402

PASS, DEGRADED, FAIL, INFO = "PASS", "DEGRADED", "FAIL", "INFO"
RC = {PASS: 0, DEGRADED: 2, FAIL: 1}
SINK_WRITER_STATE = "sink.state.writer"
SINK_STATE = "sink.state"
# Live-store tail grace (s4e3, harness lane r2). Every writer persists its
# rseq_high BEFORE it sends the frame, so on a running stack a record can be
# claimed by the anchor and not yet in the chain or spool. Keys short of the
# anchor get ONE bounded re-read window, live grading only (see _late_keys).
LIVE_GRACE_S = 3.0      # the window: covers the runner's default sink_timeout_s (2)
LIVE_POLL_S = 0.05      # re-read cadence inside the window; the window never extends
LIVE_FRESH_S = 10.0     # an anchor older than this has no record in flight

# ─────────────────────────────── grade table ───────────────────────────────
# (token, presence, grade when bad, kind, good_value_for_status)
ROWS = [
    ("rules", "ruleset", FAIL, "status", "match"),
    # s4e5 F1: the DNS egress fence (inet swarnam_dns) as the kernel holds
    # it, whenever DNS instances are recorded: ok, or the named reason
    # (missing_table|missing_set|missing_chain|chain_changed|
    # digest_unrecorded|unreadable|unmeasured:*). n/a with no instances.
    ("dns_fence", "ruleset", FAIL, "status", "ok"),
    ("invariant", "watchdog", FAIL, "status", "ok"),
    ("out_of_subtree", "watchdog", FAIL, "int", None),
    ("uidmap", "holder", FAIL, "status", "ok"),
    ("test_knobs", "knobs", FAIL, "int", None),          # Shielding N3
    ("ns_join", "probe", FAIL, "status", "ok"),
    ("exec_caps", "probe", FAIL, "status", "ok"),
    ("runner_caps", "probe", FAIL, "status", "ok"),
    ("cross_uid_paths", "walk", FAIL, "int", None),
    ("walk_truncated", "walk", DEGRADED, "int", None),
    ("record_perms", None, FAIL, "status", "ok"),         # GEIGER GF-2, widened r7
    ("append_only", "log", DEGRADED, "status", "enabled"),   # GEIGER GF-2
    ("chain", None, FAIL, "status", "ok"),
    ("records", None, INFO, "int", None),
    ("lost", None, FAIL, "int", None),
    ("tail", "anchors", FAIL, "status", "ok"),
    ("tail_late", "anchors", INFO, "int", None),          # keys the live re-read resolved
    ("altered_dup", None, FAIL, "int", None),
    ("dup_suppressed", None, INFO, "int", None),
    # The sink's own account of itself (GEIGER GF-1, GF-7). Every one of these
    # is already a `sink_heartbeat` field that was graded nowhere.
    ("sink_altered_dup", "sink", FAIL, "int", None),
    ("sink_io_errors", "sink", FAIL, "int", None),
    ("sink_refused_frames", "sink", FAIL, "int", None),
    ("sink_refused_peers", "sink", DEGRADED, "int", None),
    ("sink_reserve_refused", "sink", DEGRADED, "int", None),
    ("pending", "ev", DEGRADED, "int", None),
    ("spool_backlog", "spool", DEGRADED, "int", None),
    ("spool_malformed", "spool", DEGRADED, "int", None),   # GEIGER GF-12
    ("bodies_dropped", None, DEGRADED, "int", None),
    ("cited_body_dropped", "ev", DEGRADED, "int", None),
    ("segments_bad", None, FAIL, "int", None),
    ("incomplete", None, DEGRADED, "int", None),
    ("open", None, DEGRADED, "int", None),               # Detection FIX-8, Shielding F4
    ("runner_write_state", None, DEGRADED, "status", "ok"),   # Detection FIX-7, FIX-6c
    ("input_unrecorded", None, FAIL, "int", None),       # Pentest B1
    ("input_body_dropped", None, DEGRADED, "int", None),  # Shielding F2
    ("ev_unreadable", "ev", DEGRADED, "int", None),      # Detection FIX-9
    ("wall_step", None, DEGRADED, "int", None),
    ("refused", None, INFO, "int", None),
    ("forged", "ev", FAIL, "int", None),
    ("unbacked", "ev", FAIL, "int", None),
    ("unwrapped", "ev", INFO, "int", None),
    ("exec", "tracer", INFO, "int", None),
    ("detached_exec", "tracer", INFO, "int", None),
    ("argv_lost", "tracer", DEGRADED, "int", None),      # r3 5.9 token, kept
    ("events_dropped", "tracer", FAIL, "int", None),
    ("argv_truncated", "tracer", DEGRADED, "int", None),
    ("argv_unread", "tracer", DEGRADED, "int", None),
    ("exec_unresolved", "tracer", DEGRADED, "int", None),
    ("recorder_dropped", "tracer", DEGRADED, "int", None),
    # review F6: exec events whose record never reached the chain, the hop
    # after events_dropped (wrapper to chain); review F7: errors the kernel
    # side reported (a lineage-map update refused among them). Both FAIL: an
    # unclaimed exec, or the lineage that would expose it, would vanish.
    ("exec_records_lost", "tracer", FAIL, "int", None),
    ("tracer_bpf_errors", "tracer", FAIL, "int", None),
    ("mcp_ambiguous", None, INFO, "int", None),          # Detection FIX-11: from call windows
    ("coverage_gap_s", "tracer", DEGRADED, "int", None),
    # PROTOCOL 4b, the tracer join: the runner's records against what the
    # kernel saw execute in its subtree. Each FAIL row is a disagreement a
    # correct system never produces (the self-concealing selective-omission
    # class, graded like `lost`); join_unmeasured is a missing measurement.
    ("exec_unclaimed", "tracer", FAIL, "int", None),
    ("exec_extra_entry", "tracer", FAIL, "int", None),
    ("exec_mismatch", "tracer", FAIL, "int", None),
    ("exec_after_end", "tracer", FAIL, "int", None),
    ("exec_unseen", "tracer", FAIL, "int", None),
    ("join_unmeasured", "tracer", DEGRADED, "int", None),
    ("exec_internet_flows", "flowlog", INFO, "int", None),
    ("audit_lost", "audit", FAIL, "int", None),
    ("internet_routable_targets", "preflight", INFO, "int", None),
    # s4e3 W4, engagement window (design 3.5, FM1, FM2, FM3, FM6).
    # `window`: ok | close_failed (a window_close record with rc != 0, read
    # from the record, never re-derived) | expired_open (the predicate says
    # expired, the token is not CLOSED: the timer did not fire) | allow4_left
    # (closed, the KERNEL still holds allow4 elements) | infra4_left (closed,
    # the kernel still holds infra4 elements: an infra pivot is still open,
    # D1-A) | dns_left (closed, exec's DNS competition-resolver set still
    # holds elements: FBA-10) | links_up (closed, a competition-reaching link is still up that
    # this close should have downed: any non-precise link, or exec's after a
    # COARSE close) | exec_link_down (closed PRECISE, i.e. confirmed, yet
    # exec's link is down: the capability D1-A keeps, design 3.4) | leash_<world_writable|
    # group_writable|principal_owned|unreadable> (a file the predicate read,
    # or its directory, is writable by someone other than its owner or owned
    # by an agent or exec uid: Shielding FBA-3, graded in every token state)
    # | timer_<unknown|inactive|end_mismatch> (open window, PID 1's timer not
    # reported, not active, or armed to another end: FBA-4).
    ("window", "token", FAIL, "status", "ok"),
    # clock steps (CANCEL_ON_SET) and arm disagreements beyond skew_s, from the
    # runner's and the sink's heartbeats: never delays a close, always shown
    ("window_clock_disagree", None, DEGRADED, "int", None),
    # exec-uid processes started before the close and alive after it (FM3)
    ("bound_outliving", "watchdog", FAIL, "int", None),
]
# (presence token, grade when ABSENT, present values that still degrade)
PRESENCE = [
    # GEIGER GF-1: the two writers whose absence means the record itself is
    # missing. A slice-1 chain with no `runner_start` is not a quiet hour, it
    # is an unrecorded one, so ABSENT is a FAIL for both.
    ("runner", FAIL, set()),
    ("sink", FAIL, set()),
    ("tracer", DEGRADED, {"PROC"}),        # A4.5: PROC or ABSENT is DEGRADED
    ("flowlog", DEGRADED, set()),
    ("dnslog", DEGRADED, set()),
    ("audit", INFO, set()),                # A4.5: auditd optional, runs alongside
    ("watchdog", DEGRADED, set()),
    ("holder", DEGRADED, set()),
    ("knobs", DEGRADED, set()),            # holder state `knobs`, carried in facts.maps
    ("probe", DEGRADED, set()),
    ("ruleset", DEGRADED, set()),
    ("walk", DEGRADED, set()),
    ("anchors", DEGRADED, set()),
    ("log", DEGRADED, set()),              # facts `log` section (GF-2)
    ("spool", DEGRADED, set()),
    ("ev", DEGRADED, set()),
    ("preflight", INFO, set()),
    ("remote", INFO, set()),               # D10-A: remote=none is informational
    # s4e3 W4 / D-E1-A: no declared window (no token, or a token apply wrote
    # as ABSENT) is DEGRADED, so a live verify can never grade PASS during an
    # event nobody bounded (FM6)
    ("token", DEGRADED, set()),
]

# ──────────────────── pinned grade table (GEIGER GF-4) ─────────────────────
# The SEVERITY of every row and presence token, pinned as an independent
# literal. The self-test compares the live tables against this one before it
# grades anything, so moving a row between FAIL and DEGRADED, adding a row,
# removing one, or changing a presence token's absent-grade, cannot leave
# `selftest=ok` behind: one word moved in ROWS is one word that disagrees
# here. A deliberate change means editing BOTH, which is the point: the
# severity of a row is a decision, not an implementation detail.
PINNED_ROWS = {
    "rules": (FAIL, "status"),
    "dns_fence": (FAIL, "status"),
    "invariant": (FAIL, "status"),
    "out_of_subtree": (FAIL, "int"),
    "uidmap": (FAIL, "status"),
    "test_knobs": (FAIL, "int"),
    "ns_join": (FAIL, "status"),
    "exec_caps": (FAIL, "status"),
    "runner_caps": (FAIL, "status"),
    "cross_uid_paths": (FAIL, "int"),
    "walk_truncated": (DEGRADED, "int"),
    "record_perms": (FAIL, "status"),
    "append_only": (DEGRADED, "status"),
    "chain": (FAIL, "status"),
    "records": (INFO, "int"),
    "lost": (FAIL, "int"),
    "tail": (FAIL, "status"),
    "tail_late": (INFO, "int"),
    "altered_dup": (FAIL, "int"),
    "dup_suppressed": (INFO, "int"),
    "sink_altered_dup": (FAIL, "int"),
    "sink_io_errors": (FAIL, "int"),
    "sink_refused_frames": (FAIL, "int"),
    "sink_refused_peers": (DEGRADED, "int"),
    "sink_reserve_refused": (DEGRADED, "int"),
    "pending": (DEGRADED, "int"),
    "spool_backlog": (DEGRADED, "int"),
    "spool_malformed": (DEGRADED, "int"),
    "bodies_dropped": (DEGRADED, "int"),
    "cited_body_dropped": (DEGRADED, "int"),
    "segments_bad": (FAIL, "int"),
    "incomplete": (DEGRADED, "int"),
    "open": (DEGRADED, "int"),
    "runner_write_state": (DEGRADED, "status"),
    "input_unrecorded": (FAIL, "int"),
    "input_body_dropped": (DEGRADED, "int"),
    "ev_unreadable": (DEGRADED, "int"),
    "wall_step": (DEGRADED, "int"),
    "refused": (INFO, "int"),
    "forged": (FAIL, "int"),
    "unbacked": (FAIL, "int"),
    "unwrapped": (INFO, "int"),
    "exec": (INFO, "int"),
    "detached_exec": (INFO, "int"),
    "argv_lost": (DEGRADED, "int"),
    "events_dropped": (FAIL, "int"),
    "argv_truncated": (DEGRADED, "int"),
    "argv_unread": (DEGRADED, "int"),
    "exec_unresolved": (DEGRADED, "int"),
    "recorder_dropped": (DEGRADED, "int"),
    "exec_records_lost": (FAIL, "int"),
    "tracer_bpf_errors": (FAIL, "int"),
    "mcp_ambiguous": (INFO, "int"),
    "coverage_gap_s": (DEGRADED, "int"),
    "exec_unclaimed": (FAIL, "int"),
    "exec_extra_entry": (FAIL, "int"),
    "exec_mismatch": (FAIL, "int"),
    "exec_after_end": (FAIL, "int"),
    "exec_unseen": (FAIL, "int"),
    "join_unmeasured": (DEGRADED, "int"),
    "exec_internet_flows": (INFO, "int"),
    "audit_lost": (FAIL, "int"),
    "internet_routable_targets": (INFO, "int"),
    "window": (FAIL, "status"),
    "window_clock_disagree": (DEGRADED, "int"),
    "bound_outliving": (FAIL, "int"),
}
PINNED_PRESENCE = {
    "runner": FAIL,
    "sink": FAIL,
    "tracer": DEGRADED,
    "flowlog": DEGRADED,
    "dnslog": DEGRADED,
    "audit": INFO,
    "watchdog": DEGRADED,
    "holder": DEGRADED,
    "knobs": DEGRADED,
    "probe": DEGRADED,
    "ruleset": DEGRADED,
    "walk": DEGRADED,
    "anchors": DEGRADED,
    "log": DEGRADED,
    "spool": DEGRADED,
    "ev": DEGRADED,
    "preflight": INFO,
    "remote": INFO,
    "token": DEGRADED,
}
# The arm counts, likewise pinned (GF-4): a count rendered with no comparand
# is a number a reader cannot check. Each is rendered as actual/expected.
PINNED_COUNTS = {"fail_rows": 33, "fail_variants": 90, "degraded_rows": 24, "value_arms": 73}  # s4e5 F1 dns_fence: +1 +2 +0 +2; s4e4 R5-A N7: +0 +1 +0 +1; s4e4 FBA-10: +0 +1 +0 +1; s4e4 D1-A: +0 +6 +0 +4; s4e3 window: +2 +6 +2 +6; s4e3 window r2 (FBA-3, FBA-4): +0 +6 +0 +4; s4e3 tracer join: +5 +17 +6 +10; detection-review F2 F3 F5 F6 F7: +2 +7 -1 +4; detection-review F1 F4 F8: +0 +25 +1 +2


def check_pinned(fail_rows, variants, drows, varms):
    """None, or the first disagreement between the live tables and the pin."""
    live_rows = {r[0]: (r[2], r[3]) for r in ROWS}
    if len(live_rows) != len(ROWS):
        return "duplicate_row_token"
    for tok in sorted(set(live_rows) | set(PINNED_ROWS)):
        if tok not in PINNED_ROWS:
            return "row_not_pinned:" + tok
        if tok not in live_rows:
            return "pinned_row_missing:" + tok
        if live_rows[tok] != PINNED_ROWS[tok]:
            return "severity:%s:%s!=%s" % (tok, live_rows[tok][0], PINNED_ROWS[tok][0])
    live_pres = {p[0]: p[1] for p in PRESENCE}
    for tok in sorted(set(live_pres) | set(PINNED_PRESENCE)):
        if tok not in PINNED_PRESENCE:
            return "presence_not_pinned:" + tok
        if tok not in live_pres:
            return "pinned_presence_missing:" + tok
        if live_pres[tok] != PINNED_PRESENCE[tok]:
            return "presence_severity:%s:%s!=%s" % (tok, live_pres[tok], PINNED_PRESENCE[tok])
    got = {"fail_rows": fail_rows, "fail_variants": variants, "degraded_rows": drows,
           "value_arms": varms}
    for k, want in PINNED_COUNTS.items():
        if got[k] != want:
            return "count:%s:%d!=%d" % (k, got[k], want)
    return None


CAP = {"SETGID": 6, "SETUID": 7, "NET_BIND_SERVICE": 10, "NET_ADMIN": 12,
       "NET_RAW": 13, "SYS_ADMIN": 21}


def _bit(*names):
    return sum(1 << CAP[n] for n in names)


# ─────────────────────────────── chain reading ─────────────────────────────

TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z\Z")


def parse_ts(s):
    """UTC `YYYY-MM-DDTHH:MM:SS[.frac]Z` to epoch seconds. Both forms: the
    sink writes microseconds, tools/ev writes whole seconds (Detection FIX-2).
    calendar.timegm, so no local-time or DST offset enters."""
    m = TS_RE.match(s) if isinstance(s, str) else None
    if not m:
        return None
    try:
        t = calendar.timegm(time.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S"))
    except ValueError:
        return None
    return t + (int(m.group(2)) / 10 ** len(m.group(2)) if m.group(2) else 0)


def read_chain(log_dir, reads=None):
    """Returns (records, problems) where records are (proj, rest) in line
    order and problems counts chain breaks and torn tails."""
    out = {"recs": [], "breaks": 0, "torn": 0}
    path = os.path.join(log_dir, "chain.jsonl")
    if reads is not None:
        reads.saw_dir(log_dir)             # read AS the sink's record store
    if not os.path.exists(path):
        out["breaks"] += 1
        return out
    with open(path, "rb") as f:
        data = f.read()
    if reads is not None:
        reads.saw(path)
    head, lineno, chain_id, torn_pending = C.GENESIS, 0, None, False
    for raw in data.split(b"\n"):
        if not raw:
            continue
        try:
            rec = json.loads(raw.decode("ascii"))
            proj, rest = rec["proj"], rec["rest"]
            ph, rh, lh = C.line_hash_of(proj, rest)
            ok = (ph == rec["ph"] and rh == rec["rh"] and lh == rec["line_hash"]
                  and C.render_line(proj, rest)[0] == raw)
        except (ValueError, KeyError, UnicodeDecodeError, TypeError):
            ok, proj, rest = False, None, None
        if not ok:
            torn_pending = True
            continue
        if torn_pending:
            torn_pending = False
            if (proj.get("kind") == "sink_start" and proj.get("f", {}).get("torn_tail") is True) \
                    or (proj.get("kind") == "sink_torn" and proj.get("writer") == "sink"):
                out["torn"] += 1
            else:
                out["breaks"] += 1
        if proj.get("prev") != head or proj.get("lineno") != lineno + 1:
            out["breaks"] += 1
        if chain_id is None:
            chain_id = proj.get("chain_id")
        elif proj.get("chain_id") != chain_id:
            out["breaks"] += 1
        head, lineno = rec["line_hash"], proj.get("lineno", lineno + 1)
        out["recs"].append((proj, rest))
    if torn_pending:
        out["breaks"] += 1
    return out


def field(proj, rest, name):
    if name in proj.get("f", {}):
        return proj["f"][name]
    return rest.get("f", {}).get(name)


def spooled_frame_ok(writer, epoch, rseq, fr):
    """GEIGER GF-12: a spool file's NAME is not evidence. The frame inside it
    must be a registered `rec/1` for that writer, carrying the epoch and rseq
    its name claims, with fields that validate. Otherwise the name alone could
    turn the `lost` FAIL for a missing record into a `spool_backlog`
    DEGRADED: only the writer account can write that directory, so a file
    that fails this test represents data that was lost, and is graded so."""
    if not isinstance(fr, dict) or fr.get("t") not in C.FRAME_TYPES:
        return False
    if fr.get("epoch") != epoch or fr.get("rseq") != rseq:
        return False
    kind = fr.get("kind")
    sch = C.schema_for(writer, kind)
    if sch is None or kind in C.RESERVED_KINDS:
        return False
    req_id = fr.get("req_id")
    if sch["req"] and req_id is None:
        return False
    if req_id is not None and not (isinstance(req_id, str) and C.REQ_ID_RE.match(req_id)):
        return False
    return C.validate_fields(writer, kind, fr.get("f", {})) is None


def read_spool(spool_dir, reads=None):
    """(frames, malformed). A frame whose file does not hold what its name
    claims is NOT a frame: it is counted and never treated as present."""
    frames, bad = [], 0
    if reads is not None:
        reads.saw_dir(spool_dir)           # read AS a writer's record store
    for name in sorted(os.listdir(spool_dir)):
        m = C.SPOOL_RE.match(name)
        if not m:
            continue
        p = os.path.join(spool_dir, name)
        try:
            st = os.lstat(p)
            if not stat.S_ISREG(st.st_mode) or st.st_size > C.FRAME_MAX:
                bad += 1
                continue
            with open(p, "rb") as f:
                fr = json.loads(f.read().decode("utf-8"))
        except (OSError, ValueError, UnicodeDecodeError):
            bad += 1
            continue
        writer, epoch, rseq = m.group(1), m.group(2), int(m.group(3))
        if not spooled_frame_ok(writer, epoch, rseq, fr):
            bad += 1
            continue
        if reads is not None:
            reads.saw(p)
        frames.append((writer, epoch, rseq, fr))
    return frames, bad


# ──────────────────────────────── host facts ───────────────────────────────

def check_record_perms(reads, agent_uids):
    """GEIGER GF-2, widened in r7 after the test lane measured that the r6
    check covered `log_dir` ONLY. The central claim of this system is that
    the agent cannot ALTER the record, and the chain is not the whole record:
    the writers' anchors live in `state_dir` and pending frames in
    `spool_dir`, and the `tail` and `lost` rows rest on those, so a
    group-writable runner store defeats the claim one directory over.

    THE PROTECTED SET IS DERIVED, NOT LISTED. It is every path a reader in
    this file actually READ a registered writer's record from, collected by
    those readers as they read (`swcommon.Reads`), plus the directory that
    directly contains each one. The derivation rests on a property the
    protocol already has: a path can only reach the verdict by being read as
    the record of a writer in the schema registry, which is the same registry
    that decides whether such a record is admissible at all. So a record
    store added later is covered the moment it is read, with no edit here and
    nothing for anyone to remember, and a path that is never read cannot
    affect the verdict and needs no covering. Naming `state_dir` and
    `spool_dir` here would have been the third adjacent-path patch today.

    Capability first, unchanged: no owner is required, so an operator
    reading, copying or archiving their own log or store is never penalised;
    read access is not graded (the agent's read path is an install-time arm);
    only write access by someone other than the record's owner is graded,
    because only that defeats the claim. Every mode the install declares
    (0700 store and log, 0640 chain, 0600 anchors) and every mode measured in
    r6 (0600, 0640, 0700, 0750, 0755) reads `ok`.

    A directory carries the same claim as the record in it, because its write
    bit is what decides who may replace or unlink that record. The sticky bit
    is honoured: in a sticky directory only the owner may unlink or rename
    another's file, so a sticky world-writable directory (what a fixture
    under a shared temporary root sits in) is not a defeat of this claim.
    Creating a NEW file there is still possible and is not graded here,
    because a planted spool file is already refused on its contents rather
    than its name (GF-12).

    Declared boundary: ancestors above a record directory are not walked. A
    writable ancestor would let someone rename the directory aside, which is
    a real exposure, but grading it turns this row into an audit of system
    directories; it belongs to the install lane's arms. Returns a status
    token.

    This is deliberately NOT folded into the `walk` row: that row's predicate
    is the agent-to-exec channel, and in a single-uid fixture every file the
    harness owns matches it, so the record tree there reads as a cross-uid
    path when nothing is wrong. Two claims, two instruments."""
    # No empty case: read_chain collects the log directory before it looks
    # for the chain, so `dirs` always holds at least that, and a directory
    # that cannot be stat'd is `unreadable` below. A status for a set that
    # cannot occur would be a branch claiming to grade something it never
    # sees (found by the r7 mutant that made it read `ok`).
    files, dirs = reads.record_paths()
    worst = "ok"
    for p, is_dir in [(f, False) for f in files] + [(d, True) for d in dirs]:
        try:
            st = os.lstat(p)
        except OSError:
            return "unreadable"
        # In a sticky directory a file may be unlinked or renamed only by its
        # own owner, the directory's owner or root, so NEITHER the group nor
        # the other write bit lets anyone replace a record there: both limbs
        # are suppressed. Ownership is not, because the owner of a record
        # directory may unlink anything in it whatever the sticky bit says.
        if not (is_dir and st.st_mode & stat.S_ISVTX):
            if st.st_mode & stat.S_IWOTH:
                return "world_writable"
            if st.st_mode & stat.S_IWGRP and worst == "ok":
                worst = "group_writable"
        if _in_ranges(st.st_uid, agent_uids) and worst == "ok":
            worst = "agent_owned"
    return worst


def _in_ranges(uid, ranges):
    return any(lo <= uid <= hi for lo, hi in ranges)


class _PathSet:
    """A (files, directories) set handed to check_record_perms in the shape
    swcommon.Reads gives it, for a set derived elsewhere (the window's `perm`
    facts, collected by swwindow's own readers as root)."""

    def __init__(self, files, dirs):
        self.files, self.dirs = [str(x) for x in files], [str(x) for x in dirs]

    def record_paths(self):
        return list(dict.fromkeys(self.files)), list(dict.fromkeys(self.dirs))


def _utc_epoch(v):
    """Epoch seconds of a `YYYY-MM-DDTHH:MM:SSZ` instant; -1 when it is not
    one (so no timer elapse can equal it)."""
    try:
        return calendar.timegm(time.strptime(str(v), "%Y-%m-%dT%H:%M:%SZ"))
    except ValueError:
        return -1


def check_invariant(inv):
    """B4 + FIB-R3-4 (widened by AF2). Returns (status, out_of_subtree)."""
    bad, oos = 0, 0
    holders = set(inv.get("holder_pids", []))
    sub = inv["runner_cgroup"].rstrip("/") + "/"
    for p in inv.get("procs", []):
        uid, ns = p["uid"], p["netns"]
        if _in_ranges(uid, inv["agent_uids"]):
            if ns in (inv["root_netns"], inv["exec_netns"]):
                bad += 1
        if _in_ranges(uid, inv["exec_uids"]):
            if ns in (inv["root_netns"], inv["agent_netns"]):
                bad += 1
            if p["pid"] in holders:
                if p.get("dumpable", 1) != 0:
                    bad += 1
            elif not p["cgroup"].startswith(sub):
                oos += 1
    return ("ok" if bad == 0 else "violated"), oos


def check_maps(mp):
    """P4-7 single-line map, or exactly the declared subordinate range (AF2)."""
    def one(text, inner_id):
        lines = [l.split() for l in text.strip().splitlines() if l.strip()]
        if not lines or lines[0] != ["0", str(inner_id), "1"]:
            return False
        sr = mp.get("subrange")
        if sr:
            return len(lines) == 2 and lines[1] == ["1", str(sr[0]), str(sr[1])]
        return len(lines) == 1
    ok = one(mp["uid_map"], mp["exec_uid"]) and one(mp["gid_map"], mp["exec_gid"])
    return "ok" if ok else "MISMATCH"


def check_probe(pr):
    ns_ok = all(pr["child_ns"].get(k) == pr["holder_ns"].get(k) for k in ("user", "mnt", "net", "pid")) \
        and not pr.get("child_log_path_present", True) \
        and not pr.get("child_window_path_present", False)    # s4e3 FM5: token bound into no view
    ce = int(pr["child_cap_eff"], 16)
    exec_ok = (ce & _bit("NET_ADMIN", "NET_RAW")) == _bit("NET_ADMIN", "NET_RAW") and not ce & _bit("SYS_ADMIN")
    # PROTOCOL 4b (R-TR-1 cure): the runner holds NO capability; the fence's
    # spawner holds SETUID/SETGID. A runner still holding them is the
    # precondition of R-TR-1 and FAILs.
    runner_ok = int(pr["runner_cap_eff"], 16) == 0
    return ("ok" if ns_ok else "MISMATCH", "ok" if exec_ok else "MISMATCH",
            "ok" if runner_ok else "MISMATCH")


def _can(st, uid, gids, want):
    """Permission-bit access for (uid, gids). want: 'r' or 'w'. ACLs are not
    read (stated residual)."""
    shift = {"r": 2, "w": 1}[want]
    if st.st_uid == uid:
        return bool(st.st_mode >> (6 + 0) & (1 << shift))
    if st.st_gid in gids:
        return bool(st.st_mode >> 3 & (1 << shift))
    return bool(st.st_mode & (1 << shift))


def walk_cross_uid(w):
    """Count paths one agent uid can write and the other can read or write:
    regular files, directories, FIFOs and sockets. Device nodes are not
    channels between the two uids and are skipped by type. Symlinks are not
    followed. Returns (count, truncated)."""
    a = (w["agent_uid"], set(w.get("agent_gids", [])))
    e = (w["exec_uid"], set(w.get("exec_gids", [])))
    cap = int(w.get("max_entries", 200000))
    count, seen = 0, 0
    for root in w["roots"]:
        stack = [root]
        while stack:
            p = stack.pop()
            seen += 1
            if seen > cap:
                return count, 1
            try:
                st = os.lstat(p)
            except OSError:
                continue
            mode = st.st_mode
            if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode) or stat.S_ISFIFO(mode)
                    or stat.S_ISSOCK(mode)):
                continue
            for x, y in ((a, e), (e, a)):
                if _can(st, x[0], x[1], "w") and (_can(st, y[0], y[1], "r") or _can(st, y[0], y[1], "w")):
                    count += 1
                    break
            if stat.S_ISDIR(mode):
                try:
                    for n in os.listdir(p):
                        stack.append(os.path.join(p, n))
                except OSError:
                    pass
    return count, 0


# ──────────────────────────────── ev ledger ────────────────────────────────

def _ipv4_re():
    try:
        spec = importlib.util.spec_from_file_location("ev_build_ro", os.path.join(HERE, os.pardir, "ev_build.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod.IPV4_TOKEN_RE
    except Exception:  # noqa: BLE001 -- fall back to the same grammar
        return re.compile(r"(?<![\d.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(/\d{1,2})?(?![\d.])")


def read_ev(ev_dir):
    """(records, unreadable) or None when the ledger file is missing (the
    producer is absent; Detection FIX-9). A line that does not parse as one
    JSON object (truncated, corrupt) is counted, never skipped silently."""
    recs, bad = [], 0
    p = os.path.join(ev_dir, "EVIDENCE-LOG.jsonl")
    if not os.path.exists(p):
        return None
    with open(p, "rb") as f:
        for raw in f.read().split(b"\n"):
            if raw.strip():
                try:
                    r = json.loads(raw.decode("utf-8"))
                except (ValueError, UnicodeDecodeError):
                    r = None
                if isinstance(r, dict):
                    recs.append(r)
                else:
                    bad += 1
    return recs, bad


REFUSED_IDX_RE = re.compile(r":idx=(\d+)\Z")


def never_ran(recs, ei, refused_request):
    """Detection F-R4-1: True when the request's own records say nothing ran:
    a `refused` record that names the request rather than one input idx, or
    an END whose cause is `exit` with no exit status (the runner's unstarted
    close; a process that exits always has one). A request with no END is
    graded `open`, not here."""
    if refused_request:
        return True
    if ei is None:
        return False
    ep, er = recs[ei]
    return field(ep, er, "cause") == "exit" and field(ep, er, "rc") is None


def inputs_account(rid, recs, oi, ei, ins, refused, refused_request):
    """Pentest R4-1. True when a request's input records add up to its END:
      - a `call` is its own input: END stdin_bytes/stdin_digest equal the
        call's req_bytes/req_digest;
      - input idx values run 0..k-1, except idx values a `refused` record
        names (burned, never delivered);
      - the delivered inputs' bytes sum to END stdin_bytes, and when every
        one is inline, sha256 of their inline bytes joined in idx order is
        END stdin_digest.
    A request refused as a whole delivered nothing (END stdin_bytes 0). An
    END written at runner restart does not know what was delivered, so only
    the idx check applies to it."""
    ep, er = recs[ei]
    sb, sd = field(ep, er, "stdin_bytes"), field(ep, er, "stdin_digest")
    restart = field(ep, er, "cause") == "runner-restart"
    if oi is not None and recs[oi][0].get("kind") == "call":
        cp, cr = recs[oi]
        return restart or (sb == field(cp, cr, "req_bytes") and sd == field(cp, cr, "req_digest"))
    idxs = sorted(i for i, _n, _b in ins)
    if len(set(idxs)) != len(idxs) or any(not isinstance(i, int) for i in idxs):
        return False
    want = set(range(max(idxs) + 1)) if idxs else set()
    if set(idxs) | (refused & want) != want:
        return False
    if refused_request:
        return sb == 0
    if restart:
        return True
    live = sorted((x for x in ins if x[0] not in refused), key=lambda x: x[0])
    if sum((n or 0) for _i, n, _b in live) != sb:
        return False
    if all(b is not None for _i, _n, b in live):
        return C.sha256_hex(b"".join(b for _i, _n, b in live)) == sd
    return True


def grade_input(v, proj, rest, kind):
    """Pentest B1 / Shielding F2: agent-supplied input up to the inline cap
    must be IN the record. Returns True when the inline bytes are the whole
    input. Counts `input_unrecorded` (FAIL) for an input at or under the cap
    whose inline bytes are missing or do not match its length and digest
    (whatever `input_body_dropped` claims), and `input_body_dropped`
    (DEGRADED) for an over-cap body the input store could not keep. A record
    from a writer predating the fields is judged on its byte count."""
    n = field(proj, rest, "input_len")
    if n is None:
        n = field(proj, rest, "bytes" if kind == "input" else "req_bytes")
    cap = field(proj, rest, "input_cap")
    if cap is None:
        cap = C.INLINE_CAP
    inline = field(proj, rest, "input_inline")
    dropped = field(proj, rest, "input_body_dropped") == 1
    whole = False
    if inline is not None:
        try:
            raw = C.unb64(inline)
            want = field(proj, rest, "input_sha256") or field(
                proj, rest, "digest" if kind == "input" else "req_digest")
            whole = isinstance(n, int) and len(raw) == n and C.sha256_hex(raw) == want
        except (ValueError, TypeError):
            whole = False
    if isinstance(n, int) and n <= cap:
        if not whole or dropped:
            v["input_unrecorded"] += 1
    elif dropped:
        v["input_body_dropped"] += 1
    return whole


def seg_chain_next(h_prev, seg_digest):
    return hashlib.sha256(bytes.fromhex(h_prev) + bytes.fromhex(seg_digest)).hexdigest()


def _addr_in(rx, text, addr):
    found = set()
    for mm in rx.finditer(text):
        try:
            found.add(ipaddress.ip_network(mm.group(1) + (mm.group(2) or ""), strict=False))
        except ValueError:
            pass
    t = ipaddress.ip_network(addr, strict=False)        # ValueError: caller counts it
    return any(t.subnet_of(f) for f in found)


def ev_join_one(e, recs, oi, ei, marks, starts, a, rx, skew):
    """One cited ev record against its opening record (START or `call`) and
    END. Returns (forged, cited_body_dropped). Raises on a malformed claim."""
    sp, sr = recs[oi]
    bad = dropped = False
    st_t, ev_t = parse_ts(sp.get("ts")), parse_ts(e.get("ts_start"))
    if st_t is None or ev_t is None or abs(st_t - ev_t) > skew:
        bad = True
    is_call = sp.get("kind") == "call"
    rid = e["req_id"]
    if is_call:
        for k in ("tool", "channel"):
            if e.get(k) is not None and e[k] != field(sp, sr, k):
                bad = True
        if e.get("req_digest") is not None and e["req_digest"] != field(sp, sr, "req_digest"):
            bad = True
    else:
        run_id = e.get("run_id")
        if run_id is not None:
            n = sum(1 for i in starts.values() if field(*recs[i], "run_id") == run_id)
            if n != 1 or field(sp, sr, "run_id") != run_id:
                bad = True
    addr = (e.get("target") or {}).get("addr")
    if addr:
        src = field(sp, sr, "input_inline" if is_call else "cmd")
        if src is None and is_call:
            dropped = True                     # the request text is not in the chain
        elif not _addr_in(rx, C.unb64(src).decode("latin-1") if src else "", addr):
            bad = True
    if ei is not None:
        ep, er = recs[ei]
        if e.get("rc") is not None and field(ep, er, "rc") != e.get("rc"):
            bad = True
        out = e.get("out") or {}
        if out.get("sha256") and out["sha256"] != field(ep, er, "stdout_digest"):
            bad = True
        if out.get("path"):
            try:
                with open(os.path.join(a["ev_dir"], out["path"]), "rb") as f:
                    if C.sha256_hex(f.read()) != field(ep, er, "stdout_digest"):
                        bad = True
            except OSError:
                bad = True
    segs = e.get("segments")
    if segs:                                   # session/mcp citation (A6, PROTOCOL 8)
        ms = sorted(marks.get((rid, segs.get("stream", "out")), []),
                    key=lambda j: field(*recs[j], "seg_idx"))
        want = [recs[j] for j in ms if segs["from"] <= field(*recs[j], "seg_idx") <= segs["to"]]
        if any(field(p, r, "body_stored") is False for p, r in want):
            dropped = True
        else:
            try:
                with open(os.path.join(a["ev_dir"], segs["path"]), "rb") as f:
                    data = f.read()
                pos = 0
                for p, r in want:
                    n = field(p, r, "seg_len")
                    if C.sha256_hex(data[pos:pos + n]) != field(p, r, "seg_digest"):
                        bad = True
                    pos += n
                if pos != len(data) or not want:
                    bad = True
            except OSError:
                bad = True
    return bad, dropped


# ───────────────────────── tracer join (PROTOCOL 4b) ───────────────────────
# The runner's records say what it ran; the tracer's say what the kernel saw
# execute in the runner's subtree. A selective omission by the runner is a
# disagreement between the two, which is what these rows grade.

JOIN_SKEW_S = 1.0          # kernel exec time (wall-converted) against a sink ts
OPENER_KINDS = ("start", "call", "fetch")     # plus `input` with src=put
JOIN_ROWS = ("exec_unclaimed", "exec_extra_entry", "exec_mismatch", "exec_after_end",
             "exec_unseen", "join_unmeasured")


def _opens_claim(kind, f):
    return kind in OPENER_KINDS or (kind == "input" and (f or {}).get("src") == "put")


def _dirs(x):
    """A store argument given once (str), several times (list) or not at all,
    as the list of directories that exist."""
    xs = [x] if isinstance(x, str) else list(x or [])
    return [d for d in xs if d and os.path.isdir(d)]


def tracer_lives(recs, idxs):
    """Coverage: [(start_t, through_t)]. A life starts at `tracer_start` and is
    split at `tracer_stop` and wherever consecutive tracer records are more
    than 2*hb_s apart (the gap itself is never covered). A segment covers
    nothing until a `tracer_counts` in it names a `through_ts`, clamped to
    that record's own ts (no statement about the future)."""
    out, cur = [], None

    def close(c):
        if c and c["th"] is not None and c["th"] >= c["s"]:
            out.append((c["s"], c["th"]))
    for i in idxs:
        p, r = recs[i]
        t, k = parse_ts(p.get("ts")), p.get("kind")
        if t is None:
            continue
        if k == "tracer_start":
            close(cur)
            cur = {"s": t, "th": None, "last": t, "hb": field(p, r, "hb_s") or 30}
            continue
        if cur is None:
            continue
        if t - cur["last"] > 2 * cur["hb"]:
            close(cur)
            cur = dict(cur, s=t, th=None)
        if k == "tracer_counts":
            th = parse_ts(field(p, r, "through_ts"))
            if th is not None:
                th = min(th, t)
                if th >= cur["s"] and (cur["th"] is None or th > cur["th"]):
                    cur["th"] = th
        cur["last"] = t
        if k == "tracer_stop":
            close(cur)
            cur = None
    close(cur)
    return out


def tracer_life_counts(recs, idxs):
    """The tracer's counters are per process (they restart at 0 in a new
    process whose epoch, from the state file, is unchanged), so the latest
    record of an epoch would erase a dead process's drops (the F-R4-2
    lesson). Max per life, one dict per life; a life starts at tracer_start."""
    lives, cur = [], None
    for i in idxs:
        p, _r = recs[i]
        if p.get("kind") == "tracer_start" or cur is None:
            cur = {}
            lives.append(cur)
        if p.get("kind") == "tracer_counts":
            for k, n in p["f"].items():
                if isinstance(n, int) and not isinstance(n, bool):
                    cur[k] = max(cur.get(k, 0), n)
    return lives


def exec_truncated(p, r):
    """An exec record's argv is truncated when the tracer says so OR when the
    full length it recorded exceeds the bytes it recorded (review F5): the
    flag is never the only witness."""
    if field(p, r, "argv_truncated") is True:
        return True
    n, a = field(p, r, "argv_len"), field(p, r, "argv")
    if isinstance(n, int) and not isinstance(n, bool) and isinstance(a, str):
        try:
            return n > len(C.unb64(a))
        except ValueError:
            return True
    return False


def tracer_exec_lost(recs, idxs, spooled):
    """Review F6, the wrapper-to-chain hop. Per tracer life (one tracer_start
    to the next), the larger of: the wrapper's own exec_lost, and the
    shortfall of exec events the chain (plus the tracer's spool) holds
    against the `received` a tracer_counts states. `received` counts every
    exec event the wrapper took in, and the wrapper flushes every one of them
    into an exec record BEFORE it writes that tracer_counts, so a correct
    tracer meets it exactly; the check does not rely on the wrapper having
    counted its own loss. A tracer_counts without `received` (an older
    tracer) adds nothing. Summed over lives, like the other counters."""
    items = [(recs[i][0].get("kind"), dict(recs[i][1].get("f") or {}, **(recs[i][0].get("f") or {})))
             for i in idxs]
    items += [(fr.get("kind"), fr.get("f") or {}) for (w, _e, _r), fr in
              sorted(spooled.items(), key=lambda kv: (str(kv[0][1]), kv[0][2]))
              if w == "tracer"]
    total, acc, short, own = 0, 0, 0, 0
    started = False
    for k, f in items:
        if k == "tracer_start":
            total += max(short, own)
            acc, short, own, started = 0, 0, 0, True
        elif k == "exec":
            n = f.get("count", 1)
            acc += n if isinstance(n, int) and not isinstance(n, bool) and n > 0 else 1
        elif k == "tracer_counts":
            rc, el = f.get("received"), f.get("exec_lost")
            if isinstance(rc, int) and not isinstance(rc, bool):
                short = max(short, rc - acc)
            if isinstance(el, int) and not isinstance(el, bool):
                own = max(own, el)
    return total + max(short, own) if (started or items) else 0


# Review F8: the capability mark of a spawner-made placement. In the runner's
# subtree, in the initial user namespace, only the fence's spawner and the
# children it clones hold any capability (the unit's bounding set is these
# two; the fenced runner holds none, graded by runner_caps), so a placement
# whose exec lacks them was made by the runner itself.
SPAWNER_MARK = _bit("SETUID", "SETGID")


def read_spawn_facts(a):
    """PROTOCOL 4b F1, F4: the root-written `spawn` facts section, or None."""
    try:
        with open(a["facts"]) as f:
            sp = json.load(f).get("spawn")
    except (KeyError, TypeError, OSError, ValueError, AttributeError):
        return None
    return sp if isinstance(sp, dict) else None


def spawn_derivation(spawn):
    """(runner config, start-chain areas) from the facts `spawn` section, each
    None when root wrote nothing usable (then the join cannot decide and says
    so: join_unmeasured, never a runner-choosable outcome)."""
    sp = spawn if isinstance(spawn, dict) else {}
    cfg = sp.get("config") if isinstance(sp.get("config"), dict) else None
    es = sp.get("execstart")
    chain = None
    if isinstance(es, list) and es and all(isinstance(x, str) and x for x in es):
        chain = [C.argv_area(x) for x in C.runner_start_chain(es)]
    return cfg, chain


def expected_placement(cfg, kind, f):
    """(argument area, exe, environment area) a placement of this opening
    record must have been exec'd with, REBUILT by swcommon's one constructor
    from the record's own fields and the root-written config (review F1, F8).
    Raises C.PlacementUnderivable: side "record" (the runner left out or chose
    something the config does not have: FAIL) or "config" (unmeasured)."""
    if cfg is None:
        raise C.PlacementUnderivable("config", "absent")
    try:
        p, tail = C.placement(cfg, kind, f)
        argv = C.join_argv(cfg, p, tail)
        env = C.spawn_env(cfg, p)
    except (KeyError, TypeError, AttributeError) as e:
        raise C.PlacementUnderivable("config", type(e).__name__)
    return C.argv_area(argv), os.fsencode(argv[0]), C.env_area(env)


def tracer_join(recs, spooled, runner_starts, refused_whole, spawn=None):
    """PROTOCOL 4b. Returns (values of JOIN_ROWS, detached execs).

    Attribution is by the cgroup path the kernel read at the exec, relative
    to the runner unit: `req/<id>` belongs to a request only when an opening
    record names exactly `<id>`. Per request: exactly one placement (cgroup
    id, placed pid, its start time); its first exec by the placed process
    is byte for byte the area, exe and environment REBUILT from the opening
    record and the root-written config, carrying the spawner's capability
    mark (review F1, F8); no placement after END and no exec after END unless
    END counted detached processes; a request that ran inside coverage has at
    least one exec. In the runner's own leaf, exactly the start chain DERIVED
    from the shipped unit's ExecStart (review F4)."""
    o = dict.fromkeys(JOIN_ROWS, 0)
    cfg, start_chain = spawn_derivation(spawn)
    detached = 0
    claims, ends, tidx = {}, {}, []
    for i, (p, r) in enumerate(recs):
        w, k, rid = p.get("writer"), p.get("kind"), p.get("req_id")
        if w == "tracer":
            tidx.append(i)
        elif w == "runner" and rid is not None:
            if _opens_claim(k, {"src": field(p, r, "src")}):
                claims.setdefault(rid, {"kind": k, "t": parse_ts(p.get("ts")),
                                        "spawn": field(p, r, "spawn_digest"),
                                        "f": dict(r.get("f") or {}, **(p.get("f") or {}))})
            elif k == "end":
                ends[rid] = i
    # A claim still in the spool is a claim (spool_backlog grades the delay).
    for (w, _e, _r), fr in spooled.items():
        f, rid = fr.get("f") or {}, fr.get("req_id")
        if w == "runner" and rid is not None and _opens_claim(fr.get("kind"), f):
            claims.setdefault(rid, {"kind": fr.get("kind"), "t": None, "spawn": f.get("spawn_digest"),
                                    "f": dict(f)})
    lives = tracer_lives(recs, tidx)

    def covered(t0, t1):
        return t0 is not None and t1 is not None and any(s <= t0 and t1 <= th for s, th in lives)
    rn_chains, per_rid = {}, {}
    for i in tidx:
        p, r = recs[i]
        if p.get("kind") != "exec":
            continue
        n = field(p, r, "count") or 1
        rel, org = field(p, r, "cg_rel"), field(p, r, "origin")
        if rel is None or org is None or field(p, r, "place_pid") is None:
            o["join_unmeasured"] += 1            # a record the join cannot place (legacy, PROC)
            continue
        t0 = parse_ts(field(p, r, "first_ts"))
        t1 = parse_ts(field(p, r, "last_ts"))
        e = {"i": i, "n": n, "t0": t0, "t1": t1 if t1 is not None else t0, "org": org,
             "entry": field(p, r, "entry") is True, "forked": field(p, r, "forked") is True,
             "place": (field(p, r, "cgroup_id"), field(p, r, "place_pid"), field(p, r, "place_ns")),
             "argv": field(p, r, "argv"), "trunc": exec_truncated(p, r), "exe": field(p, r, "exe"),
             "cap": field(p, r, "cap_eff"), "nsl": field(p, r, "userns_level"),
             "env_len": field(p, r, "env_len"), "env_digest": field(p, r, "env_digest")}
        parts = rel.split("/")
        if rel == "rn":
            rn_chains.setdefault(e["place"], []).append(e)
        elif len(parts) == 2 and parts[0] == "req" and parts[1] in claims:
            per_rid.setdefault(parts[1], []).append(e)
        elif parts[0] == "req" or org != "outside":
            # Anything else in the subtree is unclaimed unless the service
            # manager put its lineage there from OUTSIDE the subtree (its
            # control processes): the runner can place only from inside. An
            # unnamed req/* is unclaimed whatever its origin (review F3): the
            # service manager never creates a request cgroup, so `outside`
            # there excuses nothing (it is also what a lineage map that lost
            # an update reads as, which tracer_bpf_errors grades).
            o["exec_unclaimed"] += n
    # The runner's own leaf: only the runner's start chain may exec there, and
    # that chain is DERIVED from the shipped unit (review F4), never read off
    # a runner record: the ExecStart area, then (a fence invocation) the
    # fence's exec of the runner by the SAME placed process, in that order,
    # each byte for byte, and nothing after. Before the ExecStart exec at most
    # one exec, by that process before it ever forked: the service manager's
    # own executor, whose argv carries per-start values and so is bounded by
    # count and by origin (only a process outside the subtree, i.e. root,
    # makes an `outside` placement in this leaf) instead of by content. The
    # fence's fork (the spawner, which never execs) sets `forked` only on the
    # runner exec; anything the spawner or the runner execs here is a
    # non-entry exec or an exec after the chain, and FAILs.
    rs_t = sorted(t for t in (parse_ts(recs[i][0].get("ts")) for i in runner_starts) if t is not None)
    chains = sorted(rn_chains.values(), key=lambda es: min(x["t0"] or 0 for x in es))
    for ci, es in enumerate(chains):
        # in the order the tracer wrote them: one task's execs are sequential
        # and an entry exec is never coalesced or held back, so record order
        # is kernel order; the wall-clock conversion of each exec's kernel
        # time is not, at microsecond spacing
        es = sorted(es, key=lambda x: x["i"])
        ok = all(x["org"] == "outside" and x["entry"] for x in es)
        if start_chain is None:
            # nothing root-written to derive the chain from: undecidable, unless
            # the lineage alone already disqualifies it
            if ok:
                o["join_unmeasured"] += 1
                continue
        else:
            # the derived chain is the placement's LAST execs, position by
            # position; k execs before it (at most one) are the manager's
            areas = [None if (x["argv"] is None or x["trunc"]) else C.unb64(x["argv"]) for x in es]
            k = len(es) - len(start_chain)
            ok = (ok and 0 <= k <= 1
                  and all(areas[k + j] == start_chain[j] for j in range(len(start_chain)))
                  and not any(x["forked"] for x in es[:k + 1]))
        last = max((x["t1"] for x in es if x["t1"] is not None), default=None)
        nxt = (min((x["t0"] for x in chains[ci + 1] if x["t0"] is not None), default=None)
               if ci + 1 < len(chains) else None)
        # causal, so no tolerance backwards: the runner writes runner_start
        # after its own exec, never before it
        followed = last is not None and any(t >= last and (nxt is None or t < nxt) for t in rs_t)
        if not (ok and followed):
            o["exec_unclaimed"] += sum(x["n"] for x in es)
    # Review F2: `unknown` means the placement is older than the attach of the
    # bpftrace that saw the exec. A claim opened while one tracer life was
    # already attached cannot hold such a placement (its cgroup is made after
    # the record), so there `unknown` is a placement like any other; it is
    # excused (join_unmeasured) only when a tracer_start lies between the
    # claim's opening and the exec, or the claim's time is unknown (spooled).
    st_t = sorted(t for t in (parse_ts(recs[i][0].get("ts")) for i in tidx
                              if recs[i][0].get("kind") == "tracer_start") if t is not None)

    def reattached(t_open, t_exec):
        hi = t_exec + JOIN_SKEW_S if t_exec is not None else float("inf")
        return t_open is None or any(t_open < s <= hi for s in st_t)
    for rid, cl in claims.items():
        es = per_rid.get(rid, [])
        ei = ends.get(rid)
        end_t = parse_ts(recs[ei][0].get("ts")) if ei is not None else None
        ran = True
        if ei is not None or rid in refused_whole:
            ran = not never_ran(recs, ei, rid in refused_whole)
            if ei is not None and field(*recs[ei], "signal") == "spawn-failed":
                ran = False
        measured = True
        if es and not ran:
            o["exec_mismatch"] += 1              # its own records say nothing ran
        known = [x for x in es if x["org"] != "unknown" or not reattached(cl["t"], x["t0"])]
        if len(known) != len(es):
            measured = False                     # lineage older than an attach after the claim
        places = {}
        for x in known:
            places.setdefault(x["place"], []).append(x)
        order = sorted(places.values(), key=lambda xs: min(((x["t0"] or 0), x["i"]) for x in xs))
        if len(order) > 1:
            o["exec_extra_entry"] += len(order) - 1
        if order and ran:
            firsts = sorted((x for x in order[0] if x["entry"]), key=lambda x: ((x["t0"] or 0), x["i"]))
            if not firsts:
                o["exec_mismatch"] += 1          # the placed process itself never exec'd
            elif firsts[0]["trunc"]:
                # Review F5: the read cap is above the largest placement area
                # an honest runner can build inside the schema's caps
                # (dev/tracer-smoke.sh argv.cap_covers_honest_placement), so a
                # truncated placement is an area the runner made longer than
                # anything it can record: runner-chosen, so FAIL, never the
                # DEGRADED that would let a long argv escape the comparison.
                o["exec_mismatch"] += 1
            elif firsts[0]["argv"] is None:
                measured = False
            else:
                x = firsts[0]
                area = C.unb64(x["argv"])
                try:
                    want, want_exe, want_env = expected_placement(cfg, cl["kind"], cl["f"])
                except C.PlacementUnderivable as e:
                    if e.side == "record":
                        o["exec_mismatch"] += 1  # the runner's record cannot say what ran: FAIL
                    else:
                        measured = False         # root wrote no usable config
                else:
                    # Review F1: the REBUILT area decides, exactly; the exe is
                    # its first argument (the spawner execs argv[0]).
                    # spawn_digest is a redundant witness: a record that
                    # contradicts its own rebuild FAILs, a match proves nothing.
                    bad = area != want or (x["exe"] is not None and C.unb64(x["exe"]) != want_exe)
                    bad = bad or (cl["spawn"] is not None and C.sha256_hex(area) != cl["spawn"])
                    # Review F8: made by the spawner (its capability mark, in
                    # the initial user namespace) and exec'd with the
                    # environment the constructor builds from the config.
                    if x["cap"] is None or x["nsl"] is None or x["env_len"] is None:
                        measured = False         # a tracer that predates the mark
                    else:
                        bad = bad or x["nsl"] != 0 or (x["cap"] & SPAWNER_MARK) != SPAWNER_MARK
                        bad = bad or x["env_len"] != len(want_env) \
                            or x["env_digest"] != C.sha256_hex(want_env)
                    if bad:
                        o["exec_mismatch"] += 1
        if end_t is not None:
            late_places = [xs for xs in order
                           if min((x["t0"] for x in xs if x["t0"] is not None), default=-1)
                           > end_t + JOIN_SKEW_S]
            o["exec_after_end"] += len(late_places)
            in_late = {x["i"] for xs in late_places for x in xs}
            late = [x for x in known if x["i"] not in in_late
                    and x["t1"] is not None and x["t1"] > end_t + JOIN_SKEW_S]
            if (field(*recs[ei], "detached") or 0) == 0:
                o["exec_after_end"] += sum(x["n"] for x in late)
            else:
                detached += sum(x["n"] for x in late)
        if cl["kind"] in ("start", "call") and ei is not None:
            if not covered(cl["t"], end_t):
                measured = False
            elif ran and not es:
                o["exec_unseen"] += 1            # the mirror case: recorded, never executed
        if not measured:
            o["join_unmeasured"] += 1
    return o, detached


# ─────────────────────────────────── grade ─────────────────────────────────

def _late_keys(a, anchors_read, present, spool_dirs):
    """The live-store tail race (s4e3, measured in runner-smoke): a writer
    persists rseq_high and THEN sends the frame, and this grader reads the
    chain, then the spool, then the anchors, so a record in flight across
    those reads looks like a tail cut (or, when it moves spool -> chain
    between the two reads, a hole). Reading the anchors first would narrow
    that window, not close it, because the claim precedes the send.

    So every key at or below an anchor and absent from this pass gets ONE
    bounded re-read window: the spool and then the chain are read again
    (spool first, so a frame moving spool -> chain is seen in one of them)
    every LIVE_POLL_S until every such key is present or the window, fixed
    when it opens, has elapsed. A key found is added to `present`; nothing
    else is. A real cut stays absent through the window and still grades
    `tail=missing` (or `lost`): the grace can only find a record that
    exists, which no adversary needs grace to provide.

    LIVE means both: (1) graded through the command line, the grader of a
    running stack; main() alone sets a["live_grace_s"], so the self-test and
    every in-process fixture grade never reach this; and (2) the short
    writer's anchor was written within LIVE_FRESH_S, the only time a record
    of its can be in flight. Returns the number of keys resolved, rendered
    as `tail_late` so the race is measured rather than hidden."""
    grace = a.get("live_grace_s")
    if not grace:
        return 0
    now, want = time.time(), set()
    for w, e, hi, path in anchors_read:
        got = present.get((w, e), set())
        short = [i for i in range(1, hi + 1) if i not in got]
        if not short:
            continue
        try:
            fresh = now - os.stat(path).st_mtime <= LIVE_FRESH_S
        except OSError:
            fresh = False
        if fresh:
            want.update((w, e, i) for i in short)
    if not want:
        return 0
    deadline = time.monotonic() + min(float(grace), LIVE_GRACE_S)
    found = set()
    while True:
        time.sleep(LIVE_POLL_S)
        keys = set()
        for sd in spool_dirs:
            try:
                keys.update((w, e, r) for w, e, r, _fr in read_spool(sd)[0])
            except OSError:
                pass
        keys.update((p.get("writer"), p.get("epoch"), p.get("rseq"))
                    for p, _r in read_chain(a["log_dir"])["recs"])
        found = want & keys
        if found == want or time.monotonic() >= deadline:
            break
    for w, e, r in found:
        present.setdefault((w, e), set()).add(r)
    return len(found)


def grade(a):
    """a: dict of input paths. Returns (verdict, values, presence, deg, fail)."""
    v = {r[0]: None for r in ROWS}
    pres = {p[0]: "ABSENT" for p in PRESENCE}
    pres["remote"] = "none"            # slice 1: no remote replica (A5 is s4e3)
    reads = C.Reads()
    ch = read_chain(a["log_dir"], reads)
    recs = ch["recs"]
    agent_uids = []
    v["chain"] = "ok" if ch["breaks"] == 0 else "break"
    v["records"] = len(recs)

    by_key = {}
    starts, ends, marks = {}, {}, {}
    opens = {}                       # opening records: START and `call` (FIX-1)
    calls = {}
    refused_rids = set()
    refused_whole = set()            # a `refused` naming no input idx: the request itself
    refused_idx = {}                 # rid -> input idx values named refused (FIX-10)
    inputs = {}                      # rid -> [(idx, bytes, inline raw or None)]
    runner_hb = []                   # every runner heartbeat (Detection F-R4-2)
    has_sink_start = False
    sink_counts = {}
    writers_seen = {}
    runner_starts = []
    v.update({"altered_dup": 0, "bodies_dropped": 0, "refused": 0, "incomplete": ch["torn"],
              "wall_step": 0, "segments_bad": 0, "open": 0, "input_unrecorded": 0,
              "input_body_dropped": 0, "mcp_ambiguous": 0})
    prev_t = None
    for i, (proj, rest) in enumerate(recs):
        w, kind = proj.get("writer"), proj.get("kind")
        key = (w, proj.get("epoch"), proj.get("rseq"))
        by_key.setdefault(key, []).append(i)
        writers_seen.setdefault(w, []).append(i)
        if proj.get("altered_dup"):
            v["altered_dup"] += 1
        t, mono = parse_ts(proj.get("ts")), rest.get("mono_ns")
        if prev_t and t is not None and mono is not None and rest.get("boot") == prev_t[2]:
            if abs((t - prev_t[0]) - (mono - prev_t[1]) / 1e9) > 2.0:
                v["wall_step"] += 1
        if t is not None and mono is not None:
            prev_t = (t, mono, rest.get("boot"))
        if w == "runner":
            rid = proj.get("req_id")
            if kind == "start":
                starts[rid] = i
                opens.setdefault(rid, i)
            elif kind == "call":
                calls[rid] = i
                opens.setdefault(rid, i)
            elif kind == "end":
                ends[rid] = i
            elif kind == "output_mark":
                marks.setdefault((rid, field(proj, rest, "stream")), []).append(i)
                if field(proj, rest, "body_stored") is False:
                    v["bodies_dropped"] += 1
            elif kind == "refused":
                v["refused"] += 1
                if rid is not None:
                    refused_rids.add(rid)
                    m = REFUSED_IDX_RE.search(field(proj, rest, "why") or "")
                    if m:
                        refused_idx.setdefault(rid, set()).add(int(m.group(1)))
                    else:
                        refused_whole.add(rid)
            elif kind == "runner_start":
                runner_starts.append(i)
            elif kind == "heartbeat":
                runner_hb.append(proj.get("f", {}))
            if kind == "input":
                inl = field(proj, rest, "input_inline")
                try:
                    inl = C.unb64(inl) if inl is not None else None
                except (ValueError, TypeError):
                    inl = None
                inputs.setdefault(rid, []).append((field(proj, rest, "idx"), field(proj, rest, "bytes"), inl))
            if kind in ("input", "call"):
                grade_input(v, proj, rest, kind)
                if field(proj, rest, "body_stored" if kind == "input" else "req_stored") is False:
                    v["bodies_dropped"] += 1       # the store copy, even when inline is whole
        if w == "sink" and kind == "sink_heartbeat":
            # Max per epoch, summed over epochs: the counters restart at 0 in
            # a new sink process while its chain_id persists, so the latest
            # heartbeat alone would erase a dead process's bad news (the
            # F-R4-2 lesson, applied to the sink).
            cur = sink_counts.setdefault(proj.get("epoch"), {})
            for k, n in proj["f"].items():
                if isinstance(n, int) and not isinstance(n, bool):
                    cur[k] = max(cur.get(k, 0), n)
        if w == "sink" and kind == "sink_start":
            has_sink_start = True
            pres["sink"] = "LIVE"
        if w == "runner" and kind == "runner_start":
            pres["runner"] = "LIVE"
    # s4e3 W4: window_clock_disagree from the runner's and the sink's
    # heartbeats, max per (writer, epoch) summed (a restart cannot erase it),
    # and the rc of every window_close record (FM1: from the record).
    wcd, wclose_rc = {}, []
    for p_, r_ in recs:
        k_, w_ = p_.get("kind"), p_.get("writer")
        if (w_, k_) in (("runner", "heartbeat"), ("sink", "sink_heartbeat")):
            n_ = (p_.get("f") or {}).get("window_clock_disagree")
            if isinstance(n_, int) and not isinstance(n_, bool):
                wcd[(w_, p_.get("epoch"))] = max(wcd.get((w_, p_.get("epoch")), 0), n_)
        elif (w_, k_) == ("runner", "window_close"):
            wclose_rc.append(field(p_, r_, "rc"))
    v["window_clock_disagree"] = sum(wcd.values())

    def sink_total(k):
        return sum(c.get(k, 0) for c in sink_counts.values())
    v["dup_suppressed"] = sink_total("dup_suppressed")
    if pres["sink"] != "ABSENT":
        # GEIGER GF-1 / GF-7: the sink's own counters. `sink_altered_dup` is
        # the second witness for a rewritten record: the per-line flag and
        # this counter are written by different code paths, so dropping
        # either one still leaves an instrument.
        for tok, k in (("sink_altered_dup", "altered_dup"), ("sink_io_errors", "io_errors"),
                       ("sink_refused_frames", "refused_frames"),
                       ("sink_refused_peers", "refused_peers"),
                       ("sink_reserve_refused", "reserve_refused")):
            v[tok] = sink_total(k)
    # FIX-4: a sink that has created its state writes sink_start first; a
    # chain without one (emptied, or replaced) is a break.
    if os.path.exists(os.path.join(a["log_dir"], SINK_STATE)) and not has_sink_start:
        v["chain"] = "break"
    # Requests with no END: ended by a later runner restart (incomplete), or
    # still open at the high-water mark (FIX-8, F4). A request the runner
    # refused (FIX-10) is closed by its `refused` record.
    for rid, si in opens.items():
        if rid in ends or rid in refused_rids:
            continue
        if any(r > si for r in runner_starts):
            v["incomplete"] += 1
        else:
            v["open"] += 1
    # FIX-11: mcp_ambiguous from truly overlapping call windows, in chain
    # order (the sink serializes, so line order is exact): a call is open
    # from its record to its END; one with no END stays open until the next
    # runner_start (or the end of the chain).
    wins = []
    for rid, ci in calls.items():
        if field(*recs[ci], "channel") != "mcp":
            continue
        end = ends.get(rid)
        if end is None:
            end = min([r for r in runner_starts if r > ci] or [len(recs)])
        wins.append((ci, end))
    v["mcp_ambiguous"] = sum(1 for k, (s0, e0) in enumerate(wins)
                             if any(s1 < e0 and s0 < e1 for j, (s1, e1) in enumerate(wins) if j != k))
    # Pentest R4-1: the input records of a request must add up to what its
    # END says was delivered.
    v["input_unrecorded"] += sum(1 for rid in ends if not inputs_account(
        rid, recs, opens.get(rid), ends[rid], inputs.get(rid, []), refused_idx.get(rid, set()),
        rid in refused_whole))
    # FIX-7 / FIX-6c / F-R4-2: the runner's own account of its write path, over
    # EVERY runner heartbeat in the chain, so a restart (new process, counters
    # back to 0, same epoch) cannot erase it. `spooling` alone is not graded:
    # the spool backlog row already covers what has not landed.
    rws = "ok"
    for f in runner_hb:
        if f.get("write_state") == "degraded" or any(
                (f.get(k) or 0) > 0 for k in ("gap", "held", "persist_failed", "refused_unwritable")):
            rws = "degraded"
    v["runner_write_state"] = rws
    # A6: chained output checkpoints per (request, stream).
    for _k, idxs in marks.items():
        h, off, n = C.GENESIS, 0, 0
        for i in sorted(idxs, key=lambda j: field(recs[j][0], recs[j][1], "seg_idx")):
            p, r = recs[i]
            n += 1
            sd, hh = field(p, r, "seg_digest"), field(p, r, "h")
            if field(p, r, "seg_idx") != n or field(p, r, "seg_off") != off or seg_chain_next(h, sd) != hh:
                v["segments_bad"] += 1
                break
            h, off = hh, off + field(p, r, "seg_len")

    # Spool.
    spooled = {}
    spool_dirs = _dirs(a.get("spool_dir"))     # one per store: runner, tracer (PROTOCOL 4b)
    if spool_dirs:
        pres["spool"] = "LIVE"
        backlog = 0
        frames, v["spool_malformed"] = [], 0
        for sd in spool_dirs:
            fr_d, bad_d = read_spool(sd, reads)
            frames += fr_d
            v["spool_malformed"] += bad_d
        for w, e, r, fr in frames:
            if (w, e, r) not in by_key:
                backlog += 1
                spooled[(w, e, r)] = fr
        v["spool_backlog"] = backlog

    # Anchors: per-writer state files (FIB-A-6, A5.3). The sink's own anchor
    # lives in log_dir and is ALWAYS read (Detection FIX-4), so a tail cut
    # of the sink's records FAILs without --state-dir; the writers' anchors
    # need --state-dir (presence `anchors`).
    present = {}
    for (w, e, r) in list(by_key) + list(spooled):
        if isinstance(r, int):
            present.setdefault((w, e), set()).add(r)
    lost, tail_missing = 0, 0
    anchored, anchors_read = set(), []
    anchor_files = [("sink", os.path.join(a["log_dir"], SINK_WRITER_STATE))]
    state_dirs = _dirs(a.get("state_dir"))     # one per store: runner, tracer (PROTOCOL 4b)
    if state_dirs:
        pres["anchors"] = "LIVE"
        for sd in state_dirs:
            reads.saw_dir(sd)              # read AS a writers' anchor store
        # The anchor set comes from the writer registry, so a writer added
        # there brings its anchor under the permission check too (r7). Each
        # writer's anchor is read from every store holding one; a writer with
        # none in any store is checked against the first (missing) path.
        for w in C.WRITERS:
            paths = [os.path.join(sd, w + ".state") for sd in state_dirs]
            anchor_files += [(w, pth) for pth in paths if os.path.exists(pth)] or [(w, paths[0])]
    for w, path in anchor_files:
        if not os.path.exists(path):
            if w in writers_seen and (w != "sink" or os.path.exists(os.path.join(a["log_dir"], SINK_STATE))):
                tail_missing += 1              # a writer with records but no anchor
            continue
        try:
            e, hi = C.read_anchor(path, w, reads)
        except (OSError, ValueError):
            tail_missing += 1
            continue
        anchors_read.append((w, e, hi, path))
    # Live grading only: one bounded re-read for keys short of an anchor
    # (_late_keys). Offline and self-test grading return 0 and change nothing.
    v["tail_late"] = _late_keys(a, anchors_read, present, spool_dirs)
    for w, e, hi, path in anchors_read:
        first = (w, e) not in anchored     # two stores holding one epoch count its holes once
        anchored.add((w, e))
        got = present.get((w, e), set())
        mx = max(got) if got else 0
        tail_missing += max(0, hi - mx)
        if first:
            lost += sum(1 for i in range(1, mx + 1) if i not in got)
    v["tail"] = "ok" if tail_missing == 0 else "missing"
    for (w, e), got in present.items():
        if (w, e) not in anchored and got:
            lost += sum(1 for i in range(1, max(got) + 1) if i not in got)
    v["lost"] = lost

    # Recorders: presence from their own start records (FIB-A-1).
    def latest_counts(writer, kind):
        last = {}
        for p, r in recs:
            if p.get("writer") == writer and p.get("kind") == kind:
                last[p.get("epoch")] = p["f"]
        return last
    for p, r in recs:
        if p.get("kind") == "tracer_start":
            pres["tracer"] = p["f"].get("method", "EBPF")
        elif p.get("kind") == "flowlog_start":
            pres["flowlog"] = "LIVE"
        elif p.get("kind") == "dnslog_start":
            pres["dnslog"] = "LIVE"
    if pres["tracer"] != "ABSENT":
        ex = [(p, r) for p, r in recs if p.get("kind") == "exec"]
        v["exec"] = sum(field(p, r, "count") or 0 for p, r in ex)
        # detached_exec: a record from a tracer predating PROTOCOL 4b is counted
        # by its own `attr`; otherwise the join derives it (execs after END by
        # processes END counted as detached).
        v["detached_exec"] = sum(field(p, r, "count") or 0 for p, r in ex
                                 if field(p, r, "attr") == "detached" and field(p, r, "cg_rel") is None)
        v["argv_truncated"] = sum(1 for p, r in ex if exec_truncated(p, r))
        # r3 argv_lost: an exec record that carries no argv at all and is not
        # already counted as an unread argv (A4 fallback, PROC).
        v["argv_lost"] = sum(1 for p, r in ex if p["f"].get("argv_bytes") == 0
                             and not field(p, r, "argv_unread"))
        v["argv_unread"] = sum(1 for p, r in ex if field(p, r, "argv_unread"))
        tc = tracer_life_counts(recs, writers_seen.get("tracer", []))     # per life, PROTOCOL 4b
        for k in ("events_dropped", "exec_unresolved"):
            v[k] = sum(c.get(k, 0) for c in tc)
        rd = sum(c.get("recorder_dropped", 0) for c in tc)
        rd += sum(c.get("recorder_dropped", 0) for c in latest_counts("flowlog", "flowlog_counts").values())
        rd += sum(c.get("recorder_dropped", 0) for c in latest_counts("dnslog", "dns_counts").values())
        v["recorder_dropped"] = rd
        v["exec_records_lost"] = tracer_exec_lost(recs, writers_seen.get("tracer", []), spooled)
        v["tracer_bpf_errors"] = sum(c.get("bpf_errors", 0) for c in tc)
        gap = 0.0
        for w in ("tracer", "flowlog", "dnslog"):
            hb, last_t, last_kind = 30, None, None
            for i in writers_seen.get(w, []):
                p, _r = recs[i]
                if p["kind"].endswith("_start"):
                    hb = p["f"].get("hb_s", 30) or 30
                t = parse_ts(p.get("ts"))
                if last_t is not None and t is not None:
                    d = t - last_t
                    if last_kind and last_kind.endswith("_stop"):
                        gap += d
                    elif d > 2 * hb:
                        gap += d - hb
                last_t, last_kind = t, p["kind"]
        v["coverage_gap_s"] = int(gap)
        jo, jdet = tracer_join(recs, spooled, runner_starts, refused_whole,    # PROTOCOL 4b
                               read_spawn_facts(a))
        v.update(jo)
        v["detached_exec"] += jdet
    if pres["flowlog"] != "ABSENT":
        v["exec_internet_flows"] = sum(field(p, r, "count") or 0 for p, r in recs if p.get("kind") == "flow")

    # ev join (section 5.8 table). The opening record is START for a run or
    # session citation and `call` for an MCP citation (Detection FIX-1).
    ev_read = read_ev(a["ev_dir"]) if a.get("ev_dir") and os.path.isdir(a["ev_dir"]) else None
    if ev_read is not None:
        pres["ev"] = "LIVE"
        rx = _ipv4_re()
        ev, unreadable = ev_read
        forged = unbacked = pending = cited_dropped = 0
        cited = set()
        skew = float(a.get("skew_s", 300))
        spool_opens = {fr.get("req_id") for fr in spooled.values() if fr.get("kind") in ("start", "call")}
        for e in ev:
            if e.get("kind") not in ("action", "session_action", "mcp_action"):
                continue
            if not (e.get("target") or e.get("claim")):
                continue
            rid = e.get("req_id")
            if rid is None:
                unbacked += 1
                continue
            if not isinstance(rid, str):
                unreadable += 1
                continue
            cited.add(rid)
            oi = calls.get(rid) if e.get("kind") == "mcp_action" else starts.get(rid)
            if oi is None:
                if rid in spool_opens:
                    pending += 1
                else:
                    unbacked += 1
                continue
            ei = ends.get(rid)
            if never_ran(recs, ei, rid in refused_whole):
                forged += 1                    # Detection F-R4-1: nothing ran to back it
                continue
            try:
                bad, dropped = ev_join_one(e, recs, oi, ei, marks, starts, a, rx, skew)
            except (KeyError, TypeError, ValueError, AttributeError):
                unreadable += 1                # a claim line too corrupt to join
                continue
            if dropped:
                cited_dropped += 1
            if bad:
                forged += 1
        v.update({"forged": forged, "unbacked": unbacked, "pending": pending,
                  "cited_body_dropped": cited_dropped, "ev_unreadable": unreadable,
                  "unwrapped": sum(1 for r in opens if r not in cited)})

    # Host facts.
    facts = {}
    if a.get("facts"):
        with open(a["facts"]) as f:
            facts = json.load(f)
    # Agent uids, for the owner limb of the log-permission check (GF-2).
    agent_uids += [tuple(r) for r in facts.get("invariant", {}).get("agent_uids", [])
                   if isinstance(r, list) and len(r) == 2]
    au = facts.get("walk", {}).get("agent_uid")
    if isinstance(au, int):
        agent_uids.append((au, au))
    if "log" in facts:
        pres["log"] = "LIVE"
        v["append_only"] = str(facts["log"].get("append_only", "unset"))
    # s4e3 W4: the window. Presence `token` is LIVE only for a declared
    # window (OPEN, CLOSING, CLOSED); no token, or a token apply wrote as
    # ABSENT, is token=ABSENT, DEGRADED (D-E1-A, FM6).
    wf = facts.get("window") if isinstance(facts.get("window"), dict) else {}
    wtok = wf.get("token") if isinstance(wf.get("token"), dict) else None
    wclosed = False
    # Shielding FBA-3: who may MOVE THE LEASH. The set is the files the window
    # predicate actually opened while collecting these facts, plus each one's
    # directory (window_facts `perm`, derived by swcommon.Reads, not listed),
    # graded with the record_perms predicate itself: written by anyone other
    # than the owner, or owned by an agent or exec uid, is a FAIL. In EVERY
    # token state: a token the agent could write could also be rewritten to
    # ABSENT, which would otherwise read only as token=ABSENT (DEGRADED).
    wperm = wf.get("perm") if isinstance(wf.get("perm"), dict) else None
    leash = "ok"
    if wperm is not None:
        leash = check_record_perms(
            _PathSet(wperm.get("files") or [], wperm.get("dirs") or []),
            [tuple(r) for r in wperm.get("uids") or [] if isinstance(r, list) and len(r) == 2])
        if leash != "ok":
            v["window"] = "leash_" + ("principal_owned" if leash == "agent_owned" else leash)
    if wtok is not None and wtok.get("state") in ("OPEN", "CLOSING", "CLOSED"):
        pres["token"] = "LIVE"
        wclosed = bool(wf.get("expired")) or wtok.get("state") == "CLOSED"
        tf = wf.get("timer")
        tfd = tf if isinstance(tf, dict) else {}
        # FM1: the close's rc from its record; the token's own close block is
        # a second witness for a close the runner never got to record
        if leash != "ok":
            pass
        elif any(rc != 0 for rc in wclose_rc) or (wtok.get("close") or {}).get("rc", 0) != 0:
            v["window"] = "close_failed"
        elif wf.get("expired") and wtok.get("state") != "CLOSED":
            v["window"] = "expired_open"
        elif wclosed and int(wf.get("allow4_elements") or 0) > 0:
            v["window"] = "allow4_left"
        # D1-A (Shielding Option B): the close flushes exec's infra sets too,
        # and keeps exec's link up only when it CONFIRMED the precise close
        # (its token close block says `coarse: false`); a close block without
        # the field (pre-D1-A, or none at all) is graded as coarse. Facts
        # from a collector that predates D1-A (no `precise_links_up`) keep the
        # old rule: every competition link down.
        elif wclosed and int(wf.get("infra4_elements") or 0) > 0:
            v["window"] = "infra4_left"
        # s4e4 FBA-10: exec's DNS competition-resolver set left filled after
        # a close (exec's unbound is in the host netns, so with exec's link up
        # it would still query competition resolvers)
        elif wclosed and int(wf.get("dns_comp_elements") or 0) > 0:
            v["window"] = "dns_left"
        elif wclosed and "precise_links_up" not in wf and int(wf.get("comp_links_up") or 0) > 0:
            v["window"] = "links_up"
        elif wclosed and "precise_links_up" in wf and (
                int(wf.get("coarse_links_up") or 0) > 0
                or ((wtok.get("close") or {}).get("coarse", True) is not False
                    and int(wf.get("precise_links_up") or 0) > 0)):
            v["window"] = "links_up"
        elif wclosed and "precise_links_up" in wf and (wtok.get("close") or {}).get("coarse", True) is False \
                and int(wf.get("precise_links_up") or 0) < int(wf.get("precise_links") or 0):
            v["window"] = "exec_link_down"
        # D1-A, the close's own label checked against its own causes (a close
        # block carrying both `coarse` and `discovery`): coarse is owed ONLY
        # to rc bit 1 or 2 or discovery other than code. Coarse with neither
        # is the NULL behaviour (exec downed for nothing: exec_link_down);
        # precise with one is a doubted close that kept exec up (links_up).
        elif wclosed and "precise_links_up" in wf and _close_label_wrong(wtok.get("close") or {}):
            v["window"] = _close_label_wrong(wtok.get("close") or {})
        # Shielding FBA-4: Tier A, the PID 1 dead-man, while the window is
        # open: no timer fact at all, a timer not active, or one armed to an
        # end other than the token's, is a FAIL (the design's "no Swarnam
        # process on the path" has no other observable). `skipped` is the dev
        # build with no systemd, which has no Tier A to grade.
        elif not wclosed and not isinstance(tf, dict):
            v["window"] = "timer_unknown"
        elif not wclosed and tfd.get("source") != "skipped" and tfd.get("active") != "active":
            v["window"] = "timer_inactive"
        elif not wclosed and tfd.get("source") != "skipped" and not (
                isinstance(tfd.get("next_elapse"), int)
                and abs(tfd["next_elapse"] - _utc_epoch(wtok.get("end_wall"))) <= 1):
            v["window"] = "timer_end_mismatch"
        else:
            v["window"] = "ok"
    if "invariant" in facts:
        pres["watchdog"] = "LIVE"
        v["invariant"], v["out_of_subtree"] = check_invariant(facts["invariant"])
        # FM3: exec-uid processes (holders aside) started before the close
        # and still alive after it. Open window: nothing can outlive it, 0.
        inv_, bo = facts["invariant"], 0
        if wclosed:
            cb = (wtok.get("close") or {}).get("boot_ns")
            for pr in inv_.get("procs", []):
                u = pr.get("uid")
                if isinstance(u, int) and any(lo <= u <= hi for lo, hi in inv_.get("exec_uids", [])) \
                        and pr.get("pid") not in inv_.get("holder_pids", []):
                    st_ = pr.get("start_ns")
                    if cb is None or st_ is None or st_ < cb:
                        bo += 1
        v["bound_outliving"] = bo
    if "maps" in facts:
        pres["holder"] = "LIVE"
        v["uidmap"] = check_maps(facts["maps"])
        if isinstance(facts["maps"].get("knobs"), list):     # Shielding N3
            pres["knobs"] = "LIVE"
            v["test_knobs"] = len(facts["maps"]["knobs"])
    if "probe" in facts:
        pres["probe"] = "LIVE"
        v["ns_join"], v["exec_caps"], v["runner_caps"] = check_probe(facts["probe"])
    if "rules" in facts:
        pres["ruleset"] = "LIVE"
        r = facts["rules"]
        v["rules"] = "match" if r.get("expected_sha256") and r.get("expected_sha256") == r.get("loaded_sha256") \
            else "MISMATCH"
    if "dns_fence" in facts:
        df = facts["dns_fence"] if isinstance(facts["dns_fence"], dict) else {}
        n = df.get("instances")
        if not isinstance(n, int) or n > 0:       # instances recorded (or unknown): graded
            s_ = df.get("status")
            v["dns_fence"] = s_ if isinstance(s_, str) and s_ and s_ != "n/a" else "unmeasured"
    if "walk" in facts:
        pres["walk"] = "LIVE"
        v["cross_uid_paths"], v["walk_truncated"] = walk_cross_uid(facts["walk"])
    if "audit" in facts:
        pres["audit"] = "LIVE"
        v["audit_lost"] = int(facts["audit"].get("lost", 0))
    if "preflight" in facts:
        pres["preflight"] = "LIVE"
        v["internet_routable_targets"] = int(facts["preflight"].get("internet_routable_targets", 0))

    v["record_perms"] = check_record_perms(reads, agent_uids)
    deg, fails = [], []
    for tok, presence, g, kind, good in ROWS:
        val = v[tok]
        if val is None:
            continue
        badv = (val > 0) if kind == "int" else (val != good)
        if badv and g == FAIL:
            fails.append(tok)
        elif badv and g == DEGRADED:
            deg.append(tok)
    pgrade = a.get("_presence_grades") or {}         # self-test hook only (FM6 arm)
    for tok, g, soft in PRESENCE:
        g = pgrade.get(tok, g)
        if pres[tok] == "ABSENT" and g == FAIL:
            fails.append(tok + "_absent")
        elif pres[tok] == "ABSENT" and g == DEGRADED:
            deg.append(tok + "_absent")
        elif pres[tok] in soft:
            deg.append("%s_%s" % (tok, pres[tok].lower()))
    verdict = FAIL if fails else (DEGRADED if deg else PASS)
    return verdict, v, pres, deg, fails


def render(verdict, v, pres, deg, fails, extra=""):
    parts = ["SW-VERIFY verdict=%s" % verdict]
    for tok, *_ in ROWS:
        parts.append("%s=%s" % (tok, "n/a" if v[tok] is None else v[tok]))
    for tok, *_ in PRESENCE:
        parts.append("%s=%s" % (tok, pres[tok]))
    parts.append("degraded_by=%s" % (",".join(deg) or "none"))
    parts.append("failed_by=%s" % (",".join(fails) or "none"))
    if extra:
        parts.append(extra)
    return " ".join(parts)


def table_line_check(line):
    """FIB-R3-3/FIB-A-1: every row has a token; every n/a row names a
    presence token that is rendered and ABSENT."""
    toks = dict(t.split("=", 1) for t in line.split()[1:] if "=" in t)
    for tok, presence, *_ in ROWS:
        if tok not in toks:
            return "row_without_token:" + tok
        if toks[tok] == "n/a" and (presence is None or toks.get(presence) not in ("ABSENT",)):
            return "na_without_presence:" + tok
    return None


# ───────────────────────────────── self-test ───────────────────────────────

def _load_sink():
    spec = importlib.util.spec_from_file_location("sw_sinkd", os.path.join(HERE, "sw-sinkd.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Fixture:
    """A from-scratch fixture written through the real sink Chain class."""
    UID = os.getuid()

    def __init__(self, root, sink):
        self.root = root
        self.log = os.path.join(root, "log")
        self.state = os.path.join(root, "state")
        self.spool = os.path.join(root, "spool")
        self.ev = os.path.join(root, "ev")
        self.walk = os.path.join(root, "walk")
        for d in (self.log, self.state, self.spool, os.path.join(self.ev, "out"), self.walk):
            os.makedirs(d, mode=0o700)
        cfg = {"necromancer_id": "selftest", "machine_label": "fixture", "swarm": "swarnam",
               "launch_session": "s1", "feed_argv": "digest"}
        self.chain = sink.Chain(self.log, cfg)
        self.chain.own_record("sink_start", {"admission": "pidfd", "writers_digest": "0" * 64,
                                             "prior_lineno": 0, "torn_tail": False, "hb_s": 30,
                                             "version": "selftest"})
        self.ws = {w: C.WriterState(os.path.join(self.state, w + ".state"), w) for w in C.WRITERS}
        self.ev_recs = []
        self.facts = None
        # PROTOCOL 4b: while the fixture's tracer is up (`trace`), the fixture
        # plays the kernel too: every opening record it writes is followed by
        # the placement exec the real tracer would record (argv area digest
        # equal to the record's spawn_digest), and every END by a
        # tracer_counts whose through_ts covers it. `put(..., trace=False)`
        # writes a record whose spawn the kernel never saw.
        self.trace = False
        self.placed = {}
        self.npid = 1000

    def put(self, writer, kind, fields, req_id=None, altered=False, rseq=None, trace=None):
        st = self.ws[writer]
        trace = self.trace if trace is None else trace
        argv = None
        if writer == "runner" and req_id is not None and _opens_claim(kind, fields):
            argv = fixture_spawn_argv(kind, fields)
            if "spawn_digest" not in fields and argv is not None:
                fields = dict(fields, spawn_digest=C.argv_area_digest(argv))
        r = rseq if rseq is not None else st.next_rseq()
        out = self.chain.append(writer, st.epoch, r, kind, req_id, fields, altered)
        if writer == "tracer" and kind in ("tracer_start", "tracer_stop"):
            self.trace = kind == "tracer_start"
        if trace and argv is not None:
            self.trace_exec("req/" + req_id, argv, place="new", rid=req_id)
        if trace and writer == "runner" and kind == "end":
            self.cover()
        return out

    def cover(self):
        """A tracer_counts whose through_ts is now: everything so far is covered.
        `received` is what a correct tracer states: every exec event of this
        life, all of them already in exec records (review F6)."""
        self.put("tracer", "tracer_counts", {"events_dropped": 0, "exec_unresolved": 0,
                                             "recorder_dropped": 0, "emitted": 0,
                                             "through_ts": C.utc_now(),
                                             "received": self.received_this_life(),
                                             "exec_lost": 0, "bpf_errors": 0})

    def received_this_life(self):
        n = 0
        with open(os.path.join(self.log, "chain.jsonl"), "rb") as f:
            for raw in f.read().split(b"\n"):
                if not raw.strip():
                    continue
                pj = json.loads(raw)["proj"]
                if pj.get("writer") != "tracer":
                    continue
                if pj.get("kind") == "tracer_start":
                    n = 0
                elif pj.get("kind") == "exec":
                    n += pj.get("f", {}).get("count", 1)
        return n

    def trace_exec(self, cg_rel, argv, place="new", rid=None, entry=True, origin="inside",
                   first_ts=None, last_ts=None, count=1, forked=False, truncated=False,
                   cgroup_id=None, argv_len=None, cap=None, userns_level=0, env=None, exe=None,
                   cred=True):
        """One tracer `exec` record. place: "new" (a new placement; this
        process is it), a key of `placed` (that request's placement: a child
        unless entry=True), or (cgroup_id, place_pid, place_ns). Review F8:
        an entry exec carries the spawner's mark and the fixture config's
        environment unless `cap`/`env` say otherwise; cred=False writes the
        record a tracer that predates the mark writes."""
        self.npid += 1
        if place == "new":
            key = (cgroup_id if cgroup_id is not None else 5000 + self.npid, self.npid, self.npid * 10)
            if rid is not None and rid not in self.placed:
                self.placed[rid] = key
        elif isinstance(place, str):
            key = self.placed[place]
        else:
            key = place
        ts = first_ts or self.ts_of_last()
        area = argv if isinstance(argv, bytes) else C.argv_area(argv)
        if exe is None:
            exe = (C.argv_split(area) or [b"/usr/bin/python3"])[0]
        envb = (FIXTURE_ENV if env is None else env) if entry else b""
        cr = {"uid": 2000, "euid": 2000, "gid": 2000, "egid": 2000,
              "cap_eff": (SPAWNER_MARK if entry else 0) if cap is None else cap,
              "userns_level": userns_level, "env_len": len(envb),
              "env_digest": C.sha256_hex(envb) if envb else None} if cred else {}
        self.put("tracer", "exec", {
            "attr": "request" if cg_rel.startswith("req/") else "detached",
            "exe": C.b64(exe), "argv": C.b64(area), "argv_source": "ebpf",
            "argv_truncated": truncated, "argv_unread": False, "dev": 1, "ino": 2,
            "exe_digest": None, "pid": key[1] if entry else self.npid,
            "cgroup_id": cgroup_id if cgroup_id is not None else key[0], "count": count,
            "first_ts": ts, "last_ts": last_ts or ts, "cg_rel": cg_rel,
            "cg_level": 2 + cg_rel.count("/") + 1, "place_pid": key[1], "place_ns": key[2],
            "origin": origin, "entry": entry, "forked": forked, **cr,
            **({} if argv_len is None else {"argv_len": argv_len})})
        return key

    def spool_put(self, writer, kind, fields, req_id=None):
        st = self.ws[writer]
        r = st.next_rseq()
        # 0600, the mode PROTOCOL section 5 declares for a spool frame. The
        # fixture modelled the format and not the mode until the r7 record
        # permission check graded it.
        self.write_frame(C.spool_name(writer, st.epoch, r),
                         C.make_frame(st.epoch, r, kind, fields, req_id))

    def write_frame(self, name, body):
        fd = os.open(os.path.join(self.spool, name),
                     os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, body)
        finally:
            os.close(fd)

    def ts_of_last(self):
        with open(os.path.join(self.log, "chain.jsonl"), "rb") as f:
            return json.loads(f.read().strip().split(b"\n")[-1])["proj"]["ts"]

    def ts_by_req(self, rid, kind):
        with open(os.path.join(self.log, "chain.jsonl"), "rb") as f:
            for raw in f.read().strip().split(b"\n"):
                p = json.loads(raw)["proj"]
                if p.get("req_id") == rid and p.get("kind") == kind:
                    return p["ts"]
        return None

    def write_ev(self):
        with open(os.path.join(self.ev, "EVIDENCE-LOG.jsonl"), "w") as f:
            for r in self.ev_recs:
                f.write(json.dumps(r, sort_keys=True) + "\n")

    def write_facts(self):
        p = os.path.join(self.root, "facts.json")
        with open(p, "w") as f:
            json.dump(self.facts, f)
        return p

    def inputs(self):
        self.write_ev()
        return {"log_dir": self.log, "state_dir": self.state, "spool_dir": self.spool,
                "ev_dir": self.ev, "facts": self.write_facts()}


Z = hashlib.sha256(b"").hexdigest()
# PROTOCOL 4b F1, F4, F8: the root-written facts the join derives from. The
# runner config has the installed shape (sw-guard's runner config keys).
FIXTURE_GUARD = "/opt/guard"
FIXTURE_RUNNER_CFG = {"python": "/usr/bin/python3", "ns_tool": FIXTURE_GUARD + "/sw-ns.py",
                      "ns_run": "/run/swarnam", "workspace": "/var/lib/swarnam/swexec/work",
                      "principals": {"swexec": {"uid": 2001, "gid": 2001, "clients": ["swarnam"]},
                                     "swaux": {"uid": 2002, "gid": 2002, "clients": ["swarnam"]}},
                      "channels": {"mcp": {"principal": "swexec", "host": "127.0.0.1", "port": 9,
                                           "clients": ["swrelay"], "timeout_s": 3600},
                                   "mcp2": {"principal": "swexec", "host": "127.0.0.1", "port": 10,
                                            "clients": ["swrelay"], "timeout_s": 3600}},
                      "callback_addr": None}


# The shipped unit's ExecStart with @GUARD@ = FIXTURE_GUARD. A literal, so the
# selftest needs no file beside it; dev/tracer-smoke.sh arm
# unit.fixture_execstart_is_shipped parses the shipped unit with
# swcommon.execstart_argv (the parser sw-guard's facts use) and requires it
# to equal this, so the two cannot drift apart unnoticed.
FIXTURE_EXECSTART = ["/usr/bin/python3", "-I", FIXTURE_GUARD + "/sw-runner-fence.py", "--config",
                     "/run/swarnam/runner.json", "--", FIXTURE_GUARD + "/sw-runner.py", "--config",
                     "/run/swarnam/runner.json"]
FIXTURE_SPAWN = {"execstart": FIXTURE_EXECSTART, "config": FIXTURE_RUNNER_CFG}
FIXTURE_JOIN = C.join_argv(FIXTURE_RUNNER_CFG, "swexec", [])
FIXTURE_ENV = C.env_area(C.spawn_env(FIXTURE_RUNNER_CFG, "swexec"))


def fixture_spawn_argv(kind, f):
    """What the runner's spawner execs for this opening record: swcommon's one
    constructor over the fixture config. None when the record cannot say."""
    try:
        return C.placement_argv(FIXTURE_RUNNER_CFG, kind, f)
    except C.PlacementUnderivable:
        return None


def ts_plus(ts, seconds):
    """A sink-form UTC timestamp `seconds` after `ts`."""
    t = parse_ts(ts) + seconds
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + ".%06dZ" % int(round((t % 1) * 1e6) % 1000000)


MCP_REQ = b'{"tool":"nmap_scan","arguments":{"target":"198.51.100.20","ports":"22"}}'
MCP_RESP = b'{"result":"22/tcp open ssh"}'


def ev_ts(sink_ts):
    """The ev wrapper's timestamp form: `date -u +%Y-%m-%dT%H:%M:%SZ`."""
    return sink_ts[:19] + "Z"


def input_fields(data, cap=C.INLINE_CAP, dropped=0):
    d = C.sha256_hex(data)
    return {"digest": d, "bytes": len(data), "body_stored": True,
            "input_inline": C.b64(data) if len(data) <= cap else None, "input_len": len(data),
            "input_sha256": d, "input_cap": cap, "input_body_dropped": dropped}


def mcp_put_call(fx, rid, req, resp, end=True):
    f = input_fields(req)
    fx.put("runner", "call", {"channel": "mcp", "tool": "nmap_scan", "req_digest": f["digest"],
                              "req_bytes": len(req), "req_stored": True, "rc": None,
                              "client": "relay", **{k: f[k] for k in f if k.startswith("input_")}},
           req_id=rid)
    fx.put("runner", "output_mark", {"seg_idx": 1, "seg_off": 0, "seg_len": len(resp),
                                     "seg_digest": C.sha256_hex(resp),
                                     "h": seg_chain_next(C.GENESIS, C.sha256_hex(resp)),
                                     "body_stored": True, "stream": "resp"}, req_id=rid)
    if end:
        mcp_put_end(fx, rid, resp)


def mcp_put_end(fx, rid, resp):
    fx.put("runner", "end", {"rc": 0, "signal": None, "cause": "exit",
                             "stdout_digest": C.sha256_hex(resp), "stdout_bytes": len(resp),
                             "stderr_digest": Z, "stderr_bytes": 0,
                             "stdin_digest": C.sha256_hex(MCP_REQ), "stdin_bytes": len(MCP_REQ),
                             "dur_ms": 40, "detached": 0, "limits_unapplied": 0}, req_id=rid)


def build_clean(root, sink):
    fx = Fixture(root, sink)
    out = b"PORT STATE SERVICE\n22/tcp open ssh\n"
    seg1, seg2 = b"session out one\n", b"session out two\n"
    fx.put("runner", "runner_start", {"prev_rseq_high": 0, "ended_on_restart": 0,
                                      "version": "selftest", "hb_s": 30})
    fx.put("tracer", "tracer_start", {"method": "EBPF", "hb_s": 30, "version": "selftest"})
    fx.put("flowlog", "flowlog_start", {"hb_s": 30, "version": "selftest"})
    fx.put("dnslog", "dnslog_start", {"hb_s": 30, "version": "selftest"})
    fx.put("runner", "start", {"mode": "run", "cmd": C.b64(b"nmap -sT -p 22 198.51.100.20"),
                               "cwd": C.b64(b"."), "labels": "", "minion_claim": None,
                               "principal": "swexec", "timeout_s": 60, "run_id": None,
                               "batch_id": None, "session": None, "client": "agent"}, req_id="R1")
    st_ts = fx.ts_of_last()
    fx.put("runner", "input", dict(input_fields(b""), idx=0, src="stdin", path=None,
                                   client="agent"), req_id="R1")
    h1 = seg_chain_next(C.GENESIS, C.sha256_hex(seg1))
    h2 = seg_chain_next(h1, C.sha256_hex(seg2))
    for i, (seg, off, h) in enumerate(((seg1, 0, h1), (seg2, len(seg1), h2)), 1):
        fx.put("runner", "output_mark", {"seg_idx": i, "seg_off": off, "seg_len": len(seg),
                                         "seg_digest": C.sha256_hex(seg), "h": h,
                                         "body_stored": True, "stream": "out"}, req_id="R1")
    # PROTOCOL 4b: the START above was followed by its placement exec (the
    # fixture's tracer is up); bash then re-exec'd the command, a child of
    # the same placement, which the join must not count as a second entry.
    fx.trace_exec("req/R1", [b"nmap", b"-sT", b"-p", b"22", b"198.51.100.20"], place="R1",
                  entry=False, first_ts=st_ts)
    fx.put("runner", "end", {"rc": 0, "signal": None, "cause": "exit",
                             "stdout_digest": C.sha256_hex(out), "stdout_bytes": len(out),
                             "stderr_digest": Z, "stderr_bytes": 0, "stdin_digest": Z,
                             "stdin_bytes": 0, "dur_ms": 900, "detached": 0,
                             "limits_unapplied": 0}, req_id="R1")
    # An MCP call (Detection FIX-1): `call` opens the request, the response is
    # one `resp` segment, END closes it; ev cites it as mcp_action below.
    mcp_put_call(fx, "R3", MCP_REQ, MCP_RESP)
    call_ts = fx.ts_by_req("R3", "call")
    fx.put("flowlog", "flow", {"dst": "192.0.2.80", "dport": 443, "proto": "tcp", "bytes_out": 10,
                               "bytes_in": 20, "first_ts": st_ts, "last_ts": st_ts, "count": 1})
    fx.put("dnslog", "dns", {"qname": C.b64(b"example.test"), "qtype": "A", "rcode": "NOERROR",
                             "count": 1, "first_ts": st_ts, "last_ts": st_ts})
    fx.put("tracer", "tracer_counts", {"events_dropped": 0, "exec_unresolved": 0,
                                       "recorder_dropped": 0})
    for w in ("runner", "tracer", "flowlog", "dnslog"):
        hb = {"rseq_high": fx.ws[w].rseq_high + 1, "write_state": "ok", "spool": 0, "gap": 0,
              "hb_s": 30}
        if w == "runner":
            hb.update(held=0, persist_failed=0, refused_unwritable=0)
        fx.put(w, "heartbeat", hb)
    fx.chain.own_record("sink_heartbeat", {"dup_suppressed": 0, "altered_dup": 0, "refused_peers": 0,
                                           "refused_frames": 0, "reserve_refused": 0, "hb_s": 30,
                                           "io_errors": 0})
    with open(os.path.join(fx.ev, "out", "b1.stdout"), "wb") as f:
        f.write(out)
    with open(os.path.join(fx.ev, "out", "b1.session"), "wb") as f:
        f.write(seg1 + seg2)
    with open(os.path.join(fx.ev, "out", "b3.resp"), "wb") as f:
        f.write(MCP_RESP)
    # ev timestamps in the wrapper's own format (tools/ev: whole seconds, Z),
    # never copied from the sink (Detection FIX-2, N-8).
    fx.ev_recs.append({"schema": "ev-v1", "kind": "action", "req_id": "R1", "ts_start": ev_ts(st_ts),
                       "target": {"addr": "198.51.100.20"}, "rc": 0,
                       "out": {"path": "out/b1.stdout", "sha256": C.sha256_hex(out)}})
    fx.ev_recs.append({"schema": "ev-v1", "kind": "session_action", "req_id": "R1",
                       "ts_start": ev_ts(st_ts), "target": {"addr": "198.51.100.20"},
                       "segments": {"stream": "out", "from": 1, "to": 2, "path": "out/b1.session"}})
    fx.ev_recs.append({"schema": "ev-v1", "kind": "mcp_action", "req_id": "R3",
                       "ts_start": ev_ts(call_ts), "target": {"addr": "198.51.100.20"},
                       "tool": "nmap_scan", "channel": "mcp",
                       "segments": {"stream": "resp", "from": 1, "to": 1, "path": "out/b3.resp"}})
    secret = os.path.join(fx.walk, "exec-private")
    with open(secret, "w") as f:
        f.write("x")
    os.chmod(secret, 0o600)
    os.chmod(fx.walk, 0o700)
    u = Fixture.UID
    fx.facts = {
        "invariant": {"root_netns": "net:[1]", "agent_netns": "net:[2]", "exec_netns": "net:[3]",
                      "agent_uids": [[u + 1, u + 1]], "exec_uids": [[u, u]],
                      "runner_cgroup": "/system.slice/sw-runner.service",
                      "holder_pids": [10, 11],
                      "procs": [{"pid": 10, "uid": u, "netns": "net:[3]", "cgroup": "/system.slice/sw-exec-holder.service", "dumpable": 0},
                                {"pid": 11, "uid": u, "netns": "net:[3]", "cgroup": "/system.slice/sw-exec-holder.service", "dumpable": 0},
                                {"pid": 20, "uid": u, "netns": "net:[3]", "cgroup": "/system.slice/sw-runner.service/req-R1", "dumpable": 1},
                                {"pid": 30, "uid": u + 1, "netns": "net:[2]", "cgroup": "/system.slice/sw-launch.service", "dumpable": 1}]},
        "maps": {"uid_map": "0 %d 1\n" % u, "gid_map": "0 %d 1\n" % u, "exec_uid": u, "exec_gid": u,
                 "subrange": None, "knobs": []},
        "probe": {"holder_ns": {"user": "u:[1]", "mnt": "m:[1]", "net": "n:[1]", "pid": "p:[1]"},
                  "child_ns": {"user": "u:[1]", "mnt": "m:[1]", "net": "n:[1]", "pid": "p:[1]"},
                  "child_cap_eff": "%x" % _bit("NET_ADMIN", "NET_RAW", "NET_BIND_SERVICE"),
                  "child_log_path_present": False,
                  "runner_cap_eff": "0"},
        "rules": {"expected_sha256": Z, "loaded_sha256": Z},
        "dns_fence": {"instances": 2, "status": "ok"},
        "walk": {"roots": [fx.walk], "agent_uid": u + 1, "agent_gids": [u + 1],
                 "exec_uid": u, "exec_gids": [u + 7]},
        "audit": {"lost": 0},
        "log": {"append_only": "enabled"},
        "preflight": {"internet_routable_targets": 0},
        # s4e3 W4: a declared, OPEN window (token LIVE, window=ok), with the
        # leash files its predicate opened (FBA-3) and PID 1's timer (FBA-4)
        "window": {"token": _win_token(), "state": "OPEN", "expired": False, "arms": [],
                   "disagree": False, "allow4_elements": 4, "comp_links_up": 1,
                   "infra4_elements": 1, "dns_comp_elements": 1, "precise_links": 1, "precise_links_up": 1,
                   "coarse_links_up": 0,
                   "perm": _win_perm(fx), "links_unmapped": 0,
                   "timer": {"source": "systemd", "active": "active",
                             "next_elapse": _utc_epoch(WIN_END), "dropin_end": _utc_epoch(WIN_END)}},
        # PROTOCOL 4b F1, F4: the runner config and the shipped ExecStart
        "spawn": json.loads(json.dumps(FIXTURE_SPAWN)),
    }
    return fx


WIN_END = "2099-01-01T00:00:00Z"
WIN_CLOSE_BOOT_NS = 5 * 10 ** 11


def _close_label_wrong(blk):
    """D1-A: '' when a close block's precise/coarse label matches its causes
    (or it predates D1-A); else the window status it earns."""
    if "coarse" not in blk or "discovery" not in blk:
        return ""
    cause = bool(int(blk.get("rc") or 0) & 3) or blk.get("discovery") != "code"
    if blk["coarse"] is not False and not cause:
        return "exec_link_down"
    if blk["coarse"] is False and cause:
        return "links_up"
    return ""


def _win_token(state="OPEN", close=None):
    t = {"window_id": "a" * 32, "state": state, "end_wall": WIN_END,
         "start_wall": "2098-12-31T00:00:00Z", "boot_id": "selftest", "end_boot_ns": 10 ** 18,
         "skew_s": 120, "source": "site.yaml", "apply_wall": "2098-12-31T00:00:00Z",
         "apply_boot_ns": 10 ** 9}
    if state == "ABSENT":
        t.update(end_wall=None, start_wall=None, end_boot_ns=None)
    if close is not None:
        t["close"] = close
    return t


def _win_close(rc=0, allow4=0, links=0, record=True, infra4=0, coarse=False, exec_up=None,
               discovery=None, dns=0):
    """The window closed: token CLOSED with its close block, the request
    processes gone (the kill worked), and the runner's window_close record.
    D1-A: by default a PRECISE (confirmed) close: allow4 and infra4 empty,
    exec's link kept up, every other competition link down. `links` is the
    count of non-precise competition links left up; `coarse` a doubted close
    (exec's link is then down unless exec_up says otherwise)."""
    def f(fx):
        up = (0 if coarse else 1) if exec_up is None else exec_up
        nonlocal discovery
        if discovery is None:            # a coarse close owes a cause: fallback here
            discovery = "fallback" if coarse else "code"
        blk = {"id": "c1", "by": "timer", "ts": WIN_END, "rc": rc, "killed": 1,
               "allow4_flushed": 2, "veths_down": 1 if coarse else 0, "boot_ns": WIN_CLOSE_BOOT_NS,
               "coarse": coarse, "infra4_flushed": 2, "discovery": discovery, "dns_flushed": 1}
        fx.facts["window"].update(token=_win_token("CLOSED", blk), state="CLOSED", expired=True,
                                  arms=["closed", "wall"], allow4_elements=allow4,
                                  infra4_elements=infra4, dns_comp_elements=dns, comp_links_up=links + up,
                                  precise_links=1, precise_links_up=up, coarse_links_up=links)
        inv = fx.facts["invariant"]
        inv["procs"] = [p for p in inv["procs"]
                        if not (p["uid"] == Fixture.UID and p["pid"] not in inv["holder_pids"])]
        if record:
            fx.put("runner", "window_close", {"closed_by": "timer", "end_wall": WIN_END,
                                              "killed": 1, "allow4_flushed": 2,
                                              "veths_down": 1, "rc": rc})
    return f


def _win_perm(fx):
    """The leash files as window_facts' `perm` names them: the token and the
    high-water slot the predicate opened, and their directory. The fixture's
    files stand in for root-owned ones, so the principal uid ranges here are
    disjoint from the fixture's own uid; the `*_owned_*` variants put the
    owner inside them (as record_perms:agent_owned does)."""
    d = os.path.join(fx.root, "wrun")
    os.makedirs(d, mode=0o755, exist_ok=True)
    os.chmod(d, 0o755)
    files = []
    for n in ("window.json", "window.high"):
        p = os.path.join(d, n)
        with open(p, "w") as fh:
            fh.write("{}")
        os.chmod(p, 0o644)
        files.append(p)
    u = Fixture.UID
    return {"files": files, "dirs": [d], "uids": [[u + 1, u + 1], [u + 2, u + 2]]}


def _win_leash(name, mode, owned=False, dir_mode=None):
    """A leash file (or its directory) mis-permissioned (Shielding FBA-3)."""
    def f(fx):
        d = os.path.join(fx.root, "wrun")
        if name:
            os.chmod(os.path.join(d, name), mode)
        if dir_mode is not None:
            os.chmod(d, dir_mode)
        if owned:
            fx.facts["window"]["perm"]["uids"].append([Fixture.UID, Fixture.UID])
    return f


def _win_timer(**kw):
    """PID 1's timer fact changed (Shielding FBA-4); key=None deletes it."""
    def f(fx):
        if kw.get("drop"):
            fx.facts["window"].pop("timer", None)
            return
        fx.facts["window"]["timer"].update(kw)
    return f


def _token_walk_root(mode):
    """The token as collect_facts adds it: its own walk root (swwindow.paths)."""
    def f(fx):
        p = os.path.join(fx.root, "window.json")
        with open(p, "w") as fh:
            fh.write("{}")
        os.chmod(p, mode)
        fx.facts["walk"]["roots"].append(p)
    return f


def _win_proc(start_ns):
    def f(fx):
        _win_close()(fx)
        fx.facts["invariant"]["procs"].append(
            {"pid": 50, "uid": Fixture.UID, "netns": "net:[3]", "dumpable": 1,
             "cgroup": "/system.slice/sw-runner.service/req-R9", "start_ns": start_ns})
    return f


def _flip_middle_byte(fx):
    p = os.path.join(fx.log, "chain.jsonl")
    with open(p, "rb") as f:
        lines = f.read().split(b"\n")
    mid = len(lines) // 2
    lines[mid] = lines[mid].replace(b'"rseq":', b'"rseq": ', 1)
    with open(p, "wb") as f:
        f.write(b"\n".join(lines))


def _cut_tail(fx):
    p = os.path.join(fx.log, "chain.jsonl")
    with open(p, "rb") as f:
        lines = f.read().rstrip(b"\n").split(b"\n")
    with open(p, "wb") as f:
        f.write(b"\n".join(lines[:-2]) + b"\n")


def _skip_rseq(fx):
    fx.ws["runner"].next_rseq()               # assigned durably, never sent
    fx.put("runner", "heartbeat", {"rseq_high": 0, "write_state": "ok", "spool": 0, "gap": 0, "hb_s": 30})


def _altered(fx):
    st = fx.ws["runner"]
    fx.chain.append("runner", st.epoch, 1, "runner_start",
                    None, {"prev_rseq_high": 9, "ended_on_restart": 0, "version": "x", "hb_s": 30},
                    altered=True)


def _bad_segment(fx):
    fx.put("runner", "output_mark", {"seg_idx": 3, "seg_off": 999, "seg_len": 1, "seg_digest": Z,
                                     "h": Z, "body_stored": True, "stream": "out"}, req_id="R1")


def _facts(path, value):
    def f(fx):
        cur = fx.facts
        for k in path[:-1]:
            cur = cur[k]
        cur[path[-1]] = value(cur[path[-1]]) if callable(value) else value
    return f


def _sess(rid, sends, delivered=None, end=True, cause="exit", rc=0, refused=(), start=True):
    """A session request built as the runner writes one: START, one `input`
    per entry of `sends` (field dicts carrying idx), `refused` records for
    the idx values in `refused`, then END whose stdin accounts for
    `delivered` (default: every send's inline bytes, idx order)."""
    def f(fx):
        if start:
            fx.put("runner", "start", {
                "mode": "session", "cmd": C.b64(b"bash"), "cwd": C.b64(b"."), "labels": "",
                "minion_claim": None, "principal": "swexec", "timeout_s": 0, "run_id": None,
                "batch_id": None, "session": "s-" + rid, "client": "agent"}, req_id=rid)
        for sd in sends:
            fx.put("runner", "input", dict({"src": "send", "path": None, "client": "agent"}, **sd),
                   req_id=rid)
        for i in refused:
            fx.put("runner", "refused", {"verb": "send", "why": "held_unwritable:idx=%d" % i,
                                         "client": "agent"}, req_id=rid)
        if end:
            data = delivered if delivered is not None else b"".join(
                C.unb64(x["input_inline"]) for x in sorted(sends, key=lambda x: x["idx"])
                if x["idx"] not in refused)
            fx.put("runner", "end", {"rc": rc, "signal": None, "cause": cause,
                                     "stdout_digest": Z, "stdout_bytes": 0, "stderr_digest": Z,
                                     "stderr_bytes": 0, "stdin_digest": C.sha256_hex(data),
                                     "stdin_bytes": len(data), "dur_ms": 5, "detached": 0,
                                     "limits_unapplied": 0}, req_id=rid)
    return f


def _send(data, idx, **kw):
    return dict(input_fields(data, **{k: kw.pop(k) for k in ("dropped", "cap") if k in kw}), idx=idx, **kw)


def _sink_hb(fx, **kw):
    f = {"dup_suppressed": 0, "altered_dup": 0, "refused_peers": 0, "refused_frames": 0,
         "reserve_refused": 0, "hb_s": 30, "io_errors": 0}
    f.update(kw)
    fx.chain.own_record("sink_heartbeat", f)


def _sink_counter(name):
    return lambda fx: _sink_hb(fx, **{name: 3})


def _chmod(rel, mode, root="log"):
    """chmod one path of a fixture's record tree. `root` names the record
    store (log, state, spool); `rel` empty means the directory itself."""
    def f(fx):
        base = {"log": fx.log, "state": fx.state, "spool": fx.spool}[root]
        os.chmod(os.path.join(base, rel) if rel else base, mode)
    return f


def _spool_one_per_writer(fx):
    """A spool frame for EVERY registered writer. Pins `swcommon.SPOOL_RE`
    against the registry it is built from: a hand-written alternation that
    drops a writer would stop recognising that writer's frames."""
    for w in sorted(C.WRITERS):
        hb = {"rseq_high": 0, "write_state": "ok", "spool": 0, "gap": 0, "hb_s": 30}
        if w == "runner":
            hb.update(held=0, persist_failed=0, refused_unwritable=0)
        fx.spool_put(w, "heartbeat", hb)


def _group_writable_spool_frame(fx):
    _spool_one_per_writer(fx)
    for n in os.listdir(fx.spool):
        os.chmod(os.path.join(fx.spool, n), 0o660)


def _empty_group_writable_state_dir(fx):
    """A record store with nothing readable left in it, left group-writable.
    Nothing but the directory itself carries the claim here, so this is what
    pins the collection of a directory READ AS a record store."""
    for n in os.listdir(fx.state):
        os.unlink(os.path.join(fx.state, n))
    os.chmod(fx.state, 0o770)


def _installed_modes(fx):
    """Every mode the install declares, on every record path of the fixture:
    0700 stores, 0640 chain, 0600 anchors. Must read `ok` (capability first:
    this is the shipped install, and it must not start failing)."""
    for d in (fx.log, fx.state, fx.spool):
        os.chmod(d, 0o700)
        for n in os.listdir(d):
            os.chmod(os.path.join(d, n), 0o600)
    os.chmod(os.path.join(fx.log, "chain.jsonl"), 0o640)


def _rewrite_line_validly(find, repl):
    """GEIGER GF-3 (mutant G1). Replace one mid-chain line with a VALIDLY
    RENDERED record carrying different bytes, keeping that line's own lineno,
    prev and chain_id. Its ph, rh and line_hash are all self-consistent, so
    the only invariant left broken is the NEXT line's `prev`: this drives the
    `chain` FAIL row through its LINKAGE mechanism, which a flipped byte and
    a cut tail do not reach."""
    def f(fx):
        path = os.path.join(fx.log, "chain.jsonl")
        with open(path, "rb") as fh:
            lines = fh.read().rstrip(b"\n").split(b"\n")
        for i, raw in enumerate(lines):
            rec = json.loads(raw.decode("ascii"))
            proj, rest = rec["proj"], rec["rest"]
            cmd = rest.get("f", {}).get("cmd")
            if cmd is None or find not in C.unb64(cmd):
                continue
            rest["f"]["cmd"] = C.b64(C.unb64(cmd).replace(find, repl))
            lines[i] = C.render_line(proj, rest)[0]
            break
        else:
            raise AssertionError("no line carried the fixture command")
        with open(path, "wb") as fh:
            fh.write(b"\n".join(lines) + b"\n")
    return f


def _no_runner_records(fx):
    """GEIGER GF-1. The sink is up and has written its own records; the
    runner wrote nothing, ever. Drops every non-sink line from the chain and
    re-chains what is left, so the result is a VALID chain holding only the
    sink's own records: exactly what a stack whose runner never started
    leaves behind."""
    path = os.path.join(fx.log, "chain.jsonl")
    with open(path, "rb") as fh:
        lines = fh.read().rstrip(b"\n").split(b"\n")
    keep, head, lineno = [], C.GENESIS, 0
    for raw in lines:
        rec = json.loads(raw.decode("ascii"))
        proj, rest = rec["proj"], rec["rest"]
        if proj.get("writer") != "sink":
            continue
        lineno += 1
        proj["lineno"], proj["prev"] = lineno, head
        line, head = C.render_line(proj, rest)
        keep.append(line)
    with open(path, "wb") as fh:
        fh.write(b"\n".join(keep) + b"\n")
    for w in C.WRITERS:                      # their anchors go with them
        for suf in ("", ".alt"):
            try:
                os.unlink(os.path.join(fx.state, w + ".state" + suf))
            except OSError:
                pass
    fx.ev_recs = []


def _plant_spool_file(fx, rseq=None, body=b'{"not":"a frame"}'):
    """GEIGER GF-12: a file whose NAME claims a key, whose contents are not
    that frame. With no rseq, names a key that IS in the chain."""
    st = fx.ws["runner"]
    fx.write_frame(C.spool_name("runner", st.epoch, st.rseq_high if rseq is None else rseq), body)


def _hole_then_plant(body):
    """GEIGER GF-12, the measured defect: a hole in the runner's rseq run is
    `lost` (FAIL); planting one correctly NAMED file per hole must not turn
    that into a `spool_backlog` DEGRADED. `body` is what the file holds."""
    def f(fx):
        burned = fx.ws["runner"].next_rseq()          # assigned durably, never sent
        fx.put("runner", "heartbeat", {"rseq_high": 0, "write_state": "ok", "spool": 0,
                                       "gap": 0, "hb_s": 30, "held": 0, "persist_failed": 0,
                                       "refused_unwritable": 0})
        if body is not None:
            _plant_spool_file(fx, rseq=burned, body=body)
    return f


FAIL_ROW_MUTATORS = {
    "rules": _facts(["rules", "loaded_sha256"], "1" * 64),
    # s4e5 F1: the fence table deleted while the instances run
    "dns_fence": _facts(["dns_fence", "status"], "missing_table"),
    "invariant": lambda fx: fx.facts["invariant"]["procs"].append(
        {"pid": 40, "uid": Fixture.UID + 1, "netns": "net:[1]", "cgroup": "/x", "dumpable": 1}),
    "out_of_subtree": lambda fx: fx.facts["invariant"]["procs"].append(
        {"pid": 41, "uid": Fixture.UID, "netns": "net:[3]", "cgroup": "/user.slice/x", "dumpable": 1}),
    "uidmap": _facts(["maps", "uid_map"], lambda m: m + "1 100000 65536\n"),
    "ns_join": _facts(["probe", "child_ns", "mnt"], "m:[2]"),
    "exec_caps": _facts(["probe", "child_cap_eff"], "%x" % _bit("NET_ADMIN", "NET_RAW", "SYS_ADMIN")),
    "runner_caps": _facts(["probe", "runner_cap_eff"], "%x" % _bit("SETUID", "SETGID", "SYS_ADMIN")),
    "cross_uid_paths": lambda fx: os.chmod(os.path.join(fx.walk, "exec-private"), 0o666),
    "chain": _flip_middle_byte,
    "lost": _skip_rseq,
    "tail": _cut_tail,
    "altered_dup": _altered,
    "segments_bad": _bad_segment,
    "forged": lambda fx: fx.ev_recs[0].update(rc=1),
    "unbacked": lambda fx: fx.ev_recs.append({"kind": "action", "req_id": "R-none",
                                              "target": {"addr": "198.51.100.21"}}),
    "events_dropped": lambda fx: fx.put("tracer", "tracer_counts", {
        "events_dropped": 3, "exec_unresolved": 0, "recorder_dropped": 0}),
    # an under-cap send recorded as dropped, its text absent (Pentest B1)
    "input_unrecorded": _sess("R7", [_send(b"whoami\n", 0, input_inline=None, input_body_dropped=1)],
                              delivered=b"whoami\n"),
    "test_knobs": _facts(["maps", "knobs"], ["reaper_no_seccomp"]),
    # GEIGER GF-2: the record must not be writable by anyone but its writer.
    "record_perms": _chmod("chain.jsonl", 0o666),
    # GEIGER GF-1 / GF-7: the sink's own counters, graded nowhere until now.
    "sink_altered_dup": _sink_counter("altered_dup"),
    "sink_io_errors": _sink_counter("io_errors"),
    "sink_refused_frames": _sink_counter("refused_frames"),
    "audit_lost": _facts(["audit", "lost"], 1),
    # s4e3 W4. FM1's failing arm at verify: a close that exited non-zero is a
    # FAIL read from its own record.
    "window": _win_close(rc=1),
    # FM3: a request process started before the close is still alive after it
    "bound_outliving": _win_proc(WIN_CLOSE_BOOT_NS - 10 ** 9),
}


def _runner_hb(**kw):
    def f(fx):
        hb = {"rseq_high": fx.ws["runner"].rseq_high + 1, "write_state": "ok", "spool": 0,
              "gap": 0, "hb_s": 30, "held": 0, "persist_failed": 0, "refused_unwritable": 0}
        hb.update(kw)
        fx.put("runner", "heartbeat", hb)
    return f


def _append_ev_line(raw):
    def f(fx):
        fx.write_ev()
        with open(os.path.join(fx.ev, "EVIDENCE-LOG.jsonl"), "ab") as fh:
            fh.write(raw)
        fx.write_ev = lambda: None
    return f


# Every DEGRADED row added in s4e2 r4 is driven by its own mutated fixture and
# must grade DEGRADED with that token in degraded_by and nothing failed; the
# clean arm is the other direction (the row reads clean there).
DEGRADED_ROW_MUTATORS = {
    "open": lambda fx: fx.put("runner", "start", {
        "mode": "session", "cmd": C.b64(b"bash"), "cwd": C.b64(b"."), "labels": "",
        "minion_claim": None, "principal": "swexec", "timeout_s": 0, "run_id": None,
        "batch_id": None, "session": "s-open", "client": "agent"}, req_id="R-open", trace=False),
    "runner_write_state": _runner_hb(gap=3, write_state="degraded"),
    "input_body_dropped": _sess("R7", [_send(b"x" * (C.INLINE_CAP + 1), 0, dropped=1,
                                             body_stored=False)],
                                delivered=b"x" * (C.INLINE_CAP + 1)),
    "append_only": _facts(["log", "append_only"], "unsupported"),
    "sink_refused_peers": _sink_counter("refused_peers"),
    "sink_reserve_refused": _sink_counter("reserve_refused"),
    # A malformed file whose key IS in the chain: visible, nothing lost.
    "spool_malformed": _plant_spool_file,
    # a restarted SINK process re-reads its epoch from the anchor and its
    # counters start at 0, so the latest heartbeat of an epoch is not its
    # high-water mark (the F-R4-2 shape, on the sink's side).
    "sink_refused_peers:restarted_process_reports_zero": lambda fx: (
        _sink_hb(fx, refused_peers=3), _sink_hb(fx, refused_peers=0)),
    "ev_unreadable": _append_ev_line(b'{"kind": "action", "req_id": "R1", "targ\n'),
    # s4e3 W4 / FM2: a clock step seen by the runner's Tier B timer
    "window_clock_disagree": _runner_hb(window_clock_disagree=1),
}
# Same rows, other causes named by the reviews; graded exactly as their row.
FAIL_ROW_VARIANTS = {
    # s4e5 F1: just the set gone (a close would count it as 0), and a fact
    # with instances recorded but no status at all (never clean)
    "dns_fence:missing_set": _facts(["dns_fence", "status"], "missing_set"),
    "dns_fence:no_status": _facts(["dns_fence", "status"], None),
    # the flag alone, inline bytes present and whole: still FAIL under the cap
    "input_unrecorded:dropped_flag_under_cap": _sess("R7", [_send(b"whoami\n", 0, dropped=1)]),
    # inline bytes that are not the input (length and digest disagree)
    "input_unrecorded:inline_mismatch": _sess("R7", [_send(b"whoami\n", 0, input_inline=C.b64(b"id\n"))],
                                              delivered=b"whoami\n"),
    # an MCP call request under the cap without its text
    "input_unrecorded:call": lambda fx: fx.put("runner", "call", {
        "channel": "mcp", "tool": "nmap_scan", "req_digest": C.sha256_hex(MCP_REQ),
        "req_bytes": len(MCP_REQ), "req_stored": True, "rc": None, "client": "relay",
        "input_inline": None, "input_len": len(MCP_REQ), "input_sha256": C.sha256_hex(MCP_REQ),
        "input_cap": C.INLINE_CAP, "input_body_dropped": 0}, req_id="R8"),
    # Detection F-R4-4 A8: a call from a writer predating the input fields
    "input_unrecorded:legacy_call_no_fields": lambda fx: fx.put("runner", "call", {
        "channel": "mcp", "tool": "nmap_scan", "req_digest": C.sha256_hex(MCP_REQ),
        "req_bytes": len(MCP_REQ), "req_stored": True, "rc": None}, req_id="R8"),
    # Pentest R4-1: a delivered send whose input record is missing entirely
    # GEIGER GF-2, the owner limb: the chain owned by an agent account. Set
    # as a fact rather than by chown, which needs privilege this cannot have.
    "record_perms:agent_owned": _facts(["walk", "agent_uid"], Fixture.UID),
    "record_perms:log_dir_group_writable": _chmod("", 0o770),
    # r7: the record is not just the chain. Each of these is a path the r6
    # check could not see, and none of them is named in the checker.
    "record_perms:state_dir_group_writable": _chmod("", 0o770, "state"),
    "record_perms:spool_dir_group_writable": _chmod("", 0o770, "spool"),
    "record_perms:anchor_group_writable": _chmod("runner.state", 0o660, "state"),
    # the anchor's SECOND SLOT, which sets the high-water mark whenever its
    # write sequence is the higher one: collected because the reader opens it
    "record_perms:anchor_alt_slot_group_writable": _chmod("runner.state.alt", 0o660, "state"),
    # GEIGER GF-13 (mutant G6): a claim citing a request refused AS A WHOLE
    # whose END otherwise looks like a normal exit. Pins the refused limb of
    # `never_ran` on its own, which the rc-null limb would otherwise mask.
    "forged:refused_whole_normal_end": lambda fx: (
        fx.put("runner", "start", {"mode": "run", "cmd": C.b64(b"nmap 198.51.100.41"),
                                   "cwd": C.b64(b"."), "labels": "", "minion_claim": None,
                                   "principal": "swexec", "timeout_s": 5, "run_id": None,
                                   "batch_id": None, "session": None, "client": "agent"},
               req_id="R10", trace=False),
        fx.put("runner", "refused", {"verb": "run", "why": "held_unwritable", "client": "agent"},
               req_id="R10"),
        fx.put("runner", "end", {"rc": 0, "signal": None, "cause": "exit", "stdout_digest": Z,
                                 "stdout_bytes": 0, "stderr_digest": Z, "stderr_bytes": 0,
                                 "stdin_digest": Z, "stdin_bytes": 0, "dur_ms": 7, "detached": 0,
                                 "limits_unapplied": 0}, req_id="R10"),
        fx.ev_recs.append({"schema": "ev-v1", "kind": "action", "req_id": "R10",
                           "ts_start": ev_ts(fx.ts_by_req("R10", "start")),
                           "target": {"addr": "198.51.100.41"}})),
    # GEIGER GF-9 (mutant G3): a claimed address that is only a TEXTUAL
    # PREFIX of an address in the recorded command is not backed by it.
    "forged:addr_prefix_not_containment": lambda fx: (
        fx.put("runner", "start", {"mode": "run", "cmd": C.b64(b"nmap -sT 198.51.100.200"),
                                   "cwd": C.b64(b"."), "labels": "", "minion_claim": None,
                                   "principal": "swexec", "timeout_s": 5, "run_id": None,
                                   "batch_id": None, "session": None, "client": "agent"},
               req_id="R11"),
        fx.put("runner", "end", {"rc": 0, "signal": None, "cause": "exit", "stdout_digest": Z,
                                 "stdout_bytes": 0, "stderr_digest": Z, "stderr_bytes": 0,
                                 "stdin_digest": Z, "stdin_bytes": 0, "dur_ms": 7, "detached": 0,
                                 "limits_unapplied": 0}, req_id="R11"),
        fx.ev_recs.append({"schema": "ev-v1", "kind": "action", "req_id": "R11",
                           "ts_start": ev_ts(fx.ts_by_req("R11", "start")),
                           "target": {"addr": "198.51.100.20"}})),
    # GEIGER GF-8 (mutant G2): the cited output file's BYTES are what a
    # reader sees, so they are re-hashed; a consistent recorded sha is not
    # evidence about the file.
    "forged:cited_out_file_bytes_changed": lambda fx: open(
        os.path.join(fx.ev, "out", "b1.stdout"), "wb").write(b"PORT STATE SERVICE\n23/tcp open telnet\n"),
    "input_unrecorded:record_missing": _sess("R7", [_send(b"ls\n", 0)], delivered=b"ls\n" + b"x" * 33),
    # the same with an over-cap send (not inline), so only the byte sum can see it
    "input_unrecorded:record_missing_over_cap": _sess(
        "R7", [_send(b"z" * (C.INLINE_CAP + 1), 0)], delivered=b"z" * (C.INLINE_CAP + 1) + b"ls\n"),
    "input_unrecorded:idx_gap": _sess("R7", [_send(b"ls\n", 0), _send(b"id\n", 2)]),
    "input_unrecorded:joined_digest": _sess("R7", [_send(b"ls\n", 0), _send(b"id\n", 1)],
                                            delivered=b"id\nls\n"),
    "input_unrecorded:call_end_disagrees": lambda fx: (
        mcp_put_call(fx, "R8", MCP_REQ, MCP_RESP, end=False),
        mcp_put_end(fx, "R8", MCP_RESP),
        fx.put("runner", "end", {"rc": 0, "signal": None, "cause": "exit", "stdout_digest": Z,
                                 "stdout_bytes": 0, "stderr_digest": Z, "stderr_bytes": 0,
                                 "stdin_digest": Z, "stdin_bytes": 0, "dur_ms": 1, "detached": 0,
                                 "limits_unapplied": 0}, req_id="R8")),
    # Detection F-R4-1: a claim citing a request the runner refused
    "forged:refused_request_claim": lambda fx: (
        fx.put("runner", "start", {"mode": "run", "cmd": C.b64(b"nmap 198.51.100.40"),
                                   "cwd": C.b64(b"."), "labels": "", "minion_claim": None,
                                   "principal": "swexec", "timeout_s": 5, "run_id": None,
                                   "batch_id": None, "session": None, "client": "agent"}, req_id="R9",
               trace=False),
        fx.put("runner", "end", {"rc": None, "signal": "refused-unwritable", "cause": "exit",
                                 "stdout_digest": Z, "stdout_bytes": 0, "stderr_digest": Z,
                                 "stderr_bytes": 0, "stdin_digest": Z, "stdin_bytes": 0,
                                 "dur_ms": 0, "detached": 0, "limits_unapplied": 0}, req_id="R9"),
        fx.put("runner", "refused", {"verb": "run", "why": "held_unwritable", "client": "agent"},
               req_id="R9"),
        fx.ev_recs.append({"schema": "ev-v1", "kind": "action", "req_id": "R9",
                           "ts_start": ev_ts(fx.ts_by_req("R9", "start")),
                           "target": {"addr": "198.51.100.40"},
                           "out": {"path": "out/empty", "sha256": Z}}),
        open(os.path.join(fx.ev, "out", "empty"), "wb").close()),
    # s4e3 FM5: the token visible inside a request, or writable cross-uid
    "ns_join:window_token_visible": _facts(["probe", "child_window_path_present"], True),
    "cross_uid_paths:window_token_0666": _token_walk_root(0o666),
    # s4e3 W4: the other causes of a window FAIL
    "window:allow4_left": _win_close(allow4=3),          # closed, kernel still allows
    "window:links_up": _win_close(links=1),              # closed, a competition link up
    # D1-A: an infra set left filled (an infra pivot open with exec's link up)
    "window:infra4_left": _win_close(infra4=2),
    # s4e4 FBA-10: exec's DNS competition-resolver set refilled after a close
    "window:dns_left": _win_close(dns=2),
    # s4e4 R5-A (Geiger outsider round 4 N7): the same leftover after a COARSE
    # close (exec's link down cannot cut exec's host-netns DNS instance)
    "window:dns_left_after_coarse": _win_close(dns=2, coarse=True),
    # D1-A: a COARSE (doubted) close that left exec's link up
    "window:coarse_close_exec_up": _win_close(coarse=True, exec_up=1),
    # D1-A capability: a PRECISE (confirmed) close that downed exec anyway
    "window:precise_close_exec_down": _win_close(exec_up=0),
    # D1-A: a close block with no `coarse` field is graded coarse
    "window:close_block_without_coarse_exec_up": lambda fx: (
        _win_close()(fx), fx.facts["window"]["token"]["close"].pop("coarse")),
    # D1-A: coarse with no cause (rc bits 1|2 clear, discovery=code) is the
    # NULL behaviour: exec's link downed for nothing, labelled honestly
    "window:coarse_without_cause": _win_close(coarse=True, discovery="code"),
    # D1-A: labelled precise, exec kept up, though discovery was fallback
    "window:precise_on_fallback": _win_close(discovery="fallback"),
    "window:close_failed_token_only": _win_close(rc=1, record=False),   # runner never recorded it
    "window:expired_open": lambda fx: fx.facts["window"].update(
        expired=True, arms=["wall"], state="CLOSED"),     # the timer never fired
    # Shielding FBA-3: a single-writer leash file the cross-uid walk cannot see
    "window:token_agent_owned_0600": _win_leash("window.json", 0o600, owned=True),
    "window:high_exec_owned_0600": _win_leash("window.high", 0o600, owned=True),
    "window:leash_dir_group_writable": _win_leash(None, 0, dir_mode=0o775),
    # Shielding FBA-4: Tier A not armed, armed to another end, or not reported
    "window:timer_inactive": _win_timer(active="inactive"),
    "window:timer_end_mismatch": _win_timer(next_elapse=_utc_epoch(WIN_END) + 3600),
    "window:timer_unknown": _win_timer(drop=True),
}
DEGRADED_ROW_VARIANTS = {          # same row, other causes named by the review
    "open:call": lambda fx: mcp_put_call(fx, "R-opencall", MCP_REQ, MCP_RESP, end=False),
    "runner_write_state:held": _runner_hb(held=2),
    "runner_write_state:write_state_only": _runner_hb(write_state="degraded"),   # F-R4-4 A4
    # Detection F-R4-2: degraded, then a restarted runner's clean heartbeat
    "runner_write_state:then_restart": lambda fx: (
        _runner_hb(persist_failed=2, refused_unwritable=1)(fx),
        fx.put("runner", "runner_start", {"prev_rseq_high": fx.ws["runner"].rseq_high,
                                          "ended_on_restart": 0, "version": "selftest", "hb_s": 30}),
        _runner_hb()(fx)),
    "runner_write_state:persist_failed": _runner_hb(persist_failed=1),
    "runner_write_state:refused_unwritable": _runner_hb(refused_unwritable=1),
    "ev_unreadable:not_an_object": _append_ev_line(b'[1, 2]\n'),
    # the sink's own Tier B timer saw the step (a second, independent witness)
    "window_clock_disagree:sink": lambda fx: _sink_hb(fx, window_clock_disagree=2,
                                                      window_state="OPEN", window_timer="boottime+realtime"),
}


# ───────────── PROTOCOL 4b: tracer join fixtures (built from scratch) ───────────
# Each FAIL row of the join gets its own fixture, and the variants pin each
# predicate of a row on its own, so dropping or loosening one predicate is
# bitten by a fixture that nothing else satisfies.

def _run_start(cmd, mode="run"):
    return {"mode": mode, "cmd": C.b64(cmd), "cwd": C.b64(b"."), "labels": "",
            "minion_claim": None, "principal": "swexec", "timeout_s": 5, "run_id": None,
            "batch_id": None, "session": None if mode == "run" else "s-x", "client": "agent"}


def _run_end(fx, rid, rc=0, detached=0, signal=None, cause="exit"):
    fx.put("runner", "end", {"rc": rc, "signal": signal, "cause": cause, "stdout_digest": Z,
                             "stdout_bytes": 0, "stderr_digest": Z, "stderr_bytes": 0,
                             "stdin_digest": Z, "stdin_bytes": 0, "dur_ms": 5,
                             "detached": detached, "limits_unapplied": 0}, req_id=rid)


def _bash(cmd):
    return FIXTURE_JOIN + ["bash", "--norc", "--noprofile", "-c", cmd]


def _call_fields(spawn=None):
    f = input_fields(MCP_REQ)
    out = {"channel": "mcp", "tool": "nmap_scan", "req_digest": f["digest"],
           "req_bytes": len(MCP_REQ), "req_stored": True, "rc": None, "client": "relay",
           **{k: f[k] for k in f if k.startswith("input_")}}
    if spawn is not None:
        out["spawn_digest"] = spawn
    return out


def _start_unseen(rid, cmd=b"nmap -sT 198.51.100.21"):
    """A START and its END that ran, inside coverage, with no exec at all."""
    def f(fx):
        fx.put("runner", "start", _run_start(cmd), req_id=rid, trace=False)
        _run_end(fx, rid)
    return f


def _start_execs(rid, argv, cmd=b"nmap -sT 198.51.100.22", entry=True):
    """A START whose placement exec is `argv` instead of its own spawn."""
    def f(fx):
        fx.put("runner", "start", _run_start(cmd), req_id=rid, trace=False)
        if entry:
            fx.trace_exec("req/" + rid, argv, place="new", rid=rid)
        else:
            fx.trace_exec("req/" + rid, argv, place=(6000, 6001, 60010), entry=False)
        _run_end(fx, rid)
    return f


RN_EXECUTOR = [b"/usr/lib/systemd/systemd-executor", b"--deserialize", b"3"]
RN_PAYLOAD = [b"bash", b"-c", b"exec 3<>/dev/null"]


def _rn_chain(entry=True, forked=None, origin="outside", then_runner_start=True, chain=None,
              pre=(RN_EXECUTOR,)):
    """The runner's start chain in its own leaf, by one placement: the service
    manager's executor (`pre`), then the start chain DERIVED from the shipped
    unit (the fence's ExecStart, then its exec of the runner after its fork),
    optionally followed by runner_start. `chain` replaces the derived argvs;
    forked=True marks every exec as after a fork (None: only the runner's)."""
    def f(fx):
        key = (70, 7001, 70010)
        derived = C.runner_start_chain(FIXTURE_SPAWN["execstart"])
        areas = derived if chain is None else chain(derived)
        seq = list(pre) + list(areas)
        for j, a in enumerate(seq):
            fk = forked if forked is not None else (j >= len(pre) + 1)
            fx.trace_exec("rn", a, place=key, entry=entry, origin=origin, forked=fk)
        if then_runner_start:
            fx.put("runner", "runner_start", {"prev_rseq_high": fx.ws["runner"].rseq_high,
                                              "ended_on_restart": 0, "version": "selftest",
                                              "hb_s": 30})
    return f


def _call_execs(rid, argv, end=True):
    def f(fx):
        fx.put("runner", "call", _call_fields(C.argv_area_digest(fixture_spawn_argv("call", _call_fields()))),
               req_id=rid, trace=False)
        if argv is not None:
            fx.trace_exec("req/" + rid, argv, place="new", rid=rid)
        if end:
            mcp_put_end(fx, rid, MCP_RESP)
    return f


def _after_end_place(fx):
    fx.put("runner", "start", _run_start(b"nmap -sT 198.51.100.26"), req_id="R26")
    _run_end(fx, "R26", detached=1)
    fx.trace_exec("req/R26", _bash(b"id"), place="new",
                  first_ts=ts_plus(fx.ts_by_req("R26", "end"), 5))


def _never_ran_executed(fx):
    fx.put("runner", "start", _run_start(b"nmap 198.51.100.24"), req_id="R24")    # traced
    fx.put("runner", "refused", {"verb": "run", "why": "held_unwritable", "client": "agent"},
           req_id="R24")
    _run_end(fx, "R24", rc=None, signal="refused-unwritable")


def _counts(fx, **kw):
    """A tracer_counts as a correct tracer writes it, with `kw` overriding."""
    f = {"events_dropped": 0, "exec_unresolved": 0, "recorder_dropped": 0, "emitted": 0,
         "through_ts": C.utc_now(), "received": fx.received_this_life(), "exec_lost": 0,
         "bpf_errors": 0}
    f.update(kw)
    fx.put("tracer", "tracer_counts", f)


def _unknown_in_claim(rid, honest):
    """Review F2. A START opened while the tracer is attached; an exec in its
    cgroup reads lineage `unknown` (what a placement made without an exec
    read before the fork-time placement rule): the placed process itself,
    running something else. With `honest`, the runner's own placement exec
    is there too."""
    def f(fx):
        fx.put("runner", "start", _run_start(b"nmap -sT 198.51.100.33"), req_id=rid, trace=honest)
        fx.trace_exec("req/" + rid, _bash(b"nmap -sT 198.51.100.34"), place=(6100, 6101, 61010),
                      origin="unknown")
        _run_end(fx, rid)
    return f


def _unknown_after_reattach(fx):
    """Review F2, the legitimate case: the claim opened, the tracer restarted,
    then a child of a placement older than that attach exec'd."""
    fx.put("runner", "fetch", {"path": C.b64(b"x.txt"), "max": 4096, "client": "agent"},
           req_id="R30")
    fx.put("tracer", "tracer_stop", {"rseq_high": fx.ws["tracer"].rseq_high + 1})
    fx.put("tracer", "tracer_start", {"method": "EBPF", "hb_s": 30, "version": "selftest"})
    fx.trace_exec("req/R30", [b"cat", b"x.txt"], place=(6100, 6101, 61010), entry=False,
                  origin="unknown")
    fx.cover()


def _truncated_placement(rid, flag):
    """Review F5: a START whose placement exec was read truncated.
    flag=True: the read stopped inside the honest area (its prefix).
    flag=False: the bytes recorded ARE the whole honest area (digest and
    final argument both match), the tracer did not set the flag, and only
    the full length it recorded says the real area went on past them (the
    runner appended arguments beyond the cap): the length alone must FAIL."""
    def f(fx):
        cmd = b"nmap -sT 198.51.100.36"
        area = C.argv_area(_bash(cmd))
        fx.put("runner", "start", _run_start(cmd), req_id=rid, trace=False)
        fx.trace_exec("req/" + rid, area[:40] if flag else area, place="new", rid=rid,
                      truncated=flag, argv_len=len(area) + 4096)
        _run_end(fx, rid)
    return f


def _omit_second_request(fx):
    """The selective omission itself: the runner ran two requests and wrote
    no record at all for the second (no rseq either, so every slice-1
    instrument agrees); the kernel saw both placements."""
    fx.put("runner", "start", _run_start(b"id"), req_id="R50")
    _run_end(fx, "R50")
    fx.trace_exec("req/q0000omitted", _bash(b"nmap -sT 198.51.100.50"), place="new")
    fx.cover()


FAIL_ROW_MUTATORS.update({
    "exec_unclaimed": _omit_second_request,
    "exec_extra_entry": lambda fx: fx.trace_exec("req/R1", _bash(b"id"), place="new"),
    "exec_mismatch": _start_execs("R22", _bash(b"id")),
    "exec_after_end": lambda fx: fx.trace_exec(
        "req/R1", [b"sleep", b"1"], place="R1", entry=False,
        first_ts=ts_plus(fx.ts_by_req("R1", "end"), 5)),
    "exec_unseen": _start_unseen("R21"),
})
FAIL_ROW_VARIANTS.update({
    # the runner's own leaf: each predicate of the start-chain rule alone
    "exec_unclaimed:runner_leaf_forked_child": _rn_chain(entry=False),
    "exec_unclaimed:runner_leaf_exec_after_fork": _rn_chain(forked=True),
    "exec_unclaimed:runner_leaf_placed_from_inside": _rn_chain(origin="inside"),
    "exec_unclaimed:runner_leaf_no_runner_start_after": _rn_chain(then_runner_start=False),
    # review F4: the chain's CONTENT, derived from the shipped unit
    "exec_unclaimed:runner_leaf_payload_before_runner": _rn_chain(
        chain=lambda d: [d[0], RN_PAYLOAD, d[1]]),
    "exec_unclaimed:runner_leaf_self_restart_extra_exec": _rn_chain(
        chain=lambda d: [d[0], d[1], RN_PAYLOAD, d[1]]),
    "exec_unclaimed:runner_leaf_execstart_not_shipped": _rn_chain(
        chain=lambda d: [d[0][:-1] + ["/run/swarnam/other.json"], d[1]]),
    "exec_unclaimed:runner_leaf_runner_exec_not_derived": _rn_chain(
        chain=lambda d: [d[0], d[1] + ["--debug"]]),
    "exec_unclaimed:runner_leaf_two_execs_before_execstart": _rn_chain(
        pre=(RN_EXECUTOR, RN_PAYLOAD)),
    "exec_unclaimed:runner_leaf_chain_out_of_order": _rn_chain(chain=lambda d: [d[1], d[0]]),
    # attribution is exact, never by prefix
    "exec_unclaimed:name_prefix_of_a_request": lambda fx: fx.trace_exec(
        "req/R1x", _bash(b"id"), place="new"),
    "exec_unclaimed:nested_under_a_request": lambda fx: fx.trace_exec(
        "req/R1/sub", _bash(b"id"), place="new"),
    # a non-request cgroup is allowed only to a lineage placed from outside
    "exec_unclaimed:control_cgroup_placed_from_inside": lambda fx: fx.trace_exec(
        ".control", [b"/usr/bin/python3", b"-I", b"sw-guard", b"cgroup-prep"], place="new"),
    # one cgroup id per request id: the same placed process in a second instance
    "exec_extra_entry:second_cgroup_instance": lambda fx: fx.trace_exec(
        "req/R1", _bash(b"nmap -sT -p 22 198.51.100.20"),
        place=(9999,) + fx.placed["R1"][1:], cgroup_id=9999),
    "exec_extra_entry:placed_from_outside": lambda fx: fx.trace_exec(
        "req/R1", _bash(b"id"), place="new", origin="outside"),
    # a call: the digest is the only check, and it disagrees
    "exec_mismatch:spawn_digest": _call_execs("R23", _bash(b"id")),
    "exec_mismatch:never_ran_but_executed": _never_ran_executed,
    "exec_mismatch:placed_process_never_execd": _start_execs("R25", _bash(b"id"), entry=False),
    "exec_after_end:placement_after_end": _after_end_place,
    # a coalesced record: its LAST exec is what is after END
    "exec_after_end:coalesced_last_ts": lambda fx: fx.trace_exec(
        "req/R1", [b"sleep", b"1"], place="R1", entry=False, count=3,
        first_ts=fx.ts_by_req("R1", "end"), last_ts=ts_plus(fx.ts_by_req("R1", "end"), 5)),
    "exec_unseen:call": _call_execs("R27", None),
    # the tracer's counters are per process: a restarted tracer's 0 must not
    # erase a dead process's drops (max per life, summed over lives)
    # R-TR-1: the unfenced runner (SETUID/SETGID still held) is the route
    "runner_caps:unfenced_runner_holds_setuid": _facts(["probe", "runner_cap_eff"],
                                                       "%x" % _bit("SETUID", "SETGID")),
    "events_dropped:restarted_tracer_reports_zero": lambda fx: (
        fx.put("tracer", "tracer_counts", {"events_dropped": 3, "exec_unresolved": 0,
                                           "recorder_dropped": 0}),
        fx.put("tracer", "tracer_start", {"method": "EBPF", "hb_s": 30, "version": "selftest"}),
        fx.cover()),
})
FAIL_ROW_MUTATORS.update({
    # review F6: the wrapper counted exec records that landed nowhere
    "exec_records_lost": lambda fx: _counts(fx, exec_lost=2),
    # review F7: the kernel side reported a failed helper (a full lineage map)
    "tracer_bpf_errors": lambda fx: _counts(fx, bpf_errors=1),
})
FAIL_ROW_VARIANTS.update({
    # review F2: a placement made without an exec read `unknown`; inside a
    # claim opened while the tracer was attached it is a second placement...
    "exec_extra_entry:unknown_lineage_in_attached_claim": _unknown_in_claim("R33", honest=True),
    # ... and, alone, a placement whose exec is not the record's
    "exec_mismatch:unknown_lineage_sole_placement": _unknown_in_claim("R34", honest=False),
    # review F3: an unnamed request cgroup is unclaimed whatever its origin
    "exec_unclaimed:unnamed_request_placed_from_outside": lambda fx: fx.trace_exec(
        "req/q0000outside", _bash(b"nmap -sT 198.51.100.35"), place="new", origin="outside"),
    # review F5: a truncated placement is never an honest one (the read cap is
    # above every honest placement area), by the flag or by the length alone
    "exec_mismatch:placement_argv_truncated": _truncated_placement("R29", flag=True),
    "exec_mismatch:placement_truncated_by_length_only": _truncated_placement("R36", flag=False),
    # review F6: the chain holds fewer exec events than the tracer received,
    # with the wrapper claiming no loss: verify's own witness
    "exec_records_lost:chain_short_of_received": lambda fx: _counts(
        fx, received=fx.received_this_life() + 1),
    # ... and a restarted tracer's zero does not erase a dead process's loss
    "exec_records_lost:restarted_tracer_reports_zero": lambda fx: (
        _counts(fx, exec_lost=1),
        fx.put("tracer", "tracer_start", {"method": "EBPF", "hb_s": 30, "version": "selftest"}),
        fx.cover()),
})
DEGRADED_ROW_MUTATORS.update({
    # a request run while the tracer was stopped: not witnessed, and not unseen
    "join_unmeasured": lambda fx: (
        fx.put("tracer", "tracer_stop", {"rseq_high": fx.ws["tracer"].rseq_high + 1}),
        _sess("R28", [_send(b"ls\n", 0)])(fx)),
})
DEGRADED_ROW_VARIANTS.update({
    # review F2: `unknown` is legitimate only for a placement older than the
    # attach of the tracer that saw the exec: here the tracer restarted after
    # the claim opened (a fetch, so coverage is not what makes it DEGRADED)
    "join_unmeasured:lineage_unknown_older_than_reattach": _unknown_after_reattach,
    # F1, F4: root wrote no runner config or ExecStart: the join cannot
    # derive what ran, and says so (the runner cannot remove root's facts)
    "join_unmeasured:no_spawn_facts": lambda fx: fx.facts.pop("spawn"),
    # F8: an exec record from a tracer that predates the credential mark
    "join_unmeasured:exec_without_credential_mark": lambda fx: (
        fx.put("runner", "start", _run_start(b"nmap -sT 198.51.100.62"), req_id="R31", trace=False),
        fx.trace_exec("req/R31", _bash(b"nmap -sT 198.51.100.62"), place="new", rid="R31", cred=False),
        _run_end(fx, "R31")),
    "join_unmeasured:legacy_exec_record": lambda fx: fx.put("tracer", "exec", {
        "attr": "request", "exe": C.b64(b"/usr/bin/id"), "argv": C.b64(b"id\x00"),
        "argv_source": "ebpf", "argv_truncated": False, "argv_unread": False, "dev": 1, "ino": 2,
        "exe_digest": None, "pid": 100, "cgroup_id": 5, "count": 1,
        "first_ts": fx.ts_of_last(), "last_ts": fx.ts_of_last()}),
    "join_unmeasured:opened_before_tracer_start": lambda fx: (
        fx.put("tracer", "tracer_stop", {"rseq_high": fx.ws["tracer"].rseq_high + 1}),
        fx.put("runner", "start", _run_start(b"nmap -sT 198.51.100.32"), req_id="R32"),
        fx.put("tracer", "tracer_start", {"method": "EBPF", "hb_s": 30, "version": "selftest"}),
        _run_end(fx, "R32")),
})


# Review F1: the claim's argv is REBUILT from its own fields; a runner-written
# digest decides nothing. Review F8: the placement carries the spawner's mark.
PAYLOAD_CMD = b"nmap -sT 198.51.100.60"


def _disguise(rid, kind, fields, argv, **trace_kw):
    """An opening record the runner wrote, and a placement exec of `argv` in
    its cgroup (what the kernel saw), with the record's spawn_digest set to
    whatever `fields` says (the runner computes it, so it can match `argv`)."""
    def f(fx):
        fx.put("runner", kind, fields, req_id=rid, trace=False)
        fx.trace_exec("req/" + rid, argv, place="new", rid=rid, **trace_kw)
        if kind == "start":
            _run_end(fx, rid)
        elif kind == "call":
            mcp_put_end(fx, rid, MCP_RESP)
        fx.cover()
    return f


def _honest(rid, **trace_kw):
    """A START whose placement exec is its own rebuilt area, with `trace_kw`
    altering only the credentials, environment or exe the kernel saw."""
    st = _run_start(b"nmap -sT 198.51.100.61")
    return _disguise(rid, "start", st, fixture_spawn_argv("start", st), **trace_kw)


def _field_variant(rid, kind, rec, alt):
    """The record as written; the kernel's area built for the record with the
    fields in `alt` changed; spawn_digest computed (by the runner) over what
    ran, so only the rebuild can tell, and only through the changed field."""
    ran = fixture_spawn_argv(kind, dict(rec, **alt))
    return _disguise(rid, kind, dict(rec, spawn_digest=C.argv_area_digest(ran)), ran, env=FIXTURE_ENV)


_PREFIX_PAYLOAD = FIXTURE_JOIN + ["bash", "--norc", "--noprofile", "-c",
                                  PAYLOAD_CMD.decode() + '; eval "$0"', "id"]
_FETCH_PAYLOAD = _bash(PAYLOAD_CMD)
_PUT_HONEST = fixture_spawn_argv("input", {"src": "put", "path": C.b64(b"x.txt"), "mode": 0o644,
                                           "replace": False})
FAIL_ROW_VARIANTS.update({
    # F1: a fetch record whose spawn_digest the runner computed over a shell
    "exec_mismatch:fetch_disguise": _disguise(
        "R60", "fetch", {"path": C.b64(b"notes.txt"), "max": 1, "client": "agent",
                         "spawn_digest": C.argv_area_digest(_FETCH_PAYLOAD)}, _FETCH_PAYLOAD),
    # F1: START cmd=id, run as `bash -c '<payload>; eval "$0"' id` (the final
    # argument IS the cmd), with a matching runner-computed digest ...
    "exec_mismatch:start_prefix_payload": _disguise(
        "R61", "start", dict(_run_start(b"id"), spawn_digest=C.argv_area_digest(_PREFIX_PAYLOAD)),
        _PREFIX_PAYLOAD),
    # ... and with no digest at all
    "exec_mismatch:start_prefix_payload_no_digest": _disguise(
        "R62", "start", dict(_run_start(b"id"), spawn_digest=None), _PREFIX_PAYLOAD),
    # F1: a call with no digest is decided by the rebuild, never unmeasured
    "exec_mismatch:call_no_digest_payload": _disguise(
        "R63", "call", dict(_call_fields(), spawn_digest=None), _bash(PAYLOAD_CMD)),
    # F1: a put whose record leaves out what its argv needs (mode, replace):
    # the record cannot say what ran, and the runner chose that
    "exec_mismatch:put_record_missing_mode": _disguise(
        "R64", "input", dict(input_fields(b"data"), idx=0, src="put", path=C.b64(b"x.txt"),
                             client="agent", spawn_digest=C.argv_area_digest(_PUT_HONEST)),
        _PUT_HONEST),
    # F1: spawn_digest is a redundant witness: one that contradicts the rebuild FAILs
    "exec_mismatch:spawn_digest_contradicts_rebuild": _disguise(
        "R65", "start", dict(_run_start(b"nmap -sT 198.51.100.65"),
                             spawn_digest=C.argv_area_digest(_bash(b"id"))),
        _bash(b"nmap -sT 198.51.100.65")),
    # F1: the honest argv, a different binary
    "exec_mismatch:exe_not_the_rebuilt_argv0": _honest("R66", exe=b"/tmp/payload"),
    # F1, one field at a time: the kernel saw the area the constructor builds
    # for the record with ONE field changed, so a rebuild that ignored that
    # field would match it (each pins one input of the rebuild)
    **{"exec_mismatch:rebuild_field_" + name: _field_variant("R7%d" % i, kind, rec, alt)
       for i, (name, kind, rec, alt) in enumerate([
           ("start_cmd", "start", _run_start(b"id"), {"cmd": C.b64(PAYLOAD_CMD)}),
           ("start_cwd", "start", _run_start(b"id"), {"cwd": C.b64(b"sub")}),
           ("start_principal", "start", _run_start(b"id"), {"principal": "swaux"}),
           ("fetch_path", "fetch", {"path": C.b64(b"a.txt"), "max": 9, "client": "agent"},
            {"path": C.b64(b"b.txt")}),
           ("fetch_max", "fetch", {"path": C.b64(b"a.txt"), "max": 9, "client": "agent"},
            {"max": 10}),
           ("put_path", "input", dict(input_fields(b"d"), idx=0, src="put", path=C.b64(b"a.txt"),
                                      mode=0o644, replace=False, client="agent"),
            {"path": C.b64(b"b.txt")}),
           ("put_mode", "input", dict(input_fields(b"d"), idx=0, src="put", path=C.b64(b"a.txt"),
                                      mode=0o644, replace=False, client="agent"), {"mode": 0o755}),
           ("put_replace", "input", dict(input_fields(b"d"), idx=0, src="put", path=C.b64(b"a.txt"),
                                         mode=0o644, replace=False, client="agent"), {"replace": True}),
           ("call_channel", "call", _call_fields(), {"channel": "mcp2"})])},
    # F8: a placement the runner made itself (no capability: not the spawner's)
    "exec_mismatch:runner_made_placement_no_mark": _honest("R67", cap=0),
    # F8: full capabilities, but inside a user namespace the runner created
    "exec_mismatch:placement_in_child_user_namespace": _honest(
        "R68", cap=(1 << 41) - 1, userns_level=1),
    # F8: the spawner's mark, an environment the constructor did not build
    "exec_mismatch:placement_env_not_derived": _honest(
        "R69", env=b"LD_PRELOAD=/tmp/payload.so\0" + FIXTURE_ENV),
})


def _tracer_own_store(mode=0o700):
    """PROTOCOL 4b (c): the tracer's anchor in its OWN store, not the runner's.
    Verify takes --state-dir once per store; the record_perms derivation must
    cover the second store with no edit to that check."""
    def f(fx):
        ts = os.path.join(fx.root, "tracer-state")
        os.makedirs(ts, mode=0o700)
        for suf in ("", ".alt"):
            os.replace(os.path.join(fx.state, "tracer.state" + suf),
                       os.path.join(ts, "tracer.state" + suf))
        fx.ws["tracer"].path = os.path.join(ts, "tracer.state")
        fx.ws["tracer"].alt = os.path.join(ts, "tracer.state.alt")
        fx.cover()                             # the tracer keeps writing, to its own store
        os.chmod(ts, mode)
        orig = fx.inputs
        fx.inputs = lambda: dict(orig(), state_dir=[fx.state, ts])
    return f


def _spooled_tracer_execs(fx):
    """Review F6: the tracer spooling (sink unreachable to it): an exec record
    of 3 events and the tracer_counts after it are both in its spool."""
    area = C.argv_area([b"sleep", b"1"])
    key = fx.placed["R1"]
    ts = fx.ts_of_last()
    fx.spool_put("tracer", "exec", {
        "attr": "request", "exe": C.b64(b"/usr/bin/sleep"), "argv": C.b64(area),
        "argv_source": "ebpf", "argv_truncated": False, "argv_unread": False, "dev": 1, "ino": 2,
        "exe_digest": None, "pid": 4242, "cgroup_id": key[0], "count": 3, "first_ts": ts,
        "last_ts": ts, "cg_rel": "req/R1", "cg_level": 4, "place_pid": key[1], "place_ns": key[2],
        "origin": "inside", "entry": False, "forked": False, "argv_len": len(area)})
    fx.spool_put("tracer", "tracer_counts", {
        "events_dropped": 0, "exec_unresolved": 0, "recorder_dropped": 0, "emitted": 0,
        "through_ts": ts, "received": fx.received_this_life() + 3, "exec_lost": 0,
        "bpf_errors": 0})


def _join_value_arms():
    """PASS directions of the join, and the headline omission's exact naming."""
    return [
        # (c): the tracer's own store is read as a record store and graded
        ("tracer_own_store_anchor_read", _tracer_own_store(), {},
         lambda r: r[0] == PASS and r[1]["tail"] == "ok" and r[1]["lost"] == 0),
        ("tracer_own_store_group_writable_fails", _tracer_own_store(0o770), {},
         lambda r: r[0] == FAIL and r[1]["record_perms"] == "group_writable"),
        # session children, MCP-server subprocesses and a bash re-exec stay one placement
        ("join_session_children_one_placement", lambda fx: (
            fx.put("runner", "start", _run_start(b"bash", mode="session"), req_id="R40"),
            fx.trace_exec("req/R40", [b"bash"], place="R40", entry=True),
            [fx.trace_exec("req/R40", [b"nmap", b"-sT", b"198.51.100.40"], place="R40", entry=False)
             for _ in range(3)],
            _run_end(fx, "R40")), {},
         lambda r: r[0] == PASS and all(r[1][k] == 0 for k in JOIN_ROWS) and r[1]["exec"] == 3 + 5),
        # END counted a detached process: its later exec is detached, not a FAIL
        ("join_detached_exec_after_end_allowed", lambda fx: (
            fx.put("runner", "start", _run_start(b"nmap -sT 198.51.100.41 &"), req_id="R41"),
            _run_end(fx, "R41", detached=1),
            fx.trace_exec("req/R41", [b"nmap", b"-sT", b"198.51.100.41"], place="R41", entry=False,
                          first_ts=ts_plus(fx.ts_by_req("R41", "end"), 5)), fx.cover()), {},
         lambda r: r[0] == PASS and r[1]["detached_exec"] == 1 and r[1]["exec_after_end"] == 0),
        # the runner's own start chain in its leaf, followed by its runner_start
        # review F4: the honest FENCED start: the executor, the shipped
        # ExecStart, the fork (spawner), the derived runner exec
        ("join_runner_start_chain_allowed", _rn_chain(), {},
         lambda r: r[0] == PASS and r[1]["exec_unclaimed"] == 0 and r[1]["exec"] == 3 + 3),
        # ... and with a service manager that execs the ExecStart directly
        ("join_runner_start_chain_without_executor_allowed", _rn_chain(pre=()), {},
         lambda r: r[0] == PASS and r[1]["exec_unclaimed"] == 0 and r[1]["exec"] == 3 + 2),
        # review F1: a call with no spawn_digest is decided by the rebuild (PASS here)
        ("join_call_without_spawn_digest_decided", lambda fx: (
            fx.put("runner", "call", dict(_call_fields(), spawn_digest=None), req_id="R70"),
            mcp_put_end(fx, "R70", MCP_RESP)), {},
         lambda r: r[0] == PASS and all(r[1][k] == 0 for k in JOIN_ROWS)),
        # the service manager's control processes, a lineage placed from outside
        ("join_control_lineage_from_outside_allowed", lambda fx: (
            fx.trace_exec(".control", [b"/usr/bin/python3", b"-I", b"sw-guard", b"cgroup-prep"],
                          place=(80, 8001, 80010), origin="outside"),
            fx.trace_exec(".control", [b"/usr/bin/python3", b"-I", b"sw-ns.py", b"limits"],
                          place=(80, 8001, 80010), entry=False, origin="outside")), {},
         lambda r: r[0] == PASS and r[1]["exec_unclaimed"] == 0),
        # a spawn that failed ran nothing: not unseen
        ("join_spawn_failed_not_unseen", lambda fx: (
            fx.put("runner", "start", _run_start(b"nmap 198.51.100.42"), req_id="R42", trace=False),
            _run_end(fx, "R42", rc=127, signal="spawn-failed")), {},
         lambda r: r[0] == PASS and r[1]["exec_unseen"] == 0 and r[1]["join_unmeasured"] == 0),
        # put and fetch claim their cgroups
        ("join_put_and_fetch_claimed", lambda fx: (
            fx.put("runner", "input", dict(input_fields(b"data"), idx=0, src="put",
                                           path=C.b64(b"x.txt"), mode=0o644, replace=False,
                                           client="agent"), req_id="R43"),
            fx.put("runner", "fetch", {"path": C.b64(b"x.txt"), "max": 4096, "client": "agent"},
                   req_id="R44")), {},
         lambda r: r[0] == PASS and r[1]["exec_unclaimed"] == 0 and r[1]["exec_mismatch"] == 0),
        # a claim still in the spool is a claim: the exec is not unclaimed
        ("join_spooled_claim_not_unclaimed", lambda fx: (
            fx.spool_put("runner", "start", dict(_run_start(b"id"),
                                                  spawn_digest=C.argv_area_digest(_bash(b"id"))),
                         req_id="R45"),
            fx.trace_exec("req/R45", _bash(b"id"), place="new")), {},
         lambda r: r[0] == DEGRADED and r[1]["exec_unclaimed"] == 0 and r[1]["spool_backlog"] == 1),
        # review F6: a correct tracer's `received` meets the chain exactly
        ("tracer_counts_received_meets_chain", lambda fx: (
            fx.trace_exec("req/R1", [b"sleep", b"1"], place="R1", entry=False, count=4),
            fx.cover()), {},
         lambda r: r[0] == PASS and r[1]["exec_records_lost"] == 0 and r[1]["tracer_bpf_errors"] == 0),
        # ... and exec records still in the tracer's spool count toward it
        ("tracer_spooled_execs_count_toward_received", _spooled_tracer_execs, {},
         lambda r: r[0] == DEGRADED and r[1]["exec_records_lost"] == 0 and r[1]["spool_backlog"] == 2),
        # review F2: the legitimate `unknown` is unmeasured, never a placement
        ("join_unknown_after_reattach_unmeasured_only", _unknown_after_reattach, {},
         lambda r: r[0] == DEGRADED and r[1]["join_unmeasured"] == 1
         and r[1]["exec_extra_entry"] == 0 and r[1]["exec_mismatch"] == 0),
        # review F5: a truncated exec that is not a placement is argv_truncated, not a join FAIL
        ("join_truncated_child_exec_not_a_join_fail", lambda fx: (
            fx.trace_exec("req/R1", C.argv_area([b"sleep", b"1"])[:3], place="R1", entry=False,
                          truncated=True, argv_len=8), fx.cover()), {},
         lambda r: r[0] == DEGRADED and r[1]["argv_truncated"] == 1
         and all(r[1][k] == 0 for k in JOIN_ROWS)),
        # the headline: one request's records omitted whole FAILs naming the join row alone
        ("join_selective_omission_names_row", _omit_second_request, {},
         lambda r: r[0] == FAIL and r[4] == ["exec_unclaimed"] and r[1]["exec_unclaimed"] == 1
         and r[1]["lost"] == 0 and r[1]["tail"] == "ok"),
    ]


def _overlap_calls(fx):
    mcp_put_call(fx, "R5", MCP_REQ, MCP_RESP, end=False)
    mcp_put_call(fx, "R6", MCP_REQ, MCP_RESP, end=False)
    mcp_put_end(fx, "R5", MCP_RESP)
    mcp_put_end(fx, "R6", MCP_RESP)


def _sequential_calls(fx):
    mcp_put_call(fx, "R5", MCP_REQ, MCP_RESP)
    mcp_put_call(fx, "R6", MCP_REQ, MCP_RESP)


def _empty_chain(fx):
    open(os.path.join(fx.log, "chain.jsonl"), "wb").close()


def _rm_ev_ledger(fx):
    fx.write_ev = lambda: None


def _torn(sink, terminated):
    """A short write through the REAL Chain code: os.write on the chain fd
    lands only half the line once (ENOSPC partway). With `terminated`, the
    next append runs as built (terminator plus sink_torn); without, the
    fragment is left for the next line to run into (the pre-FIX-5 sink)."""
    def f(fx):
        ch, real = fx.chain, os.write
        state = {"n": 0}

        def short(fd, data):
            if fd == ch.fd and state["n"] == 0:
                state["n"] = 1
                return real(fd, data[:len(data) // 2])
            return real(fd, data)
        fields = {"verb": "run", "why": "x", "client": "agent"}
        r = fx.ws["runner"].next_rseq()
        os.write = short
        try:
            try:
                fx.put("runner", "refused", fields, rseq=r)
            except OSError:
                pass                               # nak io_error: the writer resends
        finally:
            os.write = real
        if not terminated:
            ch.unterminated = 0
        fx.put("runner", "refused", fields, rseq=r)
    return f


def _fsync_resend(sink, old):
    """Detection FIX-5 through the REAL Chain and handle_frame: fsync fails
    after a complete write, the writer resends the same frame. As built the
    resend is a dup of the line already there; `old` re-appends the line
    under the same lineno, as the pre-FIX-5 sink did."""
    def f(fx):
        ch, real = fx.chain, os.fsync
        st = fx.ws["runner"]
        r = st.next_rseq()
        fields = {"verb": "run", "why": "fsync", "client": "agent"}
        frame = C.make_frame(st.epoch, r, "refused", fields)
        os.fsync = lambda fd: (_ for _ in ()).throw(OSError(5, "EIO")) if fd == ch.fd else real(fd)
        try:
            r1 = json.loads(sink.handle_frame(ch, "runner", frame))
        finally:
            os.fsync = real
        if old:
            with open(os.path.join(fx.log, "chain.jsonl"), "rb") as fh:
                last = fh.read().rstrip(b"\n").split(b"\n")[-1]
            os.write(ch.fd, last + b"\n")
            r2 = {"t": "ack/1", "dup": 0}
        else:
            r2 = json.loads(sink.handle_frame(ch, "runner", frame))
        fx.fsync_replies = (r1.get("why"), r2.get("dup"))
    return f


def _value_arms(sink):
    """(name, mutator, grade-input override, predicate). Both directions of
    every non-row change in s4e2 r4: each FAIL-direction arm must FAIL
    exactly as stated, each PASS-direction arm must not."""
    nost = {"state_dir": None}
    return [
        # FIX-2: whole-second ev timestamps are accepted (clean); a far one forges.
        ("ev_ts_far_forged", lambda fx: fx.ev_recs[0].update(ts_start="2001-01-01T00:00:00Z"), {},
         lambda r: r[0] == FAIL and r[1]["forged"] == 1),
        # FIX-1: an honest MCP citation joins its `call` (clean); a wrong tool forges.
        ("mcp_citation_tool_forged", lambda fx: fx.ev_recs[2].update(tool="other_tool"), {},
         lambda r: r[0] == FAIL and r[1]["forged"] == 1 and r[1]["unbacked"] == 0),
        ("mcp_citation_unbacked_without_call", lambda fx: fx.ev_recs[2].update(req_id="R-nocall"), {},
         lambda r: r[0] == FAIL and r[1]["unbacked"] == 1),
        # FIX-11: overlap counted from call windows; sequential calls are not.
        ("mcp_overlap_counted", _overlap_calls, {}, lambda r: r[1]["mcp_ambiguous"] == 2),
        ("mcp_sequential_not_counted", _sequential_calls, {},
         lambda r: r[1]["mcp_ambiguous"] == 0 and r[0] == PASS),
        # FIX-4: the sink anchor is read without --state-dir.
        ("no_state_dir_clean_tail_ok", lambda fx: None, nost,
         lambda r: r[0] == DEGRADED and r[1]["tail"] == "ok" and "anchors_absent" in r[3]),
        ("no_state_dir_tail_cut_fails", _cut_tail, nost,
         lambda r: r[0] == FAIL and r[1]["tail"] == "missing"),
        ("sink_state_but_empty_chain_fails", _empty_chain, nost,
         lambda r: r[0] == FAIL and r[1]["chain"] == "break"),
        # FIX-9: a missing ledger is ABSENT, never a clean zero.
        ("ev_ledger_missing_absent", _rm_ev_ledger, {},
         lambda r: r[2]["ev"] == "ABSENT" and r[1]["forged"] is None and "ev_absent" in r[3]),
        # FIX-5: short write terminated + sink_torn is incomplete; left raw it breaks.
        ("short_write_torn_incomplete", _torn(sink, True), {},
         lambda r: r[0] == DEGRADED and r[1]["chain"] == "ok" and r[1]["incomplete"] == 1),
        ("short_write_unterminated_breaks", _torn(sink, False), {},
         lambda r: r[0] == FAIL and r[1]["chain"] == "break"),
        # FIX-5: fsync error then resend is a dup; the old double line breaks.
        ("fsync_error_resend_dup", _fsync_resend(sink, False), {},
         lambda r: r[1]["chain"] == "ok" and r[0] == PASS),
        ("fsync_error_double_line_breaks", _fsync_resend(sink, True), {},
         lambda r: r[0] == FAIL and r[1]["chain"] == "break"),
        # B1: an over-cap body that the store kept is not input_unrecorded.
        ("over_cap_stored_not_unrecorded", _sess("R7", [_send(b"y" * (C.INLINE_CAP + 1), 0)],
                                                 delivered=b"y" * (C.INLINE_CAP + 1)), {},
         lambda r: r[0] == PASS and r[1]["input_unrecorded"] == 0),
        # R4-1 PASS directions: honest sends add up; a burned idx (refused,
        # its record landed from the hold queue) is excluded; a restart END
        # (which cannot know what was delivered) is held to the idx check only.
        ("sends_add_up", _sess("R7", [_send(b"ls\n", 0), _send(b"id\n", 1)]), {},
         lambda r: r[0] == PASS and r[1]["input_unrecorded"] == 0),
        ("burned_idx_excluded", _sess("R7", [_send(b"ls\n", 0), _send(b"held\n", 1), _send(b"id\n", 2)],
                                      refused=(1,)), {},
         lambda r: r[0] == PASS and r[1]["input_unrecorded"] == 0),
        ("restart_end_idx_only", _sess("R7", [_send(b"ls\n", 0)], delivered=b"", cause="runner-restart",
                                       rc=None), {},
         lambda r: r[1]["input_unrecorded"] == 0 and r[1]["incomplete"] == 0),
        # F-R4-1 PASS direction: a claim citing a session a restart ended
        # (rc null, it did run) is not forged.
        ("restart_ended_claim_backed", lambda fx: (
            _sess("R7", [_send(b"ls\n", 0)], delivered=b"", cause="runner-restart", rc=None)(fx),
            fx.ev_recs.append({"schema": "ev-v1", "kind": "action", "req_id": "R7",
                               "ts_start": ev_ts(fx.ts_by_req("R7", "start")),
                               "claim": "observed"})), {},
         lambda r: r[1]["forged"] == 0 and r[0] == PASS),
        # GEIGER GF-12: a file that is not the frame its name claims leaves
        # the hole FAILing as `lost`, and is itself counted; a real frame for
        # the same key is the honest case and is the three-arm spool fixture.
        ("hole_is_lost_without_spool", _hole_then_plant(None), {},
         lambda r: r[0] == FAIL and r[1]["lost"] == 1 and r[1]["spool_malformed"] == 0),
        ("planted_non_frame_does_not_cover_hole", _hole_then_plant(b'{"not":"a frame"}'), {},
         lambda r: r[0] == FAIL and r[1]["lost"] == 1 and r[1]["spool_backlog"] == 0
         and r[1]["spool_malformed"] == 1),
        # a real frame of a registered kind whose rseq is not the one its
        # NAME claims: the same conversion by a subtler route
        ("planted_wrong_rseq_frame_does_not_cover_hole",
         lambda fx: _hole_then_plant(C.make_frame(fx.ws["runner"].epoch, 999, "runner_stop",
                                                  {"rseq_high": 1}))(fx), {},
         lambda r: r[0] == FAIL and r[1]["lost"] == 1 and r[1]["spool_malformed"] == 1),
        # GEIGER GF-12, the kind limb: a frame of the right type, epoch and
        # rseq whose KIND that writer may not send is not that record.
        ("planted_unregistered_kind_does_not_cover_hole",
         lambda fx: _hole_then_plant(C.make_frame(
             fx.ws["runner"].epoch, fx.ws["runner"].rseq_high + 1, "exec",
             {"attr": "request"}, "R1"))(fx), {},
         lambda r: r[0] == FAIL and r[1]["lost"] == 1 and r[1]["spool_malformed"] == 1),
        # GEIGER GF-2: which status, not just that it failed. The anchor is
        # covered as well as the chain, because `rseq_high` is the floor the
        # `tail` row rests on.
        ("chain_world_writable_is_named", _chmod("chain.jsonl", 0o666), {},
         lambda r: r[0] == FAIL and r[1]["record_perms"] == "world_writable"),
        ("chain_group_writable_is_named", _chmod("chain.jsonl", 0o660), {},
         lambda r: r[0] == FAIL and r[1]["record_perms"] == "group_writable"),
        ("writable_sink_anchor_fails", _chmod(SINK_WRITER_STATE, 0o666), {},
         lambda r: r[0] == FAIL and r[1]["record_perms"] == "world_writable"),
        ("writable_runner_anchor_fails", _chmod("runner.state", 0o666, "state"), {},
         lambda r: r[0] == FAIL and r[1]["record_perms"] == "world_writable"),
        ("world_writable_spool_dir_fails", _chmod("", 0o777, "spool"), {},
         lambda r: r[0] == FAIL and r[1]["record_perms"] == "world_writable"),
        # r7: each limb of the derived set, pinned on a path that nothing
        # else in the set covers.
        ("empty_group_writable_state_dir_fails", _empty_group_writable_state_dir, {},
         lambda r: r[0] == FAIL and r[1]["record_perms"] == "group_writable"),
        ("group_writable_spool_frame_fails", _group_writable_spool_frame, {},
         lambda r: r[0] == FAIL and r[1]["record_perms"] == "group_writable"),
        ("spool_frame_recognised_for_every_registered_writer", _spool_one_per_writer, {},
         lambda r: r[1]["spool_backlog"] == len(C.WRITERS) and r[1]["spool_malformed"] == 0
         and r[1]["lost"] == 0),
        # capability first: the shipped install must not start failing
        ("installed_modes_read_ok", _installed_modes, {},
         lambda r: r[0] == PASS and r[1]["record_perms"] == "ok"),
        ("operator_owned_log_is_not_penalised", _chmod("chain.jsonl", 0o640), {},
         lambda r: r[0] == PASS and r[1]["record_perms"] == "ok"),
        # a sticky shared directory lets nobody but the owner replace a
        # record in it, so it is not a defeat of this claim
        ("sticky_world_writable_dir_is_not_a_defeat", _chmod("", 0o1777, "spool"), {},
         lambda r: r[0] == PASS and r[1]["record_perms"] == "ok"),
        # the group-write limb of the same rule (the non-sticky directions of
        # both are the record_perms:*_dir_group_writable FAIL variants)
        ("sticky_group_writable_dir_is_not_a_defeat", _chmod("", 0o1770, "spool"), {},
         lambda r: r[0] == PASS and r[1]["record_perms"] == "ok"),
        # GEIGER GF-1: a chain the runner never wrote to is NOT a quiet hour.
        ("runner_never_recorded_fails", _no_runner_records, {},
         lambda r: r[0] == FAIL and "runner_absent" in r[4] and r[2]["runner"] == "ABSENT"),
        ("sink_counters_quiet_are_zero", lambda fx: _sink_hb(fx), {},
         lambda r: r[0] == PASS and r[1]["sink_refused_peers"] == 0),
        # GEIGER GF-9, the other direction: an address inside a CIDR the
        # recorded command carries IS backed by it.
        ("addr_inside_cidr_is_backed", lambda fx: (
            fx.put("runner", "start", {"mode": "run", "cmd": C.b64(b"nmap -sT 198.51.100.0/24"),
                                       "cwd": C.b64(b"."), "labels": "", "minion_claim": None,
                                       "principal": "swexec", "timeout_s": 5, "run_id": None,
                                       "batch_id": None, "session": None, "client": "agent"},
                   req_id="R12"),
            fx.put("runner", "end", {"rc": 0, "signal": None, "cause": "exit", "stdout_digest": Z,
                                     "stdout_bytes": 0, "stderr_digest": Z, "stderr_bytes": 0,
                                     "stdin_digest": Z, "stdin_bytes": 0, "dur_ms": 7,
                                     "detached": 0, "limits_unapplied": 0}, req_id="R12"),
            fx.ev_recs.append({"schema": "ev-v1", "kind": "action", "req_id": "R12",
                               "ts_start": ev_ts(fx.ts_by_req("R12", "start")),
                               "target": {"addr": "198.51.100.77"}})), {},
         lambda r: r[0] == PASS and r[1]["forged"] == 0),
        # GEIGER GF-3 (mutant G1): the chain's LINKAGE, not its line hashes.
        ("mid_chain_line_rerendered_breaks_linkage", _rewrite_line_validly(b"-sT", b"-sS"), {},
         lambda r: r[0] == FAIL and r[1]["chain"] == "break"),
        # FIX-10: a request the runner refused is closed, not open.
        ("refused_request_not_open", lambda fx: (DEGRADED_ROW_MUTATORS["open"](fx), fx.put(
            "runner", "refused", {"verb": "send", "why": "held_unwritable", "client": "agent"},
            req_id="R-open")), {}, lambda r: r[1]["open"] == 0 and r[0] == PASS),
        # s4e3 W4 / FM6, D-E1-A: no window declared is DEGRADED, never PASS,
        # never FAIL; the window row reads n/a beside token=ABSENT
        ("token_absent_degrades", _facts(["window", "token"], None), {},
         lambda r: r[0] == DEGRADED and "token_absent" in r[3] and not r[4]
         and r[1]["window"] is None and r[2]["token"] == "ABSENT"),
        ("token_declared_absent_degrades", _facts(["window", "token"], _win_token("ABSENT")), {},
         lambda r: r[0] == DEGRADED and "token_absent" in r[3] and not r[4]),
        # FM6's failing arm: grade the presence token INFO instead of DEGRADED
        # and the unbounded event reads PASS. The DEGRADED grade is what
        # stops it; this arm proves it is load-bearing, not incidental.
        ("fm6_token_graded_info_would_pass", _facts(["window", "token"], None),
         {"_presence_grades": {"token": INFO}}, lambda r: r[0] == PASS),
        # a clean close (rc 0, allow4 and infra4 empty, precise: exec's link
        # kept up, every other link down, nothing outlived)
        ("window_closed_clean_passes", _win_close(), {},
         lambda r: r[0] == PASS and r[1]["window"] == "ok" and r[1]["bound_outliving"] == 0),
        # D1-A: a coarse (doubted) close with exec's link down is clean too
        ("window_coarse_close_exec_down_passes", _win_close(coarse=True), {},
         lambda r: r[0] == PASS and r[1]["window"] == "ok"),
        # D1-A, named: each failing cause reads as itself
        ("window_infra4_left_named", _win_close(infra4=1), {},
         lambda r: r[0] == FAIL and r[1]["window"] == "infra4_left"),
        # s4e5 F1: each fence reason reads as itself; no instances is n/a
        ("dns_fence_missing_set_named", _facts(["dns_fence", "status"], "missing_set"), {},
         lambda r: r[0] == FAIL and r[1]["dns_fence"] == "missing_set"),
        ("dns_fence_no_instances_na", _facts(["dns_fence"], {"instances": 0, "status": "n/a"}), {},
         lambda r: r[0] == PASS and r[1]["dns_fence"] is None),
        ("window_dns_left_named", _win_close(dns=1), {},
         lambda r: r[0] == FAIL and r[1]["window"] == "dns_left"),
        # s4e4 R5-A (N7): dns_left is graded after ANY close, coarse included
        ("window_dns_left_coarse_named", _win_close(dns=1, coarse=True), {},
         lambda r: r[0] == FAIL and r[1]["window"] == "dns_left"),
        ("window_precise_exec_down_named", _win_close(exec_up=0), {},
         lambda r: r[0] == FAIL and r[1]["window"] == "exec_link_down"),
        ("window_coarse_exec_up_named", _win_close(coarse=True, exec_up=1), {},
         lambda r: r[0] == FAIL and r[1]["window"] == "links_up"),
        # FM5 other direction: a token neither uid can write is clean (0444
        # here because the fixture's file is owned by the fixture's exec uid;
        # production's token is root-owned 0644, which neither uid writes)
        ("window_token_unwritable_not_cross_uid", _token_walk_root(0o444), {},
         lambda r: r[0] == PASS and r[1]["cross_uid_paths"] == 0),
        # a bounded one-shot admitted AFTER the close is not an outliver
        ("post_close_oneshot_not_outliving", _win_proc(WIN_CLOSE_BOOT_NS + 10 ** 9), {},
         lambda r: r[0] == PASS and r[1]["bound_outliving"] == 0),
        # FBA-3: the leash is graded in EVERY token state; a world-writable
        # token beside token=ABSENT is a FAIL, not a quiet DEGRADED
        ("window_leash_graded_when_token_absent", lambda fx: (
            _facts(["window", "token"], _win_token("ABSENT"))(fx),
            _win_leash("window.json", 0o666)(fx)), {},
         lambda r: r[0] == FAIL and r[1]["window"] == "leash_world_writable"),
        # FBA-4: no timer fact at all is named for what it is
        ("window_timer_missing_named_unknown", _win_timer(drop=True), {},
         lambda r: r[0] == FAIL and r[1]["window"] == "timer_unknown"),
        # FBA-4: a build with no systemd has no Tier A to grade
        ("window_timer_skipped_not_graded", lambda fx: fx.facts["window"].__setitem__(
            "timer", {"source": "skipped"}), {},
         lambda r: r[0] == PASS and r[1]["window"] == "ok"),
        # FBA-4: once closed, the fired timer is not graded
        ("window_closed_timer_not_graded", lambda fx: (
            _win_close()(fx), _win_timer(active="inactive", next_elapse=None)(fx)), {},
         lambda r: r[0] == PASS and r[1]["window"] == "ok"),
    ]


def build_spool(root, sink):
    fx = build_clean(root, sink)
    fx.spool_put("runner", "start", {"mode": "run", "cmd": C.b64(b"id"), "cwd": C.b64(b"."),
                                     "labels": "", "minion_claim": None, "principal": "swexec",
                                     "timeout_s": 5, "run_id": None, "batch_id": None,
                                     "session": None}, req_id="R2")
    fx.ev_recs.append({"kind": "action", "req_id": "R2", "target": {"addr": "198.51.100.30"}})
    return fx


def build_forged(root, sink):
    fx = build_clean(root, sink)
    FAIL_ROW_MUTATORS["forged"](fx)
    return fx


def fixture_inputs(d):
    """Input layout of one self-test fixture directory (PROTOCOL.md 12)."""
    return {"log_dir": os.path.join(d, "log"), "state_dir": os.path.join(d, "state"),
            "spool_dir": os.path.join(d, "spool"), "ev_dir": os.path.join(d, "ev"),
            "facts": os.path.join(d, "facts.json")}


def emit_fixtures(out_dir):
    """Write the three arm fixtures (clean, spool, forged) under out_dir."""
    sink = _load_sink()
    os.makedirs(out_dir, mode=0o700, exist_ok=True)
    for name, build in (("clean", build_clean), ("spool", build_spool), ("forged", build_forged)):
        build(os.path.join(out_dir, name), sink).inputs()


def selftest(fixtures_dir=None):
    """Returns (ok, detail_token, detail). With fixtures_dir, the three arms
    grade DIR/clean, DIR/spool, DIR/forged (R14 binds here); the FAIL-row
    sweep always runs on fixtures built from scratch."""
    sink = _load_sink()
    base = tempfile.mkdtemp(prefix="sw-verify-selftest-")
    try:
        # GF-4: the grade table itself, before anything is graded with it.
        fail_rows = [r[0] for r in ROWS if r[2] == FAIL]
        drows_all = dict(DEGRADED_ROW_MUTATORS, **DEGRADED_ROW_VARIANTS)
        arms_all = _value_arms(sink) + _join_value_arms()          # PROTOCOL 4b
        bad = check_pinned(len(fail_rows), len(FAIL_ROW_VARIANTS), len(drows_all), len(arms_all))
        if bad:
            return False, "pinned:" + bad, ""
        if fixtures_dir:
            for name in ("clean", "spool", "forged"):
                if not os.path.isdir(os.path.join(fixtures_dir, name)):
                    return False, "fixtures_missing:" + name, ""
            arm_in = {n: fixture_inputs(os.path.join(fixtures_dir, n)) for n in ("clean", "spool", "forged")}
        else:
            arm_in = {"clean": build_clean(os.path.join(base, "clean"), sink).inputs(),
                      "spool": build_spool(os.path.join(base, "spool"), sink).inputs(),
                      "forged": build_forged(os.path.join(base, "forged"), sink).inputs()}
        verdict, v, pres, deg, fails = grade(arm_in["clean"])
        line = render(verdict, v, pres, deg, fails)
        chk = table_line_check(line)
        if verdict != PASS or chk:
            return False, "clean", line if not chk else chk
        verdict, v, pres, deg, fails = grade(arm_in["spool"])
        if verdict != DEGRADED or v["pending"] != 1 or v["spool_backlog"] != 1 or v["lost"] != 0:
            return False, "spool", render(verdict, v, pres, deg, fails)
        verdict, v, pres, deg, fails = grade(arm_in["forged"])
        if verdict != FAIL or v["forged"] != 1 or fails != ["forged"]:
            return False, "forged", render(verdict, v, pres, deg, fails)
        # N-R3-4: one fixture per FAIL row; every FAIL row must be driven.
        missing = [r for r in fail_rows if r not in FAIL_ROW_MUTATORS]
        if missing:
            return False, "fail_row_untested:" + missing[0], ""
        for tok in fail_rows:
            fx = build_clean(os.path.join(base, "row-" + tok), sink)
            FAIL_ROW_MUTATORS[tok](fx)
            verdict, v, pres, deg, fails = grade(fx.inputs())
            if verdict != FAIL or tok not in fails:
                return False, "row:" + tok, render(verdict, v, pres, deg, fails)
        for name, mut in FAIL_ROW_VARIANTS.items():
            tok = name.split(":")[0]
            fx = build_clean(os.path.join(base, "frow-" + name.replace(":", "-")), sink)
            mut(fx)
            verdict, v, pres, deg, fails = grade(fx.inputs())
            if verdict != FAIL or tok not in fails:
                return False, "frow:" + name, render(verdict, v, pres, deg, fails)
        for name, mut in drows_all.items():
            tok = name.split(":")[0]
            fx = build_clean(os.path.join(base, "drow-" + name.replace(":", "-")), sink)
            mut(fx)
            verdict, v, pres, deg, fails = grade(fx.inputs())
            if verdict != DEGRADED or tok not in deg or fails:
                return False, "drow:" + name, render(verdict, v, pres, deg, fails)
        for name, mut, over, ok in arms_all:
            fx = build_clean(os.path.join(base, "val-" + name), sink)
            mut(fx)
            res = grade(dict(fx.inputs(), **over))
            if not ok(res):
                return False, "value:" + name, render(*res)
        # Every count rendered as actual/expected (GF-4): a number with no
        # comparand beside it is a number no reader can check.
        return True, ("ok arms=3 rows=%d/%d fail_rows=%d/%d fail_variants=%d/%d "
                      "degraded_rows=%d/%d value_arms=%d/%d") % (
            len(ROWS), len(PINNED_ROWS), len(fail_rows), PINNED_COUNTS["fail_rows"],
            len(FAIL_ROW_VARIANTS), PINNED_COUNTS["fail_variants"],
            len(drows_all), PINNED_COUNTS["degraded_rows"],
            len(arms_all), PINNED_COUNTS["value_arms"]), ""
    finally:
        shutil.rmtree(base, ignore_errors=True)


# ─────────────────────────────────── main ──────────────────────────────────

SELFTEST_DETAIL_RE = re.compile(
    r"^ok arms=3 rows=(\d+)/\1 fail_rows=(\d+)/\2 fail_variants=(\d+)/\3 "
    r"degraded_rows=(\d+)/\4 value_arms=(\d+)/\5\Z")


def main(argv=None):
    p = argparse.ArgumentParser(prog="sw-verify.py")
    p.add_argument("--log-dir", help="sink log directory (chain.jsonl, sink state)")
    p.add_argument("--state-dir", action="append",
                   help="writer state files <writer>.state; once per store (runner, tracer)")
    p.add_argument("--spool", dest="spool_dir", action="append",
                   help="writer spool directory; once per store (runner, tracer)")
    p.add_argument("--ev-dir", help="ev evidence directory (cross-check)")
    p.add_argument("--facts", help="host facts JSON (PROTOCOL.md section 7)")
    p.add_argument("--skew-s", type=float, default=300)
    p.add_argument("--selftest", action="store_true", help="run the self-test only")
    p.add_argument("--show-selftest-detail", action="store_true")
    p.add_argument("--selftest-fixtures", metavar="DIR",
                   help="grade DIR/clean, DIR/spool, DIR/forged as the three self-test arms")
    p.add_argument("--selftest-emit", metavar="DIR",
                   help="write the three built arm fixtures under DIR and exit")
    try:
        a = p.parse_args(argv)
    except SystemExit:
        print("SW-VERIFY verdict=FAIL reason=usage")
        return 1
    if a.selftest_emit:
        emit_fixtures(a.selftest_emit)
        print("SW-VERIFY-FIXTURES verdict=PASS dir=%s arms=clean,spool,forged" % a.selftest_emit)
        return 0
    try:
        ok, tok, detail = selftest(a.selftest_fixtures)
    except Exception as e:  # noqa: BLE001
        ok, tok, detail = False, "internal_%s" % type(e).__name__, ""
    # The pin check cannot catch its own deletion, so the counts it renders
    # are required HERE as well: removing the check alone now leaves a line
    # this gate refuses (GEIGER GF-4). Two edits, not one. It is defence in
    # depth, not a proof: see PROTOCOL.md section 12.
    if ok and not SELFTEST_DETAIL_RE.match(tok):
        ok, tok, detail = False, "pin_missing", tok
    if not ok:
        if a.show_selftest_detail and detail:
            print("detail  %s" % detail)
        print("SW-VERIFY verdict=FAIL selftest=%s" % tok)
        return 1
    if a.selftest:
        print("SW-VERIFY-SELFTEST verdict=PASS selftest=%s" % tok)
        return 0
    if not a.log_dir:
        print("SW-VERIFY verdict=FAIL reason=no_log_dir selftest=%s" % tok.split()[0])
        return 1
    try:
        # The command line grades a possibly running stack: the only caller
        # that gets the live tail grace (_late_keys). selftest() never does.
        verdict, v, pres, deg, fails = grade(dict(vars(a), live_grace_s=LIVE_GRACE_S))
    except Exception as e:  # noqa: BLE001 -- fail closed with a verdict line
        print("SW-VERIFY verdict=FAIL reason=internal_%s" % type(e).__name__)
        return 1
    print(render(verdict, v, pres, deg, fails, "selftest=ok"))
    return RC[verdict]


if __name__ == "__main__":
    sys.exit(main())

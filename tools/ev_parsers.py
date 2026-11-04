#!/usr/bin/env python3
"""
ev_parsers.py -- the versioned parser registry for ev-v1.

TARGET OUTPUT IS UNTRUSTED INPUT. A parser here reads bytes a target
influenced. It never executes, evals or shells out; it matches anchored
patterns over a byte-capped, time-bounded, line-capped view of the output and
can only return values from the fixed vocabulary in evlog.INDICATORS.

DEFAULT IS `unknown`. `select(tool)` returns None for every tool unless a
parser is registered AND marked `verified_against_real_output=True`. As
shipped, NO parser is verified, so every `ev` record carries
result:"unknown" and success comes only from an operator `attest`.

`success` may be emitted only when ALL of these conditions hold:
  (i)   the tool is in this registry (and selected);
  (ii)  a declared indicator matched, anchored to the tool's own per-host
        framing (protocol column, address column, port column, status field);
  (iii) the line is attributed to exactly one address that is in the
        command's target set (never output-only addresses; never names);
  (iv)  rc is in the tool's declared success set;
  (v)   no failure marker and no second status line for the same target;
  (vi)  no logging fault, truncation, interruption or anomaly.
Any uncertainty -> `unknown`. A `fail` is emitted only on a declared failure
marker under the same framing.

THE GATE RE-RUNS THESE. `evidence-check.py` (later build) imports this module
and calls `get(parser_id)` + `parse(...)` over the cited out/ lines; it must
obtain the same result or REJECT. Keep parsers pure functions of
(argv, targets, output bytes, rc, faults).
"""

import ipaddress
import re
import time

PARSE_CAP_BYTES = 8 * 1024 * 1024      # never partial-parse beyond this
LINE_CAP = 4096                        # a longer line is an anomaly
TIME_CAP_S = 2.0

_ANSI_SGR = re.compile(rb"\x1b\[[0-9;]*m")
_CTRL = re.compile(rb"[\x00-\x08\x0b-\x1f\x7f]")


class ParseResult(object):
    """Per-run result. per_target: {addr: {"result","indicator","lines"}}
    (lines are 1-based inclusive "a-b" over the RAW output, before any
    header). warnings: list of short tokens. parser_id: "<id>@<version>"."""

    def __init__(self, parser_id):
        self.parser_id = parser_id
        self.per_target = {}
        self.warnings = []
        self.anomaly = False

    def get(self, addr):
        return self.per_target.get(addr, {"result": "unknown", "indicator": None, "lines": None})


class Parser(object):
    id = None
    version = None
    tools = ()                       # argv[0] basenames this parser claims
    verified_against_real_output = False
    rc_success = frozenset([0])

    @property
    def parser_id(self):
        return "%s@%d" % (self.id, self.version)

    def parse(self, argv, targets, output, rc, faults):
        raise NotImplementedError


def _clean_lines(output, res):
    """Bounded line view: strips SGR colour codes only; any other control
    byte or an over-long line marks an anomaly (the whole run -> unknown)."""
    lines = output.split(b"\n")
    if output.endswith(b"\n"):
        lines = lines[:-1]
    out = []
    for raw in lines:
        if len(raw) > LINE_CAP:
            res.anomaly = True
            res.warnings.append("line-over-cap")
            out.append(b"")
            continue
        l = _ANSI_SGR.sub(b"", raw).rstrip(b"\r")
        if _CTRL.search(l.replace(b"\t", b" ")):
            res.anomaly = True
            res.warnings.append("control-bytes")
        out.append(l)
    return out


class NxcAuth(Parser):
    """Authentication-result lines of the nxc / netexec family.

    Framing (one line per host):  PROTO  <ipv4>  <port>  <name>  [S] <rest>
    where PROTO is the upper-cased protocol given as argv[1], and S is the
    tool's status glyph. Indicators:
      [+] ... (Pwn3d!)  at end of line  -> success, admin-exec-confirmed
      [+] without it                     -> unknown, credential-accepted-no-admin
      [-]                                -> fail, auth-rejected
    Supports claims: root_access, user_access (an operator -c outside that set
    leaves the record unknown).

    UNVERIFIED: written from the documented output convention against
    synthetic fixtures only. It is NOT selected until a dry run on the
    training range confirms the framing and flips the flag below (that edit
    is the review point; bump `version` if the patterns change).
    """
    id = "nxc-auth"
    version = 1
    tools = ("nxc", "netexec", "crackmapexec", "cme")
    verified_against_real_output = False
    rc_success = frozenset([0])
    claims_supported = frozenset(["root_access", "user_access"])
    PROTOS = frozenset(["smb", "winrm", "ssh", "ldap", "mssql", "rdp", "wmi", "ftp", "vnc"])
    FRAME = re.compile(
        rb"^(?P<proto>[A-Z]{2,6}) {1,32}(?P<addr>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}) {1,32}"
        rb"(?P<port>\d{1,5}) {1,32}(?P<name>\S{1,64}) {1,32}\[(?P<st>[+\-*!])\] (?P<rest>.*)\Z")
    MARKERS = re.compile(rb"\[[+\-]\]|Pwn3d!")

    def parse(self, argv, targets, output, rc, faults):
        res = ParseResult(self.parser_id)
        if len(argv) < 2 or argv[1].lower() not in self.PROTOS:
            res.warnings.append("unrecognised-protocol")
            return res
        proto = argv[1].upper().encode("ascii")
        lines = _clean_lines(output, res)
        t0 = time.monotonic()
        status = {}           # addr -> list of (lineno, st, rest)
        for n, l in enumerate(lines, start=1):
            if n % 2000 == 0 and time.monotonic() - t0 > TIME_CAP_S:
                res.anomaly = True
                res.warnings.append("time-cap")
                break
            m = self.FRAME.match(l)
            if not m:
                if self.MARKERS.search(l):
                    # a status marker outside the framing: injected or split line
                    res.anomaly = True
                    res.warnings.append("unframed-marker")
                continue
            if m.group("proto") != proto:
                continue
            try:
                addr = str(ipaddress.IPv4Address(m.group("addr").decode("ascii")))
            except ValueError:
                res.anomaly = True
                continue
            if addr not in targets:
                res.warnings.append("output-address-not-targeted")   # ignored
                continue
            if m.group("st") in (b"+", b"-"):
                status.setdefault(addr, []).append((n, m.group("st"), m.group("rest")))
        if res.anomaly:
            return res
        for addr, entries in status.items():
            if len(entries) != 1:
                res.per_target[addr] = {"result": "unknown", "indicator": None,
                                        "lines": None}
                res.warnings.append("multiple-status-lines")
                continue
            n, st, rest = entries[0]
            span = "%d-%d" % (n, n)
            if st == b"-":
                res.per_target[addr] = {"result": "fail", "indicator": "auth-rejected", "lines": span}
            elif rest.rstrip().endswith(b"(Pwn3d!)") and rest.count(b"Pwn3d!") == 1:
                ok = rc in self.rc_success and not faults
                res.per_target[addr] = {"result": "success" if ok else "unknown",
                                        "indicator": "admin-exec-confirmed", "lines": span}
            else:
                res.per_target[addr] = {"result": "unknown",
                                        "indicator": "credential-accepted-no-admin", "lines": span}
        return res


REGISTRY = {p.id: p for p in (NxcAuth(),)}


def get(parser_id):
    """For the gate: 'id@version' -> parser instance, or None. Returns the
    parser whether or not it is verified, so a record written while it was
    selected can be re-derived; the version must match exactly."""
    if not isinstance(parser_id, str) or "@" not in parser_id:
        return None
    pid, _, ver = parser_id.partition("@")
    p = REGISTRY.get(pid)
    if p is None or str(p.version) != ver:
        return None
    return p


def select(tool, allow_unverified=False):
    """For writers: the parser for argv[0] basename `tool`, or None.
    `allow_unverified` exists for the test suite only; no CLI passes it."""
    for p in REGISTRY.values():
        if tool in p.tools and (p.verified_against_real_output or allow_unverified):
            return p
    return None


def run(parser, argv, targets, output, rc, faults, claim=None):
    """Apply condition (vi) and the size cap around a parser. Never raises:
    an exception becomes an all-unknown result with a 'parser-error'
    warning (the caller treats that as a logging fault)."""
    res = ParseResult(parser.parser_id)
    if len(output) > PARSE_CAP_BYTES:
        res.warnings.append("output-over-parse-cap")
        res.truncated = True
        return res
    try:
        res = parser.parse(list(argv), frozenset(targets), output, rc, tuple(faults))
    except Exception:
        res = ParseResult(parser.parser_id)
        res.warnings.append("parser-error")
        return res
    if faults:
        for a, v in res.per_target.items():
            if v["result"] == "success":
                v["result"] = "unknown"
    if claim is not None:
        sup = getattr(parser, "claims_supported", frozenset())
        for v in res.per_target.values():
            if v["result"] == "success" and claim not in sup:
                v["result"] = "unknown"
    return res

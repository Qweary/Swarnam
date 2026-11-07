#!/usr/bin/env python3
"""
evidence-check.py -- the pre-submission REFUSAL gate for one finding.

    evidence-check.py <F##> [--dir <evidence dir>]

Exit status and the final stdout line always agree:

    0  EVIDENCE-CHECK: PASS <F##> reasons=0
    1  EVIDENCE-CHECK: REJECT <F##> reasons=<n>
    2  EVIDENCE-CHECK: REJECT <F##> reasons=<n> class=ERROR   (exception, unreadable/unparseable input)
    3  EVIDENCE-CHECK: REJECT <F##> reasons=<n> class=USAGE   (bad arguments, --help)

Anything but exit 0 means DO NOT SUBMIT. The default is REJECT: PASS needs
every rule below to have been evaluated and to have produced no reason.

Inputs (spec: evidence design debrief §3.3, §3.5, not published):
  * <dir>/EVIDENCE-LOG.jsonl          -- chain verified first (evlog.verify)
  * the newest `bind` batch for the finding (one bind per claim)
  * <dir>/bundles/<F##>.submit.md     -- the portal fields as packed
  * <dir>/bundles/<F##>/              -- the upload set, enumerated here

What the gate trusts: nothing it can re-derive. It rehashes every cited
out/ and img/ file, re-runs the named parser (id@version) over the out/ file
instead of reading a record's `result` (and only a parser marked verified,
in the registry), recomputes every attest's excerpt HMAC, recomputes the outward and
masked bundle derivatives (command re-rendered from the allowlist),
hashes every bundle file, runs the secret detector over every bundled text
file and submit.md, requires each relied-on record's out/ file in the bundle
too, re-derives teams from the box map when one exists, and binds
an authenticated image's URL host to its session record's target.

Rule 0 (checked for every (claim, team) pair): a bound kind:action record,
not voided, whose success is either re-derived by its parser or raised by an
attest that meets all nine attest conditions, with the matching claim.
A `c2_task` action with claim:null is NOT an error by its presence and
NEVER satisfies a claim; it is not a bypass of rule 0.

RESIDUAL (single OS user): any process running as the operator's user,
including the agent,
can append an `attest` that passes every structural check this gate applies.
The gate stops stale, mismatched and claim-upgrading attests, not forged ones. That is why every attest the gate relies on is
printed with its basis lines and counted: read them before you submit.
"""

import argparse
import datetime
import hashlib
import hmac
import json
import os
import re
import stat
import sys
from urllib.parse import urlsplit

HERE = os.path.dirname(os.path.realpath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import evlog        # noqa: E402  the one schema string, ledger reader, chain verifier
import ev_parsers   # noqa: E402  the versioned parser registry (re-derivation)
import ev_build     # noqa: E402  command tokenizer / target extraction the writer used

EXIT_PASS, EXIT_REJECT, EXIT_ERROR, EXIT_USAGE = 0, 1, 2, 3

MAX_FILES = 20                      # portal: up to 20 files
MAX_FILE_BYTES = 50 * 1000 * 1000   # portal: 50 MB each (decimal; the stricter reading)
PHASH_NEAR_DUP_BITS = 10            # declared threshold, Hamming distance on a 64-bit phash
TEXT_CAP = 200                      # cap for any target-derived string we print
BASIS_LINES_SHOWN = 40

ACCESS_CLAIMS = frozenset(["root_access", "user_access", "privilege_escalation"])
CHANGE_CLAIMS = frozenset(["change_made"])
RECOVERY_CLAIMS = frozenset(["credentials_recovered", "sensitive_files_recovered",
                             "credit_cards_recovered", "pii_recovered",
                             "encrypted_db_recovered", "db_decrypted"])

# login / pre-auth pattern set, applied to title and final_url path.
LOGIN_RE = re.compile(r"(?i)(log[\s_-]?in|sign[\s_-]?in|log[\s_-]?on|(?<![a-z])sso(?![a-z])"
                      r"|auth|session|loading|redirect)")

HEADER_END = b"# --- output begins"
SUBMIT_BEGIN = "<!-- ev-fields:begin -->"
SUBMIT_END = "<!-- ev-fields:end -->"
SUBMIT_KEYS = frozenset(["finding", "bind_batch", "affected_teams"]) | evlog.CLAIMS
REL_RE = re.compile(r"^(out|img)/([^/\x00-\x1f\x7f]+)\Z")
CRED_REF_RE = ev_build.CRED_TOKEN_RE        # the masker's exact pointer grammar
PROFILE_PATH = os.environ.get("EV_PROFILE") or os.path.join(HERE, os.pardir, "engagement-profile.yaml")

# Positive-list output masker. Only these whole tokens survive in a
# masked derivative; every other token becomes <MASKED>. Bare numbers are NOT
# allowed (a numeric secret is plausible), nor is any free word.
MASK_ALLOW = re.compile(
    rb"^(?:\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?::\d{1,5})?(?:/\d{1,2})?"
    rb"|\[[+\-*!]\]|\(Pwn3d!\)"
    rb"|SMB|SSH|WINRM|LDAP|MSSQL|RDP|WMI|FTP|VNC|HTTP|HTTPS)\Z")
MASK_NOTE = (b"# ev-v1 bundle derivative (the default for every out/ file): each output token that is "
             b"not an IPv4 address, ip:port, status glyph or protocol name is replaced by <MASKED>\n")

# Every rule must be marked evaluated for a PASS (a skipped rule is a REJECT).
RULES = ("chain", "bind", "submit", "rehash", "0", "1", "2", "3", "4", "5", "6", "7", "8", "secrets")


class UsageError(Exception):
    pass


class InputError(Exception):
    """An input the gate cannot read or parse: ERROR class, never PASS."""


# ───────────────────────────── small helpers ──────────────────────────────

def _sha(b):
    return hashlib.sha256(b).hexdigest()


def _ts(s):
    """Parse an ev-v1 UTC stamp; None if it is not one."""
    if not isinstance(s, str) or not evlog.UTC_RE.match(s):
        return None
    base = datetime.datetime.strptime(s[:19], "%Y-%m-%dT%H:%M:%S")
    frac = s[19:-1]
    if frac:
        base += datetime.timedelta(microseconds=int((frac[1:] + "000000")[:6]))
    return base


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def aliases(rec):
    return {x for x in (rec.get("event_id"), rec.get("provisional_id")) if isinstance(x, str)}


def clean(text, cap=TEXT_CAP):
    return evlog.sanitize("" if text is None else text, cap)


def _read_fd_all(fd):
    chunks = []
    while True:
        b = os.read(fd, 1 << 20)
        if not b:
            break
        chunks.append(b)
    return b"".join(chunks)


def read_rel(evdir, relpath):
    """Read out/<name> or img/<name> under evdir with O_NOFOLLOW at every
    step. Returns (bytes, None) or (None, reason)."""
    m = REL_RE.match(relpath or "") if isinstance(relpath, str) else None
    if not m or m.group(2) in (".", ".."):
        return None, "path not of the form out/<name> or img/<name>"
    try:
        dfd = evlog.open_evdir(evdir, create=False)
    except evlog.EvLogError as e:
        return None, e.reason
    try:
        try:
            sfd = evlog.open_subdir(dfd, m.group(1), create=False)
        except evlog.EvLogError as e:
            return None, e.reason
        try:
            fd = evlog._open_regular(sfd, m.group(2), os.O_RDONLY)
        except FileNotFoundError:
            return None, "file missing"
        except evlog.EvLogError as e:
            return None, e.reason
        except OSError as e:
            return None, "unreadable (errno %s)" % e.errno
        try:
            return _read_fd_all(fd), None
        finally:
            os.close(fd)
    finally:
        os.close(dfd)


def split_out(data):
    """An out/ file is '# ...' header lines, a '# --- output begins' line,
    then raw bytes. Returns (header_line_count, header_bytes, header_dict,
    raw) or None when there is no well-formed header."""
    if data is None or not data.startswith(b"# ev-v1 out header\n"):
        return None
    pos = 0
    n = 0
    fields = {}
    while True:
        nl = data.find(b"\n", pos)
        if nl < 0:
            return None
        line = data[pos:nl]
        n += 1
        pos = nl + 1
        if line.startswith(HEADER_END):
            return n, data[:pos], fields, data[pos:]
        if not line.startswith(b"# "):
            return None
        k, sep, v = line[2:].decode("ascii", "replace").partition(": ")
        if sep:
            if k in fields:
                return None          # a repeated key is an injected line; no header at all
            fields[k] = v
        if n > 200:
            return None


_HDR_FIRST = b"# ev-v1 out header"
_ID_LIST = r"(?:E\d{6,}-\d{8}T\d{6}Z|S[0-9A-HJKMNP-TV-Z]{26})(?:,(?:E\d{6,}-\d{8}T\d{6}Z|S[0-9A-HJKMNP-TV-Z]{26}))*"
_UTC = r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z"
_TDESC = r"(?:t\d{1,4}\.\d{1,3}|\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?|-)=(?:t\d{1,4}|team\?)"
# The outward header is rendered from a per-key grammar over the keys ev_build._header
# writes. A key with no grammar, or a value outside its key's grammar, leaves as <MASKED>
# (the line itself stays, so attest line numbers still hold). `cmd` is re-rendered.
HEADER_GRAMMAR = {
    "schema": re.compile(r"^%s\Z" % re.escape(evlog.SCHEMA)),
    "batch_id": evlog.BATCH_ID_RE,
    "event_ids": re.compile(r"^%s\Z" % _ID_LIST),
    "seq": re.compile(r"^(?:\d+-\d+|provisional \(spilled; seq at reconcile\))\Z"),
    "ts_start": re.compile(r"^(?:%s)?\Z" % _UTC),
    "ts_end": re.compile(r"^(?:%s)?\Z" % _UTC),
    "operator": re.compile(r"^(?:[A-Za-z0-9._-]{1,32})?\Z"),
    "agent": re.compile(r"^(?:[A-Za-z0-9._-]{1,32})?\Z"),
    "action_class": re.compile(r"^(?:%s)\Z" % "|".join(sorted(evlog.ACTION_CLASSES))),
    "targets": re.compile(r"^(?:-|%s(?: %s)*)\Z" % (_TDESC, _TDESC)),
    "rc": re.compile(r"^(?:-?\d{1,5}|None|null \(interrupted\))\Z"),
    "parser": re.compile(r"^(?:[a-z0-9][a-z0-9-]{0,39}@[0-9]{1,4}|none \(result unknown unless attested\))\Z"),
    "cmd_masked": re.compile(r"^(?:true|false)\Z"),
    "log_faults": re.compile(r"^(?:-|[a-z0-9][a-z0-9_:.-]{0,63}(?:,[a-z0-9][a-z0-9_:.-]{0,63})*)\Z"),
}   # the command line has no value grammar: outward_header re-renders it (render_outward)


_HDR_END_EXACT = ev_build.HEADER_END_LINE.encode("ascii")
_HDR_END_RUNNER = ev_build.HEADER_END_LINE_RUNNER.encode("ascii")


def is_runner_record(rec):
    """A record written through the runner (s4e2 C10) carries `hdr`; its `out` is
    then stdout only. The record's class, never the file text, picks the header form."""
    return isinstance(rec, dict) and "hdr" in rec


def evidence_out(rec):
    """The record's header-bearing out/ citation: `hdr` for a runner record, else
    `out` (local mode and every older record, unchanged)."""
    return (rec.get("hdr") if is_runner_record(rec) else rec.get("out")) or {}


def header_end(runner):
    """The one end-of-header line the writer emits for this record class."""
    return _HDR_END_RUNNER if runner else _HDR_END_EXACT


def header_value_ok(k, v):
    """True when `v` is, as a whole, in key `k`'s grammar (no trailing newline)."""
    g = HEADER_GRAMMAR.get(k)
    return g is not None and g.fullmatch(v) is not None


def outward_header(header, runner=False):
    """the ev header as it may leave the laptop, rendered line by
    line from HEADER_GRAMMAR (same line count, so attest line numbers still
    hold). The fixed first and last lines are kept; `cmd` is re-rendered
    through ev_build.render_outward (positive allowlist); every other line
    keeps its value only if its key has a grammar and the value matches it,
    else it becomes `# <key>: <MASKED>` (an undeclared key: `# <MASKED>:
    <MASKED>`). None if the cmd line is missing or unparseable."""
    out = []
    seen_cmd = False
    for line in header.split(b"\n"):
        if line == b"" or line == _HDR_FIRST or line == header_end(runner):
            out.append(line)
            continue
        if line.startswith(HEADER_END):
            # the end marker is kept only as the writer's exact line; any
            # other text in that position never leaves
            out.append(b"# <MASKED>")
            continue
        k, sep, v = line[2:].decode("ascii", "replace").partition(": ") if line.startswith(b"# ") else ("", "", "")
        if sep and k == "cmd":
            try:
                cmd = json.loads(v)
            except ValueError:
                return None
            if not isinstance(cmd, str):
                return None
            line = b"# cmd: " + json.dumps(ev_build.render_outward(cmd)).encode("ascii")
            seen_cmd = True
        elif sep and HEADER_GRAMMAR.get(k) is not None:
            if not header_value_ok(k, v):
                line = ("# %s: <MASKED>" % k).encode("ascii")
        else:
            line = b"# <MASKED>: <MASKED>"
        out.append(line)
    return b"\n".join(out) if seen_cmd else None


def outward_verbatim(data, runner=False):
    """The bundle copy of a non-secret out/ file: outward header + the raw
    output unchanged. None if the file has no well-formed header."""
    sp = split_out(data)
    if sp is None:
        return None
    hdr = outward_header(sp[1], runner)
    return None if hdr is None else hdr + sp[3]


def outward_command(data):
    """The outward-rendered command of an out/ file (for submit.md notes)."""
    sp = split_out(data)
    if sp is None:
        return None
    try:
        cmd = json.loads(sp[2].get("cmd", ""))
    except ValueError:
        return None
    return ev_build.render_outward(cmd) if isinstance(cmd, str) else None


def mask_output(data, runner=False):
    """Deterministic masked derivative of an out/ file (pack writes it, the
    gate recomputes it). The ev header is kept in its outward form (command
    re-rendered from the allowlist); every output token not in
    MASK_ALLOW becomes <MASKED>. None if the file has no header."""
    sp = split_out(data)
    if sp is None:
        return None
    _, header, _, raw = sp
    header = outward_header(header, runner)
    if header is None:
        return None
    out = [header, MASK_NOTE]
    lines = raw.split(b"\n")
    trailing = raw.endswith(b"\n")
    if trailing:
        lines = lines[:-1]
    for l in lines:
        toks = l.split()
        out.append(b" ".join(t if _mask_keep(t) else b"<MASKED>" for t in toks) + b"\n")
    return b"".join(out)


def _mask_keep(tok):
    """A whole output token survives if MASK_ALLOW matches it and, when it is
    address-shaped, it is spelled canonically (no leading zeros, octets <= 255)."""
    if not MASK_ALLOW.match(tok):
        return False
    return not tok[:1].isdigit() or ev_build._out_addr_canonical(tok.decode("ascii"))


def phash_bits(v):
    if not isinstance(v, str) or not re.match(r"^[0-9a-fA-F]{16}\Z", v):
        return None
    return int(v, 16)


# ───────────────────────────── the consumer view ──────────────────────────

class Consumer(object):
    """Ledger view + re-derivation shared by the gate and finding-pack.
    `problems` collects REJECT-class findings discovered while qualifying
    records (a record that claims success it cannot back)."""

    def __init__(self, evdir):
        self.evdir = evdir
        try:
            self.led = evlog.Ledger(evdir)
        except evlog.EvLogError as e:
            raise InputError("evidence dir unusable: %s" % e.reason)
        except OSError as e:
            raise InputError("ledger unreadable (errno %s)" % e.errno)
        try:
            self.key = evlog.load_key(evdir)
            self.key_problem = None
        except evlog.EvLogError as e:
            self.key = None
            self.key_problem = e.reason
        self.voided = set()
        for r in self.led.records + self.led.spill:
            if r.get("kind") == "void" and isinstance(r.get("refs"), list):
                for ref in r["refs"]:
                    if isinstance(ref, str):
                        self.voided.add(ref)
                        rr, _ = self.led.resolve(ref)
                        if rr is not None:
                            self.voided.update(aliases(rr))
        self.attests = {}
        for r in self.led.records:
            if r.get("kind") == "attest" and isinstance(r.get("ref"), str):
                rr, _ = self.led.resolve(r["ref"])
                if rr is not None and rr.get("event_id"):
                    self.attests.setdefault(rr["event_id"], []).append(r)
        self.spill_attest_refs = set()
        for r in self.led.spill:
            if r.get("kind") == "attest" and isinstance(r.get("ref"), str):
                self.spill_attest_refs.add(r["ref"])
        self._files = {}
        self._q = {}
        self.problems = []      # (rule, message)
        self.notes = []         # attest-ignored lines etc.

    def is_voided(self, rec):
        return bool(aliases(rec) & self.voided)

    def file(self, relpath, want_sha):
        """Bytes of a cited file, only if its fresh sha256 equals want_sha.
        Returns (bytes or None, reason or None)."""
        if relpath not in self._files:
            self._files[relpath] = read_rel(self.evdir, relpath)
        data, why = self._files[relpath]
        if data is None:
            return None, why
        if not isinstance(want_sha, str) or not hmac.compare_digest(_sha(data), want_sha):
            return None, "sha256 mismatch (file changed since it was recorded)"
        return data, None

    def cited(self, rec):
        """(citation, bytes, why) for the record's header-bearing out/ file, the
        bytes only when every hash holds. Local/older record: `out` through file(),
        unchanged. Runner record: `hdr` through file(), AND its `out` (the stdout
        sw-verify joins to the runner's END digest) through file(), AND the hdr raw
        section byte-identical to that stdout, AND the hdr end line exactly the
        runner form. Any one failing: no bytes (fail closed)."""
        if not is_runner_record(rec):
            out = rec.get("out") or {}
            if not out.get("path"):
                return out, None, "no out/ file"
            data, why = self.file(out["path"], out.get("sha256"))
            return out, data, why
        hdr, sout = rec.get("hdr") or {}, rec.get("out") or {}
        if not hdr.get("path"):
            return hdr, None, "no out/ file"
        data, why = self.file(hdr["path"], hdr.get("sha256"))
        if data is None:
            return hdr, None, why
        if not sout.get("path"):
            return hdr, None, ("runner record cites no stdout file (stdout incomplete); to recover, re-run "
                               "the action through ev, cite the request's stored segments with ev --cite, or "
                               "unbind this action from the finding")
        sdata, swhy = self.file(sout["path"], sout.get("sha256"))
        if sdata is None:
            return hdr, None, "stdout file: %s" % swhy
        sp = split_out(data)
        if sp is None or sp[3] != sdata:
            return hdr, None, "header file output differs from the runner stdout file"
        if sp[1].split(b"\n")[-2:-1] != [_HDR_END_RUNNER]:
            return hdr, None, "header end line is not the runner form"
        return hdr, data, None

    # -- parser re-derivation --------------------------------------

    def rederive(self, rec, data):
        """Re-run rec['parser'] over its out/ file. Returns (result, lines,
        why). result is 'success'|'fail'|'unknown'."""
        p = ev_parsers.get(rec.get("parser"))
        if p is None:
            return "unknown", None, "parser %r is not in the registry at that exact version" % rec.get("parser")
        if getattr(p, "verified_against_real_output", False) is not True:
            # the writer ships this parser disabled; the gate must not accept it either
            return "unknown", None, "parser %s is not verified against real output" % rec.get("parser")
        sp = split_out(data)
        if sp is None:
            return "unknown", None, "out/ file has no ev header"
        hdr_n, _, hdr, raw = sp
        if hdr.get("parser") != rec.get("parser"):
            return "unknown", None, "out/ header parser differs from the record"
        rc = rec.get("rc")
        if hdr.get("rc") != str(rc):
            return "unknown", None, "out/ header rc differs from the record"
        try:
            cmd = json.loads(hdr.get("cmd", ""))
        except ValueError:
            return "unknown", None, "out/ header cmd unparseable"
        if not isinstance(cmd, str):
            return "unknown", None, "out/ header cmd unparseable"
        mr = ev_build.mask_command(CRED_REF_RE.sub("CRED-REF", cmd), None)
        if len(mr.segments) != 1 or mr.compound:
            return "unknown", None, "command is not one simple command"
        if ev_build.targets_unreadable(mr.segments):
            return "unknown", None, "an address word mixes with expansion syntax; the target is unreadable"
        addrs, cidrs = ev_build.extract_targets(mr.segments, None)
        addr = (rec.get("target") or {}).get("addr")
        if not isinstance(addr, str):
            return "unknown", None, "record has no target address"
        try:
            if not ev_build.in_target_set(addr, addrs, cidrs):
                return "unknown", None, "record address is not in the command's target set"
        except ValueError:
            return "unknown", None, "record address unparseable"
        targets = ev_build._expand_for_parser(addrs, cidrs, raw)
        faults = list(rec.get("log_faults") or [])
        if rec.get("interrupted"):
            faults.append("interrupted")
        pres = ev_parsers.run(p, mr.segments[0], targets, raw, rc, faults, rec.get("claim"))
        if pres.anomaly or "parser-error" in pres.warnings or getattr(pres, "truncated", False):
            return "unknown", None, "parser anomaly: %s" % ",".join(pres.warnings[:3])
        got = pres.get(addr)
        lines = None
        if got.get("lines"):
            a, b = map(int, got["lines"].split("-"))
            lines = "%d-%d" % (a + hdr_n, b + hdr_n)
        return got["result"], lines, None

    # -- attest checks ---------------------------------------------

    def check_attest(self, a, rec, data, derived_fail):
        """Return None when attest `a` raises `rec`, else the failed condition."""
        if self.is_voided(a):
            return "attest is voided"
        if evlog.validate(a, allow_chain_fields=True) or a.get("schema") != evlog.SCHEMA:
            return "attest record malformed"
        rr, where = self.led.resolve(a.get("ref"))
        if rr is not rec or where != "ledger" or rec.get("kind") != "action" or self.is_voided(rec):
            return "1 ref does not resolve to exactly this unvoided ledger action"
        if not (_is_int(a.get("seq")) and _is_int(rec.get("seq")) and a["seq"] > rec["seq"]):
            return "2 attest seq is not after the ref's seq"
        if rec.get("result") != "unknown":
            return "3 ref result is %r; an attest raises unknown only" % rec.get("result")
        if derived_fail:
            return "3 the ref's parser re-derives fail; an attest never overrides a parsed fail"
        out = evidence_out(rec)
        basis = a.get("basis") or {}
        if basis.get("out") != out.get("path"):
            return "4 basis.out is not the ref's out.path"
        if data is None:
            return "5 out/ file missing or changed since capture"
        sp = split_out(data)
        if sp is None:
            return "6 out/ file has no ev header"
        hdr_n = sp[0]
        m = evlog.LINES_RE.match(basis.get("lines") or "")
        if not m:
            return "6 basis.lines malformed"
        ba, bb = int(m.group(1)), int(m.group(2))
        if ba <= hdr_n:
            return "6 basis.lines cite the ev header, not tool output"
        if out.get("lines"):
            ra, rb = map(int, out["lines"].split("-"))
            if ba < ra or bb > rb:
                return "6 basis.lines fall outside the ref's line range"
        try:
            fsha, excerpt = evlog.read_out_lines(self.evdir, basis["out"], basis["lines"])
        except evlog.EvLogError as e:
            return "6 basis.lines not inside the file (%s)" % e.reason
        if fsha != out.get("sha256"):
            return "5 out/ file changed since capture"
        if self.key is None:
            return "7 HMAC key unavailable (%s); excerpt cannot be verified" % self.key_problem
        if not hmac.compare_digest(evlog.keyed_digest(self.key, excerpt), basis.get("excerpt_hmac") or ""):
            return "7 excerpt_hmac does not match the cited bytes"
        if rec.get("claim") is None and rec.get("action_class") == "c2_task":
            return "8 c2_task with claim:null satisfies no claim; an attest cannot supply one"
        if rec.get("claim") is not None and a.get("claim") != rec.get("claim"):
            return "8 attest claim differs from the ref's claim (an attest cannot upgrade a claim)"
        if not isinstance(a.get("operator"), str) or not a["operator"].strip():
            return "9 operator id missing"
        return None

    # -- qualification -----------------------------------------------------

    def qualify(self, rec):
        """-> dict(ok, claim, team, label, attest, why). Cached."""
        key = rec.get("event_id") or id(rec)
        if key not in self._q:
            self._q[key] = self._qualify(rec)
        return self._q[key]

    def _qualify(self, rec):
        q = {"ok": False, "claim": None, "team": None, "label": None, "attest": None, "why": ""}
        eid = rec.get("event_id")
        if rec.get("kind") != "action":
            q["why"] = "not a kind:action record"
            return q
        if rec.get("schema") != evlog.SCHEMA:
            q["why"] = "unknown schema"
            return q
        if evlog.validate(rec, allow_chain_fields=True):
            q["why"] = "record fails ev-v1 validation"
            self.problems.append(("0", "%s fails ev-v1 validation" % eid))
            return q
        if self.is_voided(rec):
            q["why"] = "voided"
            return q
        team = (rec.get("target") or {}).get("team")
        if not _is_int(team):
            q["why"] = "team unresolved"
            return q
        q["team"] = team
        out, data, fwhy = self.cited(rec)
        if out.get("path") and data is None:
            self.problems.append(("rehash", "%s cites %s: %s" % (eid, clean(out["path"], 80), fwhy)))
        result = rec.get("result")
        if result == "success":
            if rec.get("team_source") == "hint":
                q["why"] = "team came only from the -t hint"
                self.problems.append(("0", "%s says success but its team came only from the -t hint "
                                           "(a hint is not a derivation)" % eid))
                return q
            if rec.get("action_class") == "c2_task" or not rec.get("parser"):
                q["why"] = "result success with no parser to re-derive it"
                self.problems.append(("0", "%s says success but has no parser to re-derive it from "
                                           "out/ (a result field alone is not evidence)" % eid))
                return q
            if data is None:
                q["why"] = "out/ missing or changed"
                return q
            got, lines, why = self.rederive(rec, data)
            if got != "success" or lines != out.get("lines") or rec.get("claim") is None:
                if why is None and got == "success":
                    why = "cited lines differ" if lines != out.get("lines") else "record claim is null"
                q["why"] = "parser re-derives %s" % got
                self.problems.append(("0", "%s says success but %s re-derives %s%s"
                                      % (eid, rec.get("parser"), got, ("; " + why) if why else "")))
                return q
            q.update(ok=True, claim=rec["claim"], label="parser-confirmed (%s)" % rec["parser"])
            return q
        if result != "unknown":
            q["why"] = "result %s (an attest never overrides it)" % result
            for a in self.attests.get(eid, []):
                self.notes.append("attest ignored: %s -> %s: 3 ref result is %s; an attest raises unknown only"
                                  % (a.get("event_id"), eid, result))
            return q
        derived_fail = False
        if rec.get("parser") and data is not None:
            got, _, _ = self.rederive(rec, data)
            derived_fail = got == "fail"
        for r in aliases(rec):
            if r in self.spill_attest_refs:
                self.notes.append("attest ignored: an attest on %s is only in the spill (run `ev --reconcile`)" % eid)
        reasons = []
        for a in self.attests.get(eid, []):
            bad = self.check_attest(a, rec, data, derived_fail)
            if bad is None:
                label = ("operator-attested, implant-reported" if rec.get("action_class") == "c2_task"
                         else "operator-attested")
                q.update(ok=True, claim=rec.get("claim") or a.get("claim"), label=label, attest=a)
                return q
            reasons.append(bad)
            self.notes.append("attest ignored: %s -> %s: %s" % (a.get("event_id"), eid, bad))
        q["why"] = "result unknown and no valid attest" + ((" (%s)" % "; ".join(reasons)) if reasons else "")
        if rec.get("action_class") == "c2_task" and rec.get("claim") is None:
            q["why"] = "c2_task with claim:null satisfies no claim"
        return q


# ───────────────────────────── submit.md ──────────────────────────────────

def parse_submit(text):
    """Strict parse of the machine block. Raises InputError on any defect."""
    if text.count(SUBMIT_BEGIN) != 1 or text.count(SUBMIT_END) != 1:
        raise InputError("submit.md: field block markers missing or repeated")
    body = text.split(SUBMIT_BEGIN, 1)[1].split(SUBMIT_END, 1)[0]
    fields = {}
    for raw in body.splitlines():
        if not raw.strip():
            continue
        m = re.match(r"^([a-z_]+): (.*)\Z", raw)
        if not m or m.group(1) not in SUBMIT_KEYS or m.group(1) in fields:
            raise InputError("submit.md: unparseable, unknown or repeated field line")
        fields[m.group(1)] = m.group(2).strip()
    if set(fields) != SUBMIT_KEYS:
        raise InputError("submit.md: fields missing: %s" % ",".join(sorted(SUBMIT_KEYS - set(fields))))
    for c in evlog.CLAIMS:
        if fields[c] not in ("yes", "no"):
            raise InputError("submit.md: claim field %s is not yes/no" % c)
    if not re.match(r"^\d{1,3}(, \d{1,3})*\Z", fields["affected_teams"]):
        raise InputError("submit.md: affected_teams unparseable")
    try:
        teams = [int(x) for x in fields["affected_teams"].split(", ")]
    except ValueError:
        raise InputError("submit.md: affected_teams unparseable")
    if len(set(teams)) != len(teams):
        raise InputError("submit.md: affected_teams repeats a team")
    return {"finding": fields["finding"], "bind_batch": fields["bind_batch"],
            "teams": frozenset(teams),
            "claims": frozenset(c for c in evlog.CLAIMS if fields[c] == "yes")}


def render_submit_fields(finding, bind_batch, teams, claims):
    lines = [SUBMIT_BEGIN, "finding: %s" % finding, "bind_batch: %s" % bind_batch,
             "affected_teams: %s" % ", ".join(str(t) for t in sorted(teams))]
    for c in sorted(evlog.CLAIMS):
        lines.append("%s: %s" % (c, "yes" if c in claims else "no"))
    lines.append(SUBMIT_END)
    return "\n".join(lines) + "\n"


# ───────────────────────────── the gate ───────────────────────────────────

class Gate(object):
    def __init__(self, evdir, finding):
        self.evdir = evdir
        self.finding = finding
        self.reasons = []
        self.warns = []
        self.out = []
        self.evaluated = set()
        self.relied = {}        # attest event_id -> (attest, action) relied on by rule 0
        self.relied_actions = []    # (claim, team, action) rule 0 relied on
        self.verbatim = frozenset()  # action ids the operator flagged for a verbatim copy
        self.verbatim_by = None

    def reject(self, rule, msg):
        self.reasons.append("REJECT rule %s: %s" % (rule, msg))

    def warn(self, msg):
        self.warns.append("WARN %s" % msg)

    # ---------------------------------------------------------------------
    def run(self):
        try:
            ok, bad, msg = evlog.verify(self.evdir)
        except evlog.EvLogError as e:
            raise InputError("ledger unusable: %s" % e.reason)
        if not ok:
            self.reject("chain", "ledger chain broken, first bad seq %s: %s" % (bad, msg))
        self.evaluated.add("chain")
        self.c = Consumer(self.evdir)
        # the box map, when one exists, re-derives teams and hosts
        self.bmap, self.bfault = ev_build.load_box_map(self.evdir, PROFILE_PATH)
        if self.c.key is None:
            self.reject("secrets", "HMAC key unavailable (%s): attests cannot be verified and the "
                                   "bundle cannot be scanned for key bytes" % self.c.key_problem)
        self.load_binds()
        self.load_submit()
        self.load_bound()
        self.rule_0()
        self.image_rules()          # rules 1, 2, 3 (phash), 6, 8
        self.bundle_rules()         # rules 3 (sha256), 4, 7, secrets
        self.rule_4_teams()
        self.rule_5()
        for rule, msg in self.c.problems:
            self.reject(rule, msg)
        self.evaluated.add("rehash")
        self.render_attests()

    # ---------------------------------------------------------------------
    def load_binds(self):
        F = self.finding
        binds = [r for r in self.c.led.records if r.get("kind") == "bind"
                 and r.get("schema") == evlog.SCHEMA and r.get("finding") == F]
        self.claims = frozenset()
        self.submit_digests = set()
        self.bind_teams = None
        self.bind_batch = None
        self.refs = []
        if not binds:
            self.reject("bind", "no bind record for %s in the ledger (run finding-pack)" % F)
            self.evaluated.add("bind")
            return
        latest = max(binds, key=lambda r: r.get("seq") or 0)
        bb = latest.get("batch_id")
        group = [b for b in binds if b.get("batch_id") == bb] if bb else [latest]
        self.bind_batch = bb or latest.get("event_id")
        teams = None
        claims = set()
        verb = None
        self.verbatim = frozenset()
        self.verbatim_by = latest.get("operator")
        for b in group:
            # the operator's per-finding verbatim flag; every bind of the batch must agree
            v = b.get("verbatim") or []
            v = frozenset(v) if isinstance(v, list) else frozenset(["<malformed>"])
            if verb is not None and v != verb:
                self.reject("bind", "binds in batch %s disagree on the verbatim flag" % self.bind_batch)
            verb = v if verb is None else verb
            if evlog.validate(b, allow_chain_fields=True):
                self.reject("bind", "bind %s fails ev-v1 validation" % b.get("event_id"))
            if self.c.is_voided(b):
                self.reject("bind", "the newest bind batch for %s includes a voided bind %s; re-pack"
                            % (F, b.get("event_id")))
            t = b.get("affected_teams")
            if not (isinstance(t, list) and t and all(_is_int(x) for x in t)):
                self.reject("bind", "bind %s has no affected_teams list" % b.get("event_id"))
                t = []
            t = frozenset(t)
            if teams is not None and t != teams:
                self.reject("bind", "binds in batch %s disagree on affected_teams" % self.bind_batch)
            teams = t if teams is None else teams
            if b.get("claim") is not None:
                claims.add(b["claim"])
            for r in b.get("refs") or []:
                if r not in self.refs:
                    self.refs.append(r)
        self.claims = frozenset(claims)
        # the submit.md digest every bind of the batch recorded (finding-pack, at pack time)
        self.submit_digests = {b.get("submit_sha256") for b in group}
        self.verbatim = verb or frozenset()
        for vid in sorted(self.verbatim):
            if vid not in self.refs:
                self.reject("bind", "verbatim flag names %s, which the bind does not reference" % clean(vid, 40))
        self.bind_teams = teams or frozenset()
        if not self.claims:
            self.reject("bind", "the finding asserts no claim; nothing for rule 0 to show")
        self.evaluated.add("bind")

    def load_submit(self):
        F = self.finding
        p = os.path.join("bundles", F + ".submit.md")
        try:
            dfd = evlog.open_evdir(self.evdir, create=False)
            try:
                bfd = evlog.open_subdir(dfd, "bundles", create=False)
                try:
                    fd = evlog._open_regular(bfd, F + ".submit.md", os.O_RDONLY)
                    try:
                        raw = _read_fd_all(fd)
                    finally:
                        os.close(fd)
                finally:
                    os.close(bfd)
            finally:
                os.close(dfd)
        except FileNotFoundError:
            raise InputError("%s missing (run finding-pack)" % p)
        except (OSError, evlog.EvLogError) as e:
            raise InputError("%s unreadable: %s" % (p, getattr(e, "reason", e.__class__.__name__)))
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise InputError("%s is not UTF-8" % p)
        self.submit_raw = raw
        # submit.md is bound like the bundle files: the bind batch records its sha256 and the
        # bytes must match, so nothing can be added outside the field block after packing
        dg = getattr(self, "submit_digests", set())
        if len(dg) != 1 or None in dg:
            self.reject("submit", "the bind batch records no single submit.md digest; re-pack")
        elif _sha(raw) not in dg:
            self.reject("submit", "submit.md differs from the digest its bind recorded (edited after packing); "
                                  "re-pack")
        s = parse_submit(text)
        self.teams = s["teams"]
        if s["finding"] != F:
            self.reject("submit", "submit.md names finding %s" % clean(s["finding"], 16))
        if s["bind_batch"] != self.bind_batch:
            self.reject("submit", "submit.md was packed against bind %s, the newest bind is %s; re-pack"
                        % (clean(s["bind_batch"], 40), self.bind_batch))
        if s["claims"] != self.claims:
            self.reject("submit", "submit.md claims {%s} differ from the bind claims {%s}"
                        % (",".join(sorted(s["claims"])), ",".join(sorted(self.claims))))
        if self.bind_teams is not None and s["teams"] != self.bind_teams:
            self.reject("5", "submit.md affected_teams {%s} differ from the packed bind {%s} "
                             "(edited after packing)"
                        % (",".join(map(str, sorted(s["teams"]))), ",".join(map(str, sorted(self.bind_teams)))))
        self.evaluated.add("submit")

    def load_bound(self):
        self.actions, self.captures = [], []
        seen = set()
        for ref in self.refs:
            r, where = self.c.led.resolve(ref)
            if r is None:
                self.reject("4", "bound ref %s does not resolve" % clean(ref, 40))
                continue
            if where != "ledger":
                self.reject("4", "bound ref %s resolves only to an unreconciled spill record; "
                                 "run `ev --reconcile`" % clean(ref, 40))
                continue
            if r.get("schema") != evlog.SCHEMA:
                self.reject("4", "bound ref %s has an unknown schema" % clean(ref, 40))
                continue
            k = r.get("kind")
            if r.get("event_id") in seen:
                continue
            seen.add(r.get("event_id"))
            if k not in evlog.KINDS:
                self.warn("bound ref %s has unknown kind; ignored, never counted" % clean(ref, 40))
                continue
            if k not in ("action", "capture"):
                self.warn("bound ref %s is kind %s; counts as evidence of nothing" % (clean(ref, 40), k))
                continue
            if self.c.is_voided(r):
                self.warn("void-ed record %s is still referenced by the bind; it never counts" % r.get("event_id"))
                continue
            (self.actions if k == "action" else self.captures).append(r)

    # ---------------------------------------------------------------------
    def access_class(self):
        return bool(self.claims & ACCESS_CLAIMS)

    def change_class(self):
        return bool(self.claims & CHANGE_CLAIMS)

    def rule_0(self):
        shown = {}
        for a in self.actions:
            q = self.c.qualify(a)
            if q["ok"]:
                shown.setdefault((q["claim"], q["team"]), []).append((a, q))
        for claim in sorted(self.claims):
            for team in sorted(self.teams):
                got = shown.get((claim, team))
                if not got:
                    why = sorted({self.c.qualify(a)["why"] for a in self.actions
                                  if (a.get("target") or {}).get("team") == team})
                    self.reject("0", "claim %s not shown for team %d (%s)"
                                % (claim, team, "; ".join(why) or "no bound action for that team"))
                    continue
                a, q = got[0]
                self.relied_actions.append((claim, team, a))
                self.out.append("  shown %s team %d: %s via %s%s"
                                % (claim, team, q["label"], a.get("event_id"),
                                   (" (attest %s)" % q["attest"].get("event_id")) if q["attest"] else ""))
                if q["attest"] is not None:
                    self.relied[q["attest"]["event_id"]] = (q["attest"], a)
        tags = [t for a in self.actions for t in (a.get("tags") or []) if isinstance(t, str)]
        if self.actions and all(any("scoreboard" in t.lower() for t in (a.get("tags") or []))
                                for a in self.actions) and tags:
            self.warn("finding has only scoreboard corroboration")
        self.evaluated.add("0")

    # ---------------------------------------------------------------------
    def image_rules(self):
        access, change = self.access_class(), self.change_class()
        bound_actions = {a.get("event_id"): a for a in self.actions}
        phashes = []
        self.img_bytes = {}
        for cap in self.captures:
            eid = cap.get("event_id")
            img = cap.get("img") if isinstance(cap.get("img"), dict) else {}
            if evlog.validate(cap, allow_chain_fields=True):
                self.reject("4", "capture %s fails ev-v1 validation" % eid)
                continue
            data, why = self.c.file(img.get("path"), img.get("sha256"))
            if data is None:
                self.reject("rehash", "capture %s image %s: %s" % (eid, clean(img.get("path"), 80), why))
            else:
                self.img_bytes[eid] = data
            mode = img.get("mode")
            title, final_url, url, status = img.get("title"), img.get("final_url"), img.get("url"), img.get("http_status")
            fu = urlsplit(final_url) if isinstance(final_url, str) else None
            # rule 1: login / pre-auth
            if mode != "operator_desktop":
                if not isinstance(title, str) or not isinstance(final_url, str) or not _is_int(status):
                    self.reject("1", "capture %s lacks title/final_url/http_status; pre-auth state "
                                     "cannot be ruled out (absence is not a pass)" % eid)
                else:
                    loginish = (bool(LOGIN_RE.search(title)) or bool(LOGIN_RE.search(fu.path or ""))
                                or status in (401, 403) or img.get("shows") == "pre_auth")
                    if loginish and not (mode == "public_state" and not access):
                        self.reject("1", "capture %s looks like a login/pre-auth page (title, final_url "
                                         "path, status or shows); target strings below" % eid)
                        self.out.append(evlog.data_frame("capture %s" % eid,
                                                         ["title: " + clean(title), "final_url: " + clean(final_url)]))
            else:
                self.warn("capture %s is an operator-desktop screenshot: check for other on-screen "
                          "windows before upload" % eid)
            # rule 2: access claims need a derived authenticated view
            if access:
                fail = self.auth_image_problem(cap, img, fu)
                if fail:
                    self.reject("2", "capture %s cannot back an access claim: %s" % (eid, fail))
            # rule 3: phash present and parsable on access/change images
            if access or change:
                bits = phash_bits(img.get("phash"))
                if bits is None:
                    self.reject("3", "capture %s has no usable phash; near-duplicate check cannot be "
                                     "skipped (the gate does not decode images)" % eid)
                else:
                    phashes.append((cap, bits))
            # rule 6: change claims
            if change:
                self.change_problem(cap, img, bound_actions)
            # rule 8: rendered text
            if img.get("render") is True or img.get("render_of") is not None:
                src, _ = self.c.led.resolve(img.get("render_of")) if isinstance(img.get("render_of"), str) else (None, None)
                if not (src and src.get("kind") == "action" and evidence_out(src).get("path")):
                    self.reject("8", "capture %s is a text render with no out/ source; upload the .txt" % eid)
                else:
                    self.warn("capture %s is a text render; the .txt is the evidence" % eid)
        for i in range(len(phashes)):
            for j in range(i + 1, len(phashes)):
                (c1, b1), (c2, b2) = phashes[i], phashes[j]
                if c1.get("team") != c2.get("team") and bin(b1 ^ b2).count("1") <= PHASH_NEAR_DUP_BITS:
                    self.reject("3", "captures %s (team %s) and %s (team %s) are phash near-duplicates "
                                     "(<= %d bits)" % (c1.get("event_id"), c1.get("team"), c2.get("event_id"),
                                                       c2.get("team"), PHASH_NEAR_DUP_BITS))
        for r in ("1", "2", "6", "8"):
            self.evaluated.add(r)

    def auth_image_problem(self, cap, img, fu):
        if img.get("mode") != "authenticated":
            return "mode is %r, not authenticated" % img.get("mode")
        sref = img.get("session_ref")
        s, where = self.c.led.resolve(sref) if isinstance(sref, str) else (None, None)
        if s is None or where != "ledger":
            return "session_ref does not resolve to a ledger record"
        q = self.c.qualify(s)
        if not q["ok"]:
            return "session_ref %s is not a qualifying success (%s)" % (s.get("event_id"), q["why"])
        st = s.get("target") or {}
        if st.get("team") != cap.get("team") or cap.get("host") is None or st.get("host") != cap.get("host"):
            return "session_ref is for a different team or host"
        if not (_is_int(s.get("seq")) and _is_int(cap.get("seq")) and s["seq"] < cap["seq"]):
            return "session_ref is not earlier in seq"
        if img.get("http_status") != 200:
            return "http_status is %r, not 200" % img.get("http_status")
        url = img.get("url")
        if not isinstance(url, str) or fu is None:
            return "url or final_url missing"
        # the gate re-applies the capture writer's positive URL grammar; it does not rely on the writer
        if not ev_build.AUTH_URL_RE.match(url) or not ev_build.AUTH_URL_RE.match(img.get("final_url") or ""):
            return "url or final_url is outside the accepted grammar (bare host[:port], no userinfo, no backslash)"
        u = urlsplit(url)
        if (u.hostname or "").lower() != (fu.hostname or "").lower() or not u.hostname:
            return "final_url host differs from the requested host (redirect)"
        # the page must be the session_ref's own target, not another team's box
        h = (u.hostname or "").lower()
        if h != (st.get("addr") or "").lower():
            same = False
            if self.bmap is not None and re.match(r"^\d{1,3}(\.\d{1,3}){3}\Z", h):
                try:
                    t, hn, _ = ev_build.resolve_addr(h, self.bmap)
                except ValueError:
                    t = hn = None
                same = t is not None and hn is not None and t == st.get("team") and hn == st.get("host")
            if not same:
                return "url host is not the session_ref's target address (or the same team and host by the box map)"
        title = img.get("title")
        if not isinstance(title, str) or LOGIN_RE.search(title) or LOGIN_RE.search(fu.path or ""):
            return "title or final_url path missing or matches the login/pre-auth set"
        return None

    def change_problem(self, cap, img, bound_actions):
        eid = cap.get("event_id")
        parent, where = self.c.led.resolve(cap.get("parent")) if isinstance(cap.get("parent"), str) else (None, None)
        if parent is None or parent.get("event_id") not in bound_actions:
            self.reject("6", "change capture %s has no bound parent action" % eid)
            return
        te, tc = _ts(parent.get("ts_end")), _ts(cap.get("ts"))
        if te is None or tc is None or tc < te:
            self.reject("6", "change capture %s does not postdate its action's ts_end" % eid)
        if (parent.get("target") or {}).get("team") != cap.get("team"):
            self.reject("6", "change capture %s team differs from its action's team" % eid)
        sha = img.get("sha256")
        ts_start = _ts(parent.get("ts_start"))
        for other in self.c.led.records:
            if other is cap or other.get("kind") != "capture":
                continue
            oi = other.get("img") if isinstance(other.get("img"), dict) else {}
            if oi.get("sha256") != sha:
                continue
            ot = _ts(other.get("ts"))
            if (other.get("team") == cap.get("team") and other.get("host") == cap.get("host")
                    and ot is not None and ts_start is not None and ot < ts_start):
                self.reject("6", "change capture %s is byte-identical to a pre-action capture %s of the "
                                 "same host" % (eid, other.get("event_id")))
            if other.get("team") not in self.teams:
                self.reject("6", "change capture %s is byte-identical to capture %s of team %s outside the "
                                 "claimed set" % (eid, other.get("event_id"), other.get("team")))

    # ---------------------------------------------------------------------
    def bundle_files(self):
        """Enumerate bundles/<F>/ ourselves: [(name, bytes|None, problem|None, size)]."""
        F = self.finding
        try:
            dfd = evlog.open_evdir(self.evdir, create=False)
        except evlog.EvLogError as e:
            raise InputError("evidence dir unusable: %s" % e.reason)
        try:
            try:
                bfd = evlog.open_subdir(dfd, "bundles", create=False)
            except evlog.EvLogError:
                return None
            try:
                try:
                    st = os.stat(F, dir_fd=bfd, follow_symlinks=False)
                except FileNotFoundError:
                    return None
                if not stat.S_ISDIR(st.st_mode):
                    return [(F, None, "bundle path is not a directory (symlink or file)", 0)]
                ffd = evlog.open_subdir(bfd, F, create=False)
                try:
                    out = []
                    for name in sorted(os.listdir(ffd)):
                        st = os.stat(name, dir_fd=ffd, follow_symlinks=False)
                        if not stat.S_ISREG(st.st_mode):
                            out.append((name, None, "not a regular file (symlink, directory or special)", 0))
                            continue
                        if st.st_nlink > 1:
                            out.append((name, None, "hard link count %d > 1" % st.st_nlink, st.st_size))
                            continue
                        try:
                            fd = evlog._open_regular(ffd, name, os.O_RDONLY)
                        except (OSError, evlog.EvLogError):
                            out.append((name, None, "could not be opened safely", st.st_size))
                            continue
                        try:
                            fst = os.fstat(fd)
                            if fst.st_ino != st.st_ino or fst.st_nlink > 1:
                                out.append((name, None, "changed while being opened", st.st_size))
                                continue
                            out.append((name, _read_fd_all(fd), None, fst.st_size))
                        finally:
                            os.close(fd)
                    return out
                finally:
                    os.close(ffd)
            finally:
                os.close(bfd)
        finally:
            os.close(dfd)

    def other_bundle_hashes(self, sizes):
        """sha256 -> [finding] for files in OTHER findings' bundles whose size
        equals one of `sizes` (images only need this)."""
        res = {}
        try:
            dfd = evlog.open_evdir(self.evdir, create=False)
        except evlog.EvLogError:
            return res
        try:
            try:
                bfd = evlog.open_subdir(dfd, "bundles", create=False)
            except evlog.EvLogError:
                return res
            try:
                for f in sorted(os.listdir(bfd)):
                    if f == self.finding or not evlog.FINDING_RE.match(f):
                        continue
                    try:
                        ffd = evlog.open_subdir(bfd, f, create=False)
                    except evlog.EvLogError:
                        continue
                    try:
                        for name in os.listdir(ffd):
                            st = os.stat(name, dir_fd=ffd, follow_symlinks=False)
                            if not stat.S_ISREG(st.st_mode) or st.st_size not in sizes:
                                continue
                            try:
                                fd = evlog._open_regular(ffd, name, os.O_RDONLY)
                            except (OSError, evlog.EvLogError):
                                continue
                            try:
                                res.setdefault(_sha(_read_fd_all(fd)), []).append(f)
                            finally:
                                os.close(fd)
                    finally:
                        os.close(ffd)
            finally:
                os.close(bfd)
        finally:
            os.close(dfd)
        return res

    def bundle_rules(self):
        files = self.bundle_files()
        if files is None:
            self.reject("4", "bundle directory bundles/%s is missing (run finding-pack)" % self.finding)
            files = []
        # what each bound record lets into the bundle, by digest (a path match is not enough)
        expected, forbidden = {}, {}
        accept = {}     # action event_id -> digests that carry its out/ file outward
        # the masked derivative is the default for every class; a verbatim copy is
        # allowed only for an out/ file whose action record the operator flagged in the bind.
        flagged = {evidence_out(a).get("path"): a.get("event_id") for a in self.actions
                   if a.get("event_id") in self.verbatim and evidence_out(a).get("path")}
        actions_ids = {a.get("event_id") for a in self.actions if evidence_out(a).get("path")}
        for vid in sorted(self.verbatim - actions_ids):
            self.reject("bind", "verbatim flag names %s, which is not a bound action with an out/ file"
                        % clean(vid, 40))
        for a in self.actions:
            out, data, _ = self.c.cited(a)
            if not out.get("path") or data is None:
                continue
            runner = is_runner_record(a)
            sp = split_out(data)
            masked_hdr = sp is not None and sp[2].get("cmd_masked") == "true"
            if out.get("cmd_masked") is not True or not masked_hdr:
                forbidden[_sha(data)] = "an out/ file whose header is cmd_masked:false"
                continue
            acc = set()
            md = mask_output(data, runner)
            if md is not None:
                expected[_sha(md)] = ("masked out/", a)
                acc.add(_sha(md))
            # output over the scan cap was never fully scanned; treat it as secret
            secret = (out.get("contains_secrets") is not False or out.get("truncated") is True
                      or a.get("action_class") in ev_build.FORCE_SECRETS)
            ov = outward_verbatim(data, runner)
            if secret:
                forbidden[_sha(data)] = "a verbatim copy of contains_secrets output (mask it)"
                if ov is not None:
                    forbidden[_sha(ov)] = forbidden[_sha(data)]
                if out["path"] in flagged:
                    self.reject("secrets", "verbatim flag on %s, whose out/ file is secret-class; only the "
                                           "masked derivative may leave" % clean(a.get("event_id"), 40))
            elif out["path"] not in flagged:
                why = ("a verbatim out/ copy with no operator verbatim flag in the bind (the masked "
                       "derivative is the default for every class)")
                forbidden.setdefault(_sha(data), why)
                if ov is not None:
                    forbidden.setdefault(_sha(ov), why)
            else:
                if ov is not None:
                    expected[_sha(ov)] = ("out/", a)
                    acc.add(_sha(ov))
                if ov != data:
                    forbidden.setdefault(_sha(data), "a verbatim out/ copy whose header command was not "
                                                     "rendered for outward use; re-pack")
            accept.setdefault(a.get("event_id"), set()).update(acc)
        for cap in self.captures:
            if cap.get("event_id") in self.img_bytes:
                expected[(cap.get("img") or {}).get("sha256")] = ("img/", cap)
        seen = {}
        img_sizes = {}
        for name, data, problem, size in files:
            shown = clean(name, 80)
            if problem:
                self.reject("4", "bundle file %s: %s" % (shown, problem))
                continue
            if size > MAX_FILE_BYTES:
                self.reject("7", "bundle file %s is %d bytes (> %d)" % (shown, size, MAX_FILE_BYTES))
            h = _sha(data)
            if h in seen:
                self.reject("3", "bundle files %s and %s are byte-identical" % (clean(seen[h], 80), shown))
            seen[h] = name
            if h in forbidden:
                self.reject("secrets", "bundle file %s is %s" % (shown, forbidden[h]))
            elif h not in expected:
                self.reject("4", "bundle file %s matches no bound record's digest (unbound)" % shown)
            elif expected[h][0] == "img/":
                img_sizes[h] = size
            if self.c.key is not None and (self.c.key in data or self.c.key.hex().encode() in data.lower()):
                self.reject("secrets", "bundle file %s contains the HMAC key" % shown)
            if h not in img_sizes:
                # defence in depth that does not depend on the masker
                hits = ev_build.secret_hits(data)
                if hits:
                    self.reject("secrets", "bundle file %s matches the secret detector (%s); a human must "
                                           "mask it" % (shown, ",".join(hits)))
        if self.c.key is not None and getattr(self, "submit_raw", None) is not None:
            if self.c.key.hex().encode() in self.submit_raw.lower() or self.c.key in self.submit_raw:
                self.reject("secrets", "submit.md contains the HMAC key")
        if getattr(self, "submit_raw", None) is not None:
            hits = ev_build.secret_hits(self.submit_raw)
            if hits:
                self.reject("secrets", "submit.md matches the secret detector (%s); re-pack after masking"
                            % ",".join(hits))
        # every record rule 0 relied on must have its out/ file in the upload set
        if not files:
            self.reject("4", "bundle bundles/%s is empty; the relied-on records' out/ files must be uploaded"
                        % self.finding)
        present = set(seen)
        for claim, team, a in self.relied_actions:
            if not (accept.get(a.get("event_id")) or set()) & present:
                self.reject("4", "%s (relied on for %s, team %d) has no out/ file in the bundle"
                            % (a.get("event_id"), claim, team))
        if len(files) > MAX_FILES:
            self.reject("7", "bundle holds %d files (portal limit %d)" % (len(files), MAX_FILES))
        # rule 3 across findings: images only; one shared image is corroboration, more is a reject
        if img_sizes:
            others = self.other_bundle_hashes(set(img_sizes.values()))
            shared = [h for h in img_sizes if h in others]
            if len(shared) > 1:
                self.reject("3", "%d images also appear in other findings' bundles (%s); at most one "
                                 "corroboration image" % (len(shared), ",".join(sorted({f for h in shared for f in others[h]}))))
            elif shared:
                self.warn("one image is shared with %s; it is corroboration only" % ",".join(others[shared[0]]))
        self.out.append("  bundle: %d file(s)" % len(files))
        if flagged:
            for path, eid in sorted(flagged.items()):
                self.out.append("  VERBATIM by operator flag (bind %s, recorded operator (not authenticated) %s): %s %s"
                                % (self.bind_batch, clean(self.verbatim_by or "-", 64), eid, clean(path, 80)))
        else:
            self.out.append("  verbatim: none (every out/ file is the masked derivative)")
        for r in ("3", "7", "secrets"):
            self.evaluated.add(r)

    def rule_4_teams(self):
        if self.bfault:
            self.reject("4", "box map present but unusable (%s); teams cannot be re-derived" % self.bfault)
        for r in self.actions:
            t = (r.get("target") or {}).get("team")
            if not _is_int(t) or t not in self.teams:
                self.reject("4", "bound action %s is team %s, not in affected_teams" % (r.get("event_id"), t))
            addr = (r.get("target") or {}).get("addr")
            if self.bmap is not None and isinstance(addr, str):
                # where a box map exists the gate re-derives the team itself
                try:
                    dt, _, _ = ev_build.resolve_addr(addr, self.bmap)
                except ValueError:
                    dt = None
                if dt != t:
                    self.reject("4", "bound action %s says team %s but the box map gives %s for its address"
                                % (r.get("event_id"), t, dt))
        for r in self.captures:
            t = r.get("team")
            if not _is_int(t) or t not in self.teams:
                self.reject("4", "bound capture %s is team %s, not in affected_teams" % (r.get("event_id"), t))
        self.evaluated.add("4")

    def rule_5(self):
        ok_teams = {self.c.qualify(a)["team"] for a in self.actions if self.c.qualify(a)["ok"]}
        extra = sorted(set(self.teams) - ok_teams)
        if extra:
            self.reject("5", "affected_teams overclaims: no success record in the bound set for team(s) %s"
                        % ",".join(map(str, extra)))
        self.evaluated.add("5")

    def render_attests(self):
        relied = self.relied
        for aid in sorted(relied):
            a, rec = relied[aid]
            basis = a.get("basis") or {}
            self.out.append("  ATTEST %s operator=%s ref=%s claim=%s basis=%s lines %s (via %s)"
                            % (aid, clean(a.get("operator"), 64), rec.get("event_id"), a.get("claim"),
                               clean(basis.get("out"), 80), clean(basis.get("lines"), 20), clean(a.get("via"), 16)))
            try:
                _, ex = evlog.read_out_lines(self.evdir, basis["out"], basis["lines"])
                shown = [clean(l) for l in ex.decode("utf-8", "replace").splitlines()[:BASIS_LINES_SHOWN]]
            except Exception:
                shown = ["<basis unreadable>"]
            self.out.append(evlog.data_frame("attest %s basis, %d line(s)" % (aid, len(shown)), shown))
            tgt = rec.get("target") or {}
            if rec.get("team_source") == "hint" and not isinstance(tgt.get("addr"), str):
                # no address, so neither the gate nor a box map can re-derive this team
                self.out.append("  NOTE attest %s: ref %s team %s from hint, not re-derivable (no address)"
                                % (aid, rec.get("event_id"), tgt.get("team")))
        self.out.append("  attests=%d" % len(relied))


# ───────────────────────────── CLI ────────────────────────────────────────

HELP = __doc__


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise UsageError(message)

    def exit(self, status=0, message=None):
        raise UsageError(message or "exit requested")


def verdict(finding, n, cls=None):
    if cls is None and n == 0:
        return "EVIDENCE-CHECK: PASS %s reasons=0" % finding
    return "EVIDENCE-CHECK: REJECT %s reasons=%d%s" % (finding, max(n, 1), (" class=%s" % cls) if cls else "")


def main(argv=None):
    finding = "-"
    p = _Parser(prog="evidence-check.py", add_help=False,
                description="Pre-submission refusal gate (exit non-zero = do not submit).")
    p.add_argument("finding")
    p.add_argument("--dir", default=os.environ.get("EV_DIR") or evlog.DEFAULT_EVDIR)
    try:
        if argv is None:
            argv = sys.argv[1:]
        if any(a in ("-h", "--help") for a in argv):
            print(HELP)
            print(verdict(finding, 1, "USAGE"))
            return EXIT_USAGE
        args = p.parse_args(argv)
        if not evlog.FINDING_RE.match(args.finding):
            raise UsageError("finding id must match ^F\\d{2,3}$")
        finding = args.finding
    except UsageError as e:
        print("usage: evidence-check.py <F##> [--dir <evidence dir>]  (%s)" % clean(str(e), 200))
        print(verdict(finding, 1, "USAGE"))
        return EXIT_USAGE
    g = Gate(args.dir, finding)
    try:
        print("evidence-check %s (ledger %s)" % (finding, args.dir))
        g.run()
    except InputError as e:
        for line in g.out + g.reasons:
            print(line)
        print("ERROR input: %s" % clean(str(e), 300))
        print(verdict(finding, len(g.reasons) + 1, "ERROR"))
        return EXIT_ERROR
    except Exception as e:
        print("ERROR internal: %s %s" % (type(e).__name__, clean(str(e), 200)))
        print(verdict(finding, len(g.reasons) + 1, "ERROR"))
        return EXIT_ERROR
    for line in g.out:
        print(line)
    for line in g.c.notes:
        print("  " + line)
    for line in g.warns:
        print(line)
    missing = [r for r in RULES if r not in g.evaluated]
    for r in missing:
        g.reject(r, "rule was not evaluated; a skipped rule is a REJECT")
    for line in g.reasons:
        print(line)
    print(verdict(finding, len(g.reasons)))
    return EXIT_PASS if not g.reasons else EXIT_REJECT


if __name__ == "__main__":
    try:
        rc = main()
    except BaseException as ex:      # verdict line on every path, including KeyboardInterrupt
        if isinstance(ex, SystemExit):
            rc = ex.code if isinstance(ex.code, int) else EXIT_ERROR
            if rc == 0:
                rc = EXIT_ERROR
        else:
            rc = EXIT_ERROR
        print("ERROR internal: %s" % type(ex).__name__)
        print(verdict("-", 1, "ERROR"))
    try:
        sys.stdout.flush()
    except Exception:
        pass
    sys.exit(rc)

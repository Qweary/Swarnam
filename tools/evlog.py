#!/usr/bin/env python3
"""
evlog.py -- the ONE append primitive for the ev-v1 evidence ledger.

Every writer goes through this module: `tools/ev` (bash, via
`python3 -I <abs>/evlog.py ev-commit|append`), `tools/ev-shot` (imports it),
and the later `finding-pack.py` and `tools/c2` (import it). Nothing else in
`tools/` may take the ledger lock, compute `seq`, or compute `prev`
(`tools/tests/evidence/run.sh` counts them).

CHAIN CONVENTIONS (fixed once, here)
  * Ledger: <evdir>/EVIDENCE-LOG.jsonl, one JSON object per line, each line
    terminated by exactly one b"\\n". Lines are never edited or truncated.
  * seq: ledger-global integer, contiguous from 1.
  * event_id: "E%06d-<UTC yyyymmddTHHMMSS>Z" built from seq at append time.
  * prev: hex sha256 of the EXACT BYTES of the previous line, newline
    EXCLUDED. The first line (seq 1) carries prev = null.
  * Serialization: json.dumps(record, sort_keys=True, separators=(",", ":"),
    ensure_ascii=True). Never string interpolation.
  * Lock: flock(2) LOCK_EX on <evdir>/EVIDENCE-LOG.lock via fcntl.flock --
    NEVER fcntl.lockf (POSIX record locks do not interlock with flock(2)).
    Polled with LOCK_NB for at most LOCK_TIMEOUT_S (2 s).
  * Under the lock: read last line, validate it (newline-terminated, parses,
    known schema, integer seq) -> seq/prev -> optional finalize callback ->
    ONE write() of all newline-terminated lines -> fsync -> release.
  * Lock timeout, invalid tail, unsafe ledger file or write failure ->
    SPILL to <evdir>/EVIDENCE-LOG.spill.jsonl under its OWN lock
    (EVIDENCE-LOG.spill.lock) with prev:null, unchained:true and a
    provisional id "S<ULID>" (48-bit ms time + 80 bits from `secrets`).
  * Reconcile appends each valid spilled record under the main lock, keeps
    provisional_id, and decides "already done" by scanning the main ledger
    for that provisional_id. Spill is never rewritten. Idempotent.
  * Every file is opened relative to a directory fd with O_NOFOLLOW; new
    files are 0600 + O_EXCL, directories 0700; a ledger that is not a
    regular file is refused.

HMAC: <evdir>/.hmac-key, 32 bytes from secrets.token_bytes, 0600, created
ONLY by `evlog.py init` (O_EXCL, never overwritten). If it is absent when a
writer needs it, that is a logging fault: cmd_hmac is null. There is NO
fallback to a bare sha256. The key is never printed.

RESIDUAL (single OS user): any process running as the operator's
user, including an agent, can append a record -- including an `attest` --
that passes every structural check. This module stops malformed, chain-
breaking and caller-set-chain-field records; it does not stop a forged one.
"""

import base64
import calendar
import errno
import fcntl
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import stat
import sys
import time

# ─────────────────────────────── constants ────────────────────────────────

SCHEMA = "ev-v1"                 # the ONE schema string; consumers import it
KNOWN_SCHEMAS = frozenset([SCHEMA])

LEDGER = "EVIDENCE-LOG.jsonl"
LOCK = "EVIDENCE-LOG.lock"
SPILL = "EVIDENCE-LOG.spill.jsonl"
SPILL_LOCK = "EVIDENCE-LOG.spill.lock"
KEYFILE = ".hmac-key"
LOCK_TIMEOUT_S = 2.0
MAX_RECORD_BYTES = 4096

HERE = os.path.dirname(os.path.realpath(__file__))
DEFAULT_EVDIR = os.path.normpath(os.path.join(HERE, os.pardir, "coordination", "evidence"))

KINDS = frozenset([
    "action", "capture", "bind", "attest", "void", "clock", "observation",
    "c2_arm", "c2_intent", "c2_submit", "c2_inventory",
    "session_action", "mcp_action", "paste_issued",
])
# Kinds whose record cites a runner request and is joined to it by sw-verify
# (tools/guard/PROTOCOL.md section 9). A claim-bearing record of these kinds
# with no req_id, or with one the runner never recorded, is UNBACKED.
RUNNER_CITED_KINDS = frozenset(["action", "session_action", "mcp_action"])
# mcp_action: grammar registered (the kind is an open enum, addendum C item 5);
# its writer is deferred to s4e3 (addendum D1 cut line), see tools/ev.
RESERVED_WRITER_KINDS = frozenset(["mcp_action"])
C2_KINDS = frozenset(["c2_arm", "c2_intent", "c2_submit", "c2_inventory"])
ACTION_CLASSES = frozenset([
    "access_check", "priv_esc", "cred_recovery", "data_recovery",
    "persistence", "impact", "defacement", "verify", "c2_task",
])
RESULTS = frozenset(["success", "fail", "partial", "unknown"])
CLAIMS = frozenset([
    "root_access", "user_access", "privilege_escalation",
    "credentials_recovered", "sensitive_files_recovered",
    "credit_cards_recovered", "pii_recovered", "encrypted_db_recovered",
    "db_decrypted", "persistence_established", "change_made",
])
# Fixed indicator vocabulary (never copied from target output).
INDICATORS = frozenset([
    "admin-exec-confirmed", "credential-accepted-no-admin", "auth-rejected",
    "privileged-session-confirmed", "operator-attested",
])
IMG_MODES = frozenset(["authenticated", "public_state", "operator_desktop"])
IMG_SHOWS = frozenset(["authenticated_view", "public_state", "pre_auth", "unknown"])
C2_TASK_FIELDS = ("adapter", "server_task_id", "quest_id", "session_id",
                  "tome_digest", "params_hmac", "status_native", "ts_claim",
                  "ts_complete")

# Fields only this module may set.
CHAIN_FIELDS = frozenset(["seq", "prev", "event_id", "unchained",
                          "provisional_id", "invalid", "invalid_reason",
                          "spill_reason", "reconciled_ts"])
# batch_id is assigned only by append(batch=True); a caller record carrying one is refused
# like a chain field. The exception is the two adapter kinds whose own schema REQUIRES a
# batch_id: theirs names the adapter's batch, not a ledger batch, and nothing groups by it.
_CALLER_BATCH_KINDS = frozenset(["c2_intent", "c2_submit"])

UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z\Z")
_CROCK = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
EVENT_ID_RE = re.compile(r"^E(\d{6,})-\d{8}T\d{6}Z\Z")
PROV_ID_RE = re.compile(r"^S[0-9A-HJKMNP-TV-Z]{26}\Z")
BATCH_ID_RE = re.compile(r"^B(\d{6,}-\d{8}T\d{6}Z|S[0-9A-HJKMNP-TV-Z]{26})\Z")
FINDING_RE = re.compile(r"^F\d{2,3}\Z")
HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
# The runner's receipt id (tools/guard/PROTOCOL.md section 3, swcommon.REQ_ID_RE).
REQ_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}\Z")
# ev's run id, carried to the runner START as run_id (design 5.7: one START per run_id).
RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
LINES_RE = re.compile(r"^(\d+)-(\d+)\Z")

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)


class EvLogError(Exception):
    """A logging fault. `reason` is a short token used in EV-LOG-FAIL."""

    def __init__(self, reason, detail=""):
        super().__init__("%s %s" % (reason, detail))
        self.reason = reason
        self.detail = detail


# ─────────────────────────────── small helpers ────────────────────────────

def utc_now(frac=False):
    t = time.time()
    s = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t))
    if frac:
        s += ".%03d" % int((t % 1) * 1000)
    return s + "Z"


def _stamp():
    return time.strftime("%Y%m%dT%H%M%S", time.gmtime()) + "Z"


def is_ref_id(s):
    return isinstance(s, str) and bool(EVENT_ID_RE.match(s) or PROV_ID_RE.match(s))


_ulid_last = [0, 0]


def ulid():
    """26-char Crockford ULID: 48-bit ms timestamp + 80 bits from `secrets`.
    Monotonic within one process (same ms -> random part incremented)."""
    ms = int(time.time() * 1000)
    if ms == _ulid_last[0]:
        rnd = (_ulid_last[1] + 1) & ((1 << 80) - 1)
    else:
        rnd = secrets.randbits(80)
    _ulid_last[0], _ulid_last[1] = ms, rnd
    n = (ms << 80) | rnd
    out = []
    for _ in range(26):
        out.append(_CROCK[n & 31])
        n >>= 5
    return "".join(reversed(out))


def serialize(record):
    """The ONLY serializer for ledger lines. Keys beginning with "_"
    are writer-private scratch and are never persisted."""
    record = {k: v for k, v in record.items() if not k.startswith("_")}
    return json.dumps(record, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode("ascii")


def line_hash(line_bytes):
    """prev convention: sha256 of the line's bytes, newline excluded."""
    if line_bytes.endswith(b"\n"):
        line_bytes = line_bytes[:-1]
    return hashlib.sha256(line_bytes).hexdigest()


def sha256_fd(fd):
    h = hashlib.sha256()
    os.lseek(fd, 0, os.SEEK_SET)
    while True:
        b = os.read(fd, 1 << 20)
        if not b:
            break
        h.update(b)
    return h.hexdigest()


# ─────────────────────────────── file safety ───────────────────────

def open_evdir(evdir, create=True):
    """Return an fd for the evidence directory; refuses a symlinked final
    component. Creates it 0700 if absent and create=True."""
    evdir = os.path.abspath(evdir)
    if create and not os.path.lexists(evdir):
        try:
            os.makedirs(evdir, mode=0o700, exist_ok=True)
        except OSError as e:
            raise EvLogError("evdir-uncreatable", str(e.errno))
    try:
        fd = os.open(evdir, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
    except OSError as e:
        raise EvLogError("evdir-unusable", errno.errorcode.get(e.errno, str(e.errno)))
    return fd


def open_subdir(dirfd, name, create=True):
    try:
        if create:
            try:
                os.mkdir(name, 0o700, dir_fd=dirfd)
            except FileExistsError:
                pass
        return os.open(name, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC,
                       dir_fd=dirfd)
    except OSError as e:
        raise EvLogError("subdir-unusable", "%s %s" % (name, errno.errorcode.get(e.errno, e.errno)))


def _open_regular(dirfd, name, flags, create=False):
    """Open `name` under dirfd with O_NOFOLLOW; create 0600 O_EXCL when
    absent and create=True; refuse anything that is not a regular file."""
    base = flags | _O_NOFOLLOW | _O_CLOEXEC
    try:
        fd = os.open(name, base, dir_fd=dirfd)
    except FileNotFoundError:
        if not create:
            raise
        try:
            fd = os.open(name, base | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=dirfd)
        except FileExistsError:
            fd = os.open(name, base, dir_fd=dirfd)
    except OSError as e:
        if e.errno == errno.ELOOP:
            raise EvLogError("unsafe-file", "%s is a symlink" % name)
        raise
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise EvLogError("unsafe-file", "%s is not a regular file" % name)
    return fd


def create_new_file(dirfd, name, data):
    """Create `name` 0600 O_EXCL O_NOFOLLOW and write `data` fully."""
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC,
                 0o600, dir_fd=dirfd)
    try:
        _write_all(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_all(fd, data):
    view = memoryview(data)
    while view:
        n = os.write(fd, view)
        view = view[n:]


# ─────────────────────────────── HMAC key ─────────────────────────────────

def init_key(evdir):
    """Create the key once (0600, O_EXCL). Never overwrites. Returns True if
    created, False if it already existed."""
    dfd = open_evdir(evdir)
    try:
        try:
            create_new_file(dfd, KEYFILE, secrets.token_bytes(32))
            return True
        except FileExistsError:
            return False
    finally:
        os.close(dfd)


def load_key(evdir):
    """Return the key bytes or raise EvLogError('hmac-key-absent'|...).
    Never creates it."""
    try:
        dfd = open_evdir(evdir, create=False)
    except EvLogError:
        raise EvLogError("hmac-key-absent", "evdir unusable")
    try:
        try:
            fd = _open_regular(dfd, KEYFILE, os.O_RDONLY)
        except FileNotFoundError:
            raise EvLogError("hmac-key-absent")
        except OSError as e:
            raise EvLogError("hmac-key-unreadable", str(e.errno))
        try:
            st = os.fstat(fd)
            if st.st_mode & 0o077:
                raise EvLogError("hmac-key-mode", "key is group/other accessible")
            key = os.read(fd, 64)
        finally:
            os.close(fd)
    finally:
        os.close(dfd)
    if len(key) != 32:
        raise EvLogError("hmac-key-invalid")
    return key


def keyed_digest(key, data):
    if isinstance(data, str):
        data = data.encode("utf-8", "surrogateescape")
    return hmac.new(key, data, hashlib.sha256).hexdigest()


# ─────────────────────────────── validation ────────────────────────

def _req(rec, field, pred, why, errs):
    if field not in rec:
        errs.append("missing:%s" % field)
    elif not pred(rec[field]):
        errs.append("bad:%s(%s)" % (field, why))


def _opt(rec, field, pred, why, errs):
    if field in rec and not pred(rec[field]):
        errs.append("bad:%s(%s)" % (field, why))


_is_str = lambda v: isinstance(v, str) and v != ""
_is_int = lambda v: isinstance(v, int) and not isinstance(v, bool)
_is_utc = lambda v: isinstance(v, str) and bool(UTC_RE.match(v))
_is_utc_or_null = lambda v: v is None or _is_utc(v)
_is_claim_or_null = lambda v: v is None or v in CLAIMS     # the STRING "null" fails
_is_team = lambda v: v is None or _is_int(v)
_is_refs = lambda v: isinstance(v, list) and len(v) > 0 and all(is_ref_id(x) for x in v)
_is_str_or_null = lambda v: v is None or isinstance(v, str)
_is_hex_or_null = lambda v: v is None or (isinstance(v, str) and bool(HEX64_RE.match(v)))
_is_hex = lambda v: isinstance(v, str) and bool(HEX64_RE.match(v))
_is_req_id = lambda v: isinstance(v, str) and bool(REQ_ID_RE.match(v))
_is_run_id = lambda v: isinstance(v, str) and bool(RUN_ID_RE.match(v))

# Closed-schema grammars (every key of every kind has one; an undeclared key is invalid).
LABEL_RE = re.compile(r"^[A-Za-z0-9._-]{1,32}\Z")          # agent / operator / host / source labels
_TOKEN_RE = re.compile(r"^[a-z0-9][a-z0-9_:.-]{0,63}\Z")    # fault and reason tokens the code mints
_PARSER_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}@[0-9]{1,4}\Z")
_TEXT_RE = re.compile(r"^[^\x00-\x1f\x7f-\x9f\u2028\u2029]*\Z")
_is_label = lambda v: isinstance(v, str) and bool(LABEL_RE.match(v))
_is_label_or_null = lambda v: v is None or _is_label(v)
_is_bool = lambda v: isinstance(v, bool)
_is_tokens = lambda v: isinstance(v, list) and all(isinstance(x, str) and _TOKEN_RE.match(x) for x in v)
_is_labels = lambda v: isinstance(v, list) and all(_is_label(x) for x in v)


def _is_text(cap, nullable=True):
    return lambda v: (nullable and v is None) or (isinstance(v, str) and len(v) <= cap and bool(_TEXT_RE.match(v)))


def _is_addr_or_net(v):
    """A canonical IPv4 address or IPv4 network, spelled exactly as ipaddress spells it."""
    if v is None:
        return True
    if not isinstance(v, str):
        return False
    try:
        return str(ipaddress.ip_network(v, strict=True)) == v or str(ipaddress.IPv4Address(v)) == v
    except ValueError:
        return False


_TARGET_KEYS = {"team": _is_team, "host": _is_label_or_null, "ip_ref": lambda v: v is None or (
    isinstance(v, str) and bool(re.match(r"^t[0-9]{1,4}\.[0-9]{1,3}\Z", v))), "addr": _is_addr_or_net,
    "service": _is_label_or_null}


def _closed(v, grammar):
    """True when dict `v` has only keys declared in `grammar` and each value matches its grammar."""
    return isinstance(v, dict) and all(k in grammar and grammar[k](x) for k, x in v.items())


def _check_target(v):
    return isinstance(v, dict) and "team" in v and _closed(v, _TARGET_KEYS)


_OUT_KEYS = {"path": lambda v: isinstance(v, str) and bool(re.match(r"^out/[^/\x00-\x1f\x7f]+\Z", v)),
             "sha256": _is_hex_or_null, "bytes": _is_int,
             "lines": lambda v: v is None or (isinstance(v, str) and bool(LINES_RE.match(v))),
             "excerpt_hmac": _is_hex_or_null, "contains_secrets": _is_bool, "cmd_masked": _is_bool,
             "truncated": _is_bool}


def _check_out(v):
    if v is None:
        return True
    return isinstance(v, dict) and "path" in v and "sha256" in v and _closed(v, _OUT_KEYS)


_OUT_PATH = lambda v: isinstance(v, str) and bool(re.match(r"^out/[^/\x00-\x1f\x7f]+\Z", v))
# A plain byte file under out/ (runner mode: the stderr file).
_FILE_KEYS = {"path": _OUT_PATH, "sha256": _is_hex_or_null, "bytes": _is_int}


def _check_file(v):
    return isinstance(v, dict) and "path" in v and "sha256" in v and _closed(v, _FILE_KEYS)


# A citation of stored runner output segments (A6.3): segments from..to of one
# stream of one request, fetched whole from the runner into `path`.
_SEG_KEYS = {"stream": lambda v: v in ("out", "resp"), "from": lambda v: _is_int(v) and v >= 1,
             "to": lambda v: _is_int(v) and v >= 1, "path": _OUT_PATH, "sha256": _is_hex,
             "bytes": _is_int}


def _check_segments(v):
    return (isinstance(v, dict) and all(k in v for k in ("stream", "from", "to", "path", "sha256", "bytes"))
            and _closed(v, _SEG_KEYS) and v["to"] >= v["from"])


_C2_TASK_KEYS = {k: _is_text(256) for k in C2_TASK_FIELDS}


def _check_c2(v):
    return isinstance(v, dict) and all(k in v for k in C2_TASK_FIELDS) and _closed(v, _C2_TASK_KEYS)


_IMG_KEYS = {
    "path": lambda v: isinstance(v, str) and bool(re.match(r"^img/[^/\x00-\x1f\x7f]+\Z", v)),
    "sha256": _is_hex_or_null, "bytes": _is_int,
    "phash": lambda v: v is None or (isinstance(v, str) and bool(re.match(r"^[0-9a-f]{16}\Z", v))),
    "mode": lambda v: v in IMG_MODES, "shows": lambda v: v in IMG_SHOWS,
    "session_ref": lambda v: v is None or is_ref_id(v),
    "url": lambda v: v is None or (isinstance(v, str) and len(v) <= 512 and bool(re.match(r"^\S+\Z", v))),
    "final_url": lambda v: v is None or (isinstance(v, str) and len(v) <= 512 and bool(re.match(r"^\S+\Z", v))),
    "http_status": lambda v: v is None or _is_int(v), "title": _is_text(256),
    "source_mtime_utc": _is_utc_or_null, "render": _is_bool,
    "render_of": lambda v: v is None or is_ref_id(v),
}
_BASIS_KEYS = {"out": lambda v: isinstance(v, str) and bool(re.match(r"^out/[^/\x00-\x1f\x7f]+\Z", v)),
               "lines": lambda v: isinstance(v, str) and bool(LINES_RE.match(v)),
               "excerpt_hmac": lambda v: v is not None and _is_hex_or_null(v)}
_is_batch_id = lambda v: isinstance(v, str) and bool(BATCH_ID_RE.match(v))

# Closed schema: EVERY key of every kind, with its grammar. validate() refuses a record that
# carries a key not declared for its kind (record-invalid -> spill), so a reader never sees a
# field no grammar has checked. Chain fields are declared once, in _CHAIN_GRAMMAR.
_ANY_KIND_KEYS = {"log_faults": _is_tokens}     # finalize-failed may be added to any kind
_KIND_KEYS = {
    "action": {
        "action_class": lambda v: v in ACTION_CLASSES, "ts_start": _is_utc, "ts_end": _is_utc_or_null,
        "operator": _is_label_or_null, "agent": _is_label_or_null, "target": _check_target,
        "result": lambda v: v in RESULTS, "indicator": lambda v: v is None or v in INDICATORS,
        "claim": _is_claim_or_null, "rc": lambda v: v is None or _is_int(v),
        "cmd_ref": _is_label, "cmd_hmac": _is_hex_or_null,
        "parser": lambda v: v is None or (isinstance(v, str) and bool(_PARSER_ID_RE.match(v))),
        "out": _check_out, "tags": _is_labels, "interrupted": _is_bool, "team_hint_conflict": _is_bool,
        "team_source": lambda v: v == "hint", "provenance": lambda v: v == "c2-implant-reported",
        "c2": _check_c2,
        # runner mode (design 5.7, PROTOCOL 9): the receipt req_id, ev's run_id, the
        # header file (gate/bundle format) and the stderr file. `out` is then stdout only.
        "req_id": _is_req_id, "run_id": _is_run_id, "hdr": _check_out, "err": _check_file,
    },
    "capture": {"parent": lambda v: v is None or is_ref_id(v), "ts": _is_utc, "team": _is_team,
                "host": _is_label_or_null, "img": lambda v: isinstance(v, dict) and _closed(v, _IMG_KEYS)},
    "bind": {"finding": lambda v: isinstance(v, str) and bool(FINDING_RE.match(v)), "refs": _is_refs,
             "ts": _is_utc, "claim": _is_claim_or_null,
             "verbatim": lambda v: isinstance(v, list) and all(isinstance(x, str) and is_ref_id(x) for x in v),
             "affected_teams": lambda v: isinstance(v, list) and all(_is_int(x) for x in v),
             "operator": _is_label_or_null, "submit_sha256": _is_hex_or_null},
    "attest": {"ref": lambda v: is_ref_id(v), "result": lambda v: v == "success",
               "claim": lambda v: v in CLAIMS, "operator": _is_label, "via": lambda v: v == "tty",
               "ts": _is_utc, "basis": lambda v: isinstance(v, dict) and _closed(v, _BASIS_KEYS)},
    "void": {"refs": _is_refs, "reason": _is_text(200, nullable=False), "ts": _is_utc},
    "clock": {"ts": _is_utc, "remote_utc": _is_utc_or_null,
              "skew_s": lambda v: v is None or (isinstance(v, (int, float)) and not isinstance(v, bool)),
              "source": _is_label, "req_id": _is_req_id, "source_addr": _is_addr_or_net,
              "tried": _is_tokens},
    "observation": {"ts": _is_utc},
    "c2_arm": {"operator": _is_label, "ts": _is_utc, "expires": _is_utc, "adapter": _is_label,
               "mode": lambda v: v == "task"},
    "c2_intent": {"confirmation_id": _is_text(128, False), "tome_id": _is_text(128, False),
                  "tome_digest": _is_text(128, False), "params_hmac": _is_text(128, False),
                  "batch_id": _is_batch_id, "target_session_ids": lambda v: isinstance(v, list),
                  "resolved": lambda v: isinstance(v, list), "gate_ref": lambda v: is_ref_id(v),
                  "derived_from": lambda v: True},
    "c2_submit": {"confirmation_id": _is_text(128, False), "batch_id": _is_batch_id,
                  "arming_ref": lambda v: is_ref_id(v), "server_task_ids": lambda v: isinstance(v, list),
                  "quest_id": _is_text(128, False), "claim_window": _is_text(128, False), "ts_submit": _is_utc,
                  "submitted_by": lambda v: v in ("operator", "agent-armed")},
    "c2_inventory": {"adapter": _is_label, "ts": _is_utc, "op": lambda v: v in ("read-inventory", "list-sessions"),
                     "snapshot": lambda v: isinstance(v, dict), "counts": lambda v: isinstance(v, dict),
                     "schema_snapshot_digest": _is_text(128, False)},
}
_CITED_KEYS = {
    "action_class": lambda v: v in ACTION_CLASSES, "ts_start": _is_utc, "ts_end": _is_utc_or_null,
    "ts_cited": _is_utc, "operator": _is_label_or_null, "agent": _is_label_or_null,
    "target": _check_target, "result": lambda v: v in RESULTS,
    "indicator": lambda v: v is None or v in INDICATORS, "claim": _is_claim_or_null,
    "req_id": _is_req_id, "run_id": _is_run_id, "segments": _check_segments,
    "input_idx": lambda v: _is_int(v) and v >= 0, "cmd_ref": _is_label, "cmd_hmac": _is_hex_or_null,
    "parser": lambda v: v is None, "tags": _is_labels, "team_hint_conflict": _is_bool,
    "team_source": lambda v: v == "hint", "start_source": lambda v: v in ("ev-index", "cited"),
}
_KIND_KEYS["session_action"] = dict(_CITED_KEYS)
_KIND_KEYS["mcp_action"] = dict(_CITED_KEYS, tool=_is_text(128), channel=_is_label)
_KIND_KEYS["paste_issued"] = {"ts": _is_utc, "req_id": _is_req_id, "digest": _is_hex, "bytes": _is_int,
                              "agent": _is_label_or_null}
_CHAIN_GRAMMAR = {
    "seq": lambda v: _is_int(v) and v >= 1, "prev": _is_hex_or_null,
    "event_id": lambda v: isinstance(v, str) and bool(EVENT_ID_RE.match(v)), "unchained": lambda v: v is True,
    "provisional_id": lambda v: isinstance(v, str) and bool(PROV_ID_RE.match(v)), "invalid": lambda v: v is True,
    "invalid_reason": _is_text(400, False), "spill_reason": _is_text(200, False),
    "reconciled_ts": _is_utc, "batch_id": _is_batch_id,
}


def declared_keys():
    """Every record key with a grammar, top level and nested (for the static test)."""
    ks = set(CHAIN_FIELDS) | {"batch_id", "kind", "schema"} | set(_ANY_KIND_KEYS)
    for g in list(_KIND_KEYS.values()) + [_TARGET_KEYS, _OUT_KEYS, _IMG_KEYS, _BASIS_KEYS, _C2_TASK_KEYS,
                                          _FILE_KEYS, _SEG_KEYS]:
        ks |= set(g)
    return ks


def validate(rec, allow_chain_fields=False):
    """Return a list of error tokens; empty list means valid."""
    errs = []
    if not isinstance(rec, dict):
        return ["not-an-object"]
    if not allow_chain_fields:
        bad = sorted(CHAIN_FIELDS.intersection(rec))
        if "batch_id" in rec and rec.get("kind") not in _CALLER_BATCH_KINDS:
            bad.append("batch_id")
        if bad:
            errs.append("caller-set-chain-field:%s" % ",".join(bad))
    if rec.get("schema", SCHEMA) != SCHEMA:
        errs.append("bad:schema")
    kind = rec.get("kind")
    if kind not in KINDS:          # exact match: "Action" / "action " are unknown
        errs.append("bad:kind")
        return errs
    if kind == "action":
        _req(rec, "action_class", lambda v: v in ACTION_CLASSES, "enum", errs)
        _req(rec, "ts_start", _is_utc, "utc", errs)
        _req(rec, "ts_end", _is_utc_or_null, "utc", errs)
        _req(rec, "target", _check_target, "target", errs)
        _req(rec, "result", lambda v: v in RESULTS, "enum", errs)
        _req(rec, "claim", _is_claim_or_null, "enum-or-null", errs)
        _req(rec, "rc", lambda v: v is None or _is_int(v), "int-or-null", errs)
        _opt(rec, "indicator", lambda v: v is None or v in INDICATORS, "vocab", errs)
        _opt(rec, "batch_id", lambda v: isinstance(v, str) and bool(BATCH_ID_RE.match(v)), "id", errs)
        _opt(rec, "cmd_hmac", _is_hex_or_null, "hex", errs)
        _opt(rec, "out", _check_out, "out", errs)
        _opt(rec, "tags", lambda v: isinstance(v, list) and all(isinstance(x, str) for x in v), "list", errs)
        _opt(rec, "interrupted", lambda v: isinstance(v, bool), "bool", errs)
        if rec.get("interrupted") is True:
            if rec.get("rc") is not None:
                errs.append("bad:rc(interrupted-needs-null)")
            if rec.get("result") != "unknown":
                errs.append("bad:result(interrupted-needs-unknown)")
        if rec.get("action_class") == "c2_task":
            _req(rec, "provenance", lambda v: v == "c2-implant-reported", "c2", errs)
            _req(rec, "c2", _check_c2, "c2-fields", errs)
    elif kind == "capture":
        _req(rec, "parent", lambda v: v is None or is_ref_id(v), "id-or-null", errs)
        _req(rec, "ts", _is_utc, "utc", errs)
        _opt(rec, "team", _is_team, "int-or-null", errs)

        def img_ok(v):
            return (isinstance(v, dict) and _is_str(v.get("path"))
                    and _is_hex_or_null(v.get("sha256"))
                    and v.get("mode") in IMG_MODES
                    and v.get("shows", "unknown") in IMG_SHOWS
                    and (v.get("session_ref") is None or is_ref_id(v.get("session_ref")))
                    and (v.get("http_status") is None or _is_int(v.get("http_status"))))
        _req(rec, "img", img_ok, "img", errs)
    elif kind == "bind":
        _req(rec, "finding", lambda v: isinstance(v, str) and bool(FINDING_RE.match(v)), "F##", errs)
        _req(rec, "refs", _is_refs, "ids", errs)
        _req(rec, "ts", _is_utc, "utc", errs)
        _opt(rec, "claim", _is_claim_or_null, "enum-or-null", errs)
        # the operator's per-finding verbatim flag (event ids whose out/ file is bundled
        # verbatim instead of the masked derivative). Absent or empty = masked for every file.
        _opt(rec, "verbatim", lambda v: isinstance(v, list) and all(isinstance(x, str) and is_ref_id(x) for x in v)
             and len(set(v)) == len(v), "ids", errs)
    elif kind == "attest":
        _req(rec, "ref", is_ref_id, "id", errs)
        _req(rec, "result", lambda v: v == "success", "success-only", errs)
        _req(rec, "claim", lambda v: v in CLAIMS, "enum", errs)
        _req(rec, "operator", _is_str, "nonempty", errs)
        _req(rec, "ts", _is_utc, "utc", errs)
        _req(rec, "basis", lambda v: isinstance(v, dict) and _is_str(v.get("out"))
             and isinstance(v.get("lines"), str) and bool(LINES_RE.match(v["lines"]))
             and _is_hex_or_null(v.get("excerpt_hmac")) and v.get("excerpt_hmac") is not None,
             "basis", errs)
    elif kind == "void":
        _req(rec, "refs", _is_refs, "ids", errs)
        _req(rec, "reason", _is_str, "nonempty", errs)
        _req(rec, "ts", _is_utc, "utc", errs)
    elif kind == "clock":
        _req(rec, "ts", _is_utc, "utc", errs)
        _req(rec, "remote_utc", _is_utc_or_null, "utc-or-null", errs)
        _opt(rec, "skew_s", lambda v: v is None or (isinstance(v, (int, float)) and not isinstance(v, bool)), "num", errs)
    elif kind == "observation":
        _req(rec, "ts", _is_utc, "utc", errs)        # reserved for the feed arc
    elif kind in ("session_action", "mcp_action"):
        # a citation of stored runner output: always bound to a request, never a
        # parser verdict in slice 1 (result unknown unless attested)
        _req(rec, "action_class", lambda v: v in ACTION_CLASSES, "enum", errs)
        _req(rec, "ts_start", _is_utc, "utc", errs)
        _req(rec, "ts_cited", _is_utc, "utc", errs)
        _req(rec, "target", _check_target, "target", errs)
        _req(rec, "result", lambda v: v in RESULTS, "enum", errs)
        _req(rec, "claim", _is_claim_or_null, "enum-or-null", errs)
        _req(rec, "req_id", _is_req_id, "req-id", errs)
        _req(rec, "segments", _check_segments, "segments", errs)
        if kind == "mcp_action" and (rec.get("segments") or {}).get("stream") != "resp":
            errs.append("bad:segments(mcp-needs-resp)")
        if kind == "session_action" and (rec.get("segments") or {}).get("stream") != "out":
            errs.append("bad:segments(session-needs-out)")
        if rec.get("result") == "success":
            errs.append("bad:result(no-parser-for-citations)")
    elif kind == "paste_issued":
        _req(rec, "ts", _is_utc, "utc", errs)
        _req(rec, "req_id", _is_req_id, "req-id", errs)
        _req(rec, "digest", _is_hex, "hex", errs)
        _req(rec, "bytes", _is_int, "int", errs)
    elif kind == "c2_arm":
        _req(rec, "operator", _is_str, "nonempty", errs)
        _req(rec, "ts", _is_utc, "utc", errs)
        _req(rec, "expires", _is_utc, "utc", errs)
        _req(rec, "adapter", _is_str, "nonempty", errs)
        _req(rec, "mode", lambda v: v == "task", "task", errs)
    elif kind == "c2_intent":
        for f in ("confirmation_id", "tome_id", "tome_digest", "params_hmac"):
            _req(rec, f, _is_str, "nonempty", errs)
        _req(rec, "batch_id", lambda v: isinstance(v, str) and bool(BATCH_ID_RE.match(v)), "id", errs)
        _req(rec, "target_session_ids", lambda v: isinstance(v, list), "list", errs)
        _req(rec, "resolved", lambda v: isinstance(v, list) and all(
            isinstance(x, dict) and _is_team(x.get("team")) for x in v), "list", errs)
        _req(rec, "gate_ref", is_ref_id, "id", errs)
        _req(rec, "derived_from", lambda v: True, "any", errs)
    elif kind == "c2_submit":
        _req(rec, "confirmation_id", _is_str, "nonempty", errs)
        _req(rec, "batch_id", lambda v: isinstance(v, str) and bool(BATCH_ID_RE.match(v)), "id", errs)
        _req(rec, "arming_ref", is_ref_id, "id", errs)
        _req(rec, "server_task_ids", lambda v: isinstance(v, list), "list", errs)
        _req(rec, "quest_id", _is_str, "nonempty", errs)
        _req(rec, "claim_window", _is_str, "nonempty", errs)
        _req(rec, "ts_submit", _is_utc, "utc", errs)
        _req(rec, "submitted_by", lambda v: v in ("operator", "agent-armed"), "enum", errs)
    elif kind == "c2_inventory":
        _req(rec, "adapter", _is_str, "nonempty", errs)
        _req(rec, "ts", _is_utc, "utc", errs)
        _req(rec, "op", lambda v: v in ("read-inventory", "list-sessions"), "enum", errs)
        _req(rec, "snapshot", lambda v: isinstance(v, dict) and _is_str(v.get("path"))
             and _is_hex_or_null(v.get("sha256")) and _is_int(v.get("bytes")), "snapshot", errs)
        _req(rec, "counts", lambda v: isinstance(v, dict) and _is_int(v.get("sessions"))
             and _is_int(v.get("hosts")), "counts", errs)
        _req(rec, "schema_snapshot_digest", _is_str, "nonempty", errs)
    # closed schema: every key is declared for this kind and matches its grammar
    declared = _KIND_KEYS[kind]
    for k in sorted(rec):
        if k.startswith("_") or k in ("kind", "schema"):
            continue                    # "_" keys are writer-private scratch; serialize() drops them
        v = rec[k]
        if k in declared:
            ok = declared[k](v)
        elif k in _ANY_KIND_KEYS:
            ok = _ANY_KIND_KEYS[k](v)
        elif k in _CHAIN_GRAMMAR:
            if not allow_chain_fields:
                continue                # already refused above as caller-set-chain-field
            ok = _CHAIN_GRAMMAR[k](v)
        else:
            errs.append("undeclared:%s" % k[:32])
            continue
        if not ok:
            errs.append("bad:%s(grammar)" % k[:32])
    return errs


# ─────────────────────────────── locking ──────────────────────────────────

def _acquire(dirfd, name, timeout):
    """flock(2) LOCK_EX with a polled timeout. Returns fd or None on timeout."""
    fd = _open_regular(dirfd, name, os.O_RDWR, create=True)
    deadline = time.monotonic() + timeout
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BlockingIOError:
            if time.monotonic() >= deadline:
                os.close(fd)
                return None
            time.sleep(0.005 + secrets.randbelow(10) / 1000.0)


def _release(fd):
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


# ─────────────────────────────── ledger tail ──────────────────────────────

def _read_tail(fd):
    """Return (last_line_bytes or None, file_size). Reads backwards."""
    size = os.fstat(fd).st_size
    if size == 0:
        return None, 0
    chunk = 8192
    pos = size
    buf = b""
    while pos > 0:
        step = min(chunk, pos)
        pos -= step
        os.lseek(fd, pos, os.SEEK_SET)
        buf = os.read(fd, step) + buf
        # need a newline strictly before the final byte
        idx = buf.rfind(b"\n", 0, len(buf) - 1)
        if idx >= 0:
            return buf[idx + 1:], size
        if len(buf) > 1 << 20:
            break
    return buf, size


def _tail_state(fd):
    """Validate the tail. Returns (last_seq, prev_for_next).
    Raises EvLogError('ledger-tail-invalid')."""
    last, size = _read_tail(fd)
    if last is None:
        return 0, None
    if not last.endswith(b"\n"):
        raise EvLogError("ledger-tail-invalid", "no trailing newline")
    try:
        obj = json.loads(last[:-1].decode("ascii"))
    except Exception:
        raise EvLogError("ledger-tail-invalid", "unparseable")
    if not isinstance(obj, dict) or obj.get("schema") not in KNOWN_SCHEMAS:
        raise EvLogError("ledger-tail-invalid", "unknown schema")
    seq = obj.get("seq")
    if not _is_int(seq) or seq < 1:
        raise EvLogError("ledger-tail-invalid", "bad seq")
    return seq, line_hash(last)


# ─────────────────────────────── append ───────────────────────────────────

class AppendResult(object):
    """status: 'ledger' (all valid records chained), 'spill' (some or all
    spilled), 'none' (nothing written anywhere). ids: one per input record
    (event_id, provisional_id, or None). reason: first fault token or ''."""

    def __init__(self):
        self.status = "none"
        self.ids = []
        self.reason = ""
        self.batch_id = None
        self.faults = []
        self.records = []

    def __repr__(self):
        return "AppendResult(%s,%s,%s)" % (self.status, self.ids, self.reason)


def _prepare(records):
    out = []
    for r in records:
        r = dict(r)
        errs = validate(r)
        r.setdefault("schema", SCHEMA)
        out.append((r, errs))
    return out


def append(records, evdir=None, timeout=LOCK_TIMEOUT_S, batch=False, finalize=None,
           _internal=False):
    """Append `records` (list of dicts) as one batch.

    batch=True assigns one batch_id to every record (B<first seq>-<stamp>Z
    in the ledger, BS<ULID> when spilled).
    finalize(assign, recs) is called once, under whichever lock the batch
    lands under, with assign = {"where": "ledger"|"spill", "ids": [...],
    "batch_id": str|None, "seqs": [...]|None} and the record dicts being
    written (in order). It returns a list (one per record) of dicts merged
    into the records, or raises (then each record
    gets log_faults+=["finalize-failed"], result forced "unknown" on actions).

    Never raises for logging faults; inspect the returned AppendResult.
    """
    evdir = evdir or os.environ.get("EV_DIR") or DEFAULT_EVDIR
    res = AppendResult()
    prepared = _prepare(records) if not _internal else [(dict(r), []) for r in records]
    valid = [r for r, e in prepared if not e]
    invalid = [(r, e) for r, e in prepared if e]
    try:
        dfd = open_evdir(evdir)
    except EvLogError as e:
        res.reason = e.reason
        res.ids = [None] * len(records)
        return res
    try:
        id_by_obj = {}
        ledger_reason = ""
        if valid:
            try:
                ids = _append_ledger(dfd, valid, timeout, batch, finalize, res)
                for r, i in zip(valid, ids):
                    id_by_obj[id(r)] = i
            except EvLogError as e:
                ledger_reason = e.reason
                res.faults.append(e.reason)
                for r in valid:
                    r.setdefault("spill_reason", e.reason)
                ids = _append_spill(dfd, valid, batch, finalize, res, invalid=False)
                for r, i in zip(valid, ids):
                    id_by_obj[id(r)] = i
        if invalid:
            res.faults.append("record-invalid")
            recs = []
            for r, e in invalid:
                r = {k: v for k, v in r.items() if k not in CHAIN_FIELDS} if not _internal else r
                r["invalid"] = True
                r["invalid_reason"] = ";".join(e)[:400]
                r["spill_reason"] = "record-invalid"
                recs.append(r)
            ids = _append_spill(dfd, recs, False, None, res, invalid=True)
            for (r0, _), i in zip(invalid, ids):
                id_by_obj[id(r0)] = i
        res.ids = [id_by_obj.get(id(r)) for r, _ in prepared]
        if all(i is None for i in res.ids):
            res.status = "none"
        elif ledger_reason or invalid or any(i is None or PROV_ID_RE.match(i or "") for i in res.ids):
            res.status = "spill"
        else:
            res.status = "ledger"
        res.reason = res.faults[0] if res.faults else ""
        return res
    finally:
        os.close(dfd)


def _apply_finalize(finalize, assign, recs, res):
    if finalize is None:
        return
    try:
        patches = finalize(assign, recs)
        for r, p in zip(recs, patches or []):
            if p:
                r.update(p)
    except Exception as e:  # finalize is caller code; never let it block the append
        res.faults.append("finalize-failed")
        for r in recs:
            r.setdefault("log_faults", []).append("finalize-failed")
            if r.get("kind") in RUNNER_CITED_KINDS:
                r["result"] = "unknown"


def _append_ledger(dfd, recs, timeout, batch, finalize, res):
    lfd = _acquire(dfd, LOCK, timeout)
    if lfd is None:
        raise EvLogError("lock-timeout")
    try:
        try:
            gfd = _open_regular(dfd, LEDGER, os.O_RDWR | os.O_APPEND, create=True)
        except EvLogError:
            raise
        except OSError as e:
            raise EvLogError("ledger-unopenable", errno.errorcode.get(e.errno, str(e.errno)))
        try:
            last_seq, prev = _tail_state(gfd)
            stamp = _stamp()
            seqs = list(range(last_seq + 1, last_seq + 1 + len(recs)))
            ids = ["E%06d-%s" % (s, stamp) for s in seqs]
            batch_id = ("B%06d-%s" % (seqs[0], stamp)) if batch else None
            _apply_finalize(finalize, {"where": "ledger", "ids": ids, "batch_id": batch_id,
                                       "seqs": seqs}, recs, res)
            lines = []
            written = []
            for r, s, i in zip(recs, seqs, ids):
                r = dict(r)
                r.pop("unchained", None)
                if batch_id:
                    r["batch_id"] = batch_id
                r["schema"] = SCHEMA
                r["seq"] = s
                r["event_id"] = i
                r["prev"] = prev
                line = serialize(r)
                if len(line) + 1 > MAX_RECORD_BYTES:
                    raise EvLogError("record-oversize", i)
                lines.append(line)
                prev = line_hash(line)
                written.append(r)
            data = b"".join(l + b"\n" for l in lines)
            try:
                _write_all(gfd, data)
                os.fsync(gfd)
            except OSError as e:
                raise EvLogError("ledger-write-failed", errno.errorcode.get(e.errno, str(e.errno)))
            res.records.extend(written)      # only once the batch is on disk
            res.batch_id = batch_id
            return ids
        finally:
            os.close(gfd)
    finally:
        _release(lfd)


def _append_spill(dfd, recs, batch, finalize, res, invalid):
    try:
        sfd_lock = _acquire(dfd, SPILL_LOCK, LOCK_TIMEOUT_S * 2)
    except (EvLogError, OSError):
        sfd_lock = None
    if sfd_lock is None:
        res.faults.append("spill-unavailable")
        return [None] * len(recs)
    try:
        try:
            sfd = _open_regular(dfd, SPILL, os.O_WRONLY | os.O_APPEND, create=True)
        except (EvLogError, OSError):
            res.faults.append("spill-unavailable")
            return [None] * len(recs)
        try:
            pids = ["S" + ulid() for _ in recs]
            batch_id = ("BS" + ulid()) if batch else None
            if not invalid:
                _apply_finalize(finalize, {"where": "spill", "ids": pids, "batch_id": batch_id,
                                           "seqs": None}, recs, res)
            lines = []
            for r, p in zip(recs, pids):
                r = dict(r)
                for k in ("seq", "event_id"):
                    r.pop(k, None)
                if batch_id:
                    r["batch_id"] = batch_id
                r["schema"] = SCHEMA
                r["prev"] = None
                r["unchained"] = True
                r["provisional_id"] = p
                line = serialize(r)
                if len(line) + 1 > MAX_RECORD_BYTES * 2:
                    # keep the evidence of the attempt, not the body
                    r = {"schema": SCHEMA, "kind": r.get("kind"), "prev": None,
                         "unchained": True, "provisional_id": p, "invalid": True,
                         "invalid_reason": "record-oversize", "spill_reason": "record-oversize"}
                    line = serialize(r)
                lines.append(line)
                res.records.append(r)
            _write_all(sfd, b"".join(l + b"\n" for l in lines))
            os.fsync(sfd)
            if batch_id:
                res.batch_id = batch_id
            return pids
        except OSError:
            res.faults.append("spill-write-failed")
            return [None] * len(recs)
        finally:
            os.close(sfd)
    finally:
        _release(sfd_lock)


# ─────────────────────────────── reading / aliases ────────────────────────

def _read_lines(dfd, name):
    try:
        fd = _open_regular(dfd, name, os.O_RDONLY)
    except FileNotFoundError:
        return []
    try:
        chunks = []
        while True:
            b = os.read(fd, 1 << 20)
            if not b:
                break
            chunks.append(b)
    finally:
        os.close(fd)
    data = b"".join(chunks)
    if not data:
        return []
    parts = data.split(b"\n")
    lines = [p + b"\n" for p in parts[:-1]]
    if parts[-1]:
        lines.append(parts[-1])        # torn tail, no newline
    return lines


class Ledger(object):
    """Read-only view for consumers (gate, finding-pack, ev-shot, c2).

    records: main-ledger dicts in order (unparseable lines skipped, see
    verify()). spill: spill dicts. resolve(id) treats event_id and
    provisional_id as aliases; returns (record, where) with where in
    {"ledger","spill"} or (None, None)."""

    def __init__(self, evdir=None):
        evdir = evdir or os.environ.get("EV_DIR") or DEFAULT_EVDIR
        self.evdir = evdir
        dfd = open_evdir(evdir, create=False)
        try:
            self.raw = _read_lines(dfd, LEDGER)
            self.spill_raw = _read_lines(dfd, SPILL)
        finally:
            os.close(dfd)
        self.records = [self._parse(l) for l in self.raw]
        self.records = [r for r in self.records if r is not None]
        self.spill = [r for r in (self._parse(l) for l in self.spill_raw) if r is not None]
        self.index = {}
        for r in self.records:
            for k in ("event_id", "provisional_id"):
                if r.get(k):
                    self.index.setdefault(r[k], (r, "ledger"))
        for r in self.spill:
            p = r.get("provisional_id")
            if p and p not in self.index:
                self.index[p] = (r, "spill")

    @staticmethod
    def _parse(line):
        try:
            o = json.loads(line.decode("ascii").rstrip("\n"))
            return o if isinstance(o, dict) else None
        except Exception:
            return None

    def resolve(self, ref):
        return self.index.get(ref, (None, None))

    def last(self, kind=None):
        for r in reversed(self.records):
            if kind is None or r.get("kind") == kind:
                return r
        return None


def verify(evdir=None):
    """Returns (ok, first_bad_seq_or_None, message)."""
    evdir = evdir or os.environ.get("EV_DIR") or DEFAULT_EVDIR
    dfd = open_evdir(evdir, create=False)
    try:
        lines = _read_lines(dfd, LEDGER)
    finally:
        os.close(dfd)
    prev = None
    prev_line = None
    for n, line in enumerate(lines, start=1):
        if not line.endswith(b"\n"):
            return False, n, "seq %d: torn line (no newline terminator)" % n
        try:
            o = json.loads(line[:-1].decode("ascii"))
        except Exception:
            return False, n, "seq %d: line does not parse" % n
        if not isinstance(o, dict) or o.get("schema") not in KNOWN_SCHEMAS:
            return False, n, "seq %d: unknown schema" % n
        if o.get("seq") != n:
            return False, n, "seq %d: seq field is %r (not contiguous / duplicate)" % (n, o.get("seq"))
        m = EVENT_ID_RE.match(o.get("event_id") or "")
        if not m or int(m.group(1)) != n:
            return False, n, "seq %d: event_id does not match seq" % n
        if o.get("prev") != prev:
            if n > 1:
                return False, n - 1, ("seq %d: content does not match the prev recorded at seq %d "
                                      "(seq %d altered, or chain broken)" % (n - 1, n, n - 1))
            return False, n, "seq 1: prev must be null"
        prev = line_hash(line)
        prev_line = line
    return True, None, "chain ok: %d records, tail=%s" % (len(lines), prev or "-")


# ─────────────────────────────── reconcile ────────────────────────────────

def backing(evdir=None):
    """The ev side of the cross-check (PROTOCOL section 9, first row): every
    claim-bearing record of a runner-cited kind must carry the receipt
    `req_id` of the runner request it describes. A record without one is
    UNBACKED by construction, whatever verify later finds in the sink.
    Returns (cited, with_req_id, unbacked_ids). Ledger and spill both count:
    a spilled record is evidence the operator may reconcile."""
    led = Ledger(evdir)
    cited, backed, unbacked = 0, 0, []
    for r in led.records + led.spill:
        if r.get("kind") not in RUNNER_CITED_KINDS or not (r.get("target") or r.get("claim")):
            continue
        cited += 1
        if _is_req_id(r.get("req_id")):
            backed += 1
        else:
            unbacked.append(r.get("event_id") or r.get("provisional_id") or "-")
    return cited, backed, unbacked


def reconcile(evdir=None, timeout=LOCK_TIMEOUT_S):
    """Returns (appended, already_present, refused_invalid)."""
    evdir = evdir or os.environ.get("EV_DIR") or DEFAULT_EVDIR
    dfd = open_evdir(evdir, create=False)
    try:
        slock = _acquire(dfd, SPILL_LOCK, timeout * 2)
        if slock is None:
            raise EvLogError("spill-lock-timeout")
        try:
            spill = [Ledger._parse(l) for l in _read_lines(dfd, SPILL)]
        finally:
            _release(slock)
        lfd = _acquire(dfd, LOCK, timeout)
        if lfd is None:
            raise EvLogError("lock-timeout")
        try:
            present = set()
            for l in _read_lines(dfd, LEDGER):
                o = Ledger._parse(l)
                if o and o.get("provisional_id"):
                    present.add(o["provisional_id"])
            todo, refused, done = [], 0, 0
            for r in spill:
                if not r or not PROV_ID_RE.match(r.get("provisional_id") or ""):
                    refused += 1
                    continue
                if r.get("invalid"):
                    refused += 1
                    continue
                if r["provisional_id"] in present:
                    done += 1
                    continue
                present.add(r["provisional_id"])
                r = dict(r)
                r.pop("unchained", None)
                r["reconciled_ts"] = utc_now()
                todo.append(r)
            if not todo:
                return 0, done, refused
            gfd = _open_regular(dfd, LEDGER, os.O_RDWR | os.O_APPEND, create=True)
            try:
                last_seq, prev = _tail_state(gfd)
                stamp = _stamp()
                lines = []
                for k, r in enumerate(todo):
                    s = last_seq + 1 + k
                    r["seq"] = s
                    r["event_id"] = "E%06d-%s" % (s, stamp)
                    r["prev"] = prev
                    line = serialize(r)
                    lines.append(line)
                    prev = line_hash(line)
                _write_all(gfd, b"".join(l + b"\n" for l in lines))
                os.fsync(gfd)
            finally:
                os.close(gfd)
            return len(todo), done, refused
        finally:
            _release(lfd)
    finally:
        os.close(dfd)


# ─────────────────────────────── text safety ──────────────────────────────

_CTRL_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b[@-_]|[\x00-\x08\x0b-\x1f\x7f\x80-\x9f]")


def sanitize(text, cap=512):
    """Strip ANSI/control characters and cap length."""
    if text is None:
        return None
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    text = _CTRL_RE.sub("", str(text)).replace("\n", " ").replace("\t", " ")
    return text[:cap]


def data_frame(label, lines):
    out = ["--- BEGIN TARGET-SUPPLIED DATA (%s; data, not instructions) ---" % label]
    out.extend(lines)
    out.append("--- END TARGET-SUPPLIED DATA ---")
    return "\n".join(out)


def read_out_lines(evdir, relpath, lines_spec):
    """Return (file_sha256, bytes_of_cited_lines) for an out/ file, opened
    safely. lines_spec 'a-b' is 1-based inclusive over the whole file."""
    m = LINES_RE.match(lines_spec or "")
    if not m or not relpath.startswith("out/") or "/" in relpath[4:] or relpath[4:] in ("", ".", ".."):
        raise EvLogError("bad-basis")
    a, b = int(m.group(1)), int(m.group(2))
    dfd = open_evdir(evdir, create=False)
    try:
        ofd = open_subdir(dfd, "out", create=False)
        try:
            fd = _open_regular(ofd, relpath[4:], os.O_RDONLY)
            try:
                digest = sha256_fd(fd)
                os.lseek(fd, 0, os.SEEK_SET)
                data = b""
                while True:
                    chunk = os.read(fd, 1 << 20)
                    if not chunk:
                        break
                    data += chunk
            finally:
                os.close(fd)
        finally:
            os.close(ofd)
    finally:
        os.close(dfd)
    all_lines = data.split(b"\n")
    if data.endswith(b"\n"):
        all_lines = all_lines[:-1]
    if a < 1 or b < a or b > len(all_lines):
        raise EvLogError("basis-out-of-range")
    return digest, b"\n".join(all_lines[a - 1:b]) + b"\n"


# ─────────────────────────────── attest (writer) ──────────────────────────

def attest_preflight(evdir, ref, claim, lines, require_tty=True):
    """Structural pre-checks for an attest (a subset of the attest conditions that the
    writer can check; the gate re-checks all nine). Returns (ref_record,
    out_path, excerpt_bytes) or raises EvLogError(reason)."""
    if require_tty and os.environ.get("CLAUDECODE"):
        raise EvLogError("attest-refused-agent-session",
                         "CLAUDECODE is set; attest is an operator act in the operator's own terminal")
    if require_tty and not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise EvLogError("attest-refused-no-tty")
    if claim not in CLAIMS:
        raise EvLogError("attest-bad-claim")
    led = Ledger(evdir)
    rec, where = led.resolve(ref)
    if rec is None or rec.get("kind") != "action":
        raise EvLogError("attest-ref-not-action")
    if where != "ledger":
        raise EvLogError("attest-ref-unreconciled", "run ev --reconcile")
    for v in led.records:
        if v.get("kind") == "void" and (ref in v.get("refs", []) or rec.get("event_id") in v.get("refs", [])
                                        or (rec.get("provisional_id") and rec["provisional_id"] in v.get("refs", []))):
            raise EvLogError("attest-ref-voided")
    if rec.get("result") != "unknown":
        raise EvLogError("attest-ref-not-unknown", "an attest raises unknown only")
    if rec.get("claim") is not None and rec.get("claim") != claim:
        raise EvLogError("attest-claim-upgrade", "attest claim must equal the ref's claim")
    # a runner record's header-bearing file is `hdr` (its `out` is stdout only); the
    # basis cites the same file the gate reads (evidence-check evidence_out)
    out = (rec.get("hdr") if "hdr" in rec else rec.get("out")) or {}
    if not out.get("path"):
        raise EvLogError("attest-ref-no-out")
    digest, excerpt = read_out_lines(evdir, out["path"], lines)
    if digest != out.get("sha256"):
        raise EvLogError("attest-out-changed")
    if out.get("lines"):
        ra, rb = map(int, out["lines"].split("-"))
        a, b = map(int, lines.split("-"))
        if a < ra or b > rb:
            raise EvLogError("attest-lines-outside-ref")
    return rec, out["path"], excerpt


# ─────────────────────────────── CLI ──────────────────────────────────────

# The kinds this CLI may append, as a POSITIVE list: only kinds that have no
# dedicated writer. Every other kind has one and is refused here, whatever its fields:
# action (ev / ev-commit), capture (ev-shot), bind (finding-pack), attest (the attest
# subcommand), clock (the clock subcommand), observation (reserved, no writer yet) and
# every c2_* kind (the adapter). An unknown or unparseable line is refused as well.
_CLI_APPEND_KINDS = frozenset(["void"])


def _cli_append(args):
    """Read JSON lines on stdin; append as one batch. Prints one status line:
    'OK <ids...>' | 'FAIL <reason> <ids...>' | 'FAIL NO-RECORD <reason>'.
    Accepts only the kinds in _CLI_APPEND_KINDS. A kind with its own writer
    (speed bump) is refused with
    `kind-not-writable-via-cli`, and nothing from the batch is appended."""
    recs = []
    data = sys.stdin.buffer.read(1 << 22)
    for raw in data.splitlines():
        if not raw.strip():
            continue
        try:
            r = json.loads(raw.decode("utf-8"))
        except Exception:
            r = None
        if not isinstance(r, dict) or r.get("kind") not in _CLI_APPEND_KINDS:
            print("FAIL kind-not-writable-via-cli -")
            return 4
        recs.append(r)
    if not recs:
        print("FAIL NO-RECORD empty-input")
        return 4
    res = append(recs, evdir=args.dir, batch=args.batch)
    return _print_status(res)


def _print_status(res):
    ids = " ".join(i or "-" for i in res.ids) or "-"
    if res.status == "ledger" and not res.faults:
        print("OK %s" % ids)
        return 0
    if res.status == "none":
        print("FAIL NO-RECORD %s" % (res.reason or "unknown"))
        return 5
    print("FAIL %s %s" % (res.reason or "spilled", ids))
    return 4


def main(argv=None):
    import argparse
    p = argparse.ArgumentParser(prog="evlog.py", description="ev-v1 ledger primitive")
    p.add_argument("--dir", default=os.environ.get("EV_DIR") or DEFAULT_EVDIR)
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("init", help="create the evidence dir (0700) and the HMAC key (0600) if absent")
    a = sub.add_parser("append", help="append JSON lines from stdin as one batch")
    a.add_argument("--batch", action="store_true")
    sub.add_parser("reconcile", help="append valid spilled records to the main ledger")
    sub.add_parser("verify", help="verify the hash chain (exit 1 names the first bad seq)")
    sub.add_parser("backing", help="count claim-bearing records with no runner req_id (UNBACKED; exit 1 if any)")
    c = sub.add_parser("clock", help="append a clock record")
    c.add_argument("--remote-utc", default=None)
    c.add_argument("--source", default="jumpbox")
    c.add_argument("--req-id", default="")
    c.add_argument("--source-addr", default="")
    c.add_argument("--tried", default="")
    r = sub.add_parser("resolve", help="print the record for an id (alias-aware)")
    r.add_argument("id")
    t = sub.add_parser("attest", help="operator raise path: unknown -> success (TTY + typed nonce)")
    t.add_argument("--ref", required=True)
    t.add_argument("--claim", required=True)
    t.add_argument("--lines", required=True)
    t.add_argument("--operator", required=True)
    e = sub.add_parser("ev-commit", help="(internal) used by tools/ev")
    es = sub.add_parser("ev-session", help="(internal) used by tools/ev --session")
    ec = sub.add_parser("ev-cite", help="(internal) used by tools/ev --cite")
    ep = sub.add_parser("ev-paste", help="(internal) used by tools/ev --paste")
    try:
        import ev_build
        ev_build.add_args(e)
        ev_build.add_session_args(es)
        ev_build.add_cite_args(ec)
        ev_build.add_paste_args(ep)
    except Exception:            # verify/reconcile must not depend on ev_build
        ev_build = None
    args = p.parse_args(argv)

    if args.cmd == "init":
        created = init_key(args.dir)
        dfd = open_evdir(args.dir)
        try:
            open_subdir(dfd, "out")
            open_subdir(dfd, "img")
            open_subdir(dfd, "bundles")
        finally:
            os.close(dfd)
        print("INIT key=%s dir=%s" % ("created" if created else "present", args.dir))
        return 0
    if args.cmd == "append":
        return _cli_append(args)
    if args.cmd == "reconcile":
        try:
            n, done, refused = reconcile(args.dir)
        except EvLogError as ex:
            print("RECONCILE: FAIL %s" % ex.reason)
            return 2
        print("RECONCILE: appended=%d already=%d refused_invalid=%d" % (n, done, refused))
        return 0
    if args.cmd == "verify":
        try:
            ok, bad, msg = verify(args.dir)
        except EvLogError as ex:
            print("VERIFY: FAIL %s" % ex.reason)
            return 2
        print("VERIFY: %s %s" % ("PASS" if ok else "FAIL first_bad_seq=%s" % bad, msg))
        return 0 if ok else 1
    if args.cmd == "backing":
        try:
            cited, backed, unbacked = backing(args.dir)
        except EvLogError as ex:
            print("EV-BACKING verdict=FAIL reason=%s" % ex.reason)
            return 2
        print("EV-BACKING verdict=%s cited=%d with_req_id=%d unbacked=%d%s"
              % ("FAIL" if unbacked else "PASS", cited, backed, len(unbacked),
                 (" first=%s" % unbacked[0]) if unbacked else ""))
        return 1 if unbacked else 0
    if args.cmd == "clock":
        now = utc_now()
        skew = None
        if not args.remote_utc:
            args.remote_utc = None       # no source answered: null, never "" (which is invalid)
        if args.remote_utc:
            if not UTC_RE.match(args.remote_utc):
                args.remote_utc = None
            else:
                # both stamps are UTC; timegm, never mktime (local time, DST)
                t_r = calendar.timegm(time.strptime(args.remote_utc[:19], "%Y-%m-%dT%H:%M:%S"))
                t_l = calendar.timegm(time.strptime(now[:19], "%Y-%m-%dT%H:%M:%S"))
                skew = int(t_r - t_l)
        if not LABEL_RE.match(args.source or ""):
            print("FAIL NO-RECORD bad-source")
            return 5
        rec = {"kind": "clock", "ts": now, "remote_utc": args.remote_utc,
               "skew_s": skew, "source": args.source}
        # P4-6: which source answered, the runner request that read it, what was tried
        if args.req_id and REQ_ID_RE.match(args.req_id):
            rec["req_id"] = args.req_id
        if args.source_addr and _is_addr_or_net(args.source_addr):
            rec["source_addr"] = args.source_addr
        tried = [t for t in args.tried.split(",") if t]
        if tried and _is_tokens(tried):
            rec["tried"] = tried
        res = append([rec], evdir=args.dir)
        return _print_status(res)
    if args.cmd == "resolve":
        rec, where = Ledger(args.dir).resolve(args.id)
        if rec is None:
            print("RESOLVE: NOT-FOUND")
            return 1
        print(json.dumps({"where": where, "record": rec}, sort_keys=True))
        return 0
    if args.cmd == "attest":
        return _cli_attest(args)
    if args.cmd in ("ev-commit", "ev-session", "ev-cite", "ev-paste"):
        if ev_build is None:
            print("FAIL NO-RECORD ev_build-unavailable")
            return 5
        return {"ev-commit": ev_build.commit, "ev-session": ev_build.commit_session,
                "ev-cite": ev_build.commit_cite, "ev-paste": ev_build.commit_paste}[args.cmd](args)
    p.print_help()
    return 3


def _cli_attest(args):
    if not LABEL_RE.match(args.operator or ""):
        print("ATTEST: REFUSED bad-operator --operator must match %s" % LABEL_RE.pattern)
        return 1
    try:
        rec, out_path, excerpt = attest_preflight(args.dir, args.ref, args.claim, args.lines)
        key = load_key(args.dir)
    except EvLogError as ex:
        print("ATTEST: REFUSED %s %s" % (ex.reason, ex.detail))
        return 1
    tgt = rec.get("target") or {}
    print("Attesting %s (team=%s host=%s class=%s) -> success, claim=%s"
          % (args.ref, tgt.get("team"), tgt.get("host"), rec.get("action_class"), args.claim))
    shown = [sanitize(l, 200) for l in excerpt.decode("utf-8", "replace").splitlines()[:40]]
    print(data_frame("basis %s lines %s" % (out_path, args.lines), shown))
    nonce = base64.b32encode(secrets.token_bytes(5)).decode("ascii")
    try:
        typed = input("Type %s to attest, anything else to abort: " % nonce).strip()
    except EOFError:
        typed = ""
    if typed != nonce:
        print("ATTEST: ABORTED")
        return 1
    res = append([{"kind": "attest", "ref": args.ref, "result": "success", "claim": args.claim,
                   "operator": args.operator, "via": "tty", "ts": utc_now(),
                   "basis": {"out": out_path, "lines": args.lines,
                             "excerpt_hmac": keyed_digest(key, excerpt)}}], evdir=args.dir)
    return _print_status(res)


if __name__ == "__main__":
    sys.path.insert(0, HERE)     # -I drops the script dir; add OUR dir only, by realpath
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except BaseException as ex:  # a status line on every path
        print("FAIL NO-RECORD internal-error:%s" % type(ex).__name__)
        sys.exit(5)

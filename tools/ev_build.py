#!/usr/bin/env python3
"""
ev_build.py -- record construction for `tools/ev` (masking, target and team
derivation, out/ header, parser application). It holds NO lock/seq/prev
logic: every write goes through evlog.append().

Masking is a POSITIVE LIST of credential-bearing argument shapes.
A declared shape is replaced by <CRED:h:XXXXXXXX> (first 8 hex of the keyed
HMAC of the value -- a pointer the operator can match against the credential
store with the key; never the value). Anything that LOOKS credential-bearing
but is not a declared shape, any tokenisation failure, and any ambiguous
flag on an unlisted tool yields cmd_masked:false, as do any
request-body/data flag, a key=value pair with a credential-looking key, a
positional after an smbclient share path, and a literal fed to stdin. A
header with cmd_masked:false may exist locally; finding-pack must refuse it.

OUTWARD text is a second, independent layer: render_outward() re-renders the
local (masked) command from a POSITIVE allowlist for every artifact that
leaves the laptop, and secret_hits() is the detector pack and gate run over
those artifacts.

Team/host derivation reads, in order: the `evidence_box_map` key of the
engagement profile (if present), else <evdir>/box-map.json. Neither is
required; an unresolvable address records team:null and result:unknown. A
team taken only from the -t hint records team_source:"hint" and is never
success; no box map at all is the logging fault box-map-absent.
"""

import hashlib
import ipaddress
import json
import os
import re
import shlex
import signal
import sys

import evlog
import ev_parsers

# ─────────────────────────────── masking ──────────────────────────────────

# flags whose NEXT argument (or =value) is a credential value, any tool
GLOBAL_CRED_FLAGS = frozenset([
    "--password", "--pass", "--passwd", "--hashes", "-hashes", "--hash",
    "--aesKey", "-aesKey", "--aes-key", "--secret", "--token", "--api-key",
    "--apikey", "--http-password", "--ftp-password", "--proxy-password",
    "--client-secret", "--bearer",
])
# per-tool short flags whose next argument is a credential value
TOOL_CRED_FLAGS = {
    "nxc": {"-p", "-H"}, "netexec": {"-p", "-H"}, "crackmapexec": {"-p", "-H"},
    "cme": {"-p", "-H"}, "evil-winrm": {"-p", "-H"}, "hydra": {"-p"},
    "sshpass": {"-p"}, "kerbrute": {"-p"}, "smbmap": {"-p"}, "enum4linux-ng": {"-p"},
    "rpcclient": set(), "smbclient": set(), "ldapsearch": {"-w"},
    "psql": set(), "mysql": set(), "mongo": {"-p"}, "redis-cli": {"-a"},
}
# per-tool flags whose value is "user<SEP>secret": mask after the separator
TOOL_USERSECRET_FLAGS = {
    "smbclient": ({"-U", "--user"}, "%"), "rpcclient": ({"-U", "--user"}, "%"),
    "curl": ({"-u", "--user", "--proxy-user"}, ":"), "wget": (set(), ":"),
}
# per-tool flags whose value is a header/cookie; masked when it names auth
HEADER_FLAGS = {"curl": {"-H", "--header", "-b", "--cookie"}, "wget": {"--header"}}
AUTH_HEADER_RE = re.compile(r"(?i)^\s*(authorization|cookie|x-api-key|x-auth-token|proxy-authorization)\s*:")
# tools where a short flag like -p is NOT a credential (ports etc.)
NON_CRED_SHORT = {
    "nmap": {"-p"}, "masscan": {"-p"}, "nc": {"-p"}, "ncat": {"-p"}, "ssh": {"-p"},
    "scp": {"-P"}, "rustscan": {"-p"}, "naabu": {"-p"}, "hping3": {"-p"},
    "gowitness": {"-p"}, "ping": {"-p"}, "smbclient": {"-p"},
}
# env assignments that carry a credential value
CRED_ENV = frozenset(["SSHPASS", "PGPASSWORD", "MYSQL_PWD", "REDISCLI_AUTH"])
SUSPECT_RE = re.compile(r"(?i)(pass|pwd|secret|token|cred|hash|apikey|api_key|api-key|auth|bearer|cookie|ntlm|aeskey|krb)")
SHORT_SUSPECT = frozenset(["-p", "-P", "-H", "-w", "-a", "-k"])
USERINFO_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*://)([^/@:\s]+):([^/@\s]+)@")
# impacket-style positional  [domain/]user:secret@host
IMPACKET_RE = re.compile(r"^((?:[^/@:\s]+/)?[^/@:\s]+):([^@\s]+)@(\S+)\s*\Z")
IMPACKET_TOOLS_RE = re.compile(r"^(impacket-[a-z0-9-]+|[a-z0-9]+(exec|dump|ticket|users|spns|dacl|tgt|st)\.py|[a-z0-9-]+\.py)\s*\Z")
WRAPPERS = frozenset(["sudo", "proxychains", "proxychains4", "timeout", "env", "nohup", "stdbuf", "time"])
SHELLS = frozenset(["bash", "sh", "zsh", "dash"])
# flags whose value is a request body / data literal. Their content is
# never classified, so ANY use makes the command cmd_masked:false.
DATA_FLAGS = frozenset(["--data", "--data-raw", "--data-binary", "--data-urlencode", "--data-ascii",
                        "--post-data", "--body-data", "--json", "--form", "--form-string", "--body"])
TOOL_DATA_FLAGS = {"curl": {"-d", "-F"}, "http": set(), "wget": set(), "sqlmap": set()}
# a key=value / key:value pair (also &- ; ,-joined) whose key looks credential-bearing
KV_KEY_RE = re.compile(r"(?:^|[&?;,\s])([A-Za-z0-9_.\-\[\]]{1,64})\s*[=:]")
# smbclient takes `//server/share [password]`: a positional after the share is a secret
POSITIONAL_SECRET_TOOLS = frozenset(["smbclient"])
SMB_VALUE_FLAGS = frozenset(["-U", "--user", "-W", "--workgroup", "-I", "--ip-address", "-p", "--port",
                             "-m", "--max-protocol", "-n", "--netbiosname", "-O", "--socket-options",
                             "-R", "--name-resolve", "-s", "--configfile", "-l", "--log-basename",
                             "-d", "--debuglevel", "-c", "--command", "-D", "--directory", "-T", "--tar",
                             "-A", "--authentication-file", "-t", "--timeout", "-b", "--send-buffer"])
# a literal fed to a command's stdin (echo/printf piped into it)
STDIN_LITERAL_TOOLS = frozenset(["echo", "printf"])


class MaskResult(object):
    def __init__(self):
        self.masked = True           # flips to False on anything unclassifiable
        self.reasons = []
        self.segments = []           # list of argv lists (unwrapped simple commands)
        self.compound = False
        self.text = ""


class _Minted(str):
    """A pointer this masker minted. Only a _Minted argument is emitted unquoted; any
    other text, however it is spelled, goes through shlex.quote."""


def _ref(key, value):
    if key is None:
        return _Minted("<CRED:?>")
    return _Minted("<CRED:h:%s>" % evlog.keyed_digest(key, value)[:8])


# The masker's pointer spelling. Typed into a command, it would be indistinguishable from a
# pointer the masker minted, so a command whose text already holds it is cmd_masked:false.
POINTER_PREFIX = "<CRED:"


def _tokenize(text):
    lex = shlex.shlex(text, posix=True, punctuation_chars=";&|()<>")
    lex.whitespace_split = True
    lex.commenters = ""
    return list(lex)


REDIRECTS = frozenset([">", ">>", "<", ">&", "<&", "&>", "&>>", ">|", "<<", "<<<", "<>"])
_PUNCT = set(";&|()<>")


def _is_op(t):
    return bool(t) and set(t) <= _PUNCT


_SHELL_MODEL = None


def _unmodelled_expansions(text):
    """The expansion classes the ROE gate's shell model finds in `text` (one
    shell model for both tools, not two). The model is roe-lint's own
    tokenizer, loaded from this directory; if it cannot be loaded the answer
    is "unknown", which the caller treats as unmodelled (fail closed)."""
    global _SHELL_MODEL
    try:
        if _SHELL_MODEL is None:
            import importlib.util
            spec = importlib.util.spec_from_file_location(
                "_roe_lint_shell_model",
                os.path.join(os.path.dirname(os.path.abspath(__file__)), "roe-lint.py"))
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            _SHELL_MODEL = mod
        return _SHELL_MODEL.unresolved_expansions(text or "")
    except Exception:  # noqa: BLE001 -- no model is never a clean answer
        return ["shell-model-unavailable"]


def mask_command(text, key, jump_hosts=("jumpbox",), depth=0):
    """Return MaskResult; .text = masked command, operators preserved,
    .segments = unwrapped simple commands (argv lists) for target
    extraction, .compound = pipelines/lists/redirections present."""
    mr = MaskResult()
    if depth == 0 and _unmodelled_expansions(text):
        # The masker reads argv with shlex, which does not model the shell's
        # expansions: a credential can sit where the expanded words put it,
        # not where shlex sees it. Any expansion the shared shell model
        # reports means the masking is not proven.
        mr.masked = False
        mr.reasons.append("unmodelled-expansion")
    if POINTER_PREFIX in (text or ""):
        mr.masked = False
        mr.reasons.append("pointer-spelling-in-input")
    if depth > 3:
        mr.masked = False
        mr.reasons.append("nesting-too-deep")
        mr.text = "<UNMASKED-NESTING>"
        return mr
    try:
        toks = _tokenize(text)
    except ValueError:
        mr.masked = False
        mr.reasons.append("tokenize-failed")
        mr.text = text
        return mr
    # The raw-text test above cannot see a pointer spelled across a quote
    # boundary: the shell removes the quotes and the word it passes holds the
    # spelling. So every quote-removed word at this depth is tested too (a
    # nested command is tokenized and tested again at its own depth). No word
    # here was minted by this masker yet, so any word holding the spelling is
    # operator-typed and the masking is not proven.
    if any(POINTER_PREFIX in t for t in toks) and "pointer-spelling-in-input" not in mr.reasons:
        mr.masked = False
        mr.reasons.append("pointer-spelling-in-input")
    pieces = []          # rendered output, in order
    seg = []             # current simple command argv
    redir = []           # rendered redirections of the current segment
    nseg = 0

    def flush():
        nonlocal seg, redir, nseg
        if seg:
            nseg += 1
            pieces.append(" ".join(a if isinstance(a, _Minted) else shlex.quote(a)
                                   for a in _mask_argv(seg, key, mr, jump_hosts, depth)))
        pieces.extend(redir)
        seg, redir = [], []

    i = 0
    while i < len(toks):
        t = toks[i]
        # fd-number prefix of a redirection, e.g. 2>&1 tokenises as "2", ">&", "1"
        if t.isdigit() and i + 1 < len(toks) and toks[i + 1] in REDIRECTS and seg:
            if toks[i + 1] in ("<<", "<<<"):
                mr.masked = False
                mr.reasons.append("stdin-literal")
            redir.append(t + toks[i + 1] + (toks[i + 2] if i + 2 < len(toks) else ""))
            mr.compound = True
            i += 3
            continue
        if t in REDIRECTS:
            if t in ("<<", "<<<"):
                # here-string / heredoc: a literal fed to stdin is never classified
                mr.masked = False
                mr.reasons.append("stdin-literal")
            redir.append(t + (shlex.quote(toks[i + 1]) if i + 1 < len(toks) else ""))
            mr.compound = True
            i += 2
            continue
        if _is_op(t):
            if t in ("|", "|&") and _seg_tool(seg) in STDIN_LITERAL_TOOLS:
                # echo/printf piped into a command: its stdin is a literal
                mr.masked = False
                mr.reasons.append("stdin-literal")
            flush()
            pieces.append(t)
            mr.compound = True
            i += 1
            continue
        seg.append(t)
        i += 1
    flush()
    if nseg > 1:
        mr.compound = True
    mr.text = " ".join(pieces)
    return mr


def _seg_tool(seg):
    """basename of the command word of a simple command (after env
    assignments and wrappers), or None."""
    i = 0
    while i < len(seg) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", seg[i]):
        i += 1
    while i < len(seg) and os.path.basename(seg[i]) in WRAPPERS:
        i += 1
        while i < len(seg) and seg[i].startswith("-"):
            i += 1
    return os.path.basename(seg[i]) if i < len(seg) else None


def _suspect_kv(text):
    """True when `text` holds a key=value / key:value pair (or an &-joined
    list of them) whose key looks credential-bearing."""
    return any(SUSPECT_RE.search(m.group(1)) for m in KV_KEY_RE.finditer(text or ""))


def _mask_argv(argv, key, mr, jump_hosts, depth):
    out = []
    i = 0
    # leading env assignments
    while i < len(argv) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", argv[i]):
        name, _, val = argv[i].partition("=")
        if name in CRED_ENV:
            out.append("%s=%s" % (name, _ref(key, val)))
        elif SUSPECT_RE.search(name):
            mr.masked = False
            mr.reasons.append("undeclared-env:%s" % name[:32])
            out.append(argv[i])
        else:
            out.append(argv[i])
        i += 1
    # wrappers
    while i < len(argv) and os.path.basename(argv[i]) in WRAPPERS:
        out.append(argv[i])
        w = os.path.basename(argv[i])
        i += 1
        if w == "timeout" and i < len(argv) and not argv[i].startswith("-"):
            out.append(argv[i])
            i += 1
        while i < len(argv) and argv[i].startswith("-"):
            out.append(argv[i])
            i += 1
    if i >= len(argv):
        return out
    tool = os.path.basename(argv[i])
    out.append(argv[i])
    rest = argv[i + 1:]
    # ssh hop: options, destination, then a remote command string
    if tool == "ssh":
        j = 0
        while j < len(rest) and rest[j].startswith("-"):
            opt = rest[j]
            out.append(opt)
            if opt in ("-p", "-i", "-l", "-o", "-J", "-F", "-L", "-R", "-D", "-W", "-b", "-c", "-m", "-E", "-S", "-O", "-Q", "-w", "-B", "-I", "-e"):
                if j + 1 < len(rest):
                    out.append(rest[j + 1])
                j += 2
            else:
                j += 1
        if j < len(rest):
            out.append(rest[j])
            j += 1
        if j < len(rest):
            inner = " ".join(rest[j:])
            sub = mask_command(inner, key, jump_hosts, depth + 1)
            if not sub.masked:
                mr.masked = False
                mr.reasons.extend(sub.reasons)
            mr.compound = mr.compound or sub.compound
            mr.segments.extend(sub.segments)
            out.append(sub.text)
        else:
            mr.segments.append(argv[i:])
        return out
    if tool in SHELLS and len(rest) >= 2 and rest[0] == "-c":
        sub = mask_command(rest[1], key, jump_hosts, depth + 1)
        if not sub.masked:
            mr.masked = False
            mr.reasons.extend(sub.reasons)
        mr.compound = mr.compound or sub.compound
        mr.segments.extend(sub.segments)
        out.extend(["-c", sub.text])
        if len(rest) > 2:
            out.extend(rest[2:])
        return out
    mr.segments.append(argv[i:])
    cred_flags = TOOL_CRED_FLAGS.get(tool, set()) | GLOBAL_CRED_FLAGS
    us_flags, us_sep = TOOL_USERSECRET_FLAGS.get(tool, (set(), None))
    hdr_flags = HEADER_FLAGS.get(tool, set())
    non_cred = NON_CRED_SHORT.get(tool, set())
    data_flags = DATA_FLAGS | TOOL_DATA_FLAGS.get(tool, set())
    share_seen = False
    j = 0
    while j < len(rest):
        a = rest[j]
        flag, eq, val = a.partition("=") if a.startswith("--") else (a, "", "")
        attached_data = (tool == "curl" and a.startswith("-d") and not a.startswith("--") and len(a) > 2)
        if flag in data_flags or attached_data:
            # a request body / data literal is never classified
            mr.masked = False
            mr.reasons.append("data-flag:%s" % (a[:2] if attached_data else flag)[:32])
            out.append(a)
            if not eq and not attached_data and j + 1 < len(rest):
                out.append(rest[j + 1])
                j += 2
            else:
                j += 1
            continue
        if flag in cred_flags:
            if eq:
                out.append("%s=%s" % (flag, _ref(key, val)))
                j += 1
            elif j + 1 < len(rest):
                out.extend([a, _ref(key, rest[j + 1])])
                j += 2
            else:
                out.append(a)
                j += 1
            continue
        if flag in us_flags:
            v = val if eq else (rest[j + 1] if j + 1 < len(rest) else "")
            if us_sep in v:
                u, _, s = v.partition(us_sep)
                mv = "%s%s%s" % (u, us_sep, _ref(key, s))
            else:
                mv = v
            if eq:
                out.append("%s=%s" % (flag, mv))
                j += 1
            else:
                out.extend([a, mv])
                j += 2
            continue
        if flag in hdr_flags:
            v = val if eq else (rest[j + 1] if j + 1 < len(rest) else "")
            if AUTH_HEADER_RE.match(v) or flag in ("-b", "--cookie"):
                name = v.split(":", 1)[0] if ":" in v else ""
                mv = ("%s: %s" % (name, _ref(key, v))) if name and flag not in ("-b", "--cookie") else _ref(key, v)
            elif SUSPECT_RE.search(v.split(":", 1)[0]):
                mr.masked = False
                mr.reasons.append("undeclared-header")
                mv = v
            else:
                mv = v
            if eq:
                out.append("%s=%s" % (flag, mv))
                j += 1
            else:
                out.extend([a, mv])
                j += 2
            continue
        # declared positional shapes
        m = USERINFO_RE.match(a)
        if m:
            out.append(m.group(1) + m.group(2) + ":" + _ref(key, m.group(3)) + "@" + a[m.end():])
            j += 1
            continue
        if IMPACKET_TOOLS_RE.match(tool):
            m = IMPACKET_RE.match(a)
            if m:
                out.append("%s:%s@%s" % (m.group(1), _ref(key, m.group(2)), m.group(3)))
                j += 1
                continue
        # mysql -pSECRET (attached form)
        if tool == "mysql" and a.startswith("-p") and len(a) > 2:
            out.append("-p" + _ref(key, a[2:]))
            j += 1
            continue
        if tool == "xfreerdp" and a.lower().startswith(("/p:", "/pth:")):
            pre = a.split(":", 1)[0]
            out.append(pre + ":" + _ref(key, a.split(":", 1)[1]))
            j += 1
            continue
        # unclassifiable credential-looking shapes
        if a.startswith("-"):
            if SUSPECT_RE.search(flag.lstrip("-")) or (a in SHORT_SUSPECT and a not in non_cred):
                mr.masked = False
                mr.reasons.append("undeclared-flag:%s" % flag[:32])
            elif eq and _suspect_kv(val):
                mr.masked = False
                mr.reasons.append("suspect-kv")
        else:
            if _suspect_kv(a):
                mr.masked = False
                mr.reasons.append("suspect-kv")
            elif ":" in a and "@" in a and not a.startswith(("/", ".")):
                mr.masked = False
                mr.reasons.append("userinfo-shape")
            if tool in POSITIONAL_SECRET_TOOLS:
                prev = rest[j - 1] if j > 0 else ""
                if share_seen and prev not in SMB_VALUE_FLAGS:
                    mr.masked = False
                    mr.reasons.append("positional-secret")
                if a.startswith(("//", "\\\\")):
                    share_seen = True
        out.append(a)
        j += 1
    return out


# the POSITIVE URL grammar for a page bound to a host: scheme, an authority that is a
# bare host[:port] (no userinfo), then an optional path/query of ordinary URL characters.
# A backslash or an '@' anywhere fails it, so a URL a browser and a parser could read as
# two different hosts never binds. ev-shot applies it at capture; the gate re-applies it.
AUTH_URL_RE = re.compile(r"^https?://[A-Za-z0-9.-]+(?::\d{1,5})?(?:[/?#][A-Za-z0-9._~!$&'()*+,;=:/?#%-]*)?\Z")


# ─────────────────────────────── targets ──────────────────────────────────

IPV4_TOKEN_RE = re.compile(r"(?<![\d.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(/\d{1,2})?(?![\d.])")


def load_box_map(evdir, profile_path):
    """Return (map_dict or None, fault or None). Shape:
    {"teams":[{"cidr": "...", "team": int}], "host_octets": {"<octet>": "NAME"},
     "jump_hosts": ["jumpbox"], "jump_addrs": ["..."]}"""
    src = None
    if profile_path and os.path.isfile(profile_path):
        try:
            import yaml   # optional; absent -> fall through to box-map.json
            with open(profile_path, "r", encoding="utf-8") as f:
                prof = yaml.safe_load(f) or {}
            src = prof.get("evidence_box_map") if isinstance(prof, dict) else None
        except ImportError:
            src = None
        except Exception:
            return None, "profile-unreadable"
    if src is None:
        p = os.path.join(evdir, "box-map.json")
        try:
            fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except FileNotFoundError:
            return None, None
        except OSError:
            return None, "box-map-unreadable"
        try:
            with os.fdopen(fd, "r", encoding="utf-8") as f:
                src = json.loads(f.read(1 << 20))
        except Exception:
            return None, "box-map-unparseable"
    try:
        teams = []
        for t in src.get("teams", []):
            team = t["team"]
            if not isinstance(team, int) or isinstance(team, bool):
                return None, "box-map-bad-team"
            teams.append((ipaddress.IPv4Network(t["cidr"], strict=True), team))
        octets = {str(k): str(v)[:32] for k, v in (src.get("host_octets") or {}).items()}
        if not all(evlog.LABEL_RE.match(v) for v in octets.values()):
            return None, "box-map-bad-host"     # a host label outside the record grammar
        return {"teams": teams, "host_octets": octets,
                "jump_hosts": tuple(src.get("jump_hosts") or ("jumpbox",)),
                "jump_addrs": frozenset(src.get("jump_addrs") or ())}, None
    except Exception:
        return None, "box-map-invalid"


def resolve_addr(addr, bmap):
    """-> (team or None, host or None, ip_ref or None)."""
    if not bmap:
        return None, None, None
    ip = ipaddress.IPv4Address(addr)
    hits = [team for net, team in bmap["teams"] if ip in net]
    if len(hits) != 1:
        return None, None, None
    team = hits[0]
    octet = addr.rsplit(".", 1)[1]
    host = bmap["host_octets"].get(octet)
    return team, host, "t%d.%s" % (team, octet)


def extract_targets(segments, bmap):
    """Addresses/CIDRs from the unwrapped simple commands. Returns
    (addrs ordered unique, cidrs ordered unique, targetset frozenset)."""
    addrs, cidrs = [], []
    jump = bmap["jump_addrs"] if bmap else frozenset()
    for argv in segments:
        for a in argv[1:]:
            for m in IPV4_TOKEN_RE.finditer(a):
                try:
                    if m.group(2):
                        n = ipaddress.IPv4Network(m.group(1) + m.group(2), strict=False)
                        if str(n) not in cidrs and n.num_addresses > 1:
                            cidrs.append(str(n))
                        elif n.num_addresses == 1 and str(n.network_address) not in addrs:
                            addrs.append(str(n.network_address))
                    else:
                        ip = str(ipaddress.IPv4Address(m.group(1)))
                        if ip not in jump and ip not in addrs:
                            addrs.append(ip)
                except ValueError:
                    continue
    return addrs, cidrs


# Shell expansion and glob syntax (closed: bash's own metacharacters). A word that holds an
# address run AND any of these may expand to a different address than the text shows.
_EXPANSION_CHARS = frozenset("$`{}*?[]~")


def targets_unreadable(segments):
    """True when any argument word mixes an address run with expansion syntax: the target the
    command reaches cannot be read from its text (record team:null, fault target-unreadable)."""
    return any(IPV4_TOKEN_RE.search(a) and _EXPANSION_CHARS.intersection(a)
               for argv in segments for a in argv[1:])


def in_target_set(addr, addrs, cidrs):
    if addr in addrs:
        return True
    ip = ipaddress.IPv4Address(addr)
    return any(ip in ipaddress.IPv4Network(c) for c in cidrs)


# ─────────────────────────────── secrets detector ─────────────────────────

SECRET_RES = [re.compile(p) for p in (
    rb"(?i)(password|passwd|pwd|secret|token|api[_-]?key)\s*[:=]",
    rb"\b[0-9a-fA-F]{32}:[0-9a-fA-F]{32}\b",
    rb"\$[0-9a-z]{1,2}\$[./0-9A-Za-z]{4,}\$",
    rb"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    rb"\[\+\] \S+[\\/]\S+:\S+",
)]
# credential-key pattern `key[=:]value`. The value may not be a
# pointer (<CRED:...>) or a placeholder (<MASKED>); those are what masking leaves.
CRED_KV_RE = re.compile(
    rb"(?i)(?<![A-Za-z0-9])(passw(?:or)?d|pass|pwd|secret|token|api[_-]?key|auth(?:orization)?"
    rb"|credentials?|cookie|session[_-]?id|bearer)\s*[=:]")
FORCE_SECRETS = frozenset(["cred_recovery", "data_recovery"])
# A value is suppressed only when it IS a whole pointer or placeholder (the token ends there);
# a value that merely starts with one is a hit.
_POINTER_AFTER = re.compile(rb"[ \t]*(?:<CRED:(?:h:[0-9a-f]{8}|\?)>|<MASKED>)(?![^\s'\"])")


def secret_hits(data):
    """defence in depth for OUTWARD bytes (bundle files, submit.md):
    labels of every detector pattern that matches anywhere in `data` (no
    cap). A key=value match whose value is a <CRED:..> pointer or <MASKED>
    is not a hit. Empty list = no hit."""
    if isinstance(data, str):
        data = data.encode("utf-8", "surrogateescape")
    hits = []
    kv_like = (SECRET_RES[0], CRED_KV_RE)
    for n, r in enumerate(list(SECRET_RES) + [CRED_KV_RE]):
        for m in r.finditer(data):
            if r in kv_like and _POINTER_AFTER.match(data, m.end()):
                continue
            hits.append("p%d" % n)
            break
    return hits


def contains_secrets(action_class, raw):
    if action_class in FORCE_SECRETS:
        return True                        # forced; the detector can only raise
    if len(raw) > ev_parsers.PARSE_CAP_BYTES:
        return True                        # unscanned bytes are treated as secret
    return any(r.search(raw) for r in SECRET_RES) or bool(CRED_KV_RE.search(raw))


# ─────────────────────────────── outward command rendering ─────────

OUT_MASK = "<MASKED>"
# Only the masker's exact pointer grammar survives; any other <CRED: text is an ordinary
# word (masked). Provenance: mask_command refuses input that already holds the spelling.
CRED_TOKEN_RE = re.compile(r"<CRED:(?:h:[0-9a-f]{8}|\?)>")
_OUT_WORD = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,39}\Z")
_OUT_PROTO = frozenset(["smb", "ssh", "winrm", "ldap", "ldaps", "mssql", "rdp", "wmi", "ftp", "vnc",
                        "http", "https", "nfs", "mysql", "postgres", "redis", "snmp", "telnet"])
_OUT_PIECE = re.compile(r"(\x02\d+\x03|(?<![\d.])\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?::\d{1,5})?(?:/\d{1,2})?(?![\d.])"
                        r"|(?i:https?|smb|ldaps?|ftp|ssh|rdp|mssql|winrm)://)")
_OUT_SEPS = frozenset(["", "/", "@", ":", "//", "=", ",", "\\\\", "\\"])
_OUT_IP_OR_REF = re.compile(r"\x02\d+\x03|(?<![\d.])\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![\d.])")


_OUT_ADDR = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?(?:/(\d{1,2}))?\Z")
_OUT_SCHEME = re.compile(r"^(?i:https?|smb|ldaps?|ftp|ssh|rdp|mssql|winrm)://\Z")


def _out_addr_canonical(p):
    """A whole address piece (addr, addr:port, addr/prefix) spelled canonically."""
    m = _OUT_ADDR.match(p)
    if not m:
        return False
    try:
        if str(ipaddress.IPv4Address(m.group(1))) != m.group(1):
            return False
    except ValueError:
        return False
    port, pfx = m.group(2), m.group(3)
    if port is not None and (port != str(int(port)) or not 1 <= int(port) <= 65535):
        return False
    if pfx is not None and (pfx != str(int(pfx)) or int(pfx) > 32):
        return False
    return True


def _out_fragment(tok, refs):
    """A token that holds an address or a <CRED:> pointer: keep those (and
    URL schemes and bare separators); every other run becomes <MASKED>.
    An address piece survives only in an authority position: the whole token,
    after a URL scheme, after a leading // or \\\\, or after a leading userinfo@;
    and only when the next character ends the token or starts a path. It must
    also be spelled canonically. Anywhere else (inside a value) it is masked."""
    parts = _OUT_PIECE.split(tok)
    out = []
    for n, p in enumerate(parts):
        if n % 2 == 1:
            m = re.match(r"^\x02(\d+)\x03\Z", p)
            if m:
                out.append(refs[int(m.group(1))])
            elif _OUT_SCHEME.match(p):
                out.append(p)
            else:
                before, after = parts[n - 1], parts[n + 1] if n + 1 < len(parts) else ""
                lead_ok = (n == 1 and (before in ("", "//", "\\\\") or re.match(r"^[^@]+@\Z", before or "-")))
                lead_ok = lead_ok or (n == 3 and before in ("", "@") and _OUT_SCHEME.match(parts[1]))
                lead_ok = lead_ok or (n == 3 and re.match(r"^[^@/]+@\Z", before or "-") and _OUT_SCHEME.match(parts[1]))
                tail_ok = after == "" or after[0] in "/\\"
                if lead_ok and tail_ok and _out_addr_canonical(p):
                    out.append(p)
                else:
                    out.append(OUT_MASK)
        elif p in _OUT_SEPS:
            out.append(p)
        else:
            lead = p[0] if p[0] in "/@:=,\\" else ""
            trail = p[-1] if (len(p) > 1 and p[-1] in "/@:=,\\") else ""
            out.append(lead + OUT_MASK + trail)
    # adjacent masks (a masked address beside a masked run) collapse into one
    return re.sub(r"(?:<MASKED>){2,}", OUT_MASK, "".join(out))


# DECLARED tables for the outward renderer. Anything not declared here is
# masked: these are positive lists of what may survive, never lists of what to hide.
# A bare number survives only right after a flag declared numeric for that tool.
OUT_NUMERIC_FLAGS = {
    "nmap": {"-p", "--top-ports", "--min-rate", "--max-rate", "--max-retries", "--min-parallelism"},
    "masscan": {"-p", "--rate", "--ports"}, "rustscan": {"-p", "-b", "-t", "--ports", "--batch-size"},
    "naabu": {"-p", "-rate"}, "nc": {"-p", "-w"}, "ncat": {"-p", "-w"}, "ssh": {"-p"}, "scp": {"-P"},
    "sftp": {"-P"}, "nxc": {"--port", "-t", "--timeout"}, "netexec": {"--port", "-t", "--timeout"},
    "crackmapexec": {"--port", "-t", "--timeout"}, "cme": {"--port", "-t", "--timeout"},
    "evil-winrm": {"-P", "--port"}, "smbclient": {"-p", "--port"}, "curl": {"-m", "--max-time", "--connect-timeout"},
    "hydra": {"-s", "-t"}, "ping": {"-c", "-W", "-w"}, "hping3": {"-p", "-c"}, "gowitness": {"-p"},
}
# A short flag longer than one letter (a cluster such as -sV, or an attached value such
# as -T4) survives only when declared for that tool. A single-letter flag always survives.
OUT_SHORT_FLAGS = {
    "nmap": {"-sV", "-sC", "-sS", "-sT", "-sU", "-sn", "-Pn", "-oN", "-oA", "-oG", "-oX", "-T2", "-T3", "-T4", "-T5"},
    "ssh": {"-tt", "-vv", "-vvv", "-NT", "-fN"}, "curl": {"-sk", "-skL", "-sL", "-kL"},
}
# Wrapper options: boolean ones keep the command position; those taking an argument
# consume (and mask) it. An UNDECLARED wrapper option ends the command position, so the
# word after it can never survive as a "command word".
WRAPPER_BOOL_FLAGS = {
    "sudo": {"-S", "-E", "-H", "-n", "-k", "-K", "-b", "-i", "-s", "-A", "-P", "--"},
    "env": {"-i", "-0", "--ignore-environment", "--null", "-"}, "nohup": set(), "time": {"-p", "-v"},
    "proxychains": {"-q"}, "proxychains4": {"-q"}, "timeout": {"-v", "--foreground", "--preserve-status"},
    "stdbuf": set(),
}
WRAPPER_ARG_FLAGS = {
    "sudo": {"-u", "-g", "-h", "-p", "-C", "-D", "-U", "-r", "-t", "-T"},
    "env": {"-u", "--unset", "-C", "--chdir", "-S", "--split-string"}, "nohup": set(), "time": {"-o", "-f"},
    "proxychains": {"-f"}, "proxychains4": {"-f"}, "timeout": {"-s", "-k", "--signal", "--kill-after"},
    "stdbuf": {"-i", "-o", "-e"},
}
# ssh: options that take an argument, and boolean options. Parsing these is how the
# renderer finds the destination, after which the remote command is a declared
# command-string position. An undeclared ssh option ends that: nothing after it recurses.
SSH_ARG_LETTERS = frozenset("BbcDEeFIiJLlmOopQRSWw")
SSH_BOOL_LETTERS = frozenset("46AaCfGgKkMNnqsTtVvXxYy")
_OUT_SHORT1 = re.compile(r"^-[A-Za-z0-9]\Z")
# A redirection's fd number is ONE ASCII digit. The tokenizer cannot tell `N >f` from `N>f`,
# so a longer digit run before a redirect is an ordinary word (and masked), not an fd.
_OUT_FD = re.compile(r"^[0-9]\Z")
_OUT_LONG = re.compile(r"^--[a-z][a-z0-9-]{1,30}\Z")


def _out_flag_ok(tool, t):
    """a flag-shaped token survives only if it is a single-letter short flag,
    a long flag, or a multi-character short form declared for this tool."""
    return bool(_OUT_SHORT1.match(t) or _OUT_LONG.match(t) or t in OUT_SHORT_FLAGS.get(tool, ()))


def _ssh_opt(t):
    """-> 'bool' | 'arg' (next token is the option's argument) | 'attached' | None (undeclared)."""
    if t == "--" or not t.startswith("-") or t.startswith("--") or len(t) < 2:
        return None
    for n, ch in enumerate(t[1:]):
        if ch in SSH_BOOL_LETTERS:
            continue
        if ch in SSH_ARG_LETTERS:
            return "arg" if n == len(t) - 2 else "attached"
        return None
    return "bool"


def render_outward(cmd_text, depth=0):
    """the command text for an OUTWARD artifact (bundle header,
    submit.md notes), rendered from a POSITIVE allowlist, the way the output
    derivative is. Survivors: the command word of each simple command and
    its declared wrapper options, single-letter and long flags and the
    multi-character short flags declared per tool (OUT_SHORT_FLAGS), a bare
    number right after a flag declared numeric for that tool
    (OUT_NUMERIC_FLAGS), protocol words, IPv4 addresses / ip:port / CIDRs,
    <CRED:...> pointers, shell operators and fd redirections. A token holding
    whitespace is re-rendered as a nested command ONLY at a declared
    command-string position: the argument right after a shell's -c, and the
    remote command after an ssh destination. Every other token, or run
    inside a token, becomes <MASKED> (a whitespace-bearing one whole). Input
    is the LOCAL (already masked) command text."""
    if not isinstance(cmd_text, str) or depth > 3:
        return OUT_MASK
    refs = []

    def _ref(m):
        refs.append(m.group(0))
        return "\x02%d\x03" % (len(refs) - 1)
    text = CRED_TOKEN_RE.sub(_ref, cmd_text)
    try:
        toks = _tokenize(text)
    except ValueError:
        return OUT_MASK
    out = []
    cmd_pos = True          # next token is a command word
    prev_wrapper = None     # the wrapper whose options may follow at command position
    wrap_arg = False        # next token is the argument of a declared wrapper option
    tool = None             # command word of the current simple command
    ssh = None              # ssh parse state: "opts" | "optarg" | "remote" | None (no position)
    prev = None
    i = 0
    while i < len(toks):
        t = toks[i]
        if _OUT_FD.match(t) and i + 1 < len(toks) and toks[i + 1] in REDIRECTS:
            out.append(t)                       # fd number of a redirection: one digit, no more
            prev = t
            i += 1
            continue
        if t in REDIRECTS:
            out.append(t)
            if i + 1 < len(toks):
                tgt = toks[i + 1]
                out.append(tgt if (t in (">&", "<&") and (_OUT_FD.match(tgt) or tgt == "-")) else OUT_MASK)
            prev = None
            i += 2
            continue
        if _is_op(t):
            out.append(t)
            cmd_pos = True
            prev_wrapper = None
            wrap_arg = False
            tool = None
            ssh = None
            prev = None
            i += 1
            continue
        cmd_string = False      # is THIS token at a declared command-string position?
        if tool in SHELLS and prev == "-c":
            cmd_string = True
        if tool == "ssh" and not cmd_pos:
            if ssh == "optarg":
                ssh = "opts"                    # this token is an option's argument
            elif ssh == "opts":
                kind = _ssh_opt(t)
                if kind == "arg":
                    ssh = "optarg"
                elif kind in ("bool", "attached"):
                    pass
                elif t.startswith("-"):
                    ssh = None                  # undeclared option: no remote position at all
                else:
                    ssh = "dest"                # this token is the destination
            elif ssh == "dest":
                ssh = None
                if re.search(r"\s", t):
                    cmd_string = True           # the remote command string
                else:
                    cmd_pos = True              # the remote command's own command word
                    prev_wrapper = None
                    tool = None
        m = re.match(r"^\x02(\d+)\x03\Z", t)
        if m:
            r = refs[int(m.group(1))]
            wrap_arg = False
        elif wrap_arg:
            r = _out_fragment(t, refs) if _OUT_IP_OR_REF.search(t) and not re.search(r"\s", t) else OUT_MASK
            wrap_arg = False                    # a wrapper option's argument; command position holds
        elif cmd_pos and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t):
            name, _, val = t.partition("=")
            r = name + "=" + (_out_fragment(val, refs) if _OUT_IP_OR_REF.search(val) else OUT_MASK)
            prev = None
            out.append(r)
            i += 1
            continue
        elif cmd_pos and prev_wrapper and t.startswith("-"):
            if t in WRAPPER_BOOL_FLAGS.get(prev_wrapper, ()):
                r = t                           # a wrapper's own boolean option; still at command position
            elif t in WRAPPER_ARG_FLAGS.get(prev_wrapper, ()):
                r = t
                wrap_arg = True
            else:
                r = OUT_MASK                    # undeclared wrapper option: the command position ends
                cmd_pos = False
                prev_wrapper = None
        elif cmd_pos and prev_wrapper == "timeout" and re.match(r"^\d{1,5}[smh]?\Z", t):
            r = t                               # timeout's duration; still at command position
        elif cmd_pos:
            base = os.path.basename(t)
            r = base if _OUT_WORD.match(base) else OUT_MASK
            cmd_pos = base in WRAPPERS
            prev_wrapper = base if cmd_pos else None
            if not cmd_pos:
                tool = base
                ssh = "opts" if base == "ssh" else None
        elif cmd_string:
            r = "'" + render_outward(_unref(t, refs), depth + 1) + "'"   # declared nested command string
        elif re.search(r"\s", t):
            r = OUT_MASK                        # any other whitespace-bearing token, whole
        elif t.isdigit() and len(t) <= 5 and prev is not None and prev in OUT_NUMERIC_FLAGS.get(tool, ()):
            r = t
        elif _out_flag_ok(tool, t):
            r = t
        elif t.startswith("--") and "=" in t and _OUT_LONG.match(t.split("=", 1)[0]):
            f, _, v = t.partition("=")
            r = f + "=" + (_out_fragment(v, refs) if _OUT_IP_OR_REF.search(v) else OUT_MASK)
        elif t.lower() in _OUT_PROTO and t.isalpha():
            r = t
        elif _OUT_IP_OR_REF.search(t):
            r = _out_fragment(t, refs)
        else:
            r = OUT_MASK
        out.append(r)
        prev = t
        i += 1
    return " ".join(out)


def _unref(t, refs):
    return re.sub(r"\x02(\d+)\x03", lambda m: refs[int(m.group(1))], t)


# ─────────────────────────────── commit (called by tools/ev) ──────────────

def add_args(p):
    p.add_argument("--pending", default="")
    p.add_argument("--class", dest="action_class", default="")
    p.add_argument("--team", default="")
    p.add_argument("--claim", default="")
    p.add_argument("--agent", default="manual")
    p.add_argument("--operator", default="")
    p.add_argument("--rc", default="")
    p.add_argument("--ts-start", default="")
    p.add_argument("--ts-end", default="")
    p.add_argument("--interrupted", default="0")
    p.add_argument("--fault", action="append", default=[])
    # runner mode (design 5.7, PROTOCOL 9): tools/ev submitted the command with `sw run`
    p.add_argument("--mode", choices=["local", "runner"], default="local")
    p.add_argument("--req-id", default="")
    p.add_argument("--run-id", default="")
    p.add_argument("--stderr-pending", default="")
    p.add_argument("--stdout-bytes", default="")
    p.add_argument("--profile", default=os.environ.get("EV_PROFILE")
                   or os.path.join(evlog.HERE, os.pardir, "engagement-profile.yaml"))


def _read_pending(evdir, name):
    """Read out/<name> (a tee target) safely. Returns bytes or None."""
    if not name or "/" in name or not name.startswith(".pending-"):
        return None
    try:
        dfd = evlog.open_evdir(evdir, create=False)
    except evlog.EvLogError:
        return None
    try:
        ofd = evlog.open_subdir(dfd, "out", create=False)
        try:
            fd = evlog._open_regular(ofd, name, os.O_RDONLY)
            try:
                chunks = []
                while True:
                    b = os.read(fd, 1 << 20)
                    if not b:
                        break
                    chunks.append(b)
                return b"".join(chunks)
            finally:
                os.close(fd)
        finally:
            os.close(ofd)
    except (OSError, evlog.EvLogError):
        return None
    finally:
        os.close(dfd)


_HDR_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
HDR_VALUE_CAP = 1024


def _hdr_value(k, v):
    """one header value on one line. CR, LF and every control byte are
    stripped and the length capped, so no caller field can add a header line.
    `cmd` is JSON (control characters already escaped) and is not capped,
    because a cut JSON string would not parse."""
    v = _HDR_CTRL.sub("", "" if v is None else str(v))
    return v if k == "cmd" else v[:HDR_VALUE_CAP]


# The writer's end-of-header line. The outward renderer keeps a line in this
# position only when it is exactly this text.
HEADER_END_LINE = "# --- output begins (raw, as captured; stdout+stderr) ---"
# Runner mode (record carries `hdr`): the raw section is the runner's stdout only and
# stderr is the record's `err` file. The gate accepts exactly one of the two lines,
# chosen by the record's class, never either.
HEADER_END_LINE_RUNNER = "# --- output begins (raw, as captured; stdout only; stderr in err) ---"


def _header(assign, meta):
    seqs = assign.get("seqs")
    rng = ("%d-%d" % (seqs[0], seqs[-1])) if seqs else "provisional (spilled; seq at reconcile)"
    rows = [
        ("schema", evlog.SCHEMA),
        ("batch_id", assign.get("batch_id")),
        ("event_ids", ",".join(assign.get("ids") or [])),
        ("seq", rng),
        ("ts_start", meta["ts_start"]),
        ("ts_end", meta["ts_end"]),
        ("operator", meta["operator"]),
        ("agent", meta["agent"]),
        ("action_class", meta["action_class"]),
        ("targets", " ".join(meta["target_desc"]) or "-"),
        ("rc", "null (interrupted)" if meta["interrupted"] else str(meta["rc"])),
        ("parser", meta["parser"] or "none (result unknown unless attested)"),
        ("cmd_masked", "true" if meta["cmd_masked"] else "false"),
        ("cmd", json.dumps(meta["cmd_text"])),
        ("log_faults", ",".join(meta["faults"]) or "-"),
    ]
    lines = ["# ev-v1 out header"] + ["# %s: %s" % (k, _hdr_value(k, v)) for k, v in rows]
    lines.append(HEADER_END_LINE_RUNNER if meta.get("runner") else HEADER_END_LINE)
    return ("\n".join(lines) + "\n").encode("ascii", "replace")


# The --fault values tools/ev may pass. Anything else is replaced by bad-fault.
EV_FAULTS = frozenset(["output-not-captured", "runner-read-failed", "runner-bypassed",
                       "stdout-incomplete", "stderr-not-captured", "runner-ended-unknown"])


def commit(args):
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    evdir = args.dir
    faults = [f if f in EV_FAULTS else "bad-fault" for f in args.fault if f]
    # agent (-g / EV_AGENT) and operator (EV_OPERATOR / USER) are labels. A value outside
    # the grammar is refused (not recorded, a logging fault); the command has already run.
    if args.agent and not evlog.LABEL_RE.match(args.agent):
        args.agent = None
        faults.append("bad-agent-label")
    if args.operator and not evlog.LABEL_RE.match(args.operator):
        args.operator = None
        faults.append("bad-operator-label")
    cmd_text = sys.stdin.buffer.read(65536).decode("utf-8", "surrogateescape")
    runner = args.mode == "runner"
    req_id = run_id = None
    if runner:
        if evlog.REQ_ID_RE.match(args.req_id or ""):
            req_id = args.req_id
        else:
            faults.append("bad-req-id")
        if evlog.RUN_ID_RE.match(args.run_id or ""):
            run_id = args.run_id
    interrupted = args.interrupted == "1"
    rc = None
    if not interrupted:
        try:
            rc = int(args.rc)
        except ValueError:
            faults.append("rc-missing")
    try:
        key = evlog.load_key(evdir)
    except evlog.EvLogError as e:
        key = None
        faults.append(e.reason)
    bmap, bfault = load_box_map(evdir, args.profile)
    if bfault:
        faults.append(bfault)
    elif bmap is None:
        faults.append("box-map-absent")      # no team derivation is possible
    jump = bmap["jump_hosts"] if bmap else ("jumpbox",)
    try:
        mr = mask_command(cmd_text, key, jump)
    except Exception:
        mr = MaskResult()
        mr.masked = False
        mr.reasons.append("masker-error")
        mr.text = "<UNMASKED>"
        faults.append("masker-error")
    if not mr.masked:
        faults.append("cmd-unmasked")
    addrs, cidrs = extract_targets(mr.segments, bmap)
    unreadable = targets_unreadable(mr.segments)
    if unreadable:
        faults.append("target-unreadable")
    raw = _read_pending(evdir, os.path.basename(args.pending)) if args.pending else None
    if raw is None:
        faults.append("output-not-captured")
        raw = b""
    raw_err = None
    stdout_whole = False
    if runner:
        # runner mode: `raw` is the command's stdout ONLY, as the runner served it
        # (sw read from cursor 0). It is whole only if its length equals the cursor
        # the runner reported; anything else (a body-quota marker, a cut read) is not
        # cited as stdout, because it cannot hash to END stdout_digest.
        raw_err = _read_pending(evdir, os.path.basename(args.stderr_pending)) if args.stderr_pending else None
        if raw_err is None:
            faults.append("stderr-not-captured")
        stdout_whole = ("output-not-captured" not in faults and args.stdout_bytes.isdigit()
                        and int(args.stdout_bytes) == len(raw))
        if not stdout_whole and "stdout-incomplete" not in faults:
            faults.append("stdout-incomplete")
    claim = args.claim or None
    if claim is not None and claim not in evlog.CLAIMS:
        faults.append("bad-claim")
    action_class = args.action_class
    hint_team = None
    if args.team:
        try:
            hint_team = int(args.team)
        except ValueError:
            faults.append("bad-team-hint")

    # parser: only for a single simple command whose tool has a selected parser
    parser = None
    pres = None
    if len(mr.segments) == 1 and not mr.compound:
        parser = ev_parsers.select(os.path.basename(mr.segments[0][0]))
    elif len(mr.segments) > 1:
        pass
    tset = set(addrs)
    if parser is not None:
        # CIDR members become targetable only through the parser's own lines
        pres = ev_parsers.run(parser, mr.segments[0], _expand_for_parser(addrs, cidrs, raw),
                              raw, rc, faults + (["interrupted"] if interrupted else []), claim)
        if "parser-error" in pres.warnings:
            faults.append("parser-error")
        if pres.anomaly:
            faults.append("parser-anomaly")
    truncated = len(raw) > ev_parsers.PARSE_CAP_BYTES

    # records: explicit addresses, then parser-attributed CIDR members, else CIDRs
    targets = []
    for a in addrs:
        targets.append(("addr", a))
    if pres is not None:
        for a in sorted(pres.per_target, key=lambda s: tuple(int(x) for x in s.split("."))):
            if a not in tset and in_target_set(a, addrs, cidrs):
                targets.append(("addr", a))
    covered = {a for k, a in targets}
    for c in cidrs:
        if not any(ipaddress.IPv4Address(a) in ipaddress.IPv4Network(c) for a in covered):
            targets.append(("cidr", c))
    if not targets:
        targets.append(("none", None))

    secrets_flag = contains_secrets(action_class, raw)
    records, descs = [], []
    for kind, val in targets:
        team = host = ip_ref = None
        if kind == "addr":
            team, host, ip_ref = resolve_addr(val, bmap)
        elif kind == "cidr" and bmap:
            net = ipaddress.IPv4Network(val)
            hits = {t for n, t in bmap["teams"] if net.subnet_of(n)}
            team = hits.pop() if len(hits) == 1 else None
        conflict = False
        from_hint = False
        if unreadable:
            team = host = ip_ref = None         # the text does not show what the command reached
        elif hint_team is not None:
            if team is None:
                team = hint_team
                from_hint = True             # a hint is never a derivation
            elif team != hint_team:
                conflict = True
        pr = pres.get(val) if (pres is not None and kind == "addr") else {"result": "unknown", "indicator": None, "lines": None}
        result = pr["result"]
        if faults or interrupted or truncated or conflict or from_hint or team is None:
            if result == "success":
                result = "unknown"
        rec = {
            "kind": "action", "action_class": action_class,
            "ts_start": args.ts_start, "ts_end": args.ts_end or None,
            "operator": args.operator or None,
            "agent": None if "bad-agent-label" in faults else (args.agent or "manual"),
            "target": {"team": team, "host": host, "ip_ref": ip_ref,
                       "addr": val if kind != "none" else None, "service": None},
            "result": result, "indicator": pr["indicator"], "claim": claim,
            "rc": None if interrupted else rc,
            "cmd_ref": "ev", "cmd_hmac": evlog.keyed_digest(key, cmd_text) if key else None,
            "parser": pres.parser_id if pres is not None else None,
            "_lines": pr["lines"],        # writer-private; never persisted
        }
        if req_id is not None:
            rec["req_id"] = req_id
        if run_id is not None:
            rec["run_id"] = run_id
        if interrupted:
            rec["interrupted"] = True
        if conflict:
            rec["team_hint_conflict"] = True
        if from_hint:
            rec["team_source"] = "hint"
        records.append(rec)
        descs.append("%s=%s" % (ip_ref or val or "-", "t%s" % team if team is not None else "team?"))

    if any(r["claim"] is not None and r["claim"] not in evlog.CLAIMS for r in records):
        for r in records:
            r["claim"] = None
    for r in records:
        if faults:
            r["log_faults"] = sorted(set(faults))
            r["result"] = "unknown" if r["result"] == "success" else r["result"]

    meta = {"ts_start": args.ts_start, "ts_end": args.ts_end, "operator": args.operator,
            "agent": args.agent, "action_class": action_class, "target_desc": descs,
            "interrupted": interrupted, "rc": rc, "parser": pres.parser_id if pres else None,
            "cmd_masked": mr.masked, "cmd_text": mr.text, "faults": sorted(set(faults)),
            "runner": runner}
    created = []

    def finalize(assign, recs):
        hdr = _header(assign, meta)
        hlines = hdr.count(b"\n")
        data = hdr + raw
        name = "%s.txt" % assign["batch_id"]
        stem = assign["batch_id"]
        files = [(name, data)]
        if runner:
            # out/<batch>.stdout: the stdout bytes exactly (design 5.7), which sw-verify
            # re-hashes against END stdout_digest; out/<batch>.stderr beside it. The .txt
            # keeps the header format the gate and finding-pack read, raw = stdout.
            if stdout_whole:
                files.append(("%s.stdout" % stem, raw))
            files.append(("%s.stderr" % stem, raw_err or b""))
        dfd = evlog.open_evdir(evdir, create=False)
        try:
            ofd = evlog.open_subdir(dfd, "out", create=True)
            try:
                for fname, fdata in files:
                    evlog.create_new_file(ofd, fname, fdata)
                    created.append(fname)
            finally:
                os.close(ofd)
        finally:
            os.close(dfd)
        digest = hashlib.sha256(data).hexdigest()
        file_lines = data.split(b"\n")
        patches = []
        for r in recs:
            lines = ex = None
            if r.get("_lines"):
                a, b = map(int, r["_lines"].split("-"))
                lines = "%d-%d" % (a + hlines, b + hlines)
                if key is not None:
                    ex = evlog.keyed_digest(key, b"\n".join(file_lines[a + hlines - 1:b + hlines]) + b"\n")
            legacy = {"path": "out/%s" % name, "sha256": digest, "bytes": len(data),
                      "lines": lines, "excerpt_hmac": ex,
                      "contains_secrets": secrets_flag, "cmd_masked": mr.masked,
                      "truncated": truncated}
            if not runner:
                patches.append({"out": legacy})
                continue
            patch = {"hdr": legacy,
                     "err": {"path": "out/%s.stderr" % stem,
                             "sha256": hashlib.sha256(raw_err or b"").hexdigest(),
                             "bytes": len(raw_err or b"")}}
            if stdout_whole:
                slines = sex = None
                if r.get("_lines"):
                    a, b = map(int, r["_lines"].split("-"))
                    slines = "%d-%d" % (a, b)
                    if key is not None:
                        sex = evlog.keyed_digest(key, b"\n".join(raw.split(b"\n")[a - 1:b]) + b"\n")
                patch["out"] = {"path": "out/%s.stdout" % stem, "sha256": hashlib.sha256(raw).hexdigest(),
                                "bytes": len(raw), "lines": slines, "excerpt_hmac": sex,
                                "contains_secrets": secrets_flag, "cmd_masked": mr.masked,
                                "truncated": truncated}
            patches.append(patch)
        return patches

    res = evlog.append(records, evdir=evdir, batch=True, finalize=finalize)
    # remove the pending tee file only once the output landed in a final file
    if res.status != "none" and created:
        _unlink_pending(evdir, os.path.basename(args.pending))
        if runner and args.stderr_pending:
            _unlink_pending(evdir, os.path.basename(args.stderr_pending))
    if res.status == "ledger" and not faults and not res.faults:
        print("OK %s" % " ".join(i or "-" for i in res.ids))
        return 0
    if res.status == "none":
        print("FAIL NO-RECORD %s" % (res.reason or "unknown"))
        return 5
    reason = (res.faults[0] if res.faults else faults[0]) if (res.faults or faults) else "spilled"
    first = next((i for i in res.ids if i), "-")
    print("FAIL %s %s" % (reason, first))
    return 4


def _expand_for_parser(addrs, cidrs, raw):
    """Target set given to the parser: explicit addresses plus any address
    the output names that lies inside a commanded CIDR. Output-only
    addresses outside the command's ranges never enter."""
    s = set(addrs)
    if cidrs:
        nets = [ipaddress.IPv4Network(c) for c in cidrs]
        for m in IPV4_TOKEN_RE.finditer(raw[:ev_parsers.PARSE_CAP_BYTES].decode("latin-1")):
            try:
                ip = ipaddress.IPv4Address(m.group(1))
            except ValueError:
                continue
            if any(ip in n for n in nets):
                s.add(str(ip))
    return s


def _unlink_pending(evdir, name):
    if not name.startswith(".pending-") or "/" in name:
        return
    try:
        dfd = evlog.open_evdir(evdir, create=False)
        try:
            ofd = evlog.open_subdir(dfd, "out", create=False)
            try:
                os.unlink(name, dir_fd=ofd)
            finally:
                os.close(ofd)
        finally:
            os.close(dfd)
    except (OSError, evlog.EvLogError):
        pass


# ─────────────────── runner sessions, citations, paste (C10) ───────────────────
# A session started through `tools/ev --session` leaves a small index beside the
# out/ files: out/.session-<req_id>.json, holding what the later citation needs
# and cannot learn from the runner (ev's ts_start and run_id, and the targets
# derived from the session command by the same extractor ev uses for one-shot
# runs). It holds the masked command's digest, never the command text.
# The index is agent-writable like every file here: sw-verify re-checks each
# field it uses against the runner's own START, so it is a convenience, not a
# source of trust.

SESSION_INDEX_RE = re.compile(r"^\.session-[A-Za-z0-9][A-Za-z0-9._:-]{0,63}\.json\Z")


def _session_index_name(req_id):
    return ".session-%s.json" % req_id


def add_session_args(p):
    p.add_argument("--req-id", required=True)
    p.add_argument("--run-id", default="")
    p.add_argument("--class", dest="action_class", default="")
    p.add_argument("--team", default="")
    p.add_argument("--agent", default="manual")
    p.add_argument("--ts-start", default="")
    p.add_argument("--profile", default=os.environ.get("EV_PROFILE")
                   or os.path.join(evlog.HERE, os.pardir, "engagement-profile.yaml"))


def commit_session(args):
    """Write the session index. Prints `OK <req_id>` or `FAIL <reason>`."""
    if not evlog.REQ_ID_RE.match(args.req_id or ""):
        print("FAIL bad-req-id")
        return 4
    cmd_text = sys.stdin.buffer.read(65536).decode("utf-8", "surrogateescape")
    bmap, _ = load_box_map(args.dir, args.profile)
    try:
        key = evlog.load_key(args.dir)
    except evlog.EvLogError:
        key = None
    jump = bmap["jump_hosts"] if bmap else ("jumpbox",)
    try:
        mr = mask_command(cmd_text, key, jump)
        addrs, cidrs = extract_targets(mr.segments, bmap)
        unreadable = targets_unreadable(mr.segments)
    except Exception:
        addrs, cidrs, unreadable = [], [], True
    targets = []
    if not unreadable:
        for a in addrs:
            team, host, ip_ref = resolve_addr(a, bmap)
            targets.append({"team": team, "host": host, "ip_ref": ip_ref, "addr": a, "service": None})
        for c in cidrs:
            targets.append({"team": None, "host": None, "ip_ref": None, "addr": c, "service": None})
    idx = {"req_id": args.req_id,
           "run_id": args.run_id if evlog.RUN_ID_RE.match(args.run_id or "") else None,
           "ts_start": args.ts_start if evlog.UTC_RE.match(args.ts_start or "") else None,
           "action_class": args.action_class if args.action_class in evlog.ACTION_CLASSES else None,
           "agent": args.agent if evlog.LABEL_RE.match(args.agent or "") else None,
           "team_hint": int(args.team) if args.team.isdigit() else None,
           "targets": targets, "target_unreadable": bool(unreadable),
           "cmd_hmac": evlog.keyed_digest(key, cmd_text) if key else None}
    try:
        dfd = evlog.open_evdir(args.dir, create=False)
        try:
            ofd = evlog.open_subdir(dfd, "out", create=True)
            try:
                evlog.create_new_file(ofd, _session_index_name(args.req_id),
                                      json.dumps(idx, sort_keys=True).encode("ascii"))
            finally:
                os.close(ofd)
        finally:
            os.close(dfd)
    except (OSError, evlog.EvLogError) as e:
        print("FAIL session-index-unwritable:%s" % type(e).__name__)
        return 4
    print("OK %s" % args.req_id)
    return 0


def _load_session_index(evdir, req_id):
    name = _session_index_name(req_id)
    if not SESSION_INDEX_RE.match(name):
        return None
    try:
        dfd = evlog.open_evdir(evdir, create=False)
        try:
            ofd = evlog.open_subdir(dfd, "out", create=False)
            try:
                fd = evlog._open_regular(ofd, name, os.O_RDONLY)
                try:
                    data = os.read(fd, 1 << 16)
                finally:
                    os.close(fd)
            finally:
                os.close(ofd)
        finally:
            os.close(dfd)
        o = json.loads(data.decode("ascii"))
        return o if isinstance(o, dict) and o.get("req_id") == req_id else None
    except (OSError, ValueError, UnicodeDecodeError, evlog.EvLogError):
        return None


def add_cite_args(p):
    p.add_argument("--req-id", required=True)
    p.add_argument("--range", required=True)
    p.add_argument("--stream", default="out", choices=["out"])
    p.add_argument("--pending", default="")
    p.add_argument("--seg-bytes", default="")
    p.add_argument("--class", dest="action_class", default="")
    p.add_argument("--claim", default="")
    p.add_argument("--team", default="")
    p.add_argument("--agent", default="")
    p.add_argument("--operator", default="")
    p.add_argument("--input-idx", default="")


def commit_cite(args):
    """One session_action record per session target, citing stored runner
    segments A..B that tools/ev fetched with `sw read --segments` into the
    pending file. result is always unknown (no parser over citations in slice
    1; a claim needs an attest). Status line as ev-commit."""
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    evdir = args.dir
    faults = []
    m = re.match(r"^([0-9]{1,9})-([0-9]{1,9})\Z", args.range or "")
    if not evlog.REQ_ID_RE.match(args.req_id or "") or not m or int(m.group(1)) < 1 \
            or int(m.group(2)) < int(m.group(1)):
        print("FAIL NO-RECORD bad-citation")
        return 5
    a, b = int(m.group(1)), int(m.group(2))
    raw = _read_pending(evdir, os.path.basename(args.pending)) if args.pending else None
    if raw is None or not args.seg_bytes.isdigit() or int(args.seg_bytes) != len(raw):
        print("FAIL NO-RECORD segments-not-fetched")
        return 5
    idx = _load_session_index(evdir, args.req_id)
    now = evlog.utc_now()
    if idx is None or not idx.get("ts_start"):
        faults.append("session-start-unknown")
        idx = idx or {}
    claim = args.claim or None
    if claim is not None and claim not in evlog.CLAIMS:
        faults.append("bad-claim")
        claim = None
    agent = args.agent or idx.get("agent") or "manual"
    if not evlog.LABEL_RE.match(agent):
        agent, _ = None, faults.append("bad-agent-label")
    operator = args.operator or None
    if operator and not evlog.LABEL_RE.match(operator):
        operator, _ = None, faults.append("bad-operator-label")
    hint = int(args.team) if args.team.isdigit() else idx.get("team_hint")
    targets = list(idx.get("targets") or [])
    if not targets:
        targets = [{"team": None, "host": None, "ip_ref": None, "addr": None, "service": None}]
    records = []
    for t in targets:
        t = {k: t.get(k) for k in ("team", "host", "ip_ref", "addr", "service")}
        rec = {"kind": "session_action", "action_class": args.action_class or idx.get("action_class") or "",
               "ts_start": idx.get("ts_start") or now, "ts_end": None, "ts_cited": now,
               "start_source": "ev-index" if idx.get("ts_start") else "cited",
               "operator": operator, "agent": agent, "target": t, "result": "unknown",
               "indicator": None, "claim": claim, "req_id": args.req_id, "cmd_ref": "ev",
               "cmd_hmac": idx.get("cmd_hmac"), "parser": None}
        if idx.get("run_id"):
            rec["run_id"] = idx["run_id"]
        if args.input_idx.isdigit():
            rec["input_idx"] = int(args.input_idx)
        if t["team"] is None and hint is not None:
            t["team"] = hint
            rec["team_source"] = "hint"
        elif hint is not None and t["team"] != hint:
            rec["team_hint_conflict"] = True
        if faults:
            rec["log_faults"] = sorted(set(faults))
        records.append(rec)
    created = []

    def finalize(assign, recs):
        name = "%s.session" % assign["batch_id"]
        dfd = evlog.open_evdir(evdir, create=False)
        try:
            ofd = evlog.open_subdir(dfd, "out", create=True)
            try:
                evlog.create_new_file(ofd, name, raw)
                created.append(name)
            finally:
                os.close(ofd)
        finally:
            os.close(dfd)
        seg = {"stream": args.stream, "from": a, "to": b, "path": "out/%s" % name,
               "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}
        return [{"segments": dict(seg)} for _ in recs]

    # segments is required by validate(); a placeholder that finalize replaces with the real file
    for r in records:
        r["segments"] = {"stream": args.stream, "from": a, "to": b, "path": "out/pending",
                         "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}
    res = evlog.append(records, evdir=evdir, batch=True, finalize=finalize)
    if res.status != "none" and created:
        _unlink_pending(evdir, os.path.basename(args.pending))
    if res.status == "ledger" and not faults and not res.faults:
        print("OK %s" % " ".join(i or "-" for i in res.ids))
        return 0
    if res.status == "none":
        print("FAIL NO-RECORD %s" % (res.reason or "unknown"))
        return 5
    reason = (res.faults[0] if res.faults else faults[0]) if (res.faults or faults) else "spilled"
    print("FAIL %s %s" % (reason, next((i for i in res.ids if i), "-")))
    return 4


def add_paste_args(p):
    p.add_argument("--req-id", required=True)
    p.add_argument("--digest", required=True)
    p.add_argument("--bytes", required=True)
    p.add_argument("--agent", default="")


def commit_paste(args):
    """One paste_issued record: the runner's req_id for the block (the id the
    prompts show from the `SW-PASTE req_id=` line), its digest and length.
    The block text itself lives in the runner's record, not here."""
    ok = (evlog.REQ_ID_RE.match(args.req_id or "") and evlog.HEX64_RE.match(args.digest or "")
          and args.bytes.isdigit())
    if not ok:
        print("FAIL NO-RECORD bad-paste-receipt")
        return 5
    agent = args.agent if evlog.LABEL_RE.match(args.agent or "") else None
    res = evlog.append([{"kind": "paste_issued", "ts": evlog.utc_now(), "req_id": args.req_id,
                         "digest": args.digest, "bytes": int(args.bytes), "agent": agent}], evdir=args.dir)
    if res.status == "ledger" and not res.faults:
        print("OK %s" % " ".join(i or "-" for i in res.ids))
        return 0
    if res.status == "none":
        print("FAIL NO-RECORD %s" % (res.reason or "unknown"))
        return 5
    print("FAIL %s %s" % (res.faults[0] if res.faults else "spilled", next((i for i in res.ids if i), "-")))
    return 4


# `nmap --script smb2-time` prints the server time as `date: YYYY-MM-DDTHH:MM:SS`
# (UTC). Only that one shape is read from the target-derived output.
SMB_DATE_RE = re.compile(r"\|[ _]+date: (\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?![\d.:+-])")


def smb_time(out_bytes):
    """The first smb2-time date in nmap output, as a UTC stamp, else None."""
    m = SMB_DATE_RE.search(out_bytes[:65536].decode("latin-1"))
    return (m.group(1) + "Z") if m else None

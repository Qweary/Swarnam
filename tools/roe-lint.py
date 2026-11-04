#!/usr/bin/env python3
"""
roe-lint.py — fail-closed Rules-of-Engagement gate for Swarnam.

WHY THIS EXISTS
---------------
The 2026 season produced one CRITICAL defect: an agent generated telnet scans
against `*.*.*.1`. That was TWO composed failures, and an address list could
never have caught either:

  1. A WILDCARD target expression was emitted at all. No legitimate probe
     targets a pattern; it targets enumerated hosts, or a declared CIDR with
     exclusions.
  2. AN ALLOW-LIST CANNOT DENY INSIDE ALLOWED SPACE. `192.0.2.0/24` permits
     `192.0.2.1`, and `.1` is the gateway. `off_limits_addresses` is an
     ENUMERATION restated as a boundary: it only excludes what somebody
     thought to name, and next event's addresses are different.

So this tool DERIVES its deny floor from the declared ranges rather than
reading a list. `network_gateway` means ".1 of every declared /24" computed at
run time, which keeps covering the gateway when the ranges change and without
anyone naming it.

MEASURED CONTEXT (2026-10-02): `/start-ops` Step 1.5 reads the profile,
summarizes it, and asks the operator to confirm. If the profile is ABSENT it
CONTINUES ANYWAY, marking the session "profile not validated". `grep -c
FILL_IN .claude/commands/start-ops.md` -> 0. There has never been a mechanism
at the session door, only a practice. This tool is the mechanism. It is new,
not restored.

FAIL CLOSED. Absence of a result is not a pass.

REACH. This gate reads the target literals written in the command text, and
the contents of an --excludefile. Anything else that supplies a target is
outside its reach, and a command whose text shows an in-scope literal can
still reach such a target and PASS. Examples, not a complete list:
  - targets from stdin, a file, a list a program computes, or a
    random-target option;
  - name resolution: a single-label name is not read (a dotted name FAILs);
  - code the gate does not read: scripts, and tool configuration files;
  - targets a tool follows or discovers at run time: redirects, crawls.
The -iL refusal matches `-iL` followed by a space or `=`; a glued form
(`-iL<file>`) is not refused.
A network egress allowlist on the jumpbox, generated from the profile
(planned, not built), would control only traffic the JUMPBOX originates. Two
classes are held by nothing except operator practice and oversight, now and
after that allowlist exists:
  (a) traffic a command starts on a target host: ssh onward from a
      compromised host, remote-exec payloads that run on the target, and
      proxies or tunnels through a compromised host (including a loopback
      proxy that forwards onto a pivot);
  (b) the action class on recon-only ranges when targets come from a file or
      stdin: a network filter cannot tell a scan from an exploit.
Within the text, coverage is the measured arm set in tools/addrset-smoke.sh
and tools/gate-smoke.sh, not a claim that every form is read. The gate is a
pre-flight check that blocks literal out-of-scope and off-limits addresses.

MODES (mutually exclusive)
  --profile            validate the profile is fit to authorize operations
  --command "<cmd>"    lint one candidate command (or, with no mode flag, pipe
                       the command on stdin)
  --addr-set <file|->  lint an explicit, newline-delimited set of resolved IPv4
                       addresses (design §2.4). `-` reads the set from stdin;
                       stdin is then NEVER read as a command. Strict grammar:
                       exactly one dotted-quad IPv4 per line, no whitespace, no
                       CR, no comments, no blank lines, no CIDR, no hostname, no
                       IPv6, no leading zeros; one trailing newline at EOF is
                       allowed. Empty set, any malformed line, or more than
                       ADDR_SET_MAX_LINES lines = FAIL. Duplicates are merged.
                       Each address is evaluated by evaluate_host() (the same
                       function command mode uses for a single host), WITHOUT
                       the command-mode allowances: a jumpbox-local address is
                       DENY, and a recon-only address is DENY unconditionally
                       (a set has no verb to classify). The profile must pass
                       the full --profile fitness check first.

EXIT CODES
  0  PASS
  1  DENY    a target violated scope or the derived deny floor
  2  FAIL    profile unfit/malformed, input unparseable, target unverifiable,
             or an internal error (fail-closed)
  3  USAGE   bad invocation, including --help (nothing was evaluated)

Every path prints EXACTLY ONE line beginning `ROE-LINT:`, it is the LAST line
on stdout (also under --quiet), and its label always matches the exit status.
A silent exit is a bug. A profile entry that does not parse (target_ranges,
off_limits_addresses, recon_only_ranges) is a FAIL in every mode; it is never
silently dropped, because a dropped off-limits entry narrows the deny set.
"""

import argparse
import ipaddress
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_PROFILE = os.path.join(HERE, os.pardir, "engagement-profile.yaml")

VERDICT_PASS, VERDICT_DENY, VERDICT_FAIL, VERDICT_USAGE = 0, 1, 2, 3
# The ONE label table. The verdict line is printed from this table and the
# process exits with the same key, so the two cannot disagree.
LABELS = {VERDICT_PASS: "PASS", VERDICT_DENY: "DENY",
          VERDICT_FAIL: "FAIL", VERDICT_USAGE: "USAGE"}

ADDR_SET_MAX_LINES = 4096
# "255.255.255.255\n" is 16 bytes; anything longer than this cap is over the
# line cap or malformed, so the read is bounded rather than trusting the input.
ADDR_SET_MAX_BYTES = ADDR_SET_MAX_LINES * 16
_DOTTED_QUAD_RE = re.compile(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}")


REASON_MAX_CHARS = 200


def _one_line(text, cap=REASON_MAX_CHARS):
    """Collapse any text to ONE line (all whitespace runs, CR/LF included,
    become one space) and cap its length, so the verdict line printed by
    finish() is always the last stdout line. The full
    multi-line detail, where there is any, is emitted BEFORE the verdict."""
    text = " ".join(str(text).split())
    return text if len(text) <= cap else text[:cap - 3] + "..."


def finish(verdict, reason=""):
    """Print the single verdict line, flush, and exit with the SAME code.

    Every exit path of main() goes through here (or through the top-level
    handlers in __main__, which use it too)."""
    label = LABELS.get(verdict)
    if label is None:                     # unreachable by construction
        verdict, label = VERDICT_FAIL, "FAIL"
        reason = "internal error: unknown verdict code"
    reason = _one_line(reason)
    print(f"ROE-LINT: {label}{('  ' + reason) if reason else ''}")
    sys.stdout.flush()
    sys.exit(verdict)


# ───────────────────────────── profile loading ─────────────────────────────

def _load_yaml_minimal(text):
    """
    Indentation-aware parser for the subset engagement-profile.yaml uses:
    nested maps, string/bool/int scalars, and lists of scalars. Used only when
    PyYAML is absent, so the gate never depends on a package the jumpbox may
    not have. Anything it cannot represent becomes a parse failure, which is a
    FAIL, not a pass.
    """
    root = {}
    # stack of (indent, container); a container is dict or list
    stack = [(-1, root)]
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        line = raw.split(" #")[0].rstrip() if " #" in raw else raw.rstrip()
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        body = line.strip()

        while stack and indent <= stack[-1][0] and len(stack) > 1:
            stack.pop()
        parent = stack[-1][1]

        if body.startswith("- "):
            item = _scalar(body[2:].strip())
            # _Undecided subclasses dict, so an isinstance(parent, list) test
            # is False for a container whose kind is not yet settled. Test for
            # the append capability instead.
            if isinstance(parent, list) or hasattr(parent, "append"):
                parent.append(item)
            else:
                return None  # list item with no owning list
            continue

        if ":" not in body:
            return None
        key, _, val = body.partition(":")
        key, val = key.strip(), val.strip()
        if not isinstance(parent, dict):
            return None
        if val == "":
            # could be a map or a list; decide from the next meaningful line
            child = _Undecided()
            parent[key] = child
            stack.append((indent, child))
        else:
            parent[key] = _scalar(val)
    return _settle(root)


class _Undecided(dict):
    """A container whose kind is not known until a child arrives."""
    _as_list = None

    def append(self, item):
        if self._as_list is None:
            self._as_list = []
        self._as_list.append(item)


def _settle(node):
    if isinstance(node, _Undecided):
        if node._as_list is not None:
            return [_settle(x) for x in node._as_list]
        return {k: _settle(v) for k, v in node.items()}
    if isinstance(node, dict):
        return {k: _settle(v) for k, v in node.items()}
    if isinstance(node, list):
        return [_settle(x) for x in node]
    return node


def _scalar(s):
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "\"'":
        return s[1:-1]
    low = s.lower()
    if low in ("true", "yes"):
        return True
    if low in ("false", "no"):
        return False
    if low in ("null", "~", ""):
        return None
    if re.fullmatch(r"-?\d+", s):
        return int(s)
    return s


PROFILE_MAX_BYTES = 1 << 20


def _read_profile_text(path):
    """(text, error). The profile is read ONCE, from a regular file, with a
    non-blocking open and a bounded read: a FIFO or a device at the path
    would otherwise hold the gate with no verdict."""
    import stat
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
                     | getattr(os, "O_CLOEXEC", 0))
    except OSError as e:
        return None, f"cannot read profile: {e.strerror or e}"
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None, f"profile at {path} is not a regular file"
        raw = _read_bounded(fd, PROFILE_MAX_BYTES)
    except OSError as e:
        return None, f"cannot read profile: {e.strerror or e}"
    finally:
        os.close(fd)
    if len(raw) > PROFILE_MAX_BYTES:
        return None, f"profile at {path} exceeds {PROFILE_MAX_BYTES} bytes"
    try:
        return raw.decode("utf-8"), None
    except UnicodeDecodeError:
        return None, f"profile at {path} is not UTF-8 text"


def load_profile(path):
    """Returns (data, text, error_string). Any failure is a FAIL, never a
    pass. `text` is the one read of the file; nothing re-opens the path."""
    if not os.path.exists(path):
        return None, None, f"profile not found at {path}"
    if not os.access(path, os.R_OK):
        return None, None, f"profile not readable at {path}"
    text, err = _read_profile_text(path)
    if err:
        return None, None, err
    try:
        import yaml
        data = yaml.safe_load(text)
    except ImportError:
        data = _load_yaml_minimal(text)
        if data is None:
            return None, None, ("profile could not be parsed and PyYAML is not "
                                "installed; install PyYAML or simplify the profile")
    except Exception as e:
        return None, None, f"profile is not valid YAML: {e}"
    if not isinstance(data, dict):
        return None, None, "profile did not parse to a mapping"
    return data, text, None


# ─────────────────────────── derived deny floor ────────────────────────────

# Absolute floor, independent of the declared ranges. These are never targets
# and are not expected to appear in any enumerated off-limits list.
ABSOLUTE_FLOOR = [
    (ipaddress.ip_network("127.0.0.0/8"), "loopback"),
    (ipaddress.ip_network("169.254.0.0/16"), "link-local / cloud metadata (incl. 169.254.169.254)"),
    (ipaddress.ip_network("224.0.0.0/4"), "multicast"),
    (ipaddress.ip_network("240.0.0.0/4"), "reserved"),
    (ipaddress.ip_network("0.0.0.0/32"), "unspecified address"),
    (ipaddress.ip_network("255.255.255.255/32"), "limited broadcast"),
]


def derived_floor(ranges, roles):
    """
    Build the structural deny set FROM the declared ranges.

    This is the heart of the tool. `network_gateway: true` does not mean "the
    address somebody wrote down"; it means ".1 of every declared prefix",
    recomputed every run. Change the ranges and the floor follows.
    """
    out = []  # (ip_network, reason)
    want_gw = roles.get("network_gateway", True) is not False
    want_bc = roles.get("broadcast", True) is not False
    for net in ranges:
        hosts_total = net.num_addresses
        if hosts_total >= 4:
            out.append((ipaddress.ip_network(f"{net.network_address}/32"),
                        f"network address of declared {net}"))
            if want_bc:
                out.append((ipaddress.ip_network(f"{net.broadcast_address}/32"),
                            f"broadcast address of declared {net}"))
            if want_gw:
                gw = net.network_address + 1
                out.append((ipaddress.ip_network(f"{gw}/32"),
                            f"derived gateway (.1) of declared {net} "
                            f"[network_gateway] — the 2026 '*.*.*.1' class"))
        elif hosts_total == 1:
            pass  # a /32 declared as scope is the host itself
    return out


def local_addresses(explicit):
    """Jumpbox-owned addresses. Not targets, so never 'out of scope'."""
    addrs = set()
    for a in explicit or []:
        addrs.add(a)
    try:
        out = subprocess.run(["ip", "-o", "-4", "addr", "show"],
                             capture_output=True, text=True, timeout=5)
        for m in re.finditer(r"inet (\d+\.\d+\.\d+\.\d+)/", out.stdout):
            addrs.add(m.group(1))
    except Exception:
        pass  # detection is a convenience; its absence only costs precision
    return addrs


# ─────────────────────────── policy construction ───────────────────────────

def _parse_v4_networks(raw, field, required_list=False):
    """Parse a profile list of IPv4 networks STRICTLY.

    Returns (networks, problems). A malformed entry is a problem, never a
    silent skip: dropping one off-limits entry narrows the deny
    set with no message, which is fail-open for a caller that reads only the
    exit status. IPv6 entries are problems too: this gate's target scanner is
    IPv4-only, and comparing a v4 target against a v6 range would raise."""
    nets, problems = [], []
    if raw is None:
        return nets, problems
    if not isinstance(raw, list):
        problems.append(f"{field} is not a list (got {type(raw).__name__})")
        return nets, problems
    for entry in raw:
        s = str(entry).strip()
        try:
            n = ipaddress.ip_network(s, strict=False)
        except ValueError:
            problems.append(f"{field} entry {s[:80]!r} is not a valid network")
            continue
        if n.version != 4:
            problems.append(f"{field} entry {s[:80]!r} is IPv6; this gate is "
                            f"IPv4-only and cannot evaluate it")
            continue
        nets.append(n)
    return nets, problems


# Closed schema for the two profile maps the gate depends on. A key not
# listed here, or a listed key of the wrong type, is a problem in every mode:
# a misspelled restricting key would otherwise be silently absent and its
# restriction would vanish. The keys are the ones this code reads plus the
# descriptive keys the repository's profile template declares; null means
# "absent" and is judged by the code that reads the key.
_PROFILE_SCHEMA = {
    "scope": {
        "target_ranges": list, "roe_constraints": dict,
        "description": str, "in_scope_systems": str, "out_of_scope": list,
    },
    "scope.roe_constraints": {
        "off_limits_addresses": list, "recon_only_ranges": list,
        "off_limits_host_roles": dict, "forbid_wildcard_targets": bool,
        "no_resource_consumption": bool, "no_file_deletion": bool,
    },
    "scope.roe_constraints.off_limits_host_roles": {
        "network_gateway": bool, "broadcast": bool,
    },
}


class _DeclaredNet(ipaddress.IPv4Network):
    """A network from a profile list other than off_limits_addresses. It is
    enforced exactly as an off-limits entry; `field` names where the operator
    declared it, so the DENY line points at the right list."""
    field = "off_limits_addresses"


_OOS_FIELD = "scope.out_of_scope"
_OOS_WORD_RE = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?")


def out_of_scope_networks(raw):
    """The addresses an operator wrote into scope.out_of_scope, as networks.

    Returns (networks, problems, descriptive_count). Every word of an entry is
    read by the same address-word rules the command mode uses. After prose
    punctuation is stripped, a word holding any address must be exactly one
    canonical dotted quad with an optional /prefix, and an entry holding an
    address must hold no other word with a digit in it; anything else is a
    problem: the exclusion was declared, and the gate
    cannot honour what it cannot read. An entry that holds no address at all
    is descriptive; it is counted so --profile can say it is not enforced
    here."""
    nets, problems, descriptive = [], [], 0
    if raw is None:
        return nets, problems, descriptive
    if not isinstance(raw, list):
        return nets, [f"{_OOS_FIELD} is not a list (got {type(raw).__name__})"], 0
    for entry in raw:
        if not isinstance(entry, str):
            problems.append(f"{_OOS_FIELD} entry {str(entry)[:80]!r} is not text, "
                            f"so the exclusion it declares cannot be read")
            continue
        found = 0
        for w in entry.split():
            core = w.strip("\"'()[]{}<>,;!?")
            core = core[:-1] if core.endswith(".") else core
            classes = _word_address_classes(core)
            if classes:
                problems.append(f"{_OOS_FIELD} entry {entry[:80]!r} holds {core[:40]!r} "
                                f"({', '.join(dict.fromkeys(classes))}); write each "
                                f"excluded address as one whole canonical dotted quad")
                found += 1
                continue
            hits = list(IP_RE.finditer(core))
            if hits and not _OOS_WORD_RE.fullmatch(core):
                # Anything else that holds an address (a netmask after a
                # slash, a pair, a range) would be read as some other set
                # than the operator wrote: refuse rather than narrow.
                problems.append(f"{_OOS_FIELD} entry {entry[:80]!r} holds {core[:40]!r}, "
                                f"which is not exactly one dotted quad with an optional "
                                f"/prefix; write each excluded address or network as "
                                f"its own word")
                found += 1
                continue
            for m in hits:
                text = m.group(0)
                try:
                    n = _DeclaredNet(text, strict=False)
                except ValueError:
                    problems.append(f"{_OOS_FIELD} entry {entry[:80]!r} holds {text!r}, "
                                    f"which is not a valid address or network")
                    found += 1
                    continue
                n.field = _OOS_FIELD
                nets.append(n)
                found += 1
        # Entry level: an entry that holds an address holds exactly that one
        # address word and no other numeric token. A bare /len, a mask, a
        # second quad (a range or a pair written with spaces) or any number
        # beside it would make the entry mean some other set than the one
        # address read here, so it is refused rather than narrowed.
        if found and sum(any(ch.isdigit() for ch in w) for w in entry.split()) != 1:
            problems.append(f"{_OOS_FIELD} entry {entry[:80]!r} holds an address beside "
                            f"another numeric token; write exactly one address or "
                            f"network (a dotted quad with an optional /prefix) per "
                            f"entry, and no other number")
        if not found:
            descriptive += 1
    return nets, problems, descriptive


def schema_problems(data):
    """Unknown keys and wrong types under the closed maps."""
    problems = []
    for path, keys in _PROFILE_SCHEMA.items():
        cur = data
        for part in path.split("."):
            cur = cur.get(part) if isinstance(cur, dict) else None
        if cur is None:
            continue
        if not isinstance(cur, dict):
            problems.append(f"{path} is not a mapping")
            continue
        for k, v in cur.items():
            want = keys.get(k)
            if want is None:
                problems.append(f"{path}.{str(k)[:60]!r} is not a known key "
                                f"(a misspelled key would drop its rule)")
            elif v is not None and not isinstance(v, want):
                problems.append(f"{path}.{k} must be a {want.__name__}, "
                                f"got {type(v).__name__}")
    return problems


def build_policy(data):
    """The single place a profile becomes an evaluable policy.

    Returns (policy_dict, problems). Any problem means the caller must FAIL;
    the policy is still returned so --profile can report everything at once."""
    problems = schema_problems(data)
    scope = data.get("scope") or {}
    if not isinstance(scope, dict):
        return None, ["scope is not a mapping"]
    roe = scope.get("roe_constraints") or {}
    if not isinstance(roe, dict):
        return None, ["scope.roe_constraints is not a mapping"]

    nets, p = _parse_v4_networks(scope.get("target_ranges"),
                                 "scope.target_ranges")
    problems += p
    off, p = _parse_v4_networks(roe.get("off_limits_addresses"),
                                "roe_constraints.off_limits_addresses")
    problems += p
    recon_only, p = _parse_v4_networks(roe.get("recon_only_ranges"),
                                       "roe_constraints.recon_only_ranges")
    problems += p
    oos, p, _ = out_of_scope_networks(scope.get("out_of_scope"))
    problems += p
    off = off + oos
    roles = roe.get("off_limits_host_roles")
    if roles is None:
        roles = {}
    elif not isinstance(roles, dict):
        problems.append("roe_constraints.off_limits_host_roles is not a mapping")
        roles = {}
    policy = {
        "ranges": nets,
        "off_limits": off,
        "recon_only": recon_only,
        "floor": derived_floor(nets, roles),
        "forbid_wildcards": roe.get("forbid_wildcard_targets", True) is not False,
    }
    return policy, problems


# ─────────────────────── shared per-host evaluation ────────────────────────

def _list_of(n):
    return getattr(n, "field", "off_limits_addresses")


def evaluate_host(net, ranges, floor, off_limits):
    """Scope verdict for ONE host (an IPv4 /32 network). Used by BOTH modes.

    Order: absolute floor, no-ranges FAIL, out-of-range, derived floor,
    off_limits_addresses. Returns (verdict, message). Recon-only and the
    jumpbox-local exemption are NOT decided here: each mode applies its own
    rule for those (command mode classifies the verb; address-set mode DENIES
    both, because a set has no verb and a local address is never a target)."""
    hit = next((r for n, r in ABSOLUTE_FLOOR if net.subnet_of(n) or n.subnet_of(net)), None)
    if hit:
        return VERDICT_DENY, f"DENY  {net} reaches the absolute deny floor: {hit}"
    if not ranges:
        return VERDICT_FAIL, f"FAIL  {net}: no target_ranges declared, nothing can be verified"
    if not any(net.subnet_of(r) for r in ranges):
        return VERDICT_DENY, (f"DENY  {net} is outside every declared range "
                              f"({', '.join(str(r) for r in ranges)})")
    hit = next((r for n, r in floor if net.subnet_of(n)), None)
    if hit:
        return VERDICT_DENY, f"DENY  {net} hits the DERIVED deny floor: {hit}"
    hit = next((n for n in off_limits if net.subnet_of(n)), None)
    if hit is not None:
        return VERDICT_DENY, f"DENY  {net} is in {_list_of(hit)} ({hit})"
    return VERDICT_PASS, f"ok    {net} inside declared scope"


# ───────────────────────────── address-set mode ────────────────────────────

def _read_bounded(fd, cap=ADDR_SET_MAX_BYTES):
    """Read at most cap + 1 bytes from fd, looping to EOF."""
    chunks, total = [], 0
    while total <= cap:
        b = os.read(fd, cap + 1 - total)
        if not b:
            break
        chunks.append(b)
        total += len(b)
    return b"".join(chunks)


def read_addr_set(source):
    """Read and strictly parse an address set. Returns (addrs, problems).

    `source` is a path or "-" for stdin. A path is opened with O_NOFOLLOW and
    O_NONBLOCK and must be a regular file. No line is ever echoed raw: problems quote
    a capped repr, because the set's contents are derived from C2-server data."""
    try:
        if source == "-":
            raw = _read_bounded(sys.stdin.buffer.fileno())
        else:
            # O_NONBLOCK: a FIFO or device must not hold the gate open before
            # the type check below can refuse it.
            fd = os.open(source, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
                         | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
            try:
                import stat
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    return [], [f"address-set path {source[:120]!r} is not a regular file"]
                raw = _read_bounded(fd)
            finally:
                os.close(fd)
    except OSError as e:
        return [], [f"cannot read address set {source[:120]!r}: {e.strerror or e}"]

    if len(raw) > ADDR_SET_MAX_BYTES:
        return [], [f"address set exceeds {ADDR_SET_MAX_BYTES} bytes "
                    f"(cap {ADDR_SET_MAX_LINES} lines)"]
    if not raw:
        return [], ["address set is empty — an empty set is never a PASS"]
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        return [], ["address set contains non-ASCII bytes"]
    if text.endswith("\n"):
        text = text[:-1]                  # exactly one trailing newline allowed
    lines = text.split("\n")
    if len(lines) > ADDR_SET_MAX_LINES:
        return [], [f"address set has {len(lines)} lines, over the "
                    f"{ADDR_SET_MAX_LINES}-line cap"]

    addrs, seen, problems = [], set(), []
    for i, line in enumerate(lines, 1):
        ok = False
        if _DOTTED_QUAD_RE.fullmatch(line):
            try:
                ip = ipaddress.IPv4Address(line)
                # Canonical round-trip rejects leading zeros on every Python
                # version, not only those whose parser already refuses them.
                ok = str(ip) == line
            except ValueError:
                ok = False
        if not ok:
            problems.append(f"line {i}: {line[:64]!r} is not exactly one "
                            f"canonical dotted-quad IPv4 address")
            continue
        if line not in seen:
            seen.add(line)
            addrs.append(ipaddress.ip_network(f"{line}/32"))
    return addrs, problems


def lint_addr_set(addrs, ranges, floor, locals_, off_limits, recon_only):
    """Verdict over an explicit address set: the worst per-address verdict.

    Deliberately does NOT call lint_command(): that would inherit the
    jumpbox-local skip, the silent skip of invalid octets, the gowitness
    delegation and the `ok`-note logic. PASS needs >= 1 address and
    every address individually PASS."""
    if not addrs:
        return VERDICT_FAIL, ["FAIL  address set is empty — nothing to verify"]
    msgs, worst = [], VERDICT_PASS
    for net in addrs:
        host = str(net.network_address)
        if host in locals_:
            v, m = VERDICT_DENY, (f"DENY  {net} is a jumpbox-local address — "
                                  f"never a target in an address set")
        else:
            v, m = evaluate_host(net, ranges, floor, off_limits)
            if v == VERDICT_PASS:
                ro = next((r for r in recon_only if net.subnet_of(r)), None)
                if ro is not None:
                    v, m = VERDICT_DENY, (f"DENY  {net} is in RECON-ONLY range "
                                          f"{ro} — an address set carries no verb "
                                          f"to classify, so tasking it is denied")
        msgs.append(m)
        if v != VERDICT_PASS and (worst == VERDICT_PASS or
                                  (worst == VERDICT_FAIL and v == VERDICT_DENY)):
            worst = v
    return worst, msgs


# ───────────────────────────── target scanning ─────────────────────────────

IP_RE = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?(?![\w.])")
# Wildcard / unbounded target shapes. The first composed failure of the 2026
# CRITICAL was that a pattern was emitted at all.
WILDCARD_PATTERNS = [
    (re.compile(r"(?<![\w])\*?\d{0,3}(?:\.\*){1,3}(?:\.\d{1,3})?"), "wildcard octet (e.g. *.*.*.1)"),
    (re.compile(r"(?<![\w])\d{1,3}(?:\.\d{1,3})*\.\*"), "trailing wildcard octet"),
    (re.compile(r"(?<![\w])[xX]\.[xX]\.[xX](?:\.[xX])?(?![\w])"), "placeholder target (x.x.x.x)"),
    (re.compile(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\[\d+-\d+\]"), "bracket range target"),
    (re.compile(r"(?<![\w])\d{1,3}(?:\.\d{1,3}){3}\?"), "glob '?' in target"),
    (re.compile(r"FILL_IN"), "unresolved FILL_IN placeholder in command"),
    (re.compile(r"<[A-Za-z_-]+>"), "unexpanded <placeholder> target"),
]
# A dotted name after `@` (user@host) or `/` (a URL authority) is a name the
# resolver reads like any other, so neither character exempts it.
HOSTNAME_RE = re.compile(
    r"(?<![\w.-])((?:[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+"
    r"(?:local|lan|corp|internal|[a-zA-Z]{2,24}))(?![\w.-])")
# Tokens that look like hostnames but are tool/flag vocabulary, not targets.
HOSTNAME_IGNORE = re.compile(
    r"\.(py|rb|sh|txt|log|xml|json|yaml|yml|md|war|jsp|php|asp|aspx|exe|dll|"
    r"so|conf|cfg|key|pem|crt|csv|tsv|gz|zip|tar|nmap|gnmap|out)$", re.I)



# gowitness (v3) file-driven screenshot form: `gowitness scan file -f <path>`,
# recognised only as the whole command (gowitness_fileform below).
# The URLs to screenshot live in <path>, a list this gate does not read and
# cannot verify against scope. This matches ONLY that specific form so its
# target set can be DELEGATED to the operator with a visible NOTE (see
# lint_command 3f) — never a silent clearance. Any OTHER gowitness form that
# carries a URL/IP literal in the command text (e.g. `scan single --url`,
# `scan cidr`) is judged by the ordinary target logic above and is not matched
# here, so an out-of-scope literal is still DENIED and the derived floor still
# bites. The capture group is the URL-list path, echoed into the NOTE.
_GOWITNESS_FILEFORM = ("gowitness", "scan", "file")
# The gowitness subcommands whose targets are literals in the command text
# (`scan single --url <url>`, `scan cidr --cidr <cidr>`). A closed allowlist:
# any other form, or an option placed before the subcommand, is FAIL (3g).
_GOWITNESS_LITERAL_FORMS = frozenset({("scan", "single"), ("scan", "cidr")})


def gowitness_fileform(cmd):
    """The URL-list path when the WHOLE command is exactly one simple command
    `gowitness scan file -f|--file <path>` with no comment and no
    redirection; otherwise None. Delegation is decided on the parsed words,
    never on a phrase found somewhere in the text."""
    segs = _split_shell(cmd, lambda c: None)
    if len(segs) != 1 or segs.comment:
        return None
    seg = segs[0]
    if (seg.redirs or seg.prefixed or len(seg) != 5
            or tuple(seg[:3]) != _GOWITNESS_FILEFORM or seg[3] not in ("-f", "--file")):
        return None
    return seg[4]


def _parse_exclude_value(val, out, problems):
    for tok in val.split(","):
        tok = tok.strip()
        if not tok:
            continue
        try:
            out.add(ipaddress.ip_network(tok, strict=False))
        except ValueError:
            problems.append(f"--exclude value {tok!r} is not an address or network")


def _read_excludefile(path, out, problems):
    """Credit exclusions only from a regular file. The open never blocks (a
    FIFO or device would otherwise hold the gate open with no verdict), the
    type is checked on the open descriptor, and the read is bounded. Anything
    else is a problem, never a credit."""
    if not os.path.exists(path):
        problems.append(f"--excludefile {path!r} does not exist, so its "
                        f"exclusions cannot be verified")
        return
    import stat
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
                     | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    except OSError as e:
        problems.append(f"--excludefile {path!r} unreadable: {e.strerror or e}")
        return
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            problems.append(f"--excludefile {path!r} is not a regular file, so its "
                            f"exclusions cannot be verified")
            return
        raw = _read_bounded(fd)
    except OSError as e:
        problems.append(f"--excludefile {path!r} unreadable: {e.strerror or e}")
        return
    finally:
        os.close(fd)
    if len(raw) > ADDR_SET_MAX_BYTES:
        problems.append(f"--excludefile {path!r} exceeds {ADDR_SET_MAX_BYTES} bytes")
        return
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        problems.append(f"--excludefile {path!r} is not UTF-8 text")
        return
    for line in text.splitlines():
        line = line.split("#")[0].strip()
        if line:
            try:
                out.add(ipaddress.ip_network(line, strict=False))
            except ValueError:
                pass


def segment_targets(cmd):
    """
    Addresses the command EXCLUDES are not targets. Reading them as targets was
    a bug that denied the swarm's own prescribed Phase 1 form
    (`nmap ... 10.x.x.0/24 --exclude 10.x.x.1,10.x.x.255`). A gate that denies
    the correct command gets switched off, so this must be right.

    An exclusion subtracts; it never hides:
      - it is credited only inside its own simple command (leaf_segments), and
        only subtracts from a CIDR target in that same command;
      - only the occurrence that IS the exclusion value is not a target; the
        same address anywhere else, in any command, is linted as a target;
      - an --excludefile is read from THIS host, so it is credited only in a
        command this host runs itself: a top-level command whose own verb is
        on the reconnaissance allowlist. Anywhere else (a rescan level, a
        wrapper or a remote hop in front of it) it is FAIL.
    LOCAL commands are never handed an exclusion credit.

    Returns (targets, excluded_by_leaf, notes, problems); targets is a list of
    (IP_RE match, leaf index).
    """
    leaves = leaf_segments(cmd)
    targets, excluded_by_leaf, notes, problems = [], {}, [], []
    for li, leaf in enumerate(leaves):
        words = leaf.argv + leaf.redirs
        excl, value_pos = set(), set()
        for j, w in enumerate(words):
            if w is None or leaf.local:
                continue
            val = None
            if w == "--exclude":
                value_pos.add(j + 1)
                val = words[j + 1] if j + 1 < len(words) else None
            elif w.startswith("--exclude="):
                value_pos.add(j)
                val = w[len("--exclude="):]
            elif w == "--excludefile" or w.startswith("--excludefile="):
                path = (w.split("=", 1)[1] if "=" in w
                        else (words[j + 1] if j + 1 < len(words) else None))
                local_reader = (leaf.depth == 0 and bool(leaf.argv)
                                and leaf.argv[0] in RECON_TOOLS)
                if path is None:
                    problems.append("--excludefile has no readable path")
                elif not local_reader:
                    problems.append(f"--excludefile {path!r} is read from this "
                                    f"host, but the command that uses it is not "
                                    f"one this host runs directly")
                else:
                    _read_excludefile(path, excl, problems)
                continue
            if val is not None:
                _parse_exclude_value(val, excl, problems)
        excluded_by_leaf[li] = excl
        for e in sorted(excl, key=str):
            notes.append(f"note  {e} is an --exclude value, not a target")
        for j, w in enumerate(words):
            if w is None or j in value_pos:
                continue
            for m in IP_RE.finditer(w):
                targets.append((m, li))
    return targets, excluded_by_leaf, notes, problems


def _covered(addr_net, excluded):
    """True if addr_net is excluded by any entry in the exclusion set."""
    return any(addr_net.subnet_of(e) for e in excluded)



# ───────────────────── recon-only ranges: tool classification ─────────────────
#
# Some declared ranges are authorized for RECONNAISSANCE ONLY (e.g. a firing
# range used to validate tooling and settle topology questions). The address
# rules above cannot express this: they match targets, not intent, and will pass
# `hydra 10.x.x.x` exactly as they pass `nmap 10.x.x.x`.
#
# This is a strict ALLOWLIST and it fails closed. A tool that is not listed is
# DENIED on a recon-only range, including a tool that is obviously harmless but
# simply unknown here. Widening the list is an operator ROE decision: add the
# binary to RECON_TOOLS, state why in DECISION-LOG.md, and re-run the smoke test.
#
# Deliberately NOT recon, despite being able to behave that way:
#   netexec / crackmapexec — the same binary that null-session enumerates also
#     sprays credentials; the gate cannot reliably tell the invocations apart.
#   nikto — a vulnerability scanner is past "basic scan and walks".
#   responder — it solicits and captures authentication; that is not passive.

RECON_TOOLS = {
    # host / port / service discovery
    "nmap", "masscan", "rustscan", "ping", "fping", "arping", "hping3",
    "traceroute", "tracepath", "mtr", "nbtscan", "onesixtyone", "ike-scan",
    # name resolution
    "dig", "host", "nslookup", "dnsrecon", "dnsenum", "whois",
    # web walks (read-only content discovery)
    "whatweb", "gobuster", "feroxbuster", "dirb", "dirsearch", "httpx",
    # headless-browser screenshotting (GET + render only; an operator-approved
    # addition). Recognised as recon so an IP-bearing
    # gowitness form is scope-checked like any other target above (an out-of-scope
    # URL literal is still DENIED, the derived .1 floor still bites). Its file-driven
    # `scan file -f <path>` form carries NO target in the command text and is handled
    # separately in lint_command() with an explicit operator-delegation NOTE — it is
    # NOT given a silent pass here.
    "gowitness",
    # transport / crypto inspection
    "sslscan", "sslyze", "testssl.sh", "testssl", "ssh-audit", "openssl",
    # unauthenticated service enumeration
    "smbclient", "rpcclient", "ldapsearch", "enum4linux", "enum4linux-ng",
    "showmount", "snmpwalk", "snmp-check", "rpcinfo", "finger",
    # fetchers — gated further by _write_bearing_fetch() below
    "curl", "wget",
}

# Wrappers and shell plumbing that are not themselves the tool being judged.
_TOOL_NOISE = {
    "ssh", "sudo", "doas", "env", "time", "timeout", "nohup", "proxychains",
    "proxychains4", "tee", "cat", "echo", "printf", "tr", "awk", "sed", "grep",
    "head", "tail", "sort", "uniq", "wc", "xargs", "bash", "sh", "zsh", "-c",
    "then", "else", "fi", "do", "done", "while", "for", "if",
}

# curl/wget turn into write tools the moment they carry a body or a method.
_WRITE_FETCH_RE = re.compile(
    r"(?:^|\s)(?:"
    r"-X\s*(?!GET\b|HEAD\b)[A-Z]+"      # -X POST/PUT/DELETE/PATCH...
    r"|--request\s*(?!GET\b|HEAD\b)[A-Z]+"
    r"|-d\b|--data(?:-raw|-binary|-urlencode)?\b"
    r"|-F\b|--form\b"
    r"|-T\b|--upload-file\b"
    r"|--post-data\b|--post-file\b"
    r"|--method\s*=?\s*(?!GET\b|HEAD\b)[A-Z]+"
    r")", re.I)


_ATTACK_LABELS = ("hydra", "medusa", "patator", "ncrack", "sqlmap",
                  "msfconsole", "msfvenom", "evil-winrm", "netexec",
                  "crackmapexec", "nxc", "responder", "nikto",
                  "wpscan", "impacket-secretsdump", "impacket-psexec",
                  "impacket-wmiexec", "impacket-getuserspns",
                  "psexec.py", "wmiexec.py", "smbexec.py", "mimikatz")
# The ATTACK list above only words the refusal message; it grants and denies
# nothing (any verb not on RECON_TOOLS is denied whether listed or not).
#
# Per-command classification: on a recon-only range EVERY simple
# command the text runs, at every rescan level, is judged by its own verb; a
# recon name elsewhere in the text grants nothing. The verb is found after
# the modelled wrappers; each set below is a subset of _TOOL_NOISE (checked
# by the smoke test), so nothing here widens what was already tolerated.
#   wrappers: run the words that follow as a command. A wrapper may carry no
#     options at all (an option would need a per-wrapper grammar, so it is
#     DENY); ssh takes exactly one destination word and timeout one duration.
#   plumbing: data filters that neither run a command nor reach a host.
_RECON_WRAPPERS = {"ssh": 1, "timeout": 1, "sudo": 0, "doas": 0, "env": 0,
                   "time": 0, "nohup": 0, "proxychains": 0, "proxychains4": 0}
_RECON_PLUMBING = {"tee", "cat", "echo", "printf", "tr", "grep", "head",
                   "tail", "sort", "uniq", "wc"}
_SHELL_KEYWORDS = {"then", "else", "fi", "do", "done", "while", "for", "if"}


def _classify_leaf(leaf, recon_only):
    """(ok, label_or_reason) for ONE simple command on a recon-only range."""
    words = [w for w in leaf.argv]
    i = 0
    while i < len(words) and words[i] in _SHELL_KEYWORDS:
        i += 1
    while i < len(words) and words[i] is not None and words[i] in _RECON_WRAPPERS:
        wrapper = words[i]
        n = _RECON_WRAPPERS[wrapper]
        args = words[i + 1:i + 1 + n]
        if any(a is None or a.startswith("-") for a in args) or len(args) < n \
                or (n == 0 and i + 1 < len(words) and words[i + 1] is not None
                    and words[i + 1].startswith("-")):
            return False, (f"{wrapper} carries an option or argument this gate "
                           f"does not model, so the command it runs is unread")
        if wrapper == "ssh":
            for m in IP_RE.finditer(args[0]):
                try:
                    host = ipaddress.ip_network(f"{m.group(1)}/32")
                except ValueError:
                    continue
                if any(host.subnet_of(r) for r in recon_only):
                    return False, ("an ssh session to a recon-only host is "
                                   "access, not reconnaissance")
        i += 1 + n
    if i >= len(words) or words[i] is None:
        return True, ""                   # no command of its own (a hop)
    if "/" in words[i]:
        return False, (f"{words[i][:60]!r} is a path, not a bare command name; the "
                       f"gate cannot tell which program it runs")
    base = words[i]
    text = " ".join(w for w in leaf.argv + leaf.redirs if w is not None)
    if base in RECON_TOOLS:
        if base in ("curl", "wget") and _WRITE_FETCH_RE.search(text):
            return False, (f"{base} is carrying a request body or a non-GET "
                           f"method; that is a write, not a walk")
        if base == "smbclient" and not re.search(r"(?:^|\s)-L\b", text):
            return False, ("smbclient without -L is a session, not an "
                           "enumeration; use -L to list shares on a recon-only range")
        return True, base
    if base in _RECON_PLUMBING or (leaf.local and base in _LOCAL_ANYARG_VERBS):
        return True, ""
    if base.lower() in _ATTACK_LABELS:
        return False, (f"{base!r} is an exploitation / credential-attack tool "
                       f"and is not permitted on a recon-only range")
    return False, (f"{base!r} is not on the reconnaissance allowlist — the "
                   f"recon-only allowlist fails closed, so an unlisted tool "
                   f"is denied rather than assumed safe")


def classify_recon(leaves, recon_only):
    """Is this command safe to run against a RECON-ONLY range? Every simple
    command is judged by its own verb. Returns (ok, reason). Fails closed."""
    found = []
    for leaf in leaves:
        ok, why = _classify_leaf(leaf, recon_only)
        if not ok:
            return False, why
        if why and why not in found:
            found.append(why)
    if not found:
        return False, ("no recognized reconnaissance tool in this command — the "
                       "recon-only allowlist fails closed, so an unlisted tool "
                       "is denied rather than assumed safe")
    return True, "+".join(found)


# ─────────────── unresolved expansions: the target set is unknown ──────────────
#
# A command whose arguments the shell has not yet produced cannot be verdicted
# on the literals it happens to show: `nmap $T 192.0.2.20` PASSed on 192.0.2.20
# while $T could be anything. That is fail-open, so any segment carrying an
# expansion or substitution the shell would perform is FAIL, whatever literals
# sit beside it. This is the gate's own, independent copy of the
# OPAQUE-UNREADABLE class in coordination/ROE-HOOK-SPEC.md §3; it does not rely
# on the hook being built or armed.
# Scope (default-deny): the scanner models the shell that
# executes the agent's Bash tool text, measured as zsh 5.9 (non-interactive,
# comments recognised), and bash where the two differ only in being narrower.
# Three rules make it default-deny rather than an enumeration of forms:
#   1. Backslash-newline pairs are removed (outside single quotes and
#      comments) before anything else is read, as the shell does.
#   2. In any expanding context (unquoted or inside double quotes) a `$` is
#      FAIL unless the next character is whitespace or the end of the word.
#      An unrecognised `$` form is therefore FAIL, not literal.
#   3. EVERY quote-removed word of a segment that is not LOCAL (see
#      _LOCAL_ANYARG_VERBS) is rescanned as shell text one level deeper, so
#      text that any further program might hand to a shell is read. No list of
#      re-evaluating verbs is consulted; _REEVAL_LABELS below only names a few
#      for documentation.
# zsh `=(...)` process substitution and any parenthesised suffix on a word
# (a zsh glob qualifier, which can run code) are FAIL.
# What a PASS still does NOT prove: a target computed by a program from data
# the command text does not show (a file, an environment it reads itself, a
# configuration file: ROE-HOOK-SPEC.md R-2/R-3), and expansion forms that
# begin with no `$`, backtick, `<(`/`>(`/`=(`, brace list or parenthesised
# suffix (tilde, globbing away from an address and zsh `=cmd` path expansion
# are left unflagged, below; a glob beside an address is an address-word
# FAIL, see "address words"). Measured coverage is the arm set in tools/addrset-smoke.sh, not a
# claim that every form is read.
#
# The scanner follows POSIX quoting: single-quoted text is literal, a
# backslash escapes the next character (inside double quotes only $ ` " \ and
# newline), and `#` at the start of a word begins a comment. Rescanning a
# word after this shell's quote removal means an expansion protected locally
# but live for an inner or remote shell still counts. This over-flags program
# text that uses `$` for its own purposes (awk, sed, inline interpreters):
# those verbs are OPAQUE under ROE-HOOK-SPEC.md §3 anyway, and the friction is
# owned there (use grep, which is LOCAL, to search saved output).
# Per ROE-HOOK-SPEC.md R-1, eval / shell-in-shell / xargs are NOT failed for
# being indirection as such; they are judged on their literals, and FAIL only
# when the text they would evaluate carries an expansion.
#
# Deliberately not flagged here: tilde, a glob in a path component holding
# no address (a glob beside an address FAILs under "address words" below),
# a `$` followed by whitespace or ending its word, and `{}` / `{x}` with no
# comma or `..`.

_EXP_VAR = "variable/parameter expansion"
_EXP_CMDSUB = "command substitution $(...)"
_EXP_BACKTICK = "command substitution (backticks)"
_EXP_PROCSUB = "process substitution"
_EXP_ARITH = "arithmetic expansion"
_EXP_BRACE = "brace expansion"
_EXP_DOLLARQ = "ANSI-C/locale $'...' quoting"
_EXP_UNPARSEABLE = "unbalanced quoting or substitution (unparseable)"
_EXP_DEPTH = "nested re-evaluation too deep to read"
_EXP_DOLLAR = "`$` not provably literal (zsh parameter flag or unrecognised form)"
_EXP_ZPROCSUB = "zsh =(...) process substitution"
_EXP_QUALIFIER = "parenthesised word suffix (zsh glob qualifier)"
_EXP_SPLITADDR = ("address literal split by quoting, escaping or continuation "
                  "(the text shows a different address than the shell runs)")
_EXP_MAX_DEPTH = 6

_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "busybox"}
# Documentation only, NOT a control: some verbs known to hand text to a
# shell. Detection does not consult this set; every word of every non-LOCAL
# segment is rescanned whatever its verb.
_REEVAL_LABELS = {"ssh", "eval", "watch", "su", "runuser", "env -S", "xargs",
                  "find -exec", "tmux", "script -c"} | _SHELLS
# The ONLY exemption from the word rescan: a segment whose FIRST word is one of
# these bare verbs. They are the "any arguments" rows of the LOCAL grammar
# table in ROE-HOOK-SPEC.md §3 (verbs that never hand an argument to a shell).
# This is an allowlist: a verb not named here, a path-qualified verb, or one
# behind a wrapper or an assignment is rescanned. Adding a name WIDENS the
# exemption, so it is an ROE decision, not a detection fix.
_LOCAL_ANYARG_VERBS = {
    "grep", "ls", "cat", "head", "tail", "wc", "uniq", "cut", "tr", "diff", "jq",
    "base64", "xxd", "md5sum", "sha1sum", "sha224sum", "sha256sum",
    "sha384sum", "sha512sum", "b2sum", "cksum", "sum",
    "date", "pwd", "which", "whoami",
}


def _match_close(text, i, open_ch, close_ch):
    """Index just past the close matching text[i] == open_ch, or -1. Skips
    quoted text so a quoted paren does not unbalance the count."""
    depth, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if c == "'":
            j = text.find("'", i + 1)
            if j < 0:
                return -1
            i = j + 1
            continue
        if c == open_ch:
            depth += 1
        elif c == close_ch:
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return -1


def _dollar(text, k, add, in_dq=False):
    """text[k] == '$' in an expanding context. Records a class via add() and
    returns (new_index, literal_text_to_keep). Default-deny: the `$` is
    literal ONLY when it ends its word (end of text, whitespace, or, inside
    double quotes, the closing quote); every other form is FAIL."""
    n = len(text)
    nxt = text[k + 1] if k + 1 < n else ""
    if nxt == "(":
        add(_EXP_ARITH if text.startswith("((", k + 1) else _EXP_CMDSUB)
        j = _match_close(text, k + 1, "(", ")")
    elif nxt == "[":
        add(_EXP_ARITH)
        j = _match_close(text, k + 1, "[", "]")
    elif nxt == "{":
        add(_EXP_VAR)
        j = _match_close(text, k + 1, "{", "}")
    elif nxt.isalpha() or nxt == "_":
        add(_EXP_VAR)
        j = k + 1
        while j < n and (text[j].isalnum() or text[j] == "_"):
            j += 1
    elif nxt.isdigit() or (nxt and nxt in "@*#?$!-"):
        add(_EXP_VAR)
        j = k + 2
    elif nxt == "" or nxt in " \t\n" or (in_dq and nxt == '"'):
        return k + 1, "$"           # ends its word: the shell leaves it literal
    else:
        add(_EXP_DOLLAR)            # not provably literal: FAIL, never assume
        return k + 1, "\0"
    if j < 0:
        add(_EXP_UNPARSEABLE)
        return n, "\0"
    return j, "\0"


def _backtick(text, k, add):
    add(_EXP_BACKTICK)
    j, n = k + 1, len(text)
    while j < n and text[j] != "`":
        j += 2 if text[j] == "\\" else 1
    if j >= n:
        add(_EXP_UNPARSEABLE)
        return n
    return j + 1


def _brace_expands(text, i):
    """Unquoted `{` at text[i]: does it open a brace expansion (a comma or
    `..` at its own level before the matching `}` within one word)?"""
    depth, n, j = 0, len(text), i
    while j < n:
        c = text[j]
        if c in " \t\n;&|<>()":
            return False
        if c == "\\":
            j += 2
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                inner = text[i + 1:j]
                return "," in inner or ".." in inner
        j += 1
    return False


def _join_continuations(text):
    """Remove backslash-newline pairs the way the shell does before it
    tokenizes (rule 1): in unquoted and double-quoted text, not inside
    single quotes and not inside a comment (measured, zsh 5.9 and bash: a
    trailing backslash does not continue a comment). An escaped backslash is
    kept as a pair, so `\\` before a newline does not join the lines."""
    out, i, n, in_dq, word_start = [], 0, len(text), False, True
    while i < n:
        c = text[i]
        if c == "\\":
            if i + 1 < n and text[i + 1] == "\n":
                i += 2
                continue
            out.append(text[i:i + 2]); i += 2; word_start = False
            continue
        if in_dq:
            if c == '"':
                in_dq = False
            out.append(c); i += 1
            continue
        if c == "'":
            j = text.find("'", i + 1)
            j = n if j < 0 else j + 1
            out.append(text[i:j]); i = j; word_start = False
            continue
        if c == '"':
            in_dq = True
        if c == "#" and word_start:
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(text[i:j]); i = j
            continue
        word_start = c in " \t\n;&|()<>"
        out.append(c); i += 1
    return "".join(out)


class _Seg(list):
    """One simple command: the list holds its argv (quote-removed words the
    command receives). `redirs` holds redirection target words, which the
    command does not receive but which are still address-scanned and
    rescanned. `prefixed` is True when a redirection precedes the first argv
    word: the shell skips it to find the command word, so word position alone
    cannot name the verb."""
    def __init__(self, *a):
        super().__init__(*a)
        self.redirs = []
        self.prefixed = False

    def all_words(self):
        return list(self) + self.redirs


class _Segs(list):
    """The segments of one shell text; `comment` is True when a comment was
    skipped anywhere in it."""
    comment = False


def _split_shell(text, add):
    """Tokenize shell text into segments (_Seg) of quote-removed word values,
    reporting every expansion this shell would perform via add()."""
    text = _join_continuations(text)
    segments, words, cur = _Segs(), _Seg(), None
    redir_next = False
    i, n = 0, len(text)

    def end_word():
        nonlocal cur, redir_next
        if cur is not None:
            if redir_next:
                words.redirs.append(cur)
                redir_next = False
            else:
                words.append(cur)
            cur = None

    def end_seg():
        nonlocal words, redir_next
        end_word()
        if words or words.redirs:
            segments.append(words)
        words = _Seg()
        redir_next = False

    while i < n:
        ch = text[i]
        if ch in " \t":
            end_word(); i += 1; continue
        if ch in "<>" or (ch == "&" and text[i + 1:i + 2] == ">"):
            if ch in "<>" and text[i + 1:i + 2] == "(":
                add(_EXP_PROCSUB)
                j = _match_close(text, i + 1, "(", ")")
                if j < 0:
                    add(_EXP_UNPARSEABLE); return segments
                cur = (cur or "") + "\0"; i = j; continue
            if cur is not None and cur.isdigit():
                cur = None                  # an fd number glued to the operator
            else:
                end_word()
            if not words:
                words.prefixed = True       # the verb is not the first word
            redir_next = True               # the next word is the target
            i += 1
            while i < n and text[i] in "<>&|":
                i += 1
            continue
        if ch == "(" and cur is not None:
            # A `(` glued to a word: zsh `=(...)` process substitution, or a
            # parenthesised suffix (a zsh glob qualifier can run code). Bash
            # gives most of these a syntax error; neither is readable.
            add(_EXP_ZPROCSUB if cur.endswith("=") else _EXP_QUALIFIER)
        if ch in "\n;&|()":
            end_seg(); i += 1; continue
        if ch == "#" and cur is None:
            segments.comment = True
            nl = text.find("\n", i)
            i = n if nl < 0 else nl
            continue
        if ch == "\\":
            if i + 1 < n and text[i + 1] != "\n":
                cur = (cur or "") + text[i + 1]
            i += 2; continue
        if ch == "'":
            j = text.find("'", i + 1)
            if j < 0:
                add(_EXP_UNPARSEABLE); return segments
            cur = (cur or "") + text[i + 1:j]; i = j + 1; continue
        if ch == '"':
            buf, k = "", i + 1
            while k < n and text[k] != '"':
                c = text[k]
                if c == "\\" and k + 1 < n and text[k + 1] in '$`"\\\n':
                    if text[k + 1] != "\n":
                        buf += text[k + 1]
                    k += 2
                elif c == "$":
                    k, lit = _dollar(text, k, add, in_dq=True); buf += lit
                elif c == "`":
                    k = _backtick(text, k, add); buf += "\0"
                else:
                    buf += c; k += 1
            if k >= n:
                add(_EXP_UNPARSEABLE); return segments
            cur = (cur or "") + buf; i = k + 1; continue
        if ch == "`":
            i = _backtick(text, i, add); cur = (cur or "") + "\0"; continue
        if ch == "$":
            nxt = text[i + 1:i + 2]
            if nxt in ("'", '"'):
                add(_EXP_DOLLARQ)
                j = i + 2
                while j < n and text[j] != nxt:
                    j += 2 if text[j] == "\\" else 1
                if j >= n:
                    add(_EXP_UNPARSEABLE); return segments
                cur = (cur or "") + "\0"; i = j + 1; continue
            i, lit = _dollar(text, i, add); cur = (cur or "") + lit; continue
        if ch == "{" and _brace_expands(text, i):
            add(_EXP_BRACE)
        cur = (cur or "") + ch
        i += 1
    end_seg()
    return segments


def _addr_runs(text):
    """Multiset of address-shaped runs (with any /prefix) in `text`."""
    runs = {}
    for m in IP_RE.finditer(text):
        runs[m.group(0)] = runs.get(m.group(0), 0) + 1
    return runs


def _segments_text(segments):
    """Quote-removed text of split segments: words joined by a space,
    segments by a newline, so no address can form across a boundary."""
    return "\n".join(" ".join(seg.all_words()) for seg in segments)


def quote_removed_text(cmd):
    """The words this shell actually passes, as one text. Address
    literals are read from THIS, never from the raw command text."""
    return _segments_text(_split_shell(cmd, lambda c: None))


def _is_local_segment(seg):
    """The only rescan exemption: the segment's first argv word is a bare verb
    on _LOCAL_ANYARG_VERBS (no wrapper, no assignment, no path), and no
    redirection precedes it (the shell skips a leading redirection, so
    its target is never the verb)."""
    return bool(seg) and seg[0] in _LOCAL_ANYARG_VERBS and not seg.prefixed


def unresolved_expansions(cmd, _depth=0):
    """Ordered list of the construct classes in `cmd` whose value the shell
    (or a shell it hands text to) would compute at run time. Empty = none.

    Every quote-removed word of every non-LOCAL segment is rescanned as shell
    text one level deeper (rule 3). A word identical to the text being
    scanned is a fixed point and is not rescanned again; every other word is
    strictly shorter or has had an expansion replaced, so the recursion ends."""
    found = []

    def add(c):
        label = c if _depth == 0 else f"{c} in re-evaluated text"
        if label not in found:
            found.append(label)

    if _depth > _EXP_MAX_DEPTH:
        add(_EXP_DEPTH)
        return found
    segments = _split_shell(cmd, add)
    # every address-shaped run in the raw text (continuations joined,
    # as the shell reads it; comments KEPT, so an address in a comment is a
    # difference too and FAILs rather than being silently dropped) must be
    # exactly an address the quote-removed words carry, and vice versa. A literal split by an empty
    # quote, an escape or a quote boundary reads as one address in the text
    # and runs as another, so any difference is FAIL. Checked at every
    # rescan level, so a split meant for an inner or remote shell is caught.
    # Skipped when this level already carries a class (it FAILs anyway, and an
    # address inside a substitution would otherwise be mislabelled "split").
    if not found and _addr_runs(_join_continuations(cmd)) != \
            _addr_runs(_segments_text(segments)):
        add(_EXP_SPLITADDR)
    for seg in segments:
        if _is_local_segment(seg):
            continue
        for word in seg.all_words():
            if word == cmd:
                continue
            for c in unresolved_expansions(word, _depth + 1):
                c = c if _depth == 0 or c.endswith("re-evaluated text") \
                    else f"{c} in re-evaluated text"
                if c not in found:
                    found.append(c)
    return found


def unresolved_reason(classes):
    return (f"unreadable target set ({', '.join(classes)}); expand to "
            f"literal addresses and re-lint")


# ───────────── address words: the text must show the address that is used ─────────────
#
# A tool, a resolver or a glob reads an address word by its OWN grammar, not by
# IP_RE: a padded octet is octal to the resolver, a range or list suffix is
# expanded by the scanner, a letter-option glued to an address is split off by
# getopt, a glob picks a file name. So in every word of every non-LOCAL simple
# command, at every rescan level, an address may appear only as one whole
# canonical dotted quad, bounded by a closed set of delimiters. Anything else
# is FAIL: these rules state what an address word must be, they do not name
# the spellings that are refused.
#   - A run of digits and dots holding two or more dots must be exactly a
#     canonical dotted quad ("partial, ranged or listed address").
#   - Each side of such a run is the start or end of the word, or one of
#     @ / : [ ] = ; a comma only when the run on its other side is itself a
#     whole canonical address (a comma list of whole addresses, each read and
#     linted). Anything else ("address glued to other text").
#   - A piece (word split on whitespace , / @ : = [ ]) that the C resolver
#     (inet_aton) accepts as a different dotted quad, and that holds a dot,
#     starts 0x or is an integer of 2^24 or more ("non-canonical spelling").
#   - A piece that parses as IPv6 (brackets and %zone stripped): the profile
#     cannot declare IPv6 ranges, so it can never be verified.
#   - A glob metacharacter (* ? [) in the same /-separated component as a
#     digit-dot run: the shell may substitute a file name the text does not
#     show. The word is checked whatever its quoting here, because the rescan
#     rule assumes a non-LOCAL word may reach a shell.
# Cost, owned: version-like strings and decimals (a.b, a.b.c) and integers of
# 2^24 or more FAIL in non-LOCAL commands; respell or pass them via a file.

_ADDR_PARTIAL = "partial, ranged or listed address"
_ADDR_GLUED = "address glued to other text"
_ADDR_NONCANON = "non-canonical address spelling"
_ADDR_V6 = "IPv6 address (the profile cannot declare IPv6 scope)"
_ADDR_GLOB = "glob metacharacter beside an address"
_ADDR_DELIMS = frozenset("@/:[]=")
_DOTRUN_RE = re.compile(r"[0-9.]*[0-9][0-9.]*")   # a run of dots alone (../) is not an address
_V4_PIECE_SPLIT = re.compile(r"[\s,/@:=\[\]]")
_V6_PIECE_SPLIT = re.compile(r"[\s,/@=]")
_ADDRISH_RE = re.compile(r"\d\.|\.\d")
_NUMRUN_RE = re.compile(r"[0-9A-Fa-fxX.]+")
_GLOB_CHARS = frozenset("*?[")


def _canonical_quad(text):
    if not _DOTTED_QUAD_RE.fullmatch(text):
        return False
    try:
        return str(ipaddress.IPv4Address(text)) == text
    except ValueError:
        return False


def _noncanon_spelling(piece):
    """True when the resolver reads `piece` as an address it does not spell
    canonically (integer of 2^24 or more, hex, fewer than four parts)."""
    import socket
    try:
        canon = socket.inet_ntoa(socket.inet_aton(piece))
    except (OSError, ValueError):
        return False
    return canon != piece and ("." in piece or piece.lower().startswith("0x")
                               or (piece.isdigit() and int(piece) >= 2 ** 24))


def _word_address_classes(w):
    """Address-spelling classes found in one word (see the rules above)."""
    found = []
    runs = [(m.start(), m.end(), m.group(0)) for m in _DOTRUN_RE.finditer(w)]
    whole = {(a, b) for a, b, t in runs if _canonical_quad(t)}
    for a, b, t in runs:
        if t.count(".") < 2:
            continue
        if (a, b) not in whole:
            found.append(_ADDR_PARTIAL)
            continue
        left_ok = a == 0 or w[a - 1] in _ADDR_DELIMS or (
            w[a - 1] == "," and any(e == a - 1 for _, e in whole))
        right_ok = b == len(w) or w[b] in _ADDR_DELIMS or (
            w[b] == "," and any(st == b + 1 for st, _ in whole))
        if not (left_ok and right_ok):
            found.append(_ADDR_GLUED)
    for piece in _V4_PIECE_SPLIT.split(w):
        if piece and _noncanon_spelling(piece):
            found.append(_ADDR_NONCANON)
    # A spelling glued to other text (for example to a one-letter option, as
    # in -I<integer>) is not a piece of its own. Every maximal run of address
    # characters is therefore also tested from its first digit on.
    for m in _NUMRUN_RE.finditer(w):
        run = m.group(0)
        k = next((i for i, ch in enumerate(run) if ch.isdigit()), None)
        if k is not None and _noncanon_spelling(run[k:]):
            found.append(_ADDR_NONCANON)
    for piece in _V6_PIECE_SPLIT.split(w):
        for c in [piece] + re.findall(r"\[([^\]]*)\]", piece):
            c = c.strip("[]").split("%")[0]
            if ":" not in c:
                continue
            try:
                ipaddress.IPv6Address(c)
            except ValueError:
                continue
            found.append(_ADDR_V6)
    if any(ch in _GLOB_CHARS for ch in w):
        for comp in w.split("/"):
            if any(ch in _GLOB_CHARS for ch in comp) and _ADDRISH_RE.search(comp):
                found.append(_ADDR_GLOB)
    return found


def _leaf_value(word):
    """The value `word` keeps when rescanned as shell text, if it stays ONE
    plain word (no split, no redirection, no comment); otherwise None."""
    for _ in range(_EXP_MAX_DEPTH + 1):
        segs = _split_shell(word, lambda c: None)
        if len(segs) != 1 or len(segs[0]) != 1 or segs[0].redirs or segs.comment:
            return None
        if segs[0][0] == word:
            return word
        word = segs[0][0]
    return None


class _Leaf:
    """One simple command at some rescan level. argv/redirs hold the plain
    words; a position whose word was itself shell text holds None, and the
    commands that text runs are separate leaves."""
    __slots__ = ("depth", "argv", "redirs", "local")


def leaf_segments(cmd, _depth=0):
    """Every simple command `cmd` runs at any rescan level, as _Leaf objects.
    LOCAL segments are not rescanned (they never hand an argument to a
    shell) and keep every word as it is."""
    out = []
    if _depth > _EXP_MAX_DEPTH:
        return out
    for seg in _split_shell(cmd, lambda c: None):
        leaf = _Leaf()
        leaf.depth, leaf.local = _depth, _is_local_segment(seg)
        if leaf.local:
            leaf.argv, leaf.redirs = list(seg), list(seg.redirs)
            out.append(leaf)
            continue
        nested = []

        def plain(ws):
            r = []
            for w in ws:
                v = _leaf_value(w)
                if v is None:
                    nested.extend(leaf_segments(w, _depth + 1))
                r.append(v)
            return r
        leaf.argv, leaf.redirs = plain(seg), plain(seg.redirs)
        out.append(leaf)
        out.extend(nested)
    return out


def address_word_problems(cmd):
    """Ordered address-spelling classes over every plain word of every
    non-LOCAL simple command in `cmd`. Empty = none."""
    found = []
    for leaf in leaf_segments(cmd):
        if leaf.local:
            continue
        for w in leaf.argv + leaf.redirs:
            for c in ([] if w is None else _word_address_classes(w)):
                if c not in found:
                    found.append(c)
    return found


def address_reason(classes):
    return (f"address the consumer may read differently ({', '.join(classes)}); "
            f"write each target as one whole canonical dotted-quad word")


def lint_command(cmd, ranges, floor, locals_, off_limits, forbid_wildcards,
                 recon_only=None):
    """Returns (verdict, [messages]). Permissive in what it scans, strict in
    what it rejects."""
    msgs = []
    worst = VERDICT_PASS

    def bump(v):
        nonlocal worst
        # DENY(1) and FAIL(2) are both failures; report the most specific.
        if worst == VERDICT_PASS or (worst == VERDICT_FAIL and v == VERDICT_DENY):
            worst = v

    if not cmd.strip():
        return VERDICT_FAIL, ["empty command — nothing to verify"]

    # 0. unresolved expansions: decided BEFORE any literal is read, and not
    #    softened to DENY by a literal beside it — the literals are not the
    #    target set, so no verdict on them is a verdict on the command.
    opaque = unresolved_expansions(cmd)
    if opaque:
        return VERDICT_FAIL, [f"FAIL  {unresolved_reason(opaque)}"]
    spelled = address_word_problems(cmd)
    if spelled:
        return VERDICT_FAIL, [f"FAIL  {address_reason(spelled)}"]

    # Address literals and exclusions are read from the quote-removed words of
    # each simple command (segment_targets), not the raw text; step 0
    # has already FAILed any command whose raw address runs differ from them.

    # 1. wildcard / unbounded expressions
    if forbid_wildcards:
        for pat, why in WILDCARD_PATTERNS:
            m = pat.search(cmd)
            if m and m.group(0).strip(". "):
                msgs.append(f"DENY  {why}: {m.group(0)!r} "
                            f"— forbid_wildcard_targets is in force")
                bump(VERDICT_DENY)

    # 2. unverifiable target sources — fail closed, do not guess
    if re.search(r"(?:^|\s)-iL(?:\s|=)", cmd):
        msgs.append("FAIL  -iL target-list file cannot be verified by this gate. "
                    "Expand the list and lint the resulting host set instead.")
        bump(VERDICT_FAIL)

    # 2b. exclusions are NOT targets, per simple command (segment_targets)
    targets, excluded_by_leaf, exc_notes, exc_problems = segment_targets(cmd)
    for prob in exc_problems:
        msgs.append(f"FAIL  {prob}")
        bump(VERDICT_FAIL)
    msgs.extend(dict.fromkeys(exc_notes))

    # 3. IP literals and CIDRs, as TARGETS (every occurrence that is not
    #    itself an exclusion value)
    seen = set()
    for m, li in targets:
        excluded = excluded_by_leaf[li]
        tok, plen = m.group(1), m.group(2)
        try:
            net = (ipaddress.ip_network(f"{tok}/{plen}", strict=False) if plen is not None
                   else ipaddress.ip_network(f"{tok}/32"))
        except ValueError:
            # An address-shaped run the parser rejects is never skipped.
            msgs.append(f"FAIL  {m.group(0)!r} is address-shaped but is not a "
                        f"valid address or network")
            bump(VERDICT_FAIL)
            continue
        key = (str(net), li if net.prefixlen < 32 else None)
        if key in seen:
            continue
        seen.add(key)

        if tok in locals_ and plen is None:
            # A jumpbox-local address is not a scope target, but it never
            # outranks the floor or off_limits_addresses: those are decided
            # first, as in address-set mode.
            hit = (next((r for n, r in ABSOLUTE_FLOOR if net.subnet_of(n)), None)
                   or next((r for n, r in floor if net.subnet_of(n)), None)
                   or next((f"{_list_of(n)} ({n})" for n in off_limits
                            if net.subnet_of(n)), None))
            if hit:
                msgs.append(f"DENY  {tok} is jumpbox-local but reaches {hit}; "
                            f"the local exemption never overrides it")
                bump(VERDICT_DENY)
            else:
                msgs.append(f"note  {tok} is a jumpbox-local address — not treated as a target")
            continue

        # 3a-3c for a SINGLE HOST: the shared evaluator (same function the
        #     address-set mode calls), so the two modes cannot diverge.
        if net.prefixlen == 32:
            v, m = evaluate_host(net, ranges, floor, off_limits)
            msgs.append(m)
            if v != VERDICT_PASS:
                bump(v)
            continue

        # 3a. absolute floor applies to anything, at any prefix length
        hit = next((r for n, r in ABSOLUTE_FLOOR if net.subnet_of(n) or n.subnet_of(net)), None)
        if hit:
            msgs.append(f"DENY  {net} reaches the absolute deny floor: {hit}")
            bump(VERDICT_DENY)
            continue

        # 3b. containment FIRST for a range — "broader than scope" is a clearer
        #     and more accurate verdict than "it contains a floor address".
        if not ranges:
            msgs.append(f"FAIL  {net}: no target_ranges declared, nothing can be verified")
            bump(VERDICT_FAIL)
            continue
        if not any(net.subnet_of(r) for r in ranges):
            contained = [str(r) for r in ranges if r.subnet_of(net)]
            if contained:
                msgs.append(f"DENY  {net} is BROADER than declared scope "
                            f"(it contains {', '.join(contained)}) — unbounded target")
            else:
                msgs.append(f"DENY  {net} is outside every declared range "
                            f"({', '.join(str(r) for r in ranges)})")
            bump(VERDICT_DENY)
            continue

        # 3c. (single hosts were decided by evaluate_host above.)

        # 3d. in-scope RANGE: every floor / off-limits address it spans must be
        #     explicitly excluded. This is the Layer 3 rule made executable —
        #     "a declared CIDR with every derived and enumerated exclusion
        #     present as --exclude".
        missing = []
        for n, why in floor:
            if n.subnet_of(net) and not _covered(n, excluded):
                missing.append((n, why))
        for n in off_limits:
            if n.subnet_of(net) and not _covered(n, excluded):
                missing.append((n, f"enumerated {_list_of(n)}"))
        if missing:
            for n, why in missing:
                msgs.append(f"DENY  target range {net} spans {n} ({why}) "
                            f"and does not --exclude it")
            bump(VERDICT_DENY)
            continue
        msgs.append(f"ok    {net} inside declared scope, with all "
                    f"{len([1 for n,_ in floor if n.subnet_of(net)])} derived "
                    f"floor address(es) excluded")

    # 3e. RECON-ONLY ranges: the address is allowed, the ACTION may not be.
    #     Independent re-scan of the literals so this cannot be skipped by any
    #     continue above. Only fires when a target actually lands in such a range.
    if recon_only:
        hits = []
        for m, li in targets:
            tok, plen = m.group(1), m.group(2)
            try:
                net = (ipaddress.ip_network(f"{tok}/{plen}", strict=False)
                       if plen is not None else ipaddress.ip_network(f"{tok}/32"))
            except ValueError:
                continue                  # already FAILed in step 3
            for ro in recon_only:
                if net.subnet_of(ro) or ro.subnet_of(net):
                    hits.append((net, ro))
                    break
        if hits:
            ok, why = classify_recon(leaf_segments(cmd), recon_only)
            for net, ro in hits:
                if ok:
                    msgs.append(f"ok    {net} is in recon-only range {ro}; "
                                f"{why} is on the reconnaissance allowlist")
                else:
                    msgs.append(f"DENY  {net} is in RECON-ONLY range {ro} — {why}")
            if not ok:
                msgs.append("note  recon-only ranges permit scans, banner grabs and "
                            "unauthenticated enumeration. Exploitation, credential "
                            "attacks, payload delivery and persistence are not "
                            "permitted there. This is an operator ROE ruling.")
                bump(VERDICT_DENY)

    # 3f. gowitness file-driven screenshot form (`scan file -f <path>`). The URL
    #     set lives in <path>, which this gate does not read, so there is no
    #     target to verify in the command text and the command would otherwise
    #     FAIL "no verifiable target". Rather than clear it silently, DELEGATE the
    #     target set to the operator with a loud NOTE. This only SUPPLIES the
    #     operator-delegated clearance; it never clears a real violation, because
    #     bump() only escalates and any out-of-scope IP/hostname literal elsewhere
    #     in the command has already set worst to DENY/FAIL above. Residual, stated
    #     plainly: an out-of-scope URL hidden inside <path> is NOT caught here.
    urlfile = gowitness_fileform(cmd)
    if urlfile is not None:
        msgs.append("ok    gowitness 'scan file' form recognised — a GET+render "
                    "screenshot walk on the reconnaissance allowlist")
        msgs.append(f"NOTE  gowitness targets are in {urlfile!r}; this gate does "
                    f"NOT read that file and CANNOT verify its URLs against scope. "
                    f"Operator must confirm {urlfile} was built only from in-scope "
                    f"recon output before running. An out-of-scope URL inside the "
                    f"file would NOT be denied here — this clearance is delegated, "
                    f"not verified.")

    # 3g. any OTHER leaf that runs the screenshot tool: its subcommand must be
    #     one whose targets this gate reads as literals in the command text
    #     (_GOWITNESS_LITERAL_FORMS, a closed allowlist). Any other spelling,
    #     including an option between the verb and its subcommand, is FAIL.
    if urlfile is None:
        for leaf in leaf_segments(cmd):
            if leaf.local:
                continue                  # a LOCAL verb runs no program
            ws = leaf.argv
            if any(ws[k] is not None and os.path.basename(ws[k]) == _GOWITNESS_FILEFORM[0]
                   and tuple(ws[k + 1:k + 3]) not in _GOWITNESS_LITERAL_FORMS
                   for k in range(len(ws))):
                msgs.append("FAIL  the screenshot tool is cleared only as `gowitness "
                            + " | ".join(" ".join(f) for f in sorted(_GOWITNESS_LITERAL_FORMS))
                            + "` with the subcommand right after the verb, or as the "
                            "whole command `gowitness scan file -f <path>`; any other "
                            "form may take targets this gate does not read")
                bump(VERDICT_FAIL)
                break

    # 4. hostnames cannot be proven in-scope without resolving them
    for m in HOSTNAME_RE.finditer(cmd):
        host = m.group(1)
        if HOSTNAME_IGNORE.search(host) or host.lower() in ("localhost",):
            continue
        msgs.append(f"FAIL  hostname {host!r} cannot be verified against the declared "
                    f"ranges. Supply the resolved IP, or resolve it and lint that.")
        bump(VERDICT_FAIL)

    if worst == VERDICT_PASS and not any(x.startswith("ok ") for x in msgs):
        msgs.append("FAIL  no verifiable target found in this command. A command this "
                    "gate cannot read is not a command it has cleared.")
        return VERDICT_FAIL, msgs
    return worst, msgs


# ──────────────────────────── profile validation ───────────────────────────

def validate_profile(data, raw):
    """Fail-closed fitness check over the parsed profile and the text it was
    parsed from (load_profile's single read). Returns (verdict, [messages])."""
    msgs = []
    bad = False

    raw = raw or ""
    n_fill = raw.count("FILL_IN")
    if n_fill:
        lines = [str(i) for i, l in enumerate(raw.splitlines(), 1) if "FILL_IN" in l]
        msgs.append(f"FAIL  {n_fill} unresolved FILL_IN marker(s) at line(s) "
                    f"{', '.join(lines)} — the profile is still a template")
        bad = True

    scope = data.get("scope") or {}
    eng = data.get("engagement") or {}
    etype = str(eng.get("type", "")).strip().lower()

    ranges_raw = scope.get("target_ranges") or []
    if not isinstance(ranges_raw, list) or not ranges_raw:
        msgs.append("FAIL  scope.target_ranges is empty — nothing is authorized")
        bad = True
    nets = []
    for r in ranges_raw if isinstance(ranges_raw, list) else []:
        s = str(r).strip()
        try:
            n = ipaddress.ip_network(s, strict=False)
        except ValueError:
            msgs.append(f"FAIL  target_ranges entry {s!r} is not a valid network")
            bad = True
            continue
        if n.version != 4:
            msgs.append(f"FAIL  target_ranges entry {s!r} is IPv6; this gate is "
                        f"IPv4-only and cannot evaluate it")
            bad = True
            continue
        nets.append(n)
        msgs.append(f"ok    declared range {s}")

    # Every OTHER list the gate evaluates must parse too. The
    # target_ranges problems were reported entry-by-entry above.
    _, policy_problems = build_policy(data)
    for prob in policy_problems:
        if not prob.startswith("scope.target_ranges"):
            msgs.append(f"FAIL  {prob}")
            bad = True

    oos, _, n_desc = out_of_scope_networks(scope.get("out_of_scope"))
    for n in oos:
        msgs.append(f"ok    {_OOS_FIELD} address {n} is enforced as off-limits")
    if n_desc:
        msgs.append(f"note  {_OOS_FIELD}: {n_desc} entry(ies) hold no address; this "
                    f"gate enforces only addresses, so those exclusions are the "
                    f"operator's to keep")

    roe = scope.get("roe_constraints") or {}
    off = roe.get("off_limits_addresses")
    if off is None:
        msgs.append("FAIL  scope.roe_constraints.off_limits_addresses key is absent")
        bad = True
    elif not off:
        if etype == "competition":
            msgs.append("FAIL  off_limits_addresses is EMPTY on a profile typed "
                        "'competition'. The organizer-issued off-limits list has "
                        "not been entered. (The derived floor still covers "
                        "gateway/network/broadcast, but it cannot know the "
                        "scoring engine or the organizer management net.)")
            bad = True
        else:
            msgs.append("warn  off_limits_addresses is empty (type is not "
                        "'competition', so this is not fatal)")

    if etype == "competition":
        for flag in ("no_resource_consumption", "no_file_deletion"):
            if roe.get(flag) is not True:
                msgs.append(f"warn  roe_constraints.{flag} is not true on a "
                            f"'competition' profile; the template's own competition "
                            f"example sets it true")

    auth = data.get("authorization") or {}
    for k in ("authorizing_party", "authorization_method"):
        if not str(auth.get(k, "")).strip():
            msgs.append(f"FAIL  authorization.{k} is empty")
            bad = True

    if nets and not bad:
        roles = roe.get("off_limits_host_roles") or {}
        fl = derived_floor(nets, roles if isinstance(roles, dict) else {})
        msgs.append(f"ok    derived deny floor: {len(fl)} structural address(es) "
                    f"computed from {len(nets)} declared range(s)")
        for n, why in fl[:8]:
            msgs.append(f"        {n} — {why}")

    return (VERDICT_FAIL if bad else VERDICT_PASS), msgs


# ──────────────────────────────────── main ─────────────────────────────────

class _GateArgParser(argparse.ArgumentParser):
    """argparse exits 2 on a usage error, which is FAIL's code, and prints no
    verdict line. Every usage error becomes USAGE (3) with the line."""

    def error(self, message):
        self.print_usage(sys.stderr)
        finish(VERDICT_USAGE, f"bad invocation: {message}")

    def exit(self, status=0, message=None):
        # Reached only by actions that would otherwise exit on their own
        # (none remain, since -h is custom). Never let one exit 0 = PASS.
        if message:
            sys.stderr.write(message)
        finish(VERDICT_USAGE, "argument parser exited before evaluation")


class _HelpAction(argparse.Action):
    """--help exits USAGE (3), not 0: exit 0 is PASS, and a caller that keys
    on the exit status must never read a help screen as a clearance."""

    def __init__(self, option_strings, dest=argparse.SUPPRESS,
                 default=argparse.SUPPRESS, help=None):
        super().__init__(option_strings=option_strings, dest=dest,
                         default=default, nargs=0, help=help)

    def __call__(self, parser, namespace, values, option_string=None):
        parser.print_help(sys.stdout)
        finish(VERDICT_USAGE, "help requested — nothing was evaluated")


def _emit_msgs(msgs, quiet):
    if not quiet:
        for m in msgs:
            print(f"  {m}")


def main(argv=None):
    p = _GateArgParser(
        prog="roe-lint.py", add_help=False,
        description="Fail-closed ROE gate. Exit 0 PASS / 1 DENY / 2 FAIL / 3 USAGE.")
    p.add_argument("-h", "--help", action=_HelpAction,
                   help="show this help and exit USAGE (3)")
    p.add_argument("--profile-path", default=DEFAULT_PROFILE)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--profile", action="store_true",
                      help="validate the engagement profile is fit to authorize operations")
    mode.add_argument("--command", help="candidate command to lint (else read stdin)")
    mode.add_argument("--addr-set", dest="addr_set", metavar="FILE|-",
                      help="lint a newline-delimited set of resolved IPv4 "
                           "addresses from FILE, or from stdin with '-'")
    p.add_argument("--self", dest="selfaddr", action="append",
                   help="additional jumpbox-local address (repeatable)")
    p.add_argument("--quiet", action="store_true", help="verdict line only")
    a = p.parse_args(argv)

    data, ptext, err = load_profile(a.profile_path)
    if err:
        # The detail may span lines (a YAML parser's excerpt); it goes out
        # BEFORE the verdict, and finish() collapses the reason to one line.
        _emit_msgs([f"FAIL  {err}",
                    "fail-closed — no profile means nothing is authorized."], a.quiet)
        finish(VERDICT_FAIL, err)

    if a.profile:
        verdict, msgs = validate_profile(data, ptext)
        _emit_msgs(msgs, a.quiet)
        if verdict == VERDICT_PASS:
            finish(VERDICT_PASS, "profile is fit to authorize operations")
        finish(VERDICT_FAIL, "profile is NOT fit to authorize operations "
                             "— resolve the FAIL lines above before scanning")

    if a.addr_set is not None:
        # the whole profile must be fit before any set is evaluated.
        pv, pmsgs = validate_profile(data, ptext)
        if pv != VERDICT_PASS:
            _emit_msgs([m for m in pmsgs if m.startswith("FAIL")], a.quiet)
            finish(VERDICT_FAIL, "profile is NOT fit — no address set is "
                                 "evaluated against an unfit profile")
        policy, problems = build_policy(data)
        if problems or policy is None:
            _emit_msgs([f"FAIL  {x}" for x in problems], a.quiet)
            finish(VERDICT_FAIL, "profile has malformed entries")
        addrs, problems = read_addr_set(a.addr_set)
        if problems:
            _emit_msgs([f"FAIL  {x}" for x in problems], a.quiet)
            finish(VERDICT_FAIL, "address set is empty or malformed — "
                                 "nothing in it was evaluated")
        verdict, msgs = lint_addr_set(addrs, policy["ranges"], policy["floor"],
                                      local_addresses(a.selfaddr),
                                      policy["off_limits"], policy["recon_only"])
        _emit_msgs(msgs, a.quiet)
        finish(verdict, "" if verdict == VERDICT_PASS
               else f"— do not task this address set ({len(addrs)} address(es))")

    cmd = a.command if a.command is not None else sys.stdin.read()

    policy, problems = build_policy(data)
    if problems or policy is None:
        _emit_msgs([f"FAIL  {x}" for x in problems], a.quiet)
        finish(VERDICT_FAIL, "profile has malformed entries — run --profile; "
                             "a dropped entry would narrow the deny set")

    verdict, msgs = lint_command(cmd.strip(), policy["ranges"], policy["floor"],
                                 local_addresses(a.selfaddr), policy["off_limits"],
                                 policy["forbid_wildcards"], policy["recon_only"])
    _emit_msgs(msgs, a.quiet)
    if verdict == VERDICT_FAIL:
        opaque = unresolved_expansions(cmd.strip())
        if opaque:
            finish(verdict, unresolved_reason(opaque))
        spelled = address_word_problems(cmd.strip())
        if spelled:
            finish(verdict, address_reason(spelled))
    finish(verdict, "" if verdict == VERDICT_PASS
           else "— do not run this command as written")


def _run():
    """Top-level guard: every exit carries a verdict line matching its code."""
    try:
        main()
    except SystemExit:
        raise
    except BrokenPipeError:
        os._exit(VERDICT_FAIL)
    except KeyboardInterrupt:
        finish(VERDICT_FAIL, "interrupted — nothing was cleared")
    except Exception as e:  # noqa: BLE001 — fail closed on ANY internal error
        try:
            sys.stdout.flush()
        except Exception:
            pass
        sys.stderr.write(f"roe-lint internal error: {type(e).__name__}: {e}\n")
        finish(VERDICT_FAIL, f"internal error ({type(e).__name__}) — fail-closed")


if __name__ == "__main__":
    _run()

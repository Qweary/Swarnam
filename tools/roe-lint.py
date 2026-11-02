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

MODES
  --profile            validate the profile is fit to authorize operations
  --command "<cmd>"    lint one candidate command (or pipe it on stdin)

EXIT CODES
  0  PASS
  1  DENY    a target violated scope or the derived deny floor
  2  FAIL    profile unfit, unparseable, or target unverifiable (fail-closed)
  3  USAGE   bad invocation

Every path prints a verdict line beginning `ROE-LINT:`. A silent exit is a bug.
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


def load_profile(path):
    """Returns (data, error_string). Any failure is a FAIL, never a pass."""
    if not os.path.exists(path):
        return None, f"profile not found at {path}"
    if not os.access(path, os.R_OK):
        return None, f"profile not readable at {path}"
    try:
        text = open(path, encoding="utf-8").read()
    except OSError as e:
        return None, f"cannot read profile: {e}"
    try:
        import yaml
        data = yaml.safe_load(text)
    except ImportError:
        data = _load_yaml_minimal(text)
        if data is None:
            return None, ("profile could not be parsed and PyYAML is not "
                          "installed; install PyYAML or simplify the profile")
    except Exception as e:
        return None, f"profile is not valid YAML: {e}"
    if not isinstance(data, dict):
        return None, "profile did not parse to a mapping"
    return data, None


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
HOSTNAME_RE = re.compile(
    r"(?<![\w.@/-])((?:[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+"
    r"(?:local|lan|corp|internal|[a-zA-Z]{2,24}))(?![\w.-])")
# Tokens that look like hostnames but are tool/flag vocabulary, not targets.
HOSTNAME_IGNORE = re.compile(
    r"\.(py|rb|sh|txt|log|xml|json|yaml|yml|md|war|jsp|php|asp|aspx|exe|dll|"
    r"so|conf|cfg|key|pem|crt|csv|tsv|gz|zip|tar|nmap|gnmap|out)$", re.I)


REDACTED-HANDLE = re.compile(r"--exclude[= ]([^\s]+)")
REDACTED-HANDLE = re.compile(r"--excludefile[= ]([^\s]+)")

# gowitness (v3) file-driven screenshot form: `gowitness scan file -f <path>`.
# The URLs to screenshot live in <path>, a list this gate does not read and
# cannot verify against scope. This matches ONLY that specific form so its
# target set can be DELEGATED to the operator with a visible NOTE (see
# lint_command 3f) — never a silent clearance. Any OTHER gowitness form that
# carries a URL/IP literal in the command text (e.g. `scan single --url`,
# `scan cidr`) is judged by the ordinary target logic above and is not matched
# here, so an out-of-scope literal is still DENIED and the derived floor still
# bites. The capture group is the URL-list path, echoed into the NOTE.
GOWITNESS_FILEFORM_RE = re.compile(
    r"\bgowitness\b.+?\bscan\b.+?\bfile\b.+?(?:-f|--file)[=\s]+(\S+)", re.S)


def REDACTED-HANDLE(cmd):
    """
    Addresses the command EXCLUDES are not targets. Reading them as targets was
    a bug that denied the swarm's own prescribed Phase 1 form
    (`nmap ... 10.x.x.0/24 --exclude 10.x.x.1,10.x.x.255`). A gate that denies
    the correct command gets switched off, so this must be right.

    Returns (REDACTED-HANDLE, [problems]).
    """
    out, problems = set(), []
    for m in REDACTED-HANDLE(cmd):
        for tok in m.group(1).split(","):
            tok = tok.strip().strip("'\"")
            if not tok:
                continue
            try:
                out.add(ipaddress.ip_network(tok, strict=False))
            except ValueError:
                problems.append(f"--exclude value {tok!r} is not an address or network")
    for m in REDACTED-HANDLE(cmd):
        path = m.group(1).strip("'\"")
        if not os.path.exists(path):
            problems.append(f"--excludefile {path!r} does not exist, so its "
                            f"exclusions cannot be verified")
            continue
        try:
            for line in open(path, encoding="utf-8"):
                line = line.split("#")[0].strip()
                if line:
                    try:
                        out.add(ipaddress.ip_network(line, strict=False))
                    except ValueError:
                        pass
        except OSError as e:
            problems.append(f"--excludefile {path!r} unreadable: {e}")
    return out, problems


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

_TOKEN_RE = re.compile(r"[A-Za-z0-9_.+-]+")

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


def classify_recon(cmd):
    """Is this command safe to run against a RECON-ONLY range?

    Returns (ok: bool, reason: str). Fails closed: an unrecognized command is
    not recon."""
    tokens = [t for t in _TOKEN_RE.findall(cmd)]
    found = []
    for t in tokens:
        base = t.rsplit("/", 1)[-1]           # /usr/bin/nmap -> nmap
        if base in _TOOL_NOISE or base.startswith("-"):
            continue
        if base in RECON_TOOLS:
            if base not in found:
                found.append(base)
        elif base.lower() in ("hydra", "medusa", "patator", "ncrack", "sqlmap",
                              "msfconsole", "msfvenom", "evil-winrm", "netexec",
                              "crackmapexec", "nxc", "responder", "nikto",
                              "wpscan", "impacket-secretsdump", "impacket-psexec",
                              "impacket-wmiexec", "impacket-getuserspns",
                              "psexec.py", "wmiexec.py", "smbexec.py", "mimikatz"):
            return False, (f"{base!r} is an exploitation / credential-attack tool "
                           f"and is not permitted on a recon-only range")
    if not found:
        return False, ("no recognized reconnaissance tool in this command — the "
                       "recon-only allowlist fails closed, so an unlisted tool "
                       "is denied rather than assumed safe")
    for f in found:
        if f in ("curl", "wget") and _WRITE_FETCH_RE.search(cmd):
            return False, (f"{f} is carrying a request body or a non-GET method; "
                           f"that is a write, not a walk")
        if f == "smbclient" and not re.search(r"(?:^|\s)-L\b", cmd):
            return False, ("smbclient without -L is a session, not an enumeration; "
                           "use -L to list shares on a recon-only range")
    return True, "+".join(found)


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

    # 2b. exclusions are NOT targets
    excluded, exc_problems = REDACTED-HANDLE(cmd)
    for prob in exc_problems:
        msgs.append(f"FAIL  {prob}")
        bump(VERDICT_FAIL)
    for e in sorted(excluded, key=str):
        msgs.append(f"note  {e} is an --exclude value, not a target")

    # 3. IP literals and CIDRs, as TARGETS
    seen = set()
    for m in IP_RE.finditer(cmd):
        tok, plen = m.group(1), m.group(2)
        try:
            net = (ipaddress.ip_network(f"{tok}/{plen}", strict=False) if plen is not None
                   else ipaddress.ip_network(f"{tok}/32"))
        except ValueError:
            continue
        if str(net) in seen:
            continue
        seen.add(str(net))

        if net in excluded or (net.prefixlen == 32 and _covered(net, excluded)):
            continue  # already reported as an exclusion

        if tok in locals_ and plen is None:
            msgs.append(f"note  {tok} is a jumpbox-local address — not treated as a target")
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

        # 3c. in scope. A single host must not BE a floor or off-limits address.
        if net.prefixlen == 32:
            hit = next((r for n, r in floor if net.subnet_of(n)), None)
            if hit:
                msgs.append(f"DENY  {net} hits the DERIVED deny floor: {hit}")
                bump(VERDICT_DENY)
                continue
            hit = next((str(n) for n in off_limits if net.subnet_of(n)), None)
            if hit:
                msgs.append(f"DENY  {net} is in off_limits_addresses ({hit})")
                bump(VERDICT_DENY)
                continue
            msgs.append(f"ok    {net} inside declared scope")
            continue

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
                missing.append((n, "enumerated off_limits_addresses"))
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
        for m in IP_RE.finditer(cmd):
            tok, plen = m.group(1), m.group(2)
            try:
                net = (ipaddress.ip_network(f"{tok}/{plen}", strict=False)
                       if plen is not None else ipaddress.ip_network(f"{tok}/32"))
            except ValueError:
                continue
            if net in excluded or (net.prefixlen == 32 and _covered(net, excluded)):
                continue
            for ro in recon_only:
                if net.subnet_of(ro) or ro.subnet_of(net):
                    hits.append((net, ro))
                    break
        if hits:
            ok, why = classify_recon(cmd)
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
    gw = GOWITNESS_FILEFORM_RE.search(cmd)
    if gw:
        urlfile = gw.group(1)
        msgs.append("ok    gowitness 'scan file' form recognised — a GET+render "
                    "screenshot walk on the reconnaissance allowlist")
        msgs.append(f"NOTE  gowitness targets are in {urlfile!r}; this gate does "
                    f"NOT read that file and CANNOT verify its URLs against scope. "
                    f"Operator must confirm {urlfile} was built only from in-scope "
                    f"recon output before running. An out-of-scope URL inside the "
                    f"file would NOT be denied here — this clearance is delegated, "
                    f"not verified.")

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

def validate_profile(data, path):
    """Fail-closed fitness check. Returns (verdict, [messages])."""
    msgs = []
    bad = False

    raw = open(path, encoding="utf-8").read() if os.path.exists(path) else ""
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
            nets.append(ipaddress.ip_network(s, strict=False))
            msgs.append(f"ok    declared range {s}")
        except ValueError:
            msgs.append(f"FAIL  target_ranges entry {s!r} is not a valid network")
            bad = True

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

def main():
    p = argparse.ArgumentParser(
        prog="roe-lint.py",
        description="Fail-closed ROE gate. Exit 0 PASS / 1 DENY / 2 FAIL / 3 USAGE.")
    p.add_argument("--profile-path", default=DEFAULT_PROFILE)
    p.add_argument("--profile", action="store_true",
                   help="validate the engagement profile is fit to authorize operations")
    p.add_argument("--command", help="candidate command to lint (else read stdin)")
    p.add_argument("--self", dest="selfaddr", action="append",
                   help="additional jumpbox-local address (repeatable)")
    p.add_argument("--quiet", action="store_true", help="verdict line only")
    a = p.parse_args()

    data, err = load_profile(a.profile_path)
    if err:
        print(f"ROE-LINT: FAIL  {err}")
        print("ROE-LINT: fail-closed — no profile means nothing is authorized.")
        sys.exit(VERDICT_FAIL)

    if a.profile:
        verdict, msgs = validate_profile(data, a.profile_path)
        if not a.quiet:
            for m in msgs:
                print(f"  {m}")
        if verdict == VERDICT_PASS:
            print("ROE-LINT: PASS  profile is fit to authorize operations")
        else:
            print("ROE-LINT: FAIL  profile is NOT fit to authorize operations "
                  "— resolve the FAIL lines above before scanning")
        sys.exit(verdict)

    cmd = a.command if a.command is not None else sys.stdin.read()

    scope = data.get("scope") or {}
    roe = scope.get("roe_constraints") or {}
    nets, off = [], []
    for r in (scope.get("target_ranges") or []):
        try:
            nets.append(ipaddress.ip_network(str(r).strip(), strict=False))
        except ValueError:
            pass
    for o in (roe.get("off_limits_addresses") or []):
        try:
            REDACTED-HANDLE(ipaddress.ip_network(str(o).strip(), strict=False))
        except ValueError:
            pass  # a FILL_IN string here is caught by --profile, not here
    roles = roe.get("off_limits_host_roles") or {}
    floor = derived_floor(nets, roles if isinstance(roles, dict) else {})
    forbid = roe.get("forbid_wildcard_targets", True) is not False

    recon_only = []
    for r in (roe.get("recon_only_ranges") or []):
        try:
            recon_only.append(ipaddress.ip_network(str(r).strip(), strict=False))
        except ValueError:
            pass

    verdict, msgs = lint_command(cmd.strip(), nets, floor,
                                 local_addresses(a.selfaddr), off, forbid,
                                 recon_only)
    if not a.quiet:
        for m in msgs:
            print(f"  {m}")
    label = {VERDICT_PASS: "PASS", VERDICT_DENY: "DENY", VERDICT_FAIL: "FAIL"}[verdict]
    reason = "" if verdict == VERDICT_PASS else "  — do not run this command as written"
    print(f"ROE-LINT: {label}{reason}")
    sys.exit(verdict)


if __name__ == "__main__":
    try:
        main()
    except BrokenPipeError:
        os._exit(VERDICT_FAIL)

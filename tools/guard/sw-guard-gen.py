#!/usr/bin/env python3
"""
sw-guard-gen.py -- competition-prefix filter generator (unit C1).

Reads the engagement profile THROUGH roe-lint's own reader (load_profile,
validate_profile, build_policy, out_of_scope_networks, read_addr_set are
imported from the installed roe-lint; roe-lint is frozen and never edited),
plus the operator's site.yaml and the namespace contract published by C3
(`sw-ns.py contract`, authoritative for interface names, link addresses, the
permit mark, rule preferences and DNS listeners), and emits:

  ruleset.nft   nft ruleset for `sw-ns.py load`: per-principal netdev ingress
                tables (permit mark at ingress), and one inet table (reply-mark
                restore at mangle prerouting, forward, input, inbound DNAT,
                masquerade, and the host-netns output drop for the accounts
                that own no host-netns socket). Idempotent: each table is
                created and deleted before it is defined, so a re-apply
                replaces it.
  plan.json     the validated inputs C3 consumes: contract values echoed,
                DNS upstreams, competition zones and the reverse zones derived
                from the competition prefixes for `sw-ns.py dns-up`
                (C3 writes the unbound configs; C1 only validates the
                inputs, S-FIB-7), infra routes per mode, prior state, digests.

The fail-closed policy rules and the DNS instances are installed by C3
(`net-up`, `dns-up`); C1 does not restate them, so there is one source each.

Structure, not lists:
  * Interfaces are default-deny: site.yaml declares ONLY the internet
    interface; every other interface is competition-facing (F19).
  * The competition set comes from the profile (or competition_prefixes);
    jumpbox addresses preflight reported are denied for both principals.
  * Rules are keyed by PRINCIPAL (P4-2): one netdev table and one forward
    chain per principal, generated from the PRINCIPALS table. Adding a
    principal (s4f operator-authority account) is a new row.
  * infra_endpoints (E4 ruled A): operator-declared address/port/protocol
    triples reachable by the exec principal only, as a named concatenated
    set. A triple in the deny set is an apply FAIL naming the entry.

  * Host netns (Shielding F1 cure a): the contract names the accounts that
    own no legitimate socket in the host netns (agent side, exec principals
    and their subordinate ranges). Their uids are resolved from the account
    database (never written into this file) and every packet a socket they
    own sends from the host netns is dropped: one default-drop rule keyed on
    the principal, not a list of daemons, schedulers or sockets. Forwarded
    namespace traffic has no socket owner and is untouched.
  * Reverse DNS (Pentest F9): the in-addr.arpa zones covering the declared
    competition prefixes are derived from those prefixes: exec forwards them
    to the competition resolvers, the agent answers them REFUSED locally.

Capability first: internet stays open for both principals; only the
competition set is filtered; the operator's own traffic is never touched (a
host-netns uid set that would contain uid 0 or the operator uid is a FAIL).

Exit: 0 PASS, 1 FAIL (nothing written), 3 USAGE. The last stdout line is
always one `SW-GEN verdict=...` line.
"""

import argparse
import datetime
import hashlib
import importlib.util
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, HERE)
import swcommon as C  # noqa: E402

VERSION = "s4e2-3"
MODES_BUILT = ("DIRECT", "L3")
MODES_ALL = ("DIRECT", "L3", "TCP-ONLY")

# The principal table (P4-2). One row per account whose traffic leaves a
# namespace: the POLICY of each row lives here; its interface and link come
# from the C3 contract row named by `contract`. A contract principal with no
# row here is an apply FAIL, so a new namespace is never left unfiltered.
PRINCIPALS = [
    {"name": "swexec", "ns": "exec", "contract": ("principals", "swexec"),
     "competition": "allow", "infra": True, "dnat_target": True},
    {"name": "swarnam", "ns": "agent", "contract": ("agent",),
     "competition": "none", "infra": False, "dnat_target": False},
]

SITE_KEYS = {
    "mode": str, "internet_interface": str, "tunnel_interface": str,
    "competition_prefixes": list, "competition_zones": list,
    "competition_resolvers": list, "dns_upstreams": list,
    "necromancer_id": str, "machine_label": str, "feed_argv": str,
    "infra_endpoints": list,
    # s4e3 W1 (D-E6-A): the engagement window, UTC with a literal Z. Optional
    # (D-E1-A: absent is loud, never refused). An unquoted YAML instant parses
    # to a datetime, so both forms are typed here and swwindow.parse_utc
    # refuses a naive or non-UTC one. Read by sw-guard apply, never by the
    # generator's rules (the window gates no address set).
    "window_start": (str, datetime.datetime), "window_end": (str, datetime.datetime),
    # Reserved for sw-end (W7, s4e4): the hosts Swarnam ran on. Accepted and
    # unread in s4e3, so a site.yaml written for s4e4 is not an apply FAIL.
    "engagement_hosts": list,
}
IFNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,14}\Z")
ZONE_RE = re.compile(r"^(?=.{1,253}\Z)([A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)*"
                     r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\Z")
INFRA_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})/(tcp|udp)\Z")


class GenFail(Exception):
    pass


def fail(reason):
    raise GenFail(reason)


# ───────────────────────────── roe-lint import ─────────────────────────────

def import_roe_lint(path):
    spec = importlib.util.spec_from_file_location("roe_lint_frozen", path)
    if spec is None or spec.loader is None:
        fail("roe-lint not importable at %s" % path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    for name in ("load_profile", "validate_profile", "build_policy",
                 "out_of_scope_networks", "read_addr_set", "ABSOLUTE_FLOOR"):
        if not hasattr(mod, name):
            fail("roe-lint lacks %s" % name)
    return mod


def file_sha256(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


# ─────────────────────────────── site.yaml ─────────────────────────────────

def load_site(path):
    try:
        import yaml
    except ImportError:
        fail("PyYAML is required to read site.yaml")
    try:
        with open(path, "rb") as f:
            text = f.read(1 << 20).decode("utf-8")
    except (OSError, UnicodeDecodeError) as e:
        fail("site.yaml unreadable: %s" % type(e).__name__)
    if "FILL_IN" in text:
        fail("site.yaml still holds FILL_IN markers")
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError:
        fail("site.yaml is not valid YAML")
    if not isinstance(data, dict):
        fail("site.yaml did not parse to a mapping")
    for k, v in data.items():
        want = SITE_KEYS.get(k)
        if want is None:
            fail("site.yaml key %r is not known (a misspelled key would drop its rule)" % str(k)[:40])
        if v is not None and not isinstance(v, want):
            names = "/".join(t.__name__ for t in (want if isinstance(want, tuple) else (want,)))
            fail("site.yaml %s must be a %s" % (k, names))
    return data


def _net(s, field):
    try:
        n = ipaddress.ip_network(str(s).strip(), strict=False)
    except ValueError:
        fail("%s entry %r is not a valid network" % (field, str(s)[:60]))
    if n.version != 4:
        fail("%s entry %r is IPv6; IPv6 is disabled in both namespaces" % (field, str(s)[:60]))
    return n


def _addr(s, field):
    try:
        a = ipaddress.IPv4Address(str(s).strip())
    except ValueError:
        fail("%s entry %r is not an IPv4 address" % (field, str(s)[:60]))
    return a


def load_contract(sw_ns):
    """The C3 namespace contract, read from C3 itself (one source)."""
    try:
        r = subprocess.run([sys.executable, "-I", sw_ns, "contract"], capture_output=True,
                           text=True, timeout=30)
        k = json.loads(r.stdout)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        fail("namespace contract unreadable from %s" % sw_ns)
    try:
        mark, mask = int(k["permit_mark"], 16), int(k["permit_mask"], 16)
        dns = k["dns"]
        rows = {}
        for p in PRINCIPALS:
            row = k
            for part in p["contract"]:
                row = row[part]
            net = ipaddress.ip_network(row["link"])
            hosts = list(net.hosts())
            if not IFNAME_RE.match(row["host_if"]) or len(hosts) < 2:
                fail("contract row for %s is malformed" % p["name"])
            host = ipaddress.ip_address(dns["exec_listen" if p["ns"] == "exec" else "agent_listen"])
            if host not in net:
                fail("contract DNS listener for %s is outside its link" % p["name"])
            rows[p["name"]] = {"veth": row["host_if"], "net": net, "host": host,
                               "ns": next(h for h in hosts if h != host)}
        known = {p["contract"][-1] for p in PRINCIPALS if p["contract"][0] == "principals"}
        extra = sorted(set(k.get("principals", {})) - known)
        if extra:
            fail("contract principal %s has no policy row in the generator (P4-2)" % extra[0])
        sets = k.get("default_conntrack_sets", {})
        if sets.get("allow") != "allow4" or sets.get("deny") != "deny4":
            fail("contract conntrack set names are not allow4/deny4")
        if "ct mark set meta mark" not in k.get("reply_mark_restore", ""):
            fail("contract reply_mark_restore not understood")
    except (KeyError, TypeError, ValueError) as e:
        fail("namespace contract is missing %s" % e)
    try:
        absent = k["host_netns_absent"]
        accts = [str(x) for x in absent["accounts"]]
        subs = [str(x) for x in absent["subordinate_of"]]
        if not accts or any(not C.valid_label(x) for x in accts + subs) or set(subs) - set(accts):
            raise ValueError("host_netns_absent")
    except (KeyError, TypeError, ValueError):
        fail("namespace contract has no usable host_netns_absent row (Shielding F1 cure a)")
    return {"mark": mark, "mask": mask, "rows": rows, "local_pref": k.get("local_pref"),
            "rule_prefs": k.get("rule_prefs"), "dns_port": dns.get("port", 53),
            "host_absent": {"accounts": accts, "subordinate_of": subs}}


# ───────────────────────── host-netns principals ───────────────────────────

def _read_accounts(path):
    """[[name, uid, gid], ...] (the format sw-guard --accounts uses), or the
    system account database when no file is given."""
    if path:
        try:
            with open(path) as f:
                rows = json.load(f)
            return {str(r[0]): int(r[1]) for r in rows}
        except (OSError, ValueError, TypeError, IndexError):
            fail("--accounts file unreadable")
    import pwd
    return {p.pw_name: p.pw_uid for p in pwd.getpwall()}


def _read_subids(path):
    out = {}
    try:
        with open(path) as f:
            for line in f:
                parts = line.strip().split(":")
                if len(parts) == 3 and parts[0] not in out:
                    out[parts[0]] = (int(parts[1]), int(parts[2]))
    except FileNotFoundError:
        return out
    except (OSError, ValueError):
        fail("subordinate id file %s unreadable" % path)
    return out


def host_absent_uids(contract, args):
    """(ranges, rows, unresolved): uid ranges [lo, hi] whose host-netns
    sockets are dropped. An account that does not exist owns no process (the
    installer creates every one, and sw-guard apply refuses before generation
    when one is missing), so it is reported, never guessed."""
    names = _read_accounts(getattr(args, "accounts", None))
    subids = _read_subids(getattr(args, "subuid_file", None) or "/etc/subuid")
    rows, unresolved = [], []
    for a in contract["host_absent"]["accounts"]:
        if a in names:
            rows.append({"account": a, "kind": "uid", "lo": names[a], "hi": names[a]})
        else:
            unresolved.append(a)
    for a in contract["host_absent"]["subordinate_of"]:
        if a in subids and subids[a][1] > 0:
            lo, n = subids[a]
            rows.append({"account": a, "kind": "subordinate", "lo": lo, "hi": lo + n - 1})
        else:
            unresolved.append(a + ":subordinate")
    op = getattr(args, "operator_uid", None)
    if op is None:
        env = os.environ.get("SUDO_UID")
        op = int(env) if env and env.isdigit() else (os.getuid() or None)
    for r in rows:
        if r["lo"] <= 0 <= r["hi"]:
            fail("host-netns drop for %s would contain uid 0" % r["account"])
        if op is not None and r["lo"] <= op <= r["hi"]:
            fail("host-netns drop for %s would contain the operator uid %d; "
                 "the operator is never blocked" % (r["account"], op))
    spans = sorted((r["lo"], r["hi"]) for r in rows)
    merged = []
    for lo, hi in spans:
        if merged and lo <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], hi)
        else:
            merged.append([lo, hi])
    return merged, rows, unresolved


# ───────────────────────────── reverse zones ───────────────────────────────

MAX_REVERSE_ZONES = 4096


def reverse_zones(nets):
    """in-addr.arpa zones covering `nets`, at octet boundaries: a /23 is two
    /24 zones, a /20 sixteen, and anything longer than /24 is its covering
    /24 (no per-host zones; the rest of that /24 is then treated as
    competition for reverse lookups). Derived from declared prefixes only."""
    zones = set()
    for n in collapse(nets):
        plen = min(24, max(8, -(-n.prefixlen // 8) * 8))
        if n.prefixlen > plen:
            n = n.supernet(new_prefix=plen)
        subs = [n] if n.prefixlen == plen else list(n.subnets(new_prefix=plen))
        if len(zones) + len(subs) > MAX_REVERSE_ZONES:
            fail("competition prefixes need more than %d reverse zones" % MAX_REVERSE_ZONES)
        for sn in subs:
            octets = str(sn.network_address).split(".")[:plen // 8]
            zones.add(".".join(reversed(octets)) + ".in-addr.arpa")
    # a zone under another listed zone is already covered by it
    return sorted(z for z in zones if not any(z != o and z.endswith("." + o) for o in zones))


# ───────────────────────────── set arithmetic ──────────────────────────────

def collapse(nets):
    return list(ipaddress.collapse_addresses(nets))


def subtract(base, minus):
    out = collapse(base)
    for m in collapse(minus):
        nxt = []
        for b in out:
            if b.subnet_of(m):
                continue
            if m.subnet_of(b):
                nxt.extend(b.address_exclude(m))
            else:
                nxt.append(b)
        out = collapse(nxt)
    return out


def contains(nets, addr):
    return any(addr in n for n in nets)


def nft_elems(nets):
    items = []
    for n in collapse(nets):
        items.append(str(n.network_address) if n.prefixlen == 32 else str(n))
    return ", ".join(items)


# ────────────────────────────── route oracle ───────────────────────────────

def route_dev(addr, oracle):
    if oracle is not None:
        return oracle.get(str(addr))
    try:
        out = subprocess.run(["ip", "-j", "route", "get", str(addr)], capture_output=True,
                             text=True, timeout=5)
        r = json.loads(out.stdout or "[]")
        return r[0].get("dev") if r else None
    except (OSError, ValueError, subprocess.TimeoutExpired, IndexError):
        return None


# ─────────────────────────────── the model ─────────────────────────────────

def build_model(args, roe):
    data, ptext, err = roe.load_profile(args.profile)
    if err:
        fail("profile: %s" % err)
    verdict, msgs = roe.validate_profile(data, ptext)
    if verdict != 0:
        first = next((m for m in msgs if m.startswith("FAIL")), "profile not fit")
        fail("profile is not fit (roe-lint --profile FAIL): %s" % first[6:120])
    policy, problems = roe.build_policy(data)
    if problems or policy is None:
        fail("profile has malformed entries: %s" % (problems[0] if problems else "none")[:120])
    scope = data.get("scope") or {}
    _, _, unenforced = roe.out_of_scope_networks(scope.get("out_of_scope"))

    site = load_site(args.site)
    mode = site.get("mode")
    if mode not in MODES_ALL:
        fail("site.yaml mode must be one of %s" % "|".join(MODES_ALL))
    if mode not in MODES_BUILT:
        fail("mode %s is designed but built in s4e3 (TCP-ONLY front and helper); "
             "use L3 or DIRECT" % mode)
    inet_if = site.get("internet_interface")
    if not inet_if or not IFNAME_RE.match(inet_if):
        fail("site.yaml internet_interface is required and must be an interface name")
    tun_if = site.get("tunnel_interface") or "swwg0"
    if not IFNAME_RE.match(tun_if) or tun_if == inet_if:
        fail("tunnel_interface must be an interface name other than the internet interface")
    for k in ("necromancer_id", "machine_label"):             # FIB-A-4
        if not C.valid_label(site.get(k)):
            fail("site.yaml %s must match [A-Za-z0-9][A-Za-z0-9._-]{0,47}" % k)
    feed_argv = site.get("feed_argv") or "digest"
    if feed_argv not in ("full", "digest"):
        fail("feed_argv must be full or digest")

    # Jumpbox addresses: deny for both principals (F17). Read with roe-lint's
    # own strict address-set reader.
    jump = []
    if mode in ("L3", "TCP-ONLY"):
        if not args.jumpbox_addrs:
            fail("jumpbox mode %s set but no preflight jumpbox address set was given "
                 "(--jumpbox-addrs); run sw-preflight first" % mode)
        addrs, probs = roe.read_addr_set(args.jumpbox_addrs)
        if probs:
            fail("jumpbox address set: %s" % probs[0][:120])
        jump = [ipaddress.ip_network(str(a)) for a in addrs]

    ranges = list(policy["ranges"])
    off = [ipaddress.ip_network(str(n)) for n in policy["off_limits"]]
    floor = [n for n, _ in policy["floor"]]
    absolute = [n for n, _ in roe.ABSOLUTE_FLOOR]
    recon = list(policy["recon_only"])
    if site.get("competition_prefixes"):
        comp = [_net(x, "competition_prefixes") for x in site["competition_prefixes"]]
    else:
        comp = ranges + off + recon
    comp_declared = collapse(comp)
    comp = collapse(comp + jump)
    deny = collapse(off + floor + jump)
    allow = subtract(ranges, deny + absolute)
    if not allow:
        fail("allow set is empty after the deny set is removed from the declared ranges")
    uncovered = subtract(ranges, comp)
    if uncovered:
        fail("declared target range %s is outside competition_prefixes" % uncovered[0])

    contract = load_contract(args.sw_ns)
    links = contract["rows"]
    for name, l in links.items():
        for c in comp:
            if l["net"].overlaps(c):
                fail("namespace link of %s (%s) overlaps the competition set (%s)" % (name, l["net"], c))
    if links["swexec"]["net"].overlaps(links["swarnam"]["net"]):
        fail("contract links overlap")

    # DNS upstreams: declared, never inherited (S-FIB-7 / AF12).
    ups = [_addr(x, "dns_upstreams") for x in (site.get("dns_upstreams") or [])]
    if not ups:
        fail("site.yaml dns_upstreams is required (never inherited from the system resolver)")
    oracle = None
    if args.route_oracle:
        with open(args.route_oracle) as f:
            oracle = json.load(f)
    for u in ups:
        if contains(comp, u):
            fail("dns upstream %s is in the competition set" % u)
        if any(u in l["net"] for l in links.values()):
            fail("dns upstream %s is inside a namespace link" % u)
        dev = route_dev(u, oracle)
        if dev != inet_if:
            fail("dns upstream %s routes via %s, not the internet interface %s"
                 % (u, dev or "no route", inet_if))
    zones = site.get("competition_zones") or []
    for z in zones:
        if not isinstance(z, str) or not ZONE_RE.match(z.rstrip(".")):
            fail("competition_zones entry %r is not a domain name" % str(z)[:60])
    resolvers = [_addr(x, "competition_resolvers") for x in (site.get("competition_resolvers") or [])]
    if zones and not resolvers:
        fail("competition_zones declared without competition_resolvers")
    for r in resolvers:
        if not contains(comp, r):
            fail("competition resolver %s is not in the competition set" % r)

    # infra_endpoints (E4 ruled A): exec principal only, port-exact.
    infra = []
    for e in site.get("infra_endpoints") or []:
        m = INFRA_RE.match(str(e).strip())
        if not m:
            fail("infra_endpoints entry %r must be <IPv4>:<port>/<tcp|udp>" % str(e)[:60])
        a = _addr(m.group(1), "infra_endpoints")
        port = int(m.group(2))
        if not 1 <= port <= 65535:
            fail("infra_endpoints entry %r has a port outside 1-65535" % e)
        for name, setv in (("deny set (off-limits, derived floor or jumpbox)", deny),
                           ("absolute floor", absolute)):
            if contains(setv, a):
                fail("infra_endpoints entry %s is in the %s; resolve the conflict "
                     "in site.yaml or the profile" % (e, name))
        if any(a in l["net"] for l in links.values()):
            fail("infra_endpoints entry %s is inside a namespace link" % e)
        infra.append((a, m.group(3), port))
    infra = sorted(set(infra))

    # Reverse zones (Pentest F9) cover the DECLARED competition prefixes. The
    # jumpbox addresses are excluded: often an internet host, its own reverse
    # zone belongs to the internet resolver, and it is denied either way.
    rev = reverse_zones(comp_declared)
    host_ranges, host_rows, host_unresolved = host_absent_uids(contract, args)

    prior = None
    if not args.prior:
        fail("--prior is required: apply records the prior state first (sw-guard-gen.py prior)")
    with open(args.prior) as f:
        prior = json.load(f)
    if prior.get("ip_forward") not in (0, 1):
        fail("prior state record has no ip_forward value")

    return {"contract": contract, "mode": mode, "inet_if": inet_if, "tun_if": tun_if, "comp": comp, "deny": deny,
            "allow": allow, "jump": jump, "links": links, "ups": ups, "zones": zones,
            "resolvers": resolvers, "infra": infra, "prior": prior, "unenforced": unenforced,
            "rev_zones": rev, "host_ranges": host_ranges, "host_rows": host_rows,
            "host_unresolved": host_unresolved,
            "feed_argv": feed_argv, "necromancer_id": site["necromancer_id"],
            "machine_label": site["machine_label"], "oracle": oracle}


# ─────────────────────────────── renderers ─────────────────────────────────

def _set(name, nets):
    body = "    set %s {\n        type ipv4_addr\n        flags interval\n" % name
    if nets:
        body += "        elements = { %s }\n" % nft_elems(nets)
    return body + "    }\n"


def _uid_set(name, ranges):
    body = "    set %s {\n        typeof meta skuid\n        flags interval\n" % name
    if ranges:
        body += "        elements = { %s }\n" % ", ".join(
            str(lo) if lo == hi else "%d-%d" % (lo, hi) for lo, hi in ranges)
    return body + "    }\n"


def _infra_set(name, infra):
    body = ("    set %s {\n        type ipv4_addr . inet_proto . inet_service\n" % name)
    if infra:
        body += "        elements = { %s }\n" % ", ".join(
            "%s . %s . %d" % (a, proto, port) for a, proto, port in infra)
    return body + "    }\n"


def ruleset_tables():
    """The tables this generator emits, spelled once: render_ruleset uses it,
    and so does `sw-guard window-close`, which flushes allow4 only in these
    (never in a table Swarnam did not create)."""
    return ["netdev sw_p_%s" % p["name"] for p in PRINCIPALS] + ["inet sw_guard"]


def render_ruleset(m):
    k = m["contract"]
    mark = "0x%08x" % k["mark"]
    L = m["links"]
    veths = [L[p["name"]]["veth"] for p in PRINCIPALS]
    vset = "{ %s }" % ", ".join('"%s"' % v for v in veths)
    tables = ruleset_tables()
    out = ["# sw-guard ruleset, generated by sw-guard-gen.py %s. Do not edit; re-run apply." % VERSION,
           "# Principal-keyed (P4-2). Only competition destinations are filtered.",
           "# Each table is created then deleted first, so a re-apply replaces it.", ""]
    for t in tables:
        out += ["table %s" % t, "delete table %s" % t]
    out.append("")
    # Per-principal netdev ingress on the host-side veth: the permit mark.
    for p in PRINCIPALS:
        l = L[p["name"]]
        t = ["table netdev sw_p_%s {" % p["name"]]
        t.append(_set("comp4", m["comp"]).rstrip("\n"))
        if p["competition"] == "allow":
            t.append(_set("deny4", m["deny"]).rstrip("\n"))
            t.append(_set("allow4", m["allow"]).rstrip("\n"))
        if p["infra"]:
            t.append(_infra_set("infra4", m["infra"]).rstrip("\n"))
        t.append("    chain ingress {")
        t.append('        type filter hook ingress device "%s" priority -500; policy drop;' % l["veth"])
        t.append("        meta protocol arp arp saddr ip != %s drop" % l["ns"])
        t.append("        meta protocol arp meta mark set %s accept" % mark)
        t.append("        meta protocol != ip drop")
        t.append("        ip saddr != %s drop" % l["ns"])
        if p["competition"] == "allow":
            t.append("        ip daddr @deny4 drop")
            if p["infra"]:
                t.append("        ip daddr . meta l4proto . th dport @infra4 meta mark set %s accept" % mark)
            t.append("        ip daddr @comp4 ip daddr != @allow4 drop")
        else:
            t.append("        ip daddr @comp4 drop")
        t.append("        meta mark set %s accept" % mark)
        t.append("    }")
        t.append("}")
        out.extend(t)
        out.append("")

    inet = m["inet_if"]
    t = ["table inet sw_guard {"]
    t.append(_set("comp4", m["comp"]).rstrip("\n"))
    t.append(_set("deny4", m["deny"]).rstrip("\n"))
    t.append(_set("allow4", m["allow"]).rstrip("\n"))
    for p in PRINCIPALS:
        if p["infra"]:
            t.append(_infra_set("infra4_%s" % p["name"], m["infra"]).rstrip("\n"))
    t.append(_uid_set("host_absent_uids", m["host_ranges"]).rstrip("\n"))
    # Shielding F1 cure a: the accounts that own no legitimate socket in the
    # host netns (contract host_netns_absent) send nothing from it, to any
    # destination (fail-closed, not a competition-only list). Forwarded
    # namespace traffic has no socket owner and never reaches this hook; the
    # operator's and root's uids are not in the set (checked at generation).
    t.append("    chain host_out {")
    t.append("        type filter hook output priority filter - 10; policy accept;")
    t.append("        meta skuid @host_absent_uids counter drop")
    t.append("    }")
    # Reply-mark restore (contract reply_mark_restore): the permit mark is
    # saved in conntrack for permitted veth flows and restored on every packet
    # of such a flow, so a forwarded reply passes the reverse-path lookup.
    t.append("    chain pre_mark {")
    t.append("        type filter hook prerouting priority mangle; policy accept;")
    t.append("        iifname %s meta mark %s ct mark set meta mark" % (vset, mark))
    t.append("        ct mark %s meta mark set ct mark" % mark)
    t.append("    }")
    t.append("    chain forward {")
    t.append("        type filter hook forward priority filter - 10; policy accept;")
    for p in PRINCIPALS:
        t.append('        iifname "%s" goto fwd_%s' % (L[p["name"]]["veth"], p["name"]))
    t.append("        oifname %s goto fwd_return" % vset)
    if m["prior"].get("ip_forward") == 0:
        # F18: forwarding was off before install; enabling it opens nothing else.
        t.append("        drop")
    t.append("    }")
    for p in PRINCIPALS:
        t.append("    chain fwd_%s {" % p["name"])
        t.append("        ct state invalid drop")
        if p["competition"] == "allow":
            t.append("        ip daddr @deny4 drop")
            t.append("        oifname %s drop" % vset)
            if m["mode"] == "L3":
                t.append("        tcp flags syn tcp option maxseg size set rt mtu")
            if p["infra"]:
                # s4e7 B2 (Shielding A2 gate): the infra accept is scoped to
                # non-internet egress, the same predicate the allow rule below
                # uses. Without it an infra endpoint inside comp4 whose
                # competition-side route is gone (tunnel or competition link
                # down) is accepted out the internet interface before the comp4
                # drop is reached. An internet-hosted infra endpoint (outside
                # comp4) still passes: it falls through to the final accept.
                t.append('        oifname != "%s" ip daddr . meta l4proto . th dport @infra4_%s accept'
                         % (inet, p["name"]))
            t.append('        oifname != "%s" ip daddr != @allow4 drop' % inet)
            t.append('        oifname "%s" ip daddr @comp4 drop' % inet)
        else:
            t.append('        oifname != "%s" drop' % inet)
            t.append("        ip daddr @comp4 drop")
        t.append("        accept")
        t.append("    }")
    t.append("    chain fwd_return {")
    t.append("        ct state invalid drop")
    t.append("        iifname %s drop" % vset)
    t.append("        ip saddr @deny4 drop")
    t.append("        ct state established,related accept")
    for p in PRINCIPALS:
        if p["dnat_target"]:
            t.append('        oifname "%s" ct status dnat ip saddr @allow4 accept' % L[p["name"]]["veth"])
    t.append("        drop")
    t.append("    }")
    # B8: from a veth, the host accepts only established and its own DNS instance.
    t.append("    chain input {")
    t.append("        type filter hook input priority filter - 10; policy accept;")
    for p in PRINCIPALS:
        t.append('        iifname "%s" goto in_%s' % (L[p["name"]]["veth"], p["name"]))
    t.append("    }")
    for p in PRINCIPALS:
        l = L[p["name"]]
        t.append("    chain in_%s {" % p["name"])
        t.append("        ct state established,related accept")
        t.append("        ip daddr %s meta l4proto { tcp, udp } th dport %d accept" % (l["host"], k["dns_port"]))
        t.append("        drop")
        t.append("    }")
    # D1-A inbound: DNAT to exec only when no local socket owns the packet.
    # Ordered after container DNAT (dstnat + 10, Shielding N18). The DNAT sets
    # the permit mark and the ct mark (contract: inbound DNAT sets both).
    ex = [p for p in PRINCIPALS if p["dnat_target"]][0]
    t.append("    chain pre_nat {")
    t.append("        type nat hook prerouting priority dstnat + 10; policy accept;")
    t.append('        iifname { "%s", %s } return' % (inet, ", ".join('"%s"' % v for v in veths)))
    t.append("        fib daddr type != local return")
    t.append("        ip saddr != @allow4 return")
    t.append("        meta l4proto { tcp, udp } socket transparent 0 return")
    t.append("        meta l4proto { tcp, udp } socket transparent 1 return")
    t.append("        meta l4proto { tcp, udp } meta mark set %s ct mark set %s dnat ip to %s"
             % (mark, mark, L[ex["name"]]["ns"]))
    t.append("    }")
    t.append("    chain post_nat {")
    t.append("        type nat hook postrouting priority srcnat + 10; policy accept;")
    t.append("        ip saddr { %s } oifname != %s masquerade" % (
        ", ".join(str(L[p["name"]]["ns"]) for p in PRINCIPALS), vset))
    t.append("    }")
    t.append("}")
    out.extend(t)
    return "\n".join(out) + "\n"


def render_plan(m, ruleset_sha, roe_sha):
    k = m["contract"]
    infra_routes = []
    for a, proto, port in m["infra"]:
        if m["mode"] == "L3":
            if not contains(m["comp"], a):
                dev = route_dev(a, m["oracle"])
                if dev == m["inet_if"]:
                    continue        # internet-hosted team server: already reachable
            infra_routes.append({"dst": "%s/32" % a, "dev": m["tun_if"], "proto": proto, "port": port})
        else:   # DIRECT: the competition interface route exists; record what it is
            infra_routes.append({"dst": "%s/32" % a, "dev": route_dev(a, m["oracle"]),
                                 "proto": proto, "port": port})
    zones = {z.rstrip(".").lower(): [str(r) for r in m["resolvers"]] for z in m["zones"]}
    if m["resolvers"]:
        # exec: reverse lookups of competition addresses go to the competition
        # resolvers; without declared resolvers exec keeps its upstreams.
        for z in m["rev_zones"]:
            zones.setdefault(z, [str(r) for r in m["resolvers"]])
    agent_refuse = sorted(set([z.rstrip(".").lower() for z in m["zones"]] + m["rev_zones"]))
    # s4e7 egress pin: sw-ns renders every fence accept against this name and
    # refuses to start the DNS instances without it
    dns_args = ["--internet-interface", m["inet_if"]]
    for u in m["ups"]:
        dns_args += ["--upstream", str(u)]
    for z, rs in zones.items():
        dns_args += ["--zone", "%s=%s" % (z, ",".join(rs))]
    for z in agent_refuse:
        dns_args += ["--agent-refuse", z]
    return {
        "version": VERSION, "mode": m["mode"], "internet_interface": m["inet_if"],
        "tunnel_interface": m["tun_if"] if m["mode"] == "L3" else None,
        "contract": {"permit_mark": "0x%x" % k["mark"], "permit_mask": "0x%x" % k["mask"],
                     "rule_prefs": k["rule_prefs"], "local_pref": k["local_pref"]},
        "principals": [{"name": p["name"], "ns": p["ns"], "veth": m["links"][p["name"]]["veth"],
                        "net": str(m["links"][p["name"]]["net"]),
                        "host_addr": str(m["links"][p["name"]]["host"]),
                        "ns_addr": str(m["links"][p["name"]]["ns"])} for p in PRINCIPALS],
        "conntrack_sets": {"allow": "allow4", "deny": "deny4"},
        "infra_routes": infra_routes,
        "dns": {"upstreams": [str(u) for u in m["ups"]], "zones": zones,
                "reverse_zones": m["rev_zones"], "agent_refuse": agent_refuse,
                "sw_ns_dns_up_args": dns_args},
        "host_netns_absent": {"ranges": m["host_ranges"], "rows": m["host_rows"],
                              "unresolved": m["host_unresolved"]},
        "prior": m["prior"],
        "identity": {"necromancer_id": m["necromancer_id"], "machine_label": m["machine_label"],
                     "feed_argv": m["feed_argv"]},
        "counts": {"allow": len(m["allow"]), "deny": len(m["deny"]), "comp": len(m["comp"]),
                   "infra": len(m["infra"]), "jumpbox_addrs": len(m["jump"]),
                   "rev_zones": len(m["rev_zones"]), "host_uid_ranges": len(m["host_ranges"]),
                   "host_unresolved": len(m["host_unresolved"])},
        "ruleset_sha256": ruleset_sha, "roe_lint_sha256": roe_sha,
    }


# ─────────────────────────────── nft check ─────────────────────────────────

def nft_check(path):
    """`nft -c` inside a rootless network namespace (or directly as root)."""
    cmd = ["nft", "-c", "-f", path]
    if os.geteuid() != 0:
        cmd = ["unshare", "-Urn"] + cmd
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, "nft check could not run: %s" % type(e).__name__
    return r.returncode == 0, (r.stderr or r.stdout).strip().splitlines()[:3]


# ──────────────────────────────── commands ─────────────────────────────────

def cmd_gen(args):
    roe_path = os.path.abspath(args.roe_lint)
    roe_sha = file_sha256(roe_path)
    if args.expect_roe_digest and args.expect_roe_digest != roe_sha:
        fail("roe-lint digest %s does not match the manifest digest (roe-lint is frozen)"
             % roe_sha[:12])
    roe = import_roe_lint(roe_path)
    m = build_model(args, roe)
    if m["unenforced"]:
        fail("profile scope.out_of_scope has %d entry(ies) holding no address; the filter "
             "cannot enforce prose. Write the address, or move the text to description"
             % m["unenforced"])
    ruleset = render_ruleset(m)
    rs_sha = C.sha256_hex(ruleset.encode())
    tmpd = tempfile.mkdtemp(prefix="sw-gen-")
    try:
        rp = os.path.join(tmpd, "ruleset.nft")
        with open(rp, "w") as f:
            f.write(ruleset)
        check = "skipped"
        if args.nft_check != "skip":
            ok, detail = nft_check(rp)
            if not ok:
                for d in detail if isinstance(detail, list) else [detail]:
                    print("detail  %s" % d)
                fail("nft -c rejected the generated ruleset")
            check = "ok"
        plan = render_plan(m, rs_sha, roe_sha)
        plan["nft_check"] = check
        files = {"ruleset.nft": ruleset,
                 "plan.json": json.dumps(plan, indent=2, sort_keys=True) + "\n"}
        os.makedirs(args.out, mode=0o750, exist_ok=True)
        for name, body in files.items():
            tmp = os.path.join(args.out, "." + name + ".tmp")
            with open(tmp, "w") as f:
                f.write(body)
            os.replace(tmp, os.path.join(args.out, name))
    finally:
        shutil.rmtree(tmpd, ignore_errors=True)
    c = plan["counts"]
    if m["host_unresolved"]:
        print("warn host_netns_absent unresolved=%s (no such account here; sw-guard apply "
              "refuses before generation when an installed account is missing)"
              % ",".join(m["host_unresolved"]))
    print("SW-GEN verdict=PASS mode=%s allow=%d deny=%d comp=%d infra=%d unenforced=0 "
          "jumpbox_addrs=%d zones=%d rev_zones=%d upstreams=%d host_uid_ranges=%d host_unresolved=%d "
          "mark=0x%x prior_forward=%d roe_lint=%s ruleset=%s nft_check=%s"
          % (m["mode"], c["allow"], c["deny"], c["comp"], c["infra"], c["jumpbox_addrs"],
             len(m["zones"]), c["rev_zones"], len(m["ups"]), c["host_uid_ranges"], c["host_unresolved"],
             m["contract"]["mark"], m["prior"]["ip_forward"], roe_sha[:12], rs_sha[:12], check))
    return 0


def cmd_prior(args):
    """Record the prior forwarding switch, forward-hook chains and ip rules,
    so teardown restores them (section 4.1, F18)."""
    rec = {"version": VERSION}
    try:
        with open("/proc/sys/net/ipv4/ip_forward") as f:
            rec["ip_forward"] = int(f.read().strip())
    except (OSError, ValueError):
        fail("cannot read the forwarding switch")
    chains = []
    try:
        r = subprocess.run(["nft", "-j", "list", "chains"], capture_output=True, text=True, timeout=10)
        for item in json.loads(r.stdout or "{}").get("nftables", []):
            ch = item.get("chain")
            if ch and ch.get("hook") == "forward":
                chains.append({k: ch.get(k) for k in ("family", "table", "name", "prio", "policy")})
        rec["nft_list"] = "ok" if r.returncode == 0 else "unreadable"
    except (OSError, ValueError, subprocess.TimeoutExpired):
        rec["nft_list"] = "unreadable"
    rec["forward_chains"] = chains
    try:
        r = subprocess.run(["ip", "-j", "rule", "list"], capture_output=True, text=True, timeout=10)
        rec["ip_rules"] = json.loads(r.stdout or "[]")
    except (OSError, ValueError, subprocess.TimeoutExpired):
        rec["ip_rules"] = None
    body = json.dumps(rec, indent=2, sort_keys=True) + "\n"
    with open(args.out, "w") as f:
        f.write(body)
    print("SW-GEN-PRIOR verdict=PASS ip_forward=%d forward_chains=%d nft_list=%s"
          % (rec["ip_forward"], len(chains), rec["nft_list"]))
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="sw-guard-gen.py")
    sub = p.add_subparsers(dest="cmd")
    g = sub.add_parser("gen")
    g.add_argument("--profile", required=True)
    g.add_argument("--site", required=True)
    g.add_argument("--prior", help="prior-state record from `prior`")
    g.add_argument("--jumpbox-addrs", help="preflight's jumpbox address set (one IPv4 per line)")
    g.add_argument("--out", required=True)
    g.add_argument("--nft-check", choices=("auto", "skip"), default="auto")
    g.add_argument("--route-oracle", help="test aid: JSON {address: interface}")
    g.add_argument("--roe-lint", default=os.path.join(HERE, os.pardir, "roe-lint.py"))
    g.add_argument("--sw-ns", default=os.path.join(HERE, "sw-ns.py"),
                   help="C3 loader whose `contract` is authoritative")
    g.add_argument("--expect-roe-digest", help="manifest sha256 of roe-lint")
    g.add_argument("--accounts", help="test aid: JSON [[name, uid, gid], ...]; default the account database")
    g.add_argument("--subuid-file", help="test aid: subordinate uid file; default /etc/subuid")
    g.add_argument("--operator-uid", type=int, help="default SUDO_UID, else the caller's non-zero uid")
    pr = sub.add_parser("prior")
    pr.add_argument("--out", required=True)
    try:
        args = p.parse_args(argv)
    except SystemExit as e:
        print("SW-GEN verdict=USAGE")
        sys.exit(3 if e.code else 0)
    if args.cmd is None:
        print("SW-GEN verdict=USAGE need gen|prior")
        return 3
    try:
        return cmd_gen(args) if args.cmd == "gen" else cmd_prior(args)
    except GenFail as e:
        reason = " ".join(str(e).split())[:240]
        print("SW-GEN verdict=FAIL reason=%s" % reason)
        return 1
    except Exception as e:  # noqa: BLE001 -- fail closed with a verdict line
        print("SW-GEN verdict=FAIL reason=internal error %s" % type(e).__name__)
        return 1


if __name__ == "__main__":
    sys.exit(main())

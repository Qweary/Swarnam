#!/usr/bin/env python3
"""
fla-check.py -- FL-A (A2 plan arm T14; Shielding A2 gate B6), dev checker.

    fla-check.py --gen <sw-guard-gen.py> --guard <sw-guard> --ns <sw-ns.py>
                 --ruleset <ruleset.nft> --plan <plan.json>
                 --profile <profile.yaml> --site <site.yaml>
                 [--jumpbox-addrs <file>] [--roe-lint <roe-lint.py>]
                 [--dns-uids A,X]

Run it as root of a scratch network namespace that holds the interfaces the
ruleset names and NOTHING ELSE in nftables (gen-smoke.sh does this
rootless). It loads the generator's ruleset and, beside it, sw-ns's DNS
fence rendered by sw-ns's own dns_egress_ruleset from the plan's DNS inputs,
reads both back with `nft -j list ruleset`, and judges the KERNEL'S whole
ruleset, never the text.

FL-A is an ALLOW-LIST over the WHOLE listed ruleset (operator ruling, s4e8:
the allow-list over rule expressions never read the objects around the
rules; Shielding N4 = Pentest R6, R7, R8). It knows a CLOSED set of what the
renderer and the fence emit: object kinds, each object's attributes, the
tables, the set shapes, comp4's content, the base chains, the expressions
and the reach-granting rule forms. Anything outside that set FAILS.

WHAT FL-A JUDGES

0. THE OBJECTS (source for the kinds: libnftables-json(5) of nftables
   v1.1.7, RULESET ELEMENTS: LIST_OBJECT := TABLE | CHAIN | RULE | SET | MAP
   | ELEMENT | FLOWTABLE | COUNTER | QUOTA | CT_HELPER | LIMIT |
   METAINFO_OBJECT | CT_TIMEOUT | CT_EXPECTATION; nft's JSON printer also
   emits secmark, synproxy and tunnel objects that page does not list).
   a. Every top-level object of `nft -j list ruleset` is a metainfo, table,
      chain, rule or set (else `unknown_object`). A map, element, flowtable,
      counter, quota, limit, ct helper, ct timeout, ct expectation, secmark,
      synproxy, tunnel, or a kind no list names: FAIL. The known kinds are
      listed, not the unknown ones, so a kind a later nft adds FAILS too.
   b. Every attribute of a known object is one the renderer's objects carry
      (else `unknown_attr`): table {family, name, handle} (so `flags
      dormant` FAILS); chain {family, table, name, handle} plus, on a base
      chain only, {type, hook, prio, policy} and, in netdev only, {dev};
      rule {family, table, chain, handle, expr}; set {family, table, name,
      handle, type, flags, elem} (so timeout, gc-interval, size, policy,
      auto-merge and comment FAIL).
   c. The tables are exactly the generator's (gen.ruleset_tables()) and
      sw-ns's fence: any other table, and any of those missing, is
      `unknown_table` (a foreign netdev `fwd` table, a flowtable's table).
   d. Every set of those tables (comp4, deny4 and every reach set among
      them) has a type the renderer emits, no flag beyond `interval` (no
      timeout, dynamic or constant), and plain elements: an element that
      carries its own properties (expires, timeout, counter, comment) FAILS
      (`set_shape`; Pentest R6: a comp4 that expires).
   e. Each netdev base chain sits in a principal's table, alone, and is
      bound to THAT principal's veth from the plan (`netdev_dev`).
1. Every expression of every rule is of a known kind (else `unknown_expr`):
     matches   ==, != or `in` on: ip daddr / saddr; tcp dport / sport /
               flags; th dport / sport; arp saddr ip; meta l4proto,
               protocol, nfproto, mark, skuid, iifname, oifname; ct state,
               mark, status (no direction, no family), and `ct original ip
               daddr` in the ONE rule of the related_icmp form below and
               nowhere else (in any other rule, a drop included, it is
               unknown); fib daddr type; socket transparent; and only
               these concatenations: ip daddr . meta l4proto . th|tcp dport,
               ip daddr . tcp dport, ip saddr . tcp sport, ip saddr . meta
               l4proto . th|tcp sport. A raw payload (@nh, @th), a binop,
               any other concatenation or key: unknown.
     statements counter, accept, drop, reject, return, jump, goto,
               redirect, dnat, masquerade, and a mangle of meta mark, ct
               mark or the tcp maxseg option. queue, dup, fwd, flow, a
               payload mangle (`ip daddr set ...`), a set or map statement,
               log, limit and anything else: unknown.
2. Every base chain is one of the hook/type/policy/PRIORITY forms the
   renderer emits (else `unknown_chain`): netdev filter ingress -500 policy
   drop; inet filter output -10, prerouting -150, forward -10, input -10,
   policy accept; inet nat prerouting -95 or -90, postrouting 110, policy
   accept; and the fence's inet filter output 0 policy accept.
3. Every REACH-GRANTING rule (below) is either REACH-KEYED or one of the
   NAMED SAFE FORMS (else `unknown_form`). Reach-keyed: a POSITIVE (== or
   in) match of ip daddr, alone or inside a known concatenation, against a
   named REACH set (gen.reach_kind: allow4, infra4*, front4, exec's DNS
   competition set), so the close's flush cuts it; in the return-path chains
   (fwd_return, tcp_front_out) ip saddr counts the same way. The named safe
   forms, each with the precondition FL-A checks:
     netdev_arp        netdev ingress: `meta protocol arp meta mark set M accept`
     netdev_tail       netdev ingress, LAST rule, `meta mark set M accept`,
                       preceded by `meta protocol != ip drop`, an
                       `ip saddr != <ns> drop`, and a comp4 guard
                       (`ip daddr @comp4 drop`, or `ip daddr @comp4 ip daddr
                       != @allow4 drop`)
     tail_accept       inet filter chain, LAST rule, a bare `accept`,
                       preceded by `ip daddr @comp4 drop`, or by both halves
                       of the L3/DIRECT guard (`oifname != I ip daddr !=
                       @allow4 drop` and `oifname I ip daddr @comp4 drop`,
                       I = the plan's internet interface)
     established       `ct state established,related accept` in in_<principal>,
                       or in fwd_return AFTER every principal's return-path
                       source drop (Pentest R10: `oifname "<veth>" ip saddr
                       @comp4 ...  drop`, in the exact shape the renderer
                       gives that principal), so an established flow carries
                       nothing from the competition across the flush; never
                       in a fwd_<principal>
     related_icmp      (s4e8, Pentest PT-C2 = Shielding L2; operator ruling
                       G5, the one form added) fwd_return, not in TCP-ONLY:
                       exactly `oifname "<veth of a competition:allow
                       principal>" ct state related meta l4proto icmp ct
                       original ip daddr @allow4 accept`, preceded by `ip
                       saddr @deny4 drop`. It is keyed on allow4 through the
                       ORIGINAL flow's destination, not through ip daddr, so
                       it is a named form and not a reach-keyed rule: an ICMP
                       error about a flow the principal holds to an allow4
                       element, whoever sent it (off-limits and jumpbox
                       sources excepted, by the precondition)
     host_dns          in_<principal>: `ip daddr <that principal's host link
                       address> meta l4proto {tcp,udp} th dport <n> accept`
     dispatch          `iifname "<veth>"` or `oifname { <veths> }` with one
                       GOTO to a chain of the same table whose last rule is
                       an unconditional accept or drop. A `jump` dispatch
                       FAILS (Pentest R9), and so does an anonymous-set
                       iifname (Shielding N9, a crash before). The target's
                       own rules are judged like every other rule.
     inbound_dnat      nat prerouting: `meta l4proto {tcp,udp} meta mark set
                       ct mark set dnat ip to <exec ns address>`, preceded by
                       `ip saddr != @allow4 return`
     fence_upstream    the DNS fence: `meta skuid U oifname I ip daddr
                       <upstreams> meta l4proto {udp,tcp} th dport 53
                       accept`, every address a plan upstream
     fence_link_reply  the DNS fence: `meta skuid U oifname "<veth>" ip daddr
                       <that veth's link prefix> ct state established accept`
     fence_lo_reply    the DNS fence: `meta skuid U oifname "lo" ct state
                       established accept`
4. comp4's CONTENT (Pentest R8 = Shielding N4 x3n; a count was compared
   before):
   a. it is identical in every generator table and equals the plan's
      canonical list `comp4` (else `comp4_mismatch`);
   b. it equals the list FL-A derives ITSELF, without the generator's
      model: roe-lint's own reader over the profile (load_profile,
      build_policy: ranges, off_limits, recon_only; roe-lint exposes no
      single competition list, so FL-A unions the three), or the site's
      competition_prefixes when it declares them, plus, in L3 and TCP-ONLY,
      the jumpbox address set read by roe-lint's read_addr_set (else
      `comp4_roe`). An unreadable input is a FAIL, never a skip.
5. MODE (Shielding N7): the plan's mode equals the site's, and in TCP-ONLY
   no reach-keyed rule grants reach in a netdev table or in any chain the
   forward hook reaches, except, with tcp_transparent only, the two TCP
   mark-accepts the redirect needs (`meta l4proto tcp ip daddr @allow4`, and
   the comp4-and-infra4 TCP pair) (else `mode_form`).

A rule is REACH-GRANTING when its verdict can let a packet through:
  * redirect, dnat or tproxy, in any chain;
  * accept or return in a filter chain (return out of a chain entered by
    goto ends at the base chain's policy, accept in every filter chain);
  * jump or goto to a chain that is itself reach-capable: it holds a
    reach-granting rule (followed through further jumps and gotos), or it
    can END WITHOUT an unconditional verdict (Pentest R9: a goto target then
    falls to the base policy, and a jump target falls back into its caller,
    which FL-A counts the same way);
  * any verdict FL-A does not know is already an `unknown_expr` FAIL.
In a nat chain, accept and return only skip translation and are not
reach-granting; a regular chain is nat only when every base chain reaching
it is nat.

The W1 counters are kept, as diagnostics beside the allow-list (each is a
FAIL on its own): bad_sets (a reach-granting rule names a set that is
neither a reach set nor comp4/deny4), literal_in_comp (a positive literal
address match intersecting comp4), comp_without_reach, neg_without_reach,
set_update (a set statement on a reach set, comp4 or deny4), unjudged (a
verdict map), and expected_eq (sw-guard's expected_close_sets() equals the
reach sets the kernel holds). An error inside the judge is a FAIL with a
verdict line (`reason=internal_error`), never a traceback.

WHAT FL-A DOES NOT JUDGE (the packet arms in dev/tcp-reach-smoke.sh, above
all their B, C and D phases and the RX readings, are the control for the
lines below that concern what a RENDER does to packets, and for no other
line: no dev smoke measures a live host's routes and ip rules, or whether
the inputs handed to FL-A are the ones apply uses. A finding on a
packet-behaviour line is a finding about those arms, not about this list):
  * anything that is not in `nft -j list ruleset` of the scratch netns it
    runs in: routes and ip rules (the permit mark selects the policy routing
    table), sysctls, conntrack entries and helpers loaded outside nftables,
    other network namespaces, tc, XDP and eBPF programs, iptables-legacy
    (xtables) rules, and whatever a LIVE host holds beside this ruleset
    (FL-A judges a render, not a running machine);
  * the DROPS. FL-A proves a guard's presence only as a named form's
    precondition (netdev_tail, tail_accept, established, related_icmp,
    inbound_dnat). A drop that is narrowed by an extra match of a known
    kind, removed where no named form requires it (`ip daddr @deny4 drop`
    outside fwd_return, TCP-ONLY's `oifname != <internet> drop`, the F22
    input drop, the front-out packet drop, fwd_return's `meta l4proto !=
    { tcp, udp } drop`, Pentest PT-C1, and its related-ICMP drop for a
    source outside allow4, operator ruling G9), or reordered among other
    drops, is not judged;
  * whether a drop's own match EVALUATES on every packet (Pentest axis A1):
    a match that loads transport bytes (`th sport`, `th dport`) does not
    match a packet too short to hold them, and the rule is then skipped.
    FL-A reads the rule's shape, not what the kernel does with a short
    packet. tcp-reach-smoke's `l3i` and `c12` runs measure the one such
    drop a named form depends on;
  * WHICH chain a dispatch leads to, whether the dispatch is there at all,
    and a base chain's fall-through to `policy accept` (Shielding N10): the
    `established` form is keyed on the chain's NAME, not on the hook that
    reaches it. A removed or retargeted `oifname { <veths> } goto
    fwd_return` reads PASS;
  * the related_icmp form's reach beyond its shape: that conntrack only
    calls an ICMP ERROR `related`, that it attaches the error to the flow
    its inner header names, and that the inner header is true. Any host
    that can put an ICMP error on exec's link and knows a held flow's
    tuple can send one while the window is open (inherent to ICMP, and so
    before R10), of any type conntrack relates (source-quench and
    parameter-problem arrived too, Pentest PT-R4). "While the window is
    open" is true of THIS accept only: FL-A does not judge what carries
    such an error once the accept no longer matches. One forged from a
    source outside comp4 reached exec after the close through
    `established,related` (Pentest PT-R1 = Shielding A-1) until
    fwd_return's related-ICMP drop (operator ruling G9), which FL-A does
    not require; one arriving on the internet interface is unmeasured.
    tcp-reach-smoke's `l3i` run measures an echo, an error naming no flow,
    an error naming a flow to an address outside allow4, and two errors
    forged from a source outside comp4 (go-red `g9`);
  * what deny4 HOLDS, which is the related_icmp form's own dependency
    (Pentest PT-R3): the form's precondition is the `ip saddr @deny4 drop`
    RULE, and the set behind it is not read. A render whose inet deny4 is
    emptied reads PASS, and with the window open an off-limits host's ICMP
    errors about a held flow then reach exec (measured with Pentest's
    mutant);
  * the site's competition_prefixes REPLACING the profile's off-limits and
    recon-only space on BOTH sides (Pentest axis A2): FL-A derives comp4
    from the same site list the generator does, so a list that leaves
    profile space out reads PASS here. The generator refuses such a site
    (s4e8, Pentest PT-C3; gen-smoke `c3_*`), and that refusal, not FL-A, is
    the control;
  * roe-lint's own reading as a COMMON input (Shielding, W1 close re-check
    item 4): comp4_roe is independent of the generator's model and
    rendering and of nothing more. load_profile, build_policy and
    read_addr_set are shared, so a roe-lint that misreads the profile
    misleads both sides alike;
  * agreement between the plan's and the site's tcp_transparent (Pentest
    axis A3): mode_form compares the mode only;
  * ORDER beyond those preconditions: a reach-keyed accept moved above a
    drop is not judged;
  * what a set HOLDS, except comp4: not that allow4 lies inside comp4 minus
    deny4, not deny4's, infra4's or front4's elements, not the uid set;
  * the OTHER matches and statements of a reach-keyed rule outside TCP-ONLY's
    netdev and forward path (item 5): an `oifname` or a port on a keyed
    accept, a mark or ct mark it sets, a redirect's port, the address a
    redirect or (outside inbound_dnat) a dnat translates to. A keyed rule
    matches nothing once its set is flushed, so these widen reach only
    while the window is open;
  * host_dns's port, the masquerade rule's matches, counters' values, and
    handles;
  * what a `return` out of a JUMP-entered chain leads to in its caller
    (counted as reach-granting, conservatively);
  * the ruleset FILE's commands as such (an `include`, a `flush`, an `add
    element`): only the kernel state they leave is read;
  * whether the plan, the profile, the site file and the jumpbox address
    set handed to FL-A are the ones apply will use.

Last line: FLA verdict=PASS|FAIL rules=<n> reach_rules=<n> bad_sets=<n>
literal_in_comp=<n> comp_without_reach=<n> neg_without_reach=<n>
set_update=<n> unjudged=<n> expected_eq=<0|1> unknown_expr=<n>
unknown_form=<n> unknown_chain=<n> comp4_mismatch=<n> unknown_object=<n>
unknown_table=<n> unknown_attr=<n> set_shape=<n> netdev_dev=<n>
comp4_roe=<n> mode_form=<n>
"""

import argparse
import importlib.machinery
import importlib.util
import ipaddress
import json
import os
import subprocess
import sys
import tempfile

NAT_REACH = ("redirect", "dnat", "tproxy")
FILTER_REACH = NAT_REACH + ("accept", "return")
UNCOND = ("accept", "drop", "reject", "return", "goto")

# ---- the closed set of what the renderer emits (s4e8 W1 second fix) ----
KNOWN_PAYLOAD = {("ip", "daddr"), ("ip", "saddr"), ("tcp", "dport"), ("tcp", "sport"), ("tcp", "flags"),
                 ("th", "dport"), ("th", "sport"), ("arp", "saddr ip")}
KNOWN_META = {"l4proto", "protocol", "nfproto", "mark", "skuid", "iifname", "oifname"}
KNOWN_CT = {"state", "mark", "status"}
# `ct original ip daddr`: known in ONE rule only, the related_icmp named form
# (s4e8, operator ruling G5); in any other rule it is an unknown expression
CT_ORIG_DADDR = "ct.original.ip.daddr"
KNOWN_CONCAT = {("ip.daddr", "meta.l4proto", "th.dport"), ("ip.daddr", "meta.l4proto", "tcp.dport"),
                ("ip.daddr", "tcp.dport"), ("ip.saddr", "tcp.sport"),
                ("ip.saddr", "meta.l4proto", "th.sport"), ("ip.saddr", "meta.l4proto", "tcp.sport")}
KNOWN_OPS = ("==", "!=", "in")
KNOWN_SIMPLE = {"counter", "accept", "drop", "reject", "return", "masquerade"}
KNOWN_MANGLE = {"meta.mark", "ct.mark", "tcpopt.maxseg.size"}
# base chains: (fence table?, family, type, hook, policy, priority)
KNOWN_BASE = {(False, "netdev", "filter", "ingress", "drop", -500),
              (False, "inet", "filter", "output", "accept", -10),
              (False, "inet", "filter", "prerouting", "accept", -150),
              (False, "inet", "filter", "forward", "accept", -10),
              (False, "inet", "filter", "input", "accept", -10),
              (False, "inet", "nat", "prerouting", "accept", -95),
              (False, "inet", "nat", "prerouting", "accept", -90),
              (False, "inet", "nat", "postrouting", "accept", 110),
              (True, "inet", "filter", "output", "accept", 0)}
RETURN_PATH = ("fwd_return", "tcp_front_out")
# ---- the closed set of ruleset OBJECTS and their attributes ----
# Kinds: libnftables-json(5), nftables v1.1.7, RULESET ELEMENTS (LIST_OBJECT).
# Only what the renderer and the fence produce is known; every other kind
# (map, element, flowtable, counter, quota, limit, ct helper, ct timeout,
# ct expectation, secmark, synproxy, tunnel, or one a later nft adds) FAILS.
KNOWN_OBJECTS = {
    "metainfo": {"version", "release_name", "json_schema_version"},
    "table": {"family", "name", "handle"},
    "chain": {"family", "table", "name", "handle"},
    "rule": {"family", "table", "chain", "handle", "expr"},
    "set": {"family", "table", "name", "handle", "type", "flags", "elem"},
}
BASE_CHAIN_ATTRS = {"type", "hook", "prio", "policy"}
KNOWN_SET_TYPES = ('"ipv4_addr"', '["ipv4_addr", "inet_proto", "inet_service"]', '["ipv4_addr", "inet_service"]',
                   '{"typeof": {"meta": {"key": "skuid"}}}')
KNOWN_SET_FLAGS = {"interval"}
JUMPBOX_MODES = ("L3", "TCP-ONLY")


def load(name, path):
    ld = importlib.machinery.SourceFileLoader(name, path)
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, ld))
    ld.exec_module(m)
    return m


def nets_of(right):
    """IPv4 networks a literal nft JSON match operand names; [] for a set
    reference or anything that is not an address."""
    if isinstance(right, str):
        if right.startswith("@"):
            return []
        try:
            return [ipaddress.ip_network(right, strict=False)]
        except ValueError:
            return []
    if isinstance(right, dict):
        if "prefix" in right:
            p = right["prefix"]
            return [ipaddress.ip_network("%s/%s" % (p["addr"], p["len"]), strict=False)]
        if "range" in right:
            lo, hi = (ipaddress.ip_address(x) for x in right["range"])
            return list(ipaddress.summarize_address_range(lo, hi))
        if "set" in right:
            out = []
            for e in right["set"]:
                out += nets_of(e)
            return out
        if "concat" in right:
            return nets_of(right["concat"][0]) if right["concat"] else []
        if "elem" in right:
            return nets_of(right["elem"].get("val"))
    if isinstance(right, list):
        out = []
        for e in right:
            out += nets_of(e)
        return out
    return []


def addr_left(left):
    """True when the match's left side is ip daddr / ip saddr, alone or first
    in a concatenation."""
    if isinstance(left, dict) and "concat" in left and left["concat"]:
        left = left["concat"][0]
    pl = left.get("payload") if isinstance(left, dict) else None
    return bool(pl) and pl.get("protocol") == "ip" and pl.get("field") in ("daddr", "saddr")


def left_kind(left):
    """The canonical name of a KNOWN match left side ("ip.daddr",
    "meta.oifname", "concat:ip.daddr,tcp.dport", ...), or None."""
    if not isinstance(left, dict) or len(left) != 1:
        return None
    (k, v), = left.items()
    if not isinstance(v, (dict, list)):
        return None
    if k == "payload":
        if set(v) != {"protocol", "field"} or (v["protocol"], v["field"]) not in KNOWN_PAYLOAD:
            return None     # a raw payload carries base/offset/len instead
        return "%s.%s" % (v["protocol"], v["field"])
    if k == "meta":
        return "meta." + v["key"] if set(v) == {"key"} and v["key"] in KNOWN_META else None
    if k == "ct":
        if v == {"key": "ip daddr", "dir": "original"}:
            return CT_ORIG_DADDR
        return "ct." + v["key"] if set(v) == {"key"} and v["key"] in KNOWN_CT else None
    if k == "fib":
        return "fib.daddr.type" if v == {"result": "type", "flags": ["daddr"]} else None
    if k == "socket":
        return "socket.transparent" if v == {"key": "transparent"} else None
    if k == "concat" and isinstance(v, list):
        ks = tuple(left_kind(x) for x in v)
        return "concat:" + ",".join(ks) if ks in KNOWN_CONCAT else None
    return None


def right_ok(right):
    if isinstance(right, (str, int)) and not isinstance(right, bool):
        return True
    if isinstance(right, list):
        return all(isinstance(x, str) for x in right)
    if isinstance(right, dict) and len(right) == 1:
        (k, v), = right.items()
        if k == "set" and isinstance(v, list):
            return all(isinstance(x, (str, int)) or (isinstance(x, dict) and set(x) <= {"prefix", "range"})
                       for x in v)
        return k in ("prefix", "range")
    return False


def mangle_kind(st):
    key = st.get("key") if isinstance(st, dict) else None
    if not isinstance(key, dict) or len(key) != 1:
        return None
    (k, v), = key.items()
    if k in ("meta", "ct") and v == {"key": "mark"}:
        return "%s.mark" % k
    if k == "tcp option" and v == {"name": "maxseg", "field": "size"}:
        return "tcpopt.maxseg.size"
    return None


def expr_kind(e):
    """('match', (left_kind, op, right)) | ('stmt', name) | ('vmap', None) |
    ('setstmt', None) | (None, why): the closed set FL-A reads."""
    if not isinstance(e, dict) or len(e) != 1:
        return None, "shape"
    (k, v), = e.items()
    if k == "match":
        lk = left_kind(v.get("left"))
        if lk is None or v.get("op") not in KNOWN_OPS or not right_ok(v.get("right")):
            return None, "match:%s" % json.dumps(v.get("left"), sort_keys=True)[:60]
        return "match", (lk, v["op"], v["right"])
    if k in KNOWN_SIMPLE:
        return "stmt", k
    if k in ("jump", "goto"):
        return ("stmt", k) if isinstance(v, dict) and set(v) == {"target"} else (None, k)
    if k == "redirect":
        return ("stmt", k) if v is None or (isinstance(v, dict) and set(v) <= {"port"}) else (None, k)
    if k == "dnat":
        return ("stmt", k) if isinstance(v, dict) and set(v) <= {"family", "addr", "port"} else (None, k)
    if k == "mangle":
        mk = mangle_kind(v)
        return ("stmt", "mangle:" + mk) if mk in KNOWN_MANGLE else (None, "mangle")
    if k == "vmap":
        return "vmap", None
    if k in ("set", "map"):
        return "setstmt", None
    return None, k


def canon(x):
    return json.dumps(x, sort_keys=True)


def plain_elem(e):
    """A set element with no properties of its own: an address, a number, a
    prefix, a range, or a concatenation of addresses, names and numbers. An
    `{"elem": {...}}` wrapper (expires, timeout, counter, comment) is not."""
    if isinstance(e, bool):
        return False
    if isinstance(e, (str, int)):
        return True
    if isinstance(e, dict) and len(e) == 1:
        (k, v), = e.items()
        if k == "prefix":
            return isinstance(v, dict) and set(v) == {"addr", "len"}
        if k == "range":
            return isinstance(v, list) and len(v) == 2 and all(isinstance(x, (str, int)) for x in v)
        if k == "concat":
            return isinstance(v, list) and all(isinstance(x, (str, int)) and not isinstance(x, bool) for x in v)
    return False


def collapsed(nets):
    return sorted(str(n) for n in ipaddress.collapse_addresses(nets))


def roe_comp4(a):
    """(canonical comp4 list, site mode) derived WITHOUT the generator's
    model: roe-lint's reader over the profile (or the site's own
    competition_prefixes), plus the jumpbox address set in L3 and TCP-ONLY.
    Raises on any unreadable input: the caller FAILS."""
    import yaml
    roe = load("fla_roe", a.roe_lint or os.path.join(os.path.dirname(os.path.realpath(a.guard)),
                                                       os.pardir, "roe-lint.py"))
    data, _text, err = roe.load_profile(a.profile)
    if err:
        raise ValueError("profile:%s" % str(err)[:80])
    policy, problems = roe.build_policy(data)
    if problems or policy is None:
        raise ValueError("profile_policy")
    with open(a.site) as f:
        site = yaml.safe_load(f)
    declared = site.get("competition_prefixes") or (
        list(policy["ranges"]) + list(policy["off_limits"]) + list(policy["recon_only"]))
    nets = [ipaddress.ip_network(str(x).strip(), strict=False) for x in declared]
    if site.get("mode") in JUMPBOX_MODES:
        if not a.jumpbox_addrs:
            raise ValueError("jumpbox_addrs_needed_in_%s" % site.get("mode"))
        addrs, probs = roe.read_addr_set(a.jumpbox_addrs)
        if probs:
            raise ValueError("jumpbox_addrs")
        nets += [ipaddress.ip_network(str(x)) for x in addrs]
    return collapsed(nets), site.get("mode")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--gen", required=True)
    ap.add_argument("--guard", required=True)
    ap.add_argument("--ns", required=True)
    ap.add_argument("--ruleset", required=True)
    ap.add_argument("--plan", required=True)
    ap.add_argument("--profile", required=True, help="the engagement profile the plan was generated from")
    ap.add_argument("--site", required=True, help="the site.yaml the plan was generated from")
    ap.add_argument("--jumpbox-addrs", help="preflight's jumpbox address set (L3 and TCP-ONLY)")
    ap.add_argument("--roe-lint", help="default: roe-lint.py beside the guard directory")
    ap.add_argument("--dns-uids", default="2500,2501", help="agent,exec DNS uids for the fence render")
    a = ap.parse_args()
    try:
        return judge(a)
    except Exception as e:  # noqa: BLE001 -- fail closed with a verdict line (Shielding N9)
        print("detail internal_error %s %s" % (type(e).__name__, " ".join(str(e).split())[:160]))
        print("FLA verdict=FAIL reason=internal_error")
        return 1


def judge(a):
    sys.path.insert(0, os.path.dirname(os.path.realpath(a.guard)))
    gen = load("fla_gen", a.gen)
    ns = load("fla_ns", a.ns)
    guard = load("fla_guard", a.guard)
    # sw-guard resolves the generator and sw-ns through swhost; point both at
    # the copies under test (a mutated generator must be the one judged)
    guard.H.gen_module = lambda: gen
    guard.H.ns_module = lambda: ns
    plan = json.load(open(a.plan))
    au, xu = (int(x) for x in a.dns_uids.split(","))
    fence = ns.dns_egress_ruleset({"agent": {"uid": au}, "exec": {"uid": xu}}, {},
                                  plan["dns"]["upstreams"], plan["dns"]["zones"], True,
                                  plan["internet_interface"])
    with tempfile.NamedTemporaryFile("w", suffix=".nft", delete=False) as tf:
        tf.write(fence)
        fpath = tf.name
    for path in (a.ruleset, fpath):
        r = subprocess.run(["nft", "-f", path], capture_output=True, text=True)
        if r.returncode:
            print("detail load_failed %s %s" % (os.path.basename(path), (r.stderr or "").strip()[:200]))
            print("FLA verdict=FAIL reason=load_failed")
            return 1
    os.unlink(fpath)
    raw = json.loads(subprocess.run(["nft", "-j", "list", "ruleset"], capture_output=True,
                                    text=True).stdout)["nftables"]
    # 0a/0b. every top-level object of a known kind, every attribute known.
    # Objects of an unknown kind or shape are counted and judged no further.
    uobj = uattr = 0
    items = []
    for it in raw:
        if not isinstance(it, dict) or len(it) != 1:
            uobj += 1
            print("detail unknown_object shape %s" % canon(it)[:80])
            continue
        (ok_, ov), = it.items()
        if ok_ not in KNOWN_OBJECTS or not isinstance(ov, dict):
            uobj += 1
            nm = ov.get("name") if isinstance(ov, dict) else None
            print("detail unknown_object %s %s" % (ok_, "%s %s %s" % (ov.get("family"), ov.get("table"), nm)
                                                   if isinstance(ov, dict) else ""))
            continue
        allowed = set(KNOWN_OBJECTS[ok_])
        if ok_ == "chain" and "hook" in ov:
            allowed |= BASE_CHAIN_ATTRS | ({"dev"} if ov.get("family") == "netdev" else set())
        extra = sorted(set(ov) - allowed)
        if extra:
            uattr += 1
            print("detail unknown_attr %s %s %s %s: %s" % (ok_, ov.get("family"), ov.get("table", ""),
                                                           ov.get("name", ov.get("chain", "")), ",".join(extra)))
        items.append(it)
    dns = (ns.DNS_EGRESS_TABLE, ns.DNS_COMP_SET)
    gtabs = set(gen.ruleset_tables())
    ours = gtabs | {"inet %s" % dns[0]}
    kind = lambda n: gen.reach_kind(n, dns[1])  # noqa: E731
    comp = []
    for it in items:
        st = it.get("set")
        if st and st.get("family") == "inet" and st.get("table") == "sw_guard" and st.get("name") == "comp4":
            for e in st.get("elem", []) or []:
                comp += nets_of(e)
    if not comp:
        print("FLA verdict=FAIL reason=no_comp4_in_inet_sw_guard")
        return 1
    # 4a. comp4's CONTENT identical in every generator table and equal to the
    # plan's canonical list (Pentest R8: a count was compared before)
    comp_tabs = {t: None for t in gtabs}
    for it in items:
        st = it.get("set")
        if st and st.get("name") == "comp4" and "%s %s" % (st.get("family"), st.get("table")) in gtabs:
            comp_tabs["%s %s" % (st["family"], st["table"])] = collapsed(
                x for e in (st.get("elem") or []) for x in nets_of(e))
    try:
        want_c = collapsed(ipaddress.ip_network(str(x)) for x in plan["comp4"])
    except (KeyError, TypeError, ValueError):
        want_c = None
    c4m = int(want_c is None or any(v != want_c for v in comp_tabs.values()))
    if c4m:
        print("detail comp4_mismatch plan=%s kernel=%s" % (want_c, sorted(comp_tabs.items())))
    # 4b. and equal to the list derived here from roe-lint's own reader, the
    # site file and the jumpbox address set, without the generator's model
    try:
        roe_c, site_mode = roe_comp4(a)
        why = None
    except Exception as e:  # noqa: BLE001 -- an unreadable input is a FAIL, never a skip
        roe_c, site_mode, why = None, None, "%s:%s" % (type(e).__name__, " ".join(str(e).split())[:100])
    c4r = int(roe_c is None or any(v != roe_c for v in comp_tabs.values()))
    if c4r:
        print("detail comp4_roe roe_lint=%s kernel=%s%s" % (roe_c, sorted(comp_tabs.items()),
                                                           "" if why is None else " unreadable=" + why))
    # plan facts the named forms compare against
    inet_if = plan["internet_interface"]
    prin = {p["name"]: p for p in plan["principals"]}
    veths = {p["veth"]: p for p in plan["principals"]}
    ex_ns = [prin[p["name"]]["ns_addr"] for p in gen.PRINCIPALS if p["dnat_target"]]
    ups = {str(u) for u in plan["dns"]["upstreams"]}
    mode = plan.get("mode")
    transparent = bool((plan.get("front") or {}).get("transparent"))
    mform = 0
    if mode != site_mode:
        mform += 1
        print("detail mode_form plan_mode=%s site_mode=%s" % (mode, site_mode))
    # 0c. the tables are exactly the generator's and the fence
    have_tabs = ["%s %s" % (it["table"].get("family"), it["table"].get("name")) for it in items if "table" in it]
    utab = 0
    for t in sorted(set(have_tabs) - ours) + sorted(ours - set(have_tabs)):
        utab += 1
        print("detail unknown_table %s %s" % ("foreign" if t in have_tabs else "missing", t))
    for it in items:
        for kd in ("chain", "rule", "set"):
            o = it.get(kd)
            if o and "%s %s" % (o.get("family"), o.get("table")) not in ours and \
                    "%s %s" % (o.get("family"), o.get("table")) not in have_tabs:
                utab += 1
                print("detail unknown_table object_without_table %s %s" % (o.get("family"), o.get("table")))
    # 0d. set shape: a known type, no flag beyond interval, plain elements
    sshape = 0
    for it in items:
        st = it.get("set")
        if not st or "%s %s" % (st.get("family"), st.get("table")) not in ours:
            continue
        fl = st.get("flags") or []
        fl = [fl] if isinstance(fl, str) else list(fl)
        el = st.get("elem") or []
        el = el if isinstance(el, list) else [el]
        why = []
        if canon(st.get("type")) not in KNOWN_SET_TYPES:
            why.append("type")
        if set(map(str, fl)) - KNOWN_SET_FLAGS:
            why.append("flags=%s" % ",".join(map(str, fl)))
        if set(st) & {"timeout", "gc-interval", "size"}:
            why.append("+".join(sorted(set(st) & {"timeout", "gc-interval", "size"})))
        if not all(plain_elem(e) for e in el):
            why.append("element_properties")
        if why:
            sshape += 1
            print("detail set_shape %s %s %s %s" % (st.get("family"), st.get("table"), st.get("name"), " ".join(why)))
    # 0e. each netdev base chain: a principal's table, alone, on its veth
    ndev = 0
    nd_seen = {}
    for it in items:
        c = it.get("chain")
        if not c or c.get("family") != "netdev" or "%s %s" % (c.get("family"), c.get("table")) not in ours:
            continue
        if "hook" not in c:
            continue
        pn = str(c.get("table"))[len("sw_p_"):]
        nd_seen[c.get("table")] = nd_seen.get(c.get("table"), 0) + 1
        if pn not in prin or c.get("dev") != prin[pn]["veth"]:
            ndev += 1
            print("detail netdev_dev %s chain %s dev=%s want=%s" % (c.get("table"), c.get("name"), c.get("dev"),
                                                                 prin.get(pn, {}).get("veth")))
    for p_ in prin:
        if nd_seen.get("sw_p_%s" % p_, 0) != 1:
            ndev += 1
            print("detail netdev_dev sw_p_%s base_chains=%d want=1" % (p_, nd_seen.get("sw_p_%s" % p_, 0)))

    # chains of our tables: type (base chains), rules in order
    def key(o):
        return (o.get("family"), o.get("table"), o.get("chain", o.get("name")))
    chains, rules_of = {}, {}
    for it in items:
        c = it.get("chain")
        if c and "%s %s" % (c.get("family"), c.get("table")) in ours:
            chains[(c["family"], c["table"], c["name"])] = c
        r = it.get("rule")
        if r and "%s %s" % (r.get("family"), r.get("table")) in ours:
            rules_of.setdefault(key(r), []).append(r)
    # 2. base chains: the hook/type/policy forms the renderer emits
    uchain = 0
    for k, c in sorted(chains.items()):
        if c.get("hook") and (c["table"] == dns[0], c["family"], c.get("type"), c["hook"], c.get("policy"),
                              c.get("prio")) not in KNOWN_BASE:
            uchain += 1
            print("detail unknown_chain %s %s %s type=%s policy=%s prio=%s" % (
                k + (c.get("type"), c.get("policy"), c.get("prio"))))

    def targets(r):
        out = []
        for e in r.get("expr", []):
            if isinstance(e, dict):
                for v in ("jump", "goto"):
                    if v in e and isinstance(e[v], dict):
                        out.append((v, (r["family"], r["table"], e[v].get("target"))))
        return out
    # a regular chain is nat only when every base chain reaching it is nat
    callers = {}
    for k, rs in rules_of.items():
        for r in rs:
            for _v, t in targets(r):
                callers.setdefault(t, set()).add(k)
    memo_t = {}

    def is_nat(k, seen=()):
        if k in memo_t:
            return memo_t[k]
        c = chains.get(k, {})
        if c.get("hook"):
            res = c.get("type") == "nat"
        else:
            cs = [x for x in callers.get(k, ()) if x not in seen + (k,)]
            res = bool(cs) and all(is_nat(x, seen + (k,)) for x in cs)
        memo_t[k] = res
        return res

    def verdicts(r):
        return [v for e in r.get("expr", []) if isinstance(e, dict)
                for v in FILTER_REACH + ("jump", "goto", "drop", "reject", "vmap") if v in e]

    def ends_uncond(k, allowed=UNCOND):
        rs = rules_of.get(k, [])
        last = rs[-1] if rs else None
        return last is not None and not any(isinstance(e, dict) and "match" in e for e in last["expr"]) \
            and any(v in allowed for v in verdicts(last))

    def chain_reach(k, how, seen=()):
        """True when entering chain k (by jump or goto) can let a packet through."""
        if k in seen:
            return False
        for r in rules_of.get(k, []):
            if rule_reach(r, seen + (k,)):
                return True
        # Pentest R9: a target that can end without an unconditional verdict
        # is reach-capable however it was entered (a goto falls to the base
        # policy, a jump falls back into its caller)
        return not ends_uncond(k)

    def rule_reach(r, seen=()):
        k = key(r)
        vs = verdicts(r)
        allowed = NAT_REACH if is_nat(k) else FILTER_REACH
        if any(v in allowed for v in vs) or "vmap" in vs:
            return True
        return any(chain_reach(t, v, seen) for v, t in targets(r))

    def parts(r):
        """(matches, statements) of a rule, counter dropped; None if any
        expression is unknown."""
        ms, ss = [], []
        for e in r.get("expr", []):
            kd, val = expr_kind(e)
            if kd == "match":
                ms.append(val)
            elif kd == "stmt":
                if val != "counter":
                    ss.append(val)
            else:
                return None
        return ms, ss

    def mset(ms):
        return {(lk, op, canon(rt)) for lk, op, rt in ms}

    def M(lk, op, rt):
        return (lk, op, canon(rt))

    def keyed(ms, chain):
        for lk, op, rt in ms:
            if op not in ("==", "in") or not (isinstance(rt, str) and rt.startswith("@")):
                continue
            if kind(rt[1:]) is None:
                continue
            els = lk[len("concat:"):].split(",") if lk.startswith("concat:") else [lk]
            if "ip.daddr" in els or (chain in RETURN_PATH and "ip.saddr" in els):
                return True
        return False

    def before(k, i):
        out = []
        for r in rules_of.get(k, [])[:i]:
            p = parts(r)
            if p:
                out.append((mset(p[0]), p[1]))
        return out

    def has(prev, matches, stmts):
        return any(m == matches and s == stmts for m, s in prev)

    def dmatch(rt, nets):
        """the daddr operand is a literal (or set of literals) all in nets"""
        vals = rt["set"] if isinstance(rt, dict) and "set" in rt else [rt]
        return bool(vals) and all(isinstance(v, str) and v in nets for v in vals)

    def safe_form(r, k, i, ms, ss):
        """The NAMED SAFE FORM this reach-granting rule is, or None."""
        fam, tab, name = k
        c = chains.get(k, {})
        last = i == len(rules_of.get(k, [])) - 1
        prev = before(k, i)
        S = mset(ms)
        comp_g = {M("ip.daddr", "==", "@comp4")}
        if fam == "netdev" and c.get("hook") == "ingress":
            if S == {M("meta.protocol", "==", "arp")} and ss == ["mangle:meta.mark", "accept"]:
                return "netdev_arp"
            if last and not S and ss == ["mangle:meta.mark", "accept"] \
                    and has(prev, {M("meta.protocol", "!=", "ip")}, ["drop"]) \
                    and any(len(m) == 1 and next(iter(m))[:2] == ("ip.saddr", "!=") and s == ["drop"]
                            for m, s in prev) \
                    and (has(prev, comp_g, ["drop"])
                         or has(prev, comp_g | {M("ip.daddr", "!=", "@allow4")}, ["drop"])):
                return "netdev_tail"
            return None
        if tab == dns[0]:
            sk = [x for x in ms if x[0] == "meta.skuid" and x[1] == "==" and isinstance(x[2], int)]
            if len(sk) != 1 or ss != ["accept"]:
                return None
            rest = [x for x in ms if x is not sk[0]]
            R = mset(rest)
            if R == {M("meta.oifname", "==", "lo"), M("ct.state", "in", "established")}:
                return "fence_lo_reply"
            oif = [x[2] for x in rest if x[0] == "meta.oifname" and x[1] == "=="]
            if len(oif) == 1 and oif[0] in veths:
                net = ipaddress.ip_network(veths[oif[0]]["net"])
                pre = {"prefix": {"addr": str(net.network_address), "len": net.prefixlen}}
                if R == {M("meta.oifname", "==", oif[0]), M("ip.daddr", "==", pre),
                         M("ct.state", "in", "established")}:
                    return "fence_link_reply"
            dl = [x[2] for x in rest if x[0] == "ip.daddr" and x[1] == "=="]
            if oif == [inet_if] and len(dl) == 1 and dmatch(dl[0], ups) and \
                    R == {M("meta.oifname", "==", inet_if), M("ip.daddr", "==", dl[0]),
                          M("meta.l4proto", "==", {"set": ["tcp", "udp"]}), M("th.dport", "==", 53)}:
                return "fence_upstream"
            return None
        if is_nat(k):
            if c.get("hook") == "prerouting" and S == {M("meta.l4proto", "==", {"set": ["tcp", "udp"]})} \
                    and ss == ["mangle:meta.mark", "mangle:ct.mark", "dnat"] \
                    and has(prev, {M("ip.saddr", "!=", "@allow4")}, ["return"]):
                d = [e["dnat"] for e in r["expr"] if isinstance(e, dict) and "dnat" in e][0]
                if d.get("addr") in ex_ns and "port" not in d:
                    return "inbound_dnat"
            return None
        # inet filter
        if len(ss) == 1 and ss[0] in ("goto", "jump") and len(ms) == 1:
            lk, op, rt = ms[0]
            # isinstance: an anonymous-set iifname is a dict, unhashable, and
            # was a TypeError here (Shielding N9); it is no dispatch form
            okm = (lk == "meta.iifname" and op == "==" and isinstance(rt, str) and rt in veths) or \
                  (lk == "meta.oifname" and op == "==" and canon(rt) == canon({"set": sorted(veths)}))
            t = targets(r)[0][1]
            # goto only (Pentest R9): a jump dispatch returns into the base
            # chain and on to its policy when the target falls off
            if okm and t in chains and ss[0] == "goto" and ends_uncond(t, ("accept", "drop")):
                return "dispatch"
            return None
        if ss != ["accept"]:
            return None
        if related_icmp(k, i, ms, ss):
            return "related_icmp"
        if last and not S and (has(prev, comp_g, ["drop"]) or (
                has(prev, {M("meta.oifname", "!=", inet_if), M("ip.daddr", "!=", "@allow4")}, ["drop"])
                and has(prev, {M("meta.oifname", "==", inet_if)} | comp_g, ["drop"]))):
            return "tail_accept"
        inp = [p for p in prin.values() if name == "in_" + p["name"]]
        if (name == "fwd_return" or inp) and len(ms) == 1 and ms[0][0] == "ct.state" and ms[0][1] == "in" \
                and canon(sorted(ms[0][2]) if isinstance(ms[0][2], list) else [ms[0][2]]) \
                in (canon(["established", "related"]), canon(["established"])):
            # Pentest R10: in fwd_return, only after every principal's
            # return-path source drop, in the shape the renderer gives it
            if inp or all(any(has(prev, g, ["drop"]) for g in return_guards(gp)) for gp in gen.PRINCIPALS):
                return "established"
            return None
        if inp:
            ports = [x for x in ms if x[0] == "th.dport" and x[1] == "==" and isinstance(x[2], int)]
            if len(ports) == 1 and S == {M("ip.daddr", "==", inp[0]["host_addr"]),
                                         M("meta.l4proto", "==", {"set": ["tcp", "udp"]}),
                                         M("th.dport", "==", ports[0][2])}:
                return "host_dns"
        return None

    def related_icmp(k, i, ms, ss):
        """s4e8 (PT-C2 = Shielding L2; the one form operator ruling G5 adds):
        is this rule EXACTLY `oifname "<veth of a competition:allow
        principal>" ct state related meta l4proto icmp ct original ip daddr
        @allow4 accept`, in fwd_return, after `ip saddr @deny4 drop`, in a
        mode other than TCP-ONLY?"""
        if k[2] != "fwd_return" or k[0] != "inet" or mode == "TCP-ONLY" or ss != ["accept"] or len(ms) != 4:
            return False
        want = {M("ct.state", "in", "related"), M("meta.l4proto", "==", "icmp"),
                M(CT_ORIG_DADDR, "==", "@allow4")}
        S = mset(ms)
        return any(S == want | {M("meta.oifname", "==", prin[gp["name"]]["veth"])}
                   for gp in gen.PRINCIPALS if gp["competition"] == "allow") \
            and has(before(k, i), {M("ip.saddr", "==", "@deny4")}, ["drop"])

    def return_guards(gp):
        """The match sets of principal gp's return-path source drop."""
        o = M("meta.oifname", "==", prin[gp["name"]]["veth"])
        c4 = M("ip.saddr", "==", "@comp4")
        if gp["competition"] != "allow":
            return [{o, c4}]
        na = M("ip.saddr", "!=", "@allow4")
        if not gp["infra"]:
            return [{o, c4, na}]
        return [{o, c4, na, M("concat:ip.saddr,meta.l4proto,%s.sport" % th, "!=", "@infra4_%s" % gp["name"])}
                for th in ("th", "tcp")]

    # chains the forward hook reaches (item 5)
    fwd_reach = set()
    todo = [k for k, c in chains.items() if c.get("hook") == "forward"]
    while todo:
        k = todo.pop()
        if k in fwd_reach:
            continue
        fwd_reach.add(k)
        for r in rules_of.get(k, []):
            todo += [t for _v, t in targets(r)]

    def tcponly_keyed_ok(k, ms, ss):
        """TCP-ONLY (Shielding N7): may this reach-keyed, reach-granting rule
        stand in chain k? Only netdev and the forward path are judged."""
        if k[0] != "netdev" and k not in fwd_reach:
            return True
        if k[0] != "netdev" or not transparent or ss != ["mangle:meta.mark", "accept"]:
            return False
        S = mset(ms)
        tcp = M("meta.l4proto", "==", "tcp")
        if S == {tcp, M("ip.daddr", "==", "@allow4")}:
            return True
        c4 = M("ip.daddr", "==", "@comp4")
        # the kernel lists `meta l4proto tcp ... th dport` as a tcp dport
        # concatenation and drops the explicit protocol match
        return S in ({c4, M("concat:ip.daddr,meta.l4proto,tcp.dport", "==", "@infra4")},
                     {tcp, c4, M("concat:ip.daddr,meta.l4proto,tcp.dport", "==", "@infra4")},
                     {tcp, c4, M("concat:ip.daddr,meta.l4proto,th.dport", "==", "@infra4")})

    def set_stmts(ex):
        """(op, name) of every set or map statement in a rule's expressions."""
        out = []
        for e in ex:
            if not isinstance(e, dict):
                continue
            for k in ("set", "map"):
                st = e.get(k)
                if isinstance(st, dict) and "op" in st:
                    ref = st.get(k) or st.get("set") or st.get("map") or ""
                    out.append((st["op"], str(ref).lstrip("@")))
        return out
    rules = reach = bad = lit = cwr = neg = upd = unj = uexpr = uform = 0
    forms = {}
    for it in items:
        r = it.get("rule")
        if not r or "%s %s" % (r.get("family"), r.get("table")) not in ours:
            continue
        rules += 1
        ex = r.get("expr", [])
        k = key(r)
        where = "%s %s %s" % k
        # 1. every expression of a known kind
        for e in ex:
            kd, why = expr_kind(e)
            if kd is None or kd == "setstmt":
                uexpr += 1
                print("detail unknown_expr %s %s" % (where, why if kd is None else "set_statement"))
        # `ct original ip daddr` outside the one rule of the related_icmp form
        pp = parts(r)
        if pp and any(x[0] == CT_ORIG_DADDR for x in pp[0]) and \
                not related_icmp(k, rules_of[k].index(r), pp[0], pp[1]):
            uexpr += 1
            print("detail unknown_expr %s ct_original_outside_related_icmp" % where)
        for op, name in set_stmts(ex):
            if kind(name) is not None or name in ("comp4", "deny4"):
                upd += 1
                print("detail set_update %s %s @%s" % (where, op, name))
        if not rule_reach(r):
            continue
        reach += 1
        if any(isinstance(e, dict) and "vmap" in e for e in ex):
            unj += 1
            print("detail unjudged_vmap %s" % where)
        # 3. reach-keyed, or a named safe form, or FAIL
        p = parts(r)
        if p is None:
            uform += 1
            print("detail unknown_form %s (unknown expression)" % where)
        elif keyed(p[0], k[2]):
            if mode == "TCP-ONLY" and not tcponly_keyed_ok(k, p[0], p[1]):
                mform += 1
                print("detail mode_form %s keyed reach in TCP-ONLY %s" % (where, canon(ex)[:200]))
        else:
            i = rules_of[k].index(r)
            f = safe_form(r, k, i, p[0], p[1])
            if f is None:
                uform += 1
                print("detail unknown_form %s %s" % (where, canon(ex)[:220]))
            else:
                forms[f] = forms.get(f, 0) + 1
        pos_reach = pos_comp = False
        negs = []
        for e in ex:
            m = e.get("match") if isinstance(e, dict) else None
            if not m:
                continue
            right, op = m.get("right"), m.get("op", "==")
            if isinstance(right, str) and right.startswith("@"):
                name = right[1:]
                if kind(name) is None and name not in ("comp4", "deny4"):
                    bad += 1
                    print("detail bad_set %s @%s" % (where, name))
                if op in ("==", "in"):
                    if kind(name) is not None:
                        pos_reach = True
                    elif name in ("comp4", "deny4"):
                        pos_comp = True
                elif op == "!=" and name != "comp4" and addr_left(m.get("left")):
                    negs.append("@" + name)
            elif op in ("==", "in") and addr_left(m.get("left")):
                hit = [n for n in nets_of(right) if any(n.overlaps(c) for c in comp)]
                if hit:
                    lit += 1
                    print("detail literal_in_comp %s %s" % (where, hit[0]))
            elif op == "!=" and addr_left(m.get("left")) and nets_of(right):
                negs.append(str(nets_of(right)[0]))
        if pos_comp and not pos_reach:
            cwr += 1
            print("detail comp_without_reach %s" % where)
        if negs and not pos_reach:
            neg += 1
            print("detail neg_without_reach %s != %s" % (where, negs[0]))
    exp = guard.expected_close_sets()
    want = {(f, t, "allow4") for f, t in (x.split(" ", 1) for x in exp[0])} | exp[1] | exp[2] | exp[3]
    have = set()
    for it in items:
        st = it.get("set")
        if st and "%s %s" % (st.get("family"), st.get("table")) in ours and kind(st.get("name", "")) is not None:
            have.add((st["family"], st["table"], st["name"]))
    eq = int(want == have)
    if not eq:
        print("detail expected_only %s" % sorted(want - have))
        print("detail kernel_only %s" % sorted(have - want))
    print("detail named_forms %s" % " ".join("%s=%d" % x for x in sorted(forms.items())))
    ok = bad == 0 and lit == 0 and cwr == 0 and neg == 0 and upd == 0 and unj == 0 and eq == 1 \
        and uexpr == 0 and uform == 0 and uchain == 0 and c4m == 0 \
        and uobj == 0 and utab == 0 and uattr == 0 and sshape == 0 and ndev == 0 and c4r == 0 and mform == 0
    print("FLA verdict=%s rules=%d reach_rules=%d bad_sets=%d literal_in_comp=%d comp_without_reach=%d "
          "neg_without_reach=%d set_update=%d unjudged=%d expected_eq=%d unknown_expr=%d unknown_form=%d "
          "unknown_chain=%d comp4_mismatch=%d unknown_object=%d unknown_table=%d unknown_attr=%d "
          "set_shape=%d netdev_dev=%d comp4_roe=%d mode_form=%d"
          % ("PASS" if ok else "FAIL", rules, reach, bad, lit, cwr, neg, upd, unj, eq, uexpr, uform,
             uchain, c4m, uobj, utab, uattr, sshape, ndev, c4r, mform))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

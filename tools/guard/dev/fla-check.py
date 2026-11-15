#!/usr/bin/env python3
"""
fla-check.py -- FL-A (A2 plan arm T14; Shielding A2 gate B6), dev checker.

    fla-check.py --gen <sw-guard-gen.py> --guard <sw-guard> --ns <sw-ns.py>
                 --ruleset <ruleset.nft> --plan <plan.json> [--dns-uids A,X]

Run it as root of a scratch network namespace that holds the interfaces the
ruleset names (gen-smoke.sh does this rootless). It loads the generator's
ruleset and, beside it, sw-ns's DNS fence rendered by sw-ns's own
dns_egress_ruleset from the plan's DNS inputs, reads both back with
`nft -j list ruleset`, and judges the KERNEL'S rules, never the text.

s4e8 W1 second fix: FL-A is an ALLOW-LIST (declared frame change; Shielding
N2 = Pentest R1). The W1 checker enumerated shapes to reject, and each
review found one more it passed (ct-direction addresses, the address second
in a concatenation, raw @nh payloads, queue, fwd, `!= @comp4` keyed on the
set name). Now FL-A knows a CLOSED set of what the renderer emits, and
anything outside it FAILS; nothing it cannot read passes as "not reach".

1. Every expression of every rule in the judged tables is of a known kind
   (else `unknown_expr`):
     matches   ==, != or `in` on: ip daddr / saddr; tcp dport / sport /
               flags; th dport; arp saddr ip; meta l4proto, protocol,
               nfproto, mark, skuid, iifname, oifname; ct state, mark,
               status (no direction, no family: `ct original ip daddr` is
               unknown); fib daddr type; socket transparent; and only these
               concatenations: ip daddr . meta l4proto . th|tcp dport,
               ip daddr . tcp dport, ip saddr . tcp sport. A raw payload
               (@nh, @th), a binop, any other concatenation or key: unknown.
     statements counter, accept, drop, reject, return, jump, goto,
               redirect, dnat, masquerade, and a mangle of meta mark, ct
               mark or the tcp maxseg option. queue, dup, fwd, a payload
               mangle (`ip daddr set ...`), a set or map statement, log,
               limit and anything else: unknown.
2. Every base chain is one of the hook/type/policy forms the renderer emits
   (else `unknown_chain`): netdev filter ingress policy drop; inet filter
   output, prerouting, forward or input policy accept; inet nat prerouting
   or postrouting policy accept.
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
     established       `ct state established,related accept` in fwd_return
                       or in_<principal> only (never in a fwd_<principal>,
                       where it would carry a flow across the flush)
     host_dns          in_<principal>: `ip daddr <that principal's host link
                       address> meta l4proto {tcp,udp} th dport <n> accept`
     dispatch          `iifname "<veth>"` or `oifname { <veths> }` with one
                       goto or jump to a chain of the same table; a goto's
                       target must END in an unconditional accept or drop
                       (no fall-through to the base policy). The target's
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
4. comp4 is IDENTICAL in every generator table that holds it (all of them),
   and its element count equals the plan's counts.comp (Pentest R1 m6: a
   renderer that drops a prefix from comp4 is invisible to a checker that
   judges against the comp4 it is checking) (else `comp4_mismatch`).

A rule is REACH-GRANTING when its verdict can let a packet through:
  * redirect, dnat or tproxy, in any chain;
  * accept or return in a filter chain (return out of a chain entered by
    goto ends at the base chain's policy, accept in every filter chain);
  * jump or goto to a chain that is itself reach-capable: it holds a
    reach-granting rule (followed through further jumps and gotos), or, for
    goto, it can end without an unconditional verdict;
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
reach sets the kernel holds).

What FL-A does NOT judge (the packet arms in dev/tcp-reach-smoke.sh are the
backstop, above all their B and D phases):
  * ORDER among rules beyond the named forms' preconditions: a guard must
    precede netdev_tail and tail_accept, and those must be LAST, but a
    reach-keyed accept moved above a drop, or a drop that is narrowed by an
    extra match of a known kind, is not judged unless it breaks a guard's
    exact shape;
  * what a reach set holds beyond comp4 (it does not check allow4 lies
    inside comp4 minus deny4), nor whether a reach-keyed rule's OTHER matches
    widen it (an `oifname` on a keyed accept is not judged);
  * marks as a carrier of permission into ROUTING (the permit mark selects
    the policy routing table; ip rules are not read), and conntrack state
    surviving the flush (the close's job, not this ruleset's);
  * ports, protocols and interfaces as reach outside the named forms' fixed
    values (host_dns's port is not checked; a redirect's port is not);
  * the address a redirect translates to; a dnat's only inside
    inbound_dnat;
  * what a `return` out of a JUMP-entered chain leads to in its caller
    (counted as reach-granting, conservatively);
  * any table other than the generator's tables and sw-ns's fence table,
    and anything outside nftables (routes, sysctls, other netns).

Last line: FLA verdict=PASS|FAIL rules=<n> reach_rules=<n> bad_sets=<n>
literal_in_comp=<n> comp_without_reach=<n> neg_without_reach=<n>
set_update=<n> unjudged=<n> expected_eq=<0|1> unknown_expr=<n>
unknown_form=<n> unknown_chain=<n> comp4_mismatch=<n>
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
                 ("th", "dport"), ("arp", "saddr ip")}
KNOWN_META = {"l4proto", "protocol", "nfproto", "mark", "skuid", "iifname", "oifname"}
KNOWN_CT = {"state", "mark", "status"}
KNOWN_CONCAT = {("ip.daddr", "meta.l4proto", "th.dport"), ("ip.daddr", "meta.l4proto", "tcp.dport"),
                ("ip.daddr", "tcp.dport"), ("ip.saddr", "tcp.sport")}
KNOWN_OPS = ("==", "!=", "in")
KNOWN_SIMPLE = {"counter", "accept", "drop", "reject", "return", "masquerade"}
KNOWN_MANGLE = {"meta.mark", "ct.mark", "tcpopt.maxseg.size"}
KNOWN_BASE = {("netdev", "filter", "ingress", "drop"), ("inet", "filter", "output", "accept"),
              ("inet", "filter", "prerouting", "accept"), ("inet", "filter", "forward", "accept"),
              ("inet", "filter", "input", "accept"), ("inet", "nat", "prerouting", "accept"),
              ("inet", "nat", "postrouting", "accept")}
RETURN_PATH = ("fwd_return", "tcp_front_out")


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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--gen", required=True)
    ap.add_argument("--guard", required=True)
    ap.add_argument("--ns", required=True)
    ap.add_argument("--ruleset", required=True)
    ap.add_argument("--plan", required=True)
    ap.add_argument("--dns-uids", default="2500,2501", help="agent,exec DNS uids for the fence render")
    a = ap.parse_args()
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
    items = json.loads(subprocess.run(["nft", "-j", "list", "ruleset"], capture_output=True,
                                      text=True).stdout)["nftables"]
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
    # 4. comp4 identical in every generator table, and as large as the plan says
    comp_tabs = {t: None for t in gtabs}
    for it in items:
        st = it.get("set")
        if st and st.get("name") == "comp4" and "%s %s" % (st.get("family"), st.get("table")) in gtabs:
            comp_tabs["%s %s" % (st["family"], st["table"])] = sorted(
                str(x) for e in (st.get("elem") or []) for x in nets_of(e))
    want_n = plan.get("counts", {}).get("comp")
    c4m = int(None in comp_tabs.values() or len({tuple(v) for v in comp_tabs.values()}) != 1
              or want_n is None or len(comp_tabs["inet sw_guard"]) != want_n)
    if c4m:
        print("detail comp4_mismatch plan=%s kernel=%s" % (
            want_n, {k: (None if v is None else len(v)) for k, v in sorted(comp_tabs.items())}))
    # plan facts the named forms compare against
    inet_if = plan["internet_interface"]
    prin = {p["name"]: p for p in plan["principals"]}
    veths = {p["veth"]: p for p in plan["principals"]}
    ex_ns = [prin[p["name"]]["ns_addr"] for p in gen.PRINCIPALS if p["dnat_target"]]
    ups = {str(u) for u in plan["dns"]["upstreams"]}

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
        if c.get("hook") and (c["family"], c.get("type"), c["hook"], c.get("policy")) not in KNOWN_BASE:
            uchain += 1
            print("detail unknown_chain %s %s %s type=%s policy=%s" % (k + (c.get("type"), c.get("policy"))))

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
        return how == "goto" and not ends_uncond(k)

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
            okm = (lk == "meta.iifname" and op == "==" and rt in veths) or \
                  (lk == "meta.oifname" and op == "==" and canon(rt) == canon({"set": sorted(veths)}))
            t = targets(r)[0][1]
            if okm and t in chains and (ss[0] == "jump" or ends_uncond(t, ("accept", "drop"))):
                return "dispatch"
            return None
        if ss != ["accept"]:
            return None
        if last and not S and (has(prev, comp_g, ["drop"]) or (
                has(prev, {M("meta.oifname", "!=", inet_if), M("ip.daddr", "!=", "@allow4")}, ["drop"])
                and has(prev, {M("meta.oifname", "==", inet_if)} | comp_g, ["drop"]))):
            return "tail_accept"
        inp = [p for p in prin.values() if name == "in_" + p["name"]]
        if (name == "fwd_return" or inp) and len(ms) == 1 and ms[0][0] == "ct.state" and ms[0][1] == "in" \
                and canon(sorted(ms[0][2]) if isinstance(ms[0][2], list) else [ms[0][2]]) \
                in (canon(["established", "related"]), canon(["established"])):
            return "established"
        if inp:
            ports = [x for x in ms if x[0] == "th.dport" and x[1] == "==" and isinstance(x[2], int)]
            if len(ports) == 1 and S == {M("ip.daddr", "==", inp[0]["host_addr"]),
                                         M("meta.l4proto", "==", {"set": ["tcp", "udp"]}),
                                         M("th.dport", "==", ports[0][2])}:
                return "host_dns"
        return None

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
        elif not keyed(p[0], k[2]):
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
        and uexpr == 0 and uform == 0 and uchain == 0 and c4m == 0
    print("FLA verdict=%s rules=%d reach_rules=%d bad_sets=%d literal_in_comp=%d comp_without_reach=%d "
          "neg_without_reach=%d set_update=%d unjudged=%d expected_eq=%d unknown_expr=%d unknown_form=%d "
          "unknown_chain=%d comp4_mismatch=%d"
          % ("PASS" if ok else "FAIL", rules, reach, bad, lit, cwr, neg, upd, unj, eq, uexpr, uform,
             uchain, c4m))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

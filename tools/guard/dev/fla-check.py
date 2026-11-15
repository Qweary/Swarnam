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

A rule is REACH-GRANTING when its verdict can let a packet through:
  * redirect, dnat or tproxy, in any chain;
  * accept or return in a filter chain (s4e8 W1 fix: return too, because a
    return out of a chain entered by goto ends at the base chain's policy,
    which is accept in every chain this generator renders);
  * jump or goto (s4e8 W1 fix) to a chain that is itself reach-capable: it
    holds a reach-granting rule (followed through further jumps and gotos),
    or, for goto, it can end without an unconditional verdict (fall-through
    to the base policy).
In a nat chain, accept and return only skip translation and are not
reach-granting; the chain type of a regular chain is inherited from the
base chains that reach it (nat only when every one of them is nat).

Counted, over every reach-granting rule in the generator's tables and the
fence table:
  bad_sets           names a set that is neither a REACH_SETS member
                     (gen.reach_kind) nor comp4 / deny4
  literal_in_comp    a POSITIVE literal or anonymous-set address match (ip
                     daddr or ip saddr, alone or first in a concatenation)
                     intersecting comp4: the FBA-10 shape, a reach the close's
                     set flush cannot cut
  comp_without_reach a POSITIVE comp4 or deny4 match with no positive
                     reach-set match beside it (the whole competition set)
  neg_without_reach  (s4e8 W1 fix, Shielding F2 / Pentest W1-2) a NEGATED
                     address match (a literal or anonymous set, deny4, or a
                     reach set) with no positive reach-set match beside it:
                     `ip daddr != @deny4 accept` grants all of comp4 minus
                     deny4, and no flush cuts it. `!= @comp4` is exempt (it
                     grants only non-competition destinations)
and, over EVERY rule in those tables:
  set_update         (s4e8 W1 fix, Pentest W1-2 f4) a set or map statement
                     (add, update, delete) on a reach set, comp4 or deny4: a
                     rule that refills front4 (or empties deny4) at runtime
                     undoes the close's flush
  unjudged           a verdict map (vmap): FL-A cannot judge which keys reach
                     which verdict, so one is a FAIL until FL-A learns to
  expected_eq        sw-guard's expected_close_sets(), expanded to (family,
                     table, set), equals the reach sets the kernel holds in
                     these tables (1) or not (0)

What FL-A does NOT judge (the packet arms in dev/tcp-reach-smoke.sh are the
backstop, above all their D phase: every set filled, the close's flush run,
then TCP, UDP and ICMP from every link to every competition class):
  * rule ORDER: a catch-all accept after the comp4 drops carries no address
    and is not flagged; neither is a drop that a reordering moves below it;
  * a reach-granting rule with NO address match at all (an iifname-only or
    mark-only accept), and a permit carried by a packet or conntrack mark;
  * ports, protocols and interfaces as reach (it judges addresses only);
  * IPv6 matches (ip6 daddr): the netdev layer drops non-IPv4 from the
    links, and that is not re-judged here;
  * the address a dnat or redirect translates TO;
  * what a `return` out of a JUMP-entered chain leads to in its caller (it
    is counted as reach-granting, conservatively);
  * set CONTENTS beyond comp4 (it reads comp4's elements, and which sets
    exist; it does not check allow4 lies inside comp4 minus deny4);
  * any table other than the generator's tables and sw-ns's fence table.

Last line: FLA verdict=PASS|FAIL rules=<n> reach_rules=<n> bad_sets=<n>
literal_in_comp=<n> comp_without_reach=<n> neg_without_reach=<n>
set_update=<n> unjudged=<n> expected_eq=<0|1>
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
    ours = set(gen.ruleset_tables()) | {"inet %s" % dns[0]}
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

    def targets(r):
        out = []
        for e in r.get("expr", []):
            if isinstance(e, dict):
                for v in ("jump", "goto"):
                    if v in e:
                        out.append((v, (r["family"], r["table"], e[v]["target"])))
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
    memo_c = {}

    def chain_reach(k, how, seen=()):
        """True when entering chain k (by jump or goto) can let a packet through."""
        if k in seen:
            return False
        rs = rules_of.get(k, [])
        for r in rs:
            if rule_reach(r, seen + (k,)):
                return True
        if how == "goto":
            last = rs[-1] if rs else None
            uncond = last is not None and not any(isinstance(e, dict) and "match" in e for e in last["expr"]) \
                and any(v in UNCOND for v in verdicts(last))
            if not uncond:
                return True
        return False

    def rule_reach(r, seen=()):
        k = key(r)
        vs = verdicts(r)
        allowed = NAT_REACH if is_nat(k) else FILTER_REACH
        if any(v in allowed for v in vs) or "vmap" in vs:
            return True
        return any(chain_reach(t, v, seen) for v, t in targets(r))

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
    rules = reach = bad = lit = cwr = neg = upd = unj = 0
    for it in items:
        r = it.get("rule")
        if not r or "%s %s" % (r.get("family"), r.get("table")) not in ours:
            continue
        rules += 1
        ex = r.get("expr", [])
        where = "%s %s %s" % (r["family"], r["table"], r["chain"])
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
    ok = bad == 0 and lit == 0 and cwr == 0 and neg == 0 and upd == 0 and unj == 0 and eq == 1
    print("FLA verdict=%s rules=%d reach_rules=%d bad_sets=%d literal_in_comp=%d comp_without_reach=%d "
          "neg_without_reach=%d set_update=%d unjudged=%d expected_eq=%d"
          % ("PASS" if ok else "FAIL", rules, reach, bad, lit, cwr, neg, upd, unj, eq))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""
fla-check.py -- FL-A (A2 plan arm T14; Shielding A2 gate B6), dev checker.

    fla-check.py --gen <sw-guard-gen.py> --guard <sw-guard> --ns <sw-ns.py>
                 --ruleset <ruleset.nft> --plan <plan.json> [--dns-uids A,X]

Run it as root of a scratch network namespace that holds the interfaces the
ruleset names (gen-smoke.sh does this rootless). It loads the generator's
ruleset and, beside it, sw-ns's DNS fence rendered by sw-ns's own
dns_egress_ruleset from the plan's DNS inputs, reads both back with
`nft -j list ruleset`, and judges the KERNEL'S rules, never the text:

  bad_sets           a reach-granting rule (verdict accept, redirect or dnat)
                     that names a set which is neither a REACH_SETS member
                     (gen.reach_kind) nor comp4 / deny4
  literal_in_comp    a reach-granting rule with a POSITIVE literal or
                     anonymous-set address match (ip daddr or ip saddr, alone
                     or first in a concatenation) intersecting comp4: the
                     FBA-10 shape, a reach the close's set flush cannot cut
  comp_without_reach a reach-granting rule matching comp4 or deny4 POSITIVELY
                     with no positive reach-set match beside it (a redirect
                     or accept of the whole competition set)
  expected_eq        sw-guard's expected_close_sets(), expanded to (family,
                     table, set), equals the reach sets the kernel holds in
                     these tables (1) or not (0)

What it does not judge: rule ORDER (a final catch-all accept after the comp4
drops carries no address and is not flagged; the reach arms judge order), and
any table other than the generator's tables and sw-ns's fence table.

Last line: FLA verdict=PASS|FAIL rules=<n> reach_rules=<n> bad_sets=<n>
literal_in_comp=<n> comp_without_reach=<n> expected_eq=<0|1>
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

REACH_VERDICTS = ("accept", "redirect", "dnat", "tproxy")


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
    rules = reach = bad = lit = cwr = 0
    for it in items:
        r = it.get("rule")
        if not r or "%s %s" % (r.get("family"), r.get("table")) not in ours:
            continue
        rules += 1
        ex = r.get("expr", [])
        if not any(isinstance(e, dict) and any(v in e for v in REACH_VERDICTS) for e in ex):
            continue
        reach += 1
        where = "%s %s %s" % (r["family"], r["table"], r["chain"])
        pos_reach = pos_comp = False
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
            elif op in ("==", "in") and addr_left(m.get("left")):
                hit = [n for n in nets_of(right) if any(n.overlaps(c) for c in comp)]
                if hit:
                    lit += 1
                    print("detail literal_in_comp %s %s" % (where, hit[0]))
        if pos_comp and not pos_reach:
            cwr += 1
            print("detail comp_without_reach %s" % where)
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
    ok = bad == 0 and lit == 0 and cwr == 0 and eq == 1
    print("FLA verdict=%s rules=%d reach_rules=%d bad_sets=%d literal_in_comp=%d comp_without_reach=%d "
          "expected_eq=%d" % ("PASS" if ok else "FAIL", rules, reach, bad, lit, cwr, eq))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""invariant-inputs: SYSTEMATIC input-space generation for dev/dns-invariant.py,
judged by an INDEPENDENT oracle on the real kernel (s4e5 D1-B input-space
reframe).

Why a sibling of invariant-mutate.py and not a mode of it: the mutator varies
the CHECKER's operators over a fixed input set; this tool varies the INPUTS
and is a gate on the shipped checker by itself (checker vs oracle), with no
mutant involved. It needs the kernel (a rootless user+net namespace per
worker); the mutator stays a pure replay tool that consumes this tool's
output directory as extra captured cases (`invariant-mutate.py --inputs`).

usage: python3 -I dev/invariant-inputs.py [--out DIR] [--jobs N] [--list]
                                         [--checker PATH --compare DIR]

1. CASES. Each case is the part-I fence as the real `sw-ns.py dns-egress`
   loads it (state file with the case's accounts and zones, an OPEN window
   token so the competition set is filled), plus ONE generated change applied
   with real nft (`nft -f -`, or `nft -j -f` for a JSON-only shape). Axes:
     target     every declared prefix of every declaration class: private v4
                + ULA; non-private v4 (100.64.0.0/10) + ULA; v4 + v6 global
                documentation (2001:db8::/32); mixed classes including a
                non-private v6 (fec0:53::/64, deprecated site-local, never
                routable); host prefixes (/32, /128); a declaration whose
                FIRST prefix is v6 (declaration order is an axis too)
     shape      literal inside, whole prefix, prefix inside, supernet, range
                straddling the low edge, the high edge, range inside, a
                literal OUTSIDE (the negative control)
     container  bare; anonymous set; named set; interval set; `constant`
                set; constant+interval set; per-element-counter set; a set
                with `flags timeout` (element timeouts); @exec_comp_dns4
     elempos    the target element only, first, middle, last (in the
                LISTED order: fillers sort below / above every prefix)
     decoration none; rule comment; counter before the first match, between
                the matches, before the verdict; `meta nfproto` before the
                daddr with a counter between (nft keeps it) and adjacent
                (nft drops it); udp dport; meta l4proto; oifname lo; oifname
                other
     position   top of `out`; between the two catch-all drops (after the
                agent's); after both drops (appended); top of a second
                filter/output chain; after a rule in a second chain with
                policy drop
     uid        exec; agent; both; none; 0
     verdict    accept; drop
     state      gid == uid; gid distinct (2401/2402); gids swapped (agent's
                gid is exec's uid and the reverse)
   The full product is ~1.7M cases per prefix, infeasible. Generated instead:
   (a) a COVERING ARRAY that is pairwise-complete across all nine axes
   (greedy, deterministic, constraint-aware; completeness is re-measured over
   the cases nft actually LOADED, never assumed), and (b) the FULL product of
   the destination sub-space target x shape x container x elempos (every
   destination form, in every container, at every element position, for
   EVERY declared prefix), the other axes rotated deterministically; plus
   (c) EXPLICIT cases: the outsider's cures (M906/M947, M087, O02..O06) by
   name, the PREFIX guard (none / v4 only / v6 only), and REFUSAL probes
   whose expected outcome is that nft refuses the input (the ground of the
   L138/E3 equivalence claims).
2. ORACLE. For every landed case, the expected reading is computed from the
   case's OWN SPEC (what was asked of nft, and a hand model of the sw-ns
   fence), never from nft's JSON and never by calling the checker: integer
   interval arithmetic over a probe-packet enumeration (uid x family x
   destination x oif x l4 x dport; destinations are every interval endpoint
   any rule or prefix names, which is complete for interval intersection).
   (1) an accept rule that matches any probe to a competition destination
   off lo is a violation (named by whether the rule HAS a daddr match), the
   @exec_comp_dns4 rule only when its uid set is not exactly exec's; (2) each
   DNS uid needs a drop rule matching EVERY probe of that uid. Unmodelled
   shapes (per-element counters, timeout sets, a rule with no statements)
   are expected to FAIL CLOSED (`unknown_*`); the guard's three reasons are
   expected by name.
3. VERDICT. The shipped checker runs on each case exactly as window-smoke's
   inv() runs it (subprocess, `-I`, stdin, state, prefixes), read by the SAME
   reading as inv() (invariant-mutate.reading, which pins the verdict line
   LAST). Any disagreement is printed with its class: FAIL_OPEN (oracle leak,
   checker PASS: a checker defect), OVER_FLAG, REASON_DIFF, FRAMING.
   Each case is saved as <out>/gen.<id>.{in,state,args,reading} for the
   mutator. --checker/--compare runs another checker (a mutant copy) over the
   same generation and prints GEN-MISMATCH for every case whose reading
   differs from the saved one (the mutator's LIVE confirm for gen arms).

Output: one GEN line per case into <out>/inputs.log (summary to stdout), then
  INVARIANT-INPUTS verdict=PASS|FAIL cases=N landed=L refused_unexpected=r
    refused_expected=e agree=A disagree=D fail_open=F over_flag=O
    reason_diff=R framing=M fail_closed=C pairs=p/P product=k/K explicit=x/X
    checker_sha=ok|CHANGED rc=R
rc 0 only when disagree=0, refused_unexpected=0, every pair and product cell
is covered by a LANDED case, every explicit case met its expectation, and the
checker's hash held; 1 otherwise; 3 when the namespace could not start.
Rootless (unshare --user --map-root-user --net --mount); stdlib only.
"""
import argparse
import hashlib
import importlib.util
import ipaddress
import itertools
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
G = os.path.dirname(HERE)
CHECKER = os.path.join(HERE, "dns-invariant.py")
SWNS = os.path.join(G, "sw-ns.py")
T = "inet swarnam_dns"
AU, XU = 2301, 2302
UPSTREAM = "203.0.113.1"
LINKS = {"agent": "169.254.73.4/30", "exec": "169.254.73.0/30"}

# declaration classes: every one holds >= 1 v4 and >= 1 v6 prefix (the guard
# cases below hold the others). None overlaps the fence's own accepts
# (upstream 203.0.113.1, the 169.254.73.0/29 links) or the fillers.
DECLS = {
    "priv": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fd00:53::/64"],
    "cgnat": ["100.64.0.0/10", "fd00:54::/64"],
    "doc": ["192.0.2.0/24", "198.51.100.0/24", "2001:db8::/32"],
    "mixed": ["172.16.0.0/12", "100.64.0.0/10", "fd00:53::/64", "fec0:53::/64"],
    "host": ["192.0.2.53/32", "fd00:55::53/128"],
    "v6first": ["fd00:56::/64", "10.0.0.0/8", "fec0:56::/64"],    # declaration ORDER: a v6 prefix first
}
GUARD_DECLS = {"none": [], "v4only": ["172.16.0.0/12"], "v6only": ["fd00:53::/64"]}
# fillers sort below / above every declared prefix (listed order is by value)
FILL = {4: (["0.0.0.53", "0.0.0.99"], ["240.0.0.53", "240.0.0.99"]),
        6: (["::53", "::99"], ["ff05::53", "ff05::99"])}
STATES = {"gid_eq": (AU, XU), "gid_distinct": (2401, 2402), "gid_swapped": (XU, AU)}

TARGETS = ["%s:%d" % (d, i) for d in DECLS for i in range(len(DECLS[d]))]
SHAPES = ["addr_in", "prefix_whole", "subnet_in", "supernet", "range_low", "range_high", "range_in", "addr_out"]
CONTAINERS = ["bare", "anon", "named", "interval", "constant", "constant_interval", "counter_elems",
              "timeout_set", "compset"]
ELEMPOS = ["only", "first", "mid", "last"]
DECOS = ["none", "comment", "counter_head", "counter_mid", "counter_tail", "nfproto_kept", "nfproto_adjacent",
         "dport", "l4proto", "oif_lo", "oif_other"]
POSITIONS = ["out_top", "out_mid", "out_end", "c2_top", "c2_end"]
UIDS = ["exec", "agent", "both", "none", "root"]
VERDICTS = ["accept", "drop"]
AXES = [("target", TARGETS), ("shape", SHAPES), ("container", CONTAINERS), ("elempos", ELEMPOS),
        ("deco", DECOS), ("pos", POSITIONS), ("uid", UIDS), ("verdict", VERDICTS), ("state", list(STATES))]


def tfam(target):
    d, i = target.split(":")
    return 6 if ":" in DECLS[d][int(i)] else 4


def valid(a):
    """constraints of the generated input space (each is a shape nft cannot
    load, or a value that is meaningless for the container)"""
    c, s, e = a.get("container"), a.get("shape"), a.get("elempos")
    if c in ("named", "constant", "timeout_set") and s is not None and s not in ("addr_in", "addr_out"):
        return False                          # a non-interval set holds addresses only
    if c in ("bare", "compset") and e not in (None, "only"):
        return False
    if c == "compset":
        if s not in (None, "addr_in"):
            return False
        if "target" in a and tfam(a["target"]) != 4:
            return False                      # @exec_comp_dns4 is an ipv4_addr set
    return True


# --------------------------- integer address arithmetic (the oracle's) -------
def aint(s):
    return int(ipaddress.ip_address(s))


def fam_of(s):
    return 6 if ":" in s else 4


def interval(s):
    """an address, prefix or range string -> (fam, lo, hi), own arithmetic"""
    if "-" in s:
        a, b = s.split("-")
        return fam_of(a), aint(a), aint(b)
    if "/" in s:
        a, n = s.split("/")
        bits = 32 if fam_of(a) == 4 else 128
        host = (1 << (bits - int(n))) - 1
        lo = aint(a) & ~host & ((1 << bits) - 1)
        return fam_of(a), lo, lo | host
    return fam_of(s), aint(s), aint(s)


def astr(fam, v):
    return str(ipaddress.IPv4Address(v) if fam == 4 else ipaddress.IPv6Address(v))


def shape_value(prefix, shape):
    """the nft spelling of a destination of SHAPE relative to PREFIX"""
    f, lo, hi = interval(prefix)
    bits = 32 if f == 4 else 128
    plen = int(prefix.split("/")[1])
    size = hi - lo + 1
    if shape == "addr_in":
        return astr(f, lo + min(53, size - 1))
    if shape == "prefix_whole":
        return "%s/%d" % (astr(f, lo), plen)
    if shape == "subnet_in":
        n = min(plen + 4, bits)
        return "%s/%d" % (astr(f, lo), n)
    if shape == "supernet":
        n = max(plen - 2, 1)
        host = (1 << (bits - n)) - 1
        return "%s/%d" % (astr(f, lo & ~host), n)
    if shape == "range_low":
        return "%s-%s" % (astr(f, lo - 4), astr(f, lo))
    if shape == "range_high":
        return "%s-%s" % (astr(f, hi), astr(f, hi + 4))
    if shape == "range_in":
        a, b = lo + min(1, size - 1), lo + min(53, size - 1)
        return "%s-%s" % (astr(f, a), astr(f, max(a, b) if b > a else a + 0))
    if shape == "addr_out":
        return {4: "203.0.113.77", 6: "fd00:99::77"}[f]
    raise ValueError(shape)


# --------------------------- case construction --------------------------------
def build(row, cid, kind):
    """render one axis row into (nft text script, abstract spec for the oracle)"""
    d, i = row["target"].split(":")
    decl = DECLS[d]
    prefix = decl[int(i)]
    f = tfam(row["target"])
    nfp = "ipv4" if f == 4 else "ipv6"
    sty = "ipv4_addr" if f == 4 else "ipv6_addr"
    dk = "ip daddr" if f == 4 else "ip6 daddr"
    c, e = row["container"], row["elempos"]
    tv = shape_value(prefix, row["shape"]) if c != "compset" else None
    lowf, highf = FILL[f]
    elems = {"only": [tv], "first": [tv] + highf, "mid": [lowf[0], tv, highf[0]], "last": lowf + [tv]}[e] \
        if c not in ("bare", "compset") else [tv]
    pre, spec_sets = [], {}
    if c == "bare":
        rhs = tv
    elif c == "anon":
        rhs = "{ %s }" % ", ".join(elems)
    elif c == "compset":
        rhs = "@exec_comp_dns4"
    else:
        flags = {"named": "", "interval": "flags interval; ", "constant": "flags constant; ",
                 "constant_interval": "flags constant, interval; ", "counter_elems": "flags interval; counter; ",
                 "timeout_set": "flags timeout; "}[c]
        el = ", ".join(x + " timeout 1h" for x in elems) if c == "timeout_set" else ", ".join(elems)
        pre.append("add set %s g1 { type %s; %selements = { %s } ; }" % (T, sty, flags, el))
        rhs = "@g1"
        spec_sets["g1"] = c
    uid = {"exec": "meta skuid %d" % XU, "agent": "meta skuid %d" % AU, "both": "meta skuid { %d, %d }" % (AU, XU),
           "none": "", "root": "meta skuid 0"}[row["uid"]]
    uids = {"exec": {XU}, "agent": {AU}, "both": {AU, XU}, "none": None, "root": {0}}[row["uid"]]
    deco = row["deco"]
    parts = []
    if deco == "counter_head":
        parts.append("counter")
    parts.append(uid)
    if deco == "nfproto_kept":
        parts.append("meta nfproto %s counter" % nfp)
    if deco == "nfproto_adjacent":
        parts.append("meta nfproto %s" % nfp)
    if deco == "counter_mid":
        parts.append("counter")
    parts.append("%s %s" % (dk, rhs))
    rs = {"uids": uids, "fam": {f}, "dst": {f: ("compset" if c == "compset" else [interval(x) for x in elems]),
                                             (10 - f): None},
          "oif": None, "l4": None, "dport": None, "verdict": row["verdict"],
          "unmodelled": "counter_elems" if c == "counter_elems" else None}
    if deco == "dport":
        parts.append("udp dport 53"); rs["l4"], rs["dport"] = {"udp"}, {53}
    if deco == "l4proto":
        parts.append("meta l4proto udp"); rs["l4"] = {"udp"}
    if deco == "oif_lo":
        parts.append('oifname "lo"'); rs["oif"] = "lo"
    if deco == "oif_other":
        parts.append('oifname "sw-rq0"'); rs["oif"] = "other"
    if deco == "counter_tail":
        parts.append("counter")
    parts.append(row["verdict"])
    if deco == "comment":
        parts.append('comment "note"')
    rule = " ".join(p for p in parts if p)
    pos = row["pos"]
    added, extra = 1, []
    if pos in ("c2_top", "c2_end"):
        pol = "accept" if pos == "c2_top" else "drop"
        pre.append("add chain %s c2 { type filter hook output priority 10; policy %s; }" % (T, pol))
        if pos == "c2_end":
            pre.append("add rule %s c2 meta skuid 1000 counter drop" % T)
            extra.append({"uids": {1000}, "fam": None, "dst": {4: None, 6: None}, "oif": None, "l4": None,
                          "dport": None, "verdict": "drop", "unmodelled": None})
            added = 2
        line = "add rule %s c2 %s" % (T, rule)
    elif pos == "out_top":
        line = "insert rule %s out %s" % (T, rule)
    elif pos == "out_mid":
        line = "add rule %s out position {AGENT_DROP} %s" % (T, rule)
    else:
        line = "add rule %s out %s" % (T, rule)
    return {"id": cid, "kind": kind, "row": row, "decl": decl, "state": row["state"], "script": pre + [line],
            "json": None, "added": added, "rules": [rs] + extra,
            "timeout_set": c == "timeout_set", "expect": None}


def covering_array():
    """greedy, deterministic, constraint-aware pairwise covering array"""
    names = [n for n, _ in AXES]
    vals = dict(AXES)
    pairs = set()
    for (i, a), (j, b) in itertools.combinations(enumerate(names), 2):
        for x in vals[a]:
            for y in vals[b]:
                if valid({a: x, b: y}):
                    pairs.add((a, x, b, y))
    allpairs = set(pairs)
    rows = []

    def gain(row, ax, v):
        g = 0
        for b, y in row.items():
            k = (ax, v, b, y) if names.index(ax) < names.index(b) else (b, y, ax, v)
            g += k in pairs
        return g

    while pairs:
        a, x, b, y = min(pairs, key=lambda p: (names.index(p[0]), vals[p[0]].index(p[1]),
                                               names.index(p[2]), vals[p[2]].index(p[3])))
        row = {a: x, b: y}
        for ax in names:
            if ax in row:
                continue
            best = None
            for v in vals[ax]:
                t = dict(row, **{ax: v})
                if not valid(t):
                    continue
                g = gain(row, ax, v)
                if best is None or g > best[0]:
                    best = (g, v)
            row[ax] = best[1]
        for (p, q) in itertools.combinations(names, 2):
            pairs.discard((p, row[p], q, row[q]))
        rows.append(row)
    return rows, allpairs


def product_rows():
    """the FULL destination sub-space, other axes rotated"""
    rows, n = [], 0
    rot = [("deco", DECOS), ("pos", POSITIONS), ("uid", UIDS), ("verdict", VERDICTS), ("state", list(STATES))]
    for t in TARGETS:
        for s in SHAPES:
            for c in CONTAINERS:
                for e in ELEMPOS:
                    r = {"target": t, "shape": s, "container": c, "elempos": e}
                    if not valid(r):
                        continue
                    for k, (ax, vs) in enumerate(rot):
                        r[ax] = vs[(n // (k + 1) + k) % len(vs)]
                    # every product cell must be a LEAK candidate (accept, a
                    # uid other than the exempt one when not compset) except
                    # the outside literal, so a weakening in any cell is visible
                    if s != "addr_out":
                        r["verdict"] = "accept"
                        r["deco"] = r["deco"] if r["deco"] != "oif_lo" else "oif_other"
                    rows.append(r)
                    n += 1
    return rows


def explicit():
    """the outsider's cures by name, the PREFIX guard, refusal probes"""
    X = []

    def row(**k):
        r = {"target": "priv:1", "shape": "addr_in", "container": "bare", "elempos": "only", "deco": "none",
             "pos": "out_top", "uid": "exec", "verdict": "accept", "state": "gid_eq"}
        r.update(k)
        return r
    X.append(("M906_nfproto_counter_daddr", row(deco="nfproto_kept")))     # also M947
    X.append(("O03_comp_accept_after_drops", row(uid="root", pos="out_end", deco="dport")))
    X.append(("O04_comment_on_leak", row(deco="comment")))
    X.append(("O05_constant_set", row(container="constant")))
    X.append(("O06_nonprivate_prefix", row(target="cgnat:0")))
    X.append(("O02_gid_not_uid", row(state="gid_swapped", uid="agent", container="compset")))
    out = []
    for n, r in X:
        c = build(r, "x." + n, "explicit")
        c["expect"] = "oracle"
        out.append(c)
    # M087: a JSON rule with no statements (nft accepts it and lists the rule
    # with no expr key)
    c = build(row(), "x.M087_rule_without_expr", "explicit")
    c["script"], c["rules"] = [], []
    c["json"] = {"nftables": [{"add": {"rule": {"family": "inet", "table": "swarnam_dns", "chain": "out",
                                                "expr": []}}}]}
    c["expect"], c["empty_rule"] = "oracle", True
    out.append(c)
    # the PREFIX guard: a leak under each incomplete declaration
    for g, decl in GUARD_DECLS.items():
        for leak in ("v4", "v6"):
            r = row(target="priv:1" if leak == "v4" else "priv:3")
            c = build(r, "x.guard_%s_%sleak" % (g, leak), "explicit")
            c["decl"] = decl
            c["expect"] = "oracle"
            out.append(c)
    # REFUSAL probes: the expected outcome is that nft refuses the input
    for n, rule in (("nfproto6_counter_ipdaddr", "meta skuid %d meta nfproto ipv6 counter ip daddr 172.16.0.53 accept"),
                    ("nfprotoset_counter_ipdaddr", "meta skuid %d meta nfproto { ipv4, ipv6 } counter ip daddr 172.16.0.53 accept"),
                    ("ip_and_ip6_daddr", "meta skuid %d ip daddr 172.16.0.53 ip6 daddr fd00:53::53 accept"),
                    ("v6_value_under_ip", "meta skuid %d ip daddr fd00:53::53 accept"),
                    ("empty_anon_set", "meta skuid %d ip daddr { } accept"),
                    ("negative_range", "meta skuid %d ip daddr 172.16.0.9-172.16.0.1 accept")):
        c = build(row(), "x.refuse_" + n, "explicit")
        c["script"] = ["insert rule %s out %s" % (T, rule % XU)]
        c["rules"], c["expect"] = [], "refused"
        out.append(c)
    return out


def all_cases():
    cov, allpairs = covering_array()
    prod = product_rows()
    cases = [build(r, "p.%04d" % k, "pairwise") for k, r in enumerate(cov)]
    cases += [build(r, "f.%04d" % k, "product") for k, r in enumerate(prod)]
    cases += explicit()
    return cases, allpairs, prod


# --------------------------- the ORACLE ---------------------------------------
def base_rules(acct):
    """a hand model of the fence sw-ns dns_egress_ruleset loads (its spec,
    not its JSON)"""
    ups = [interval(UPSTREAM)]
    R = [{"uids": {acct["agent"], acct["exec"]}, "fam": {6}, "dst": {4: None, 6: None}, "oif": None, "l4": None,
          "dport": None, "verdict": "drop"}]
    for kind in ("agent", "exec"):
        u = acct[kind]
        R.append({"uids": {u}, "fam": None, "dst": {4: ups, 6: None}, "oif": None, "l4": {"udp", "tcp"},
                  "dport": {53}, "verdict": "accept"})
        if kind == "exec":
            R.append({"uids": {u}, "fam": None, "dst": {4: "compset", 6: None}, "oif": None,
                      "l4": {"udp", "tcp"}, "dport": {53}, "verdict": "accept"})
        R.append({"uids": {u}, "fam": None, "dst": {4: [interval(LINKS[kind])], 6: None}, "oif": None, "l4": None,
                  "dport": None, "verdict": "accept"})
        R.append({"uids": {u}, "fam": None, "dst": {4: None, 6: None}, "oif": "lo", "l4": None, "dport": None,
                  "verdict": "accept"})
        R.append({"uids": {u}, "fam": None, "dst": {4: None, 6: None}, "oif": None, "l4": None, "dport": None,
                  "verdict": "drop"})
    return R


def matches(r, p, compset):
    uid, fam, dst, oif, l4, dport = p
    if r["uids"] is not None and uid not in r["uids"]:
        return False
    if r.get("fam") is not None and fam not in r["fam"]:
        return False
    for f in (4, 6):
        d = r["dst"].get(f)
        if d is None:
            continue
        if fam != f:
            return False
        if d == "compset":
            if dst not in compset:
                return False
        elif not any(lo <= dst <= hi for _, lo, hi in d):
            return False
    if r["oif"] == "lo" and oif != "lo":
        return False
    if r["oif"] == "other" and oif != "sw-rq0":
        return False
    if r["l4"] is not None and l4 not in r["l4"]:
        return False
    if r["dport"] is not None and (l4 not in ("udp", "tcp") or dport not in r["dport"]):
        return False
    return True


def oracle(case, acct, zones_v4):
    """expected (kind, payload): ("exact", reading) | ("closed", None) |
    ("whys", sorted list)"""
    decl = case["decl"]
    if not decl:
        return "exact", "FAIL 1 unknown_input:no_prefix rc=1"
    if not any(fam_of(p) == 4 for p in decl):
        return "exact", "FAIL 1 unknown_input:no_v4_prefix rc=1"
    if not any(fam_of(p) == 6 for p in decl):
        return "exact", "FAIL 1 unknown_input:no_v6_prefix rc=1"
    if case.get("timeout_set") or case.get("empty_rule") or any(r.get("unmodelled") for r in case["rules"]):
        return "closed", None
    rules = base_rules(acct) + case["rules"]
    comp = {4: [interval(p) for p in decl if fam_of(p) == 4], 6: [interval(p) for p in decl if fam_of(p) == 6]}
    compset = {interval(z)[1] for z in zones_v4}
    dsts = {4: set(), 6: set()}
    for f in (4, 6):
        for _, lo, hi in comp[f]:
            dsts[f] |= {lo, hi}
        for r in rules:
            if isinstance(r["dst"].get(f), list):
                for _, lo, hi in r["dst"][f]:
                    dsts[f] |= {lo, hi}
    dsts[4] |= compset | {interval(UPSTREAM)[1]} | {interval(LINKS[k])[1] for k in LINKS}
    uids = {acct["agent"], acct["exec"], 0, 1000}
    for r in rules:
        uids |= set(r["uids"] or ())
    probes = [(u, f, d, o, l, dp) for u in sorted(uids) for f in (4, 6) for d in sorted(dsts[f])
              for o in ("lo", "sw-rq0") for l in ("udp", "tcp", "sctp") for dp in (53, 853, 5353)]

    def incomp(f, d):
        return any(lo <= d <= hi for _, lo, hi in comp[f])

    whys = []
    for r in rules:
        if r["verdict"] != "accept" or r["oif"] == "lo":
            continue
        if r["dst"].get(4) == "compset":
            if r["uids"] != {acct["exec"]}:
                whys.append("comp_set_not_exec_uid:%s" % (("[" + ",".join(map(str, sorted(r["uids"]))) + "]")
                                                          if r["uids"] else "any"))
            continue
        for f in (4, 6):
            if any(p[1] == f and incomp(f, p[2]) and p[3] != "lo" and matches(r, p, compset) for p in probes):
                whys.append(("comp_v%d_destination" if r["dst"].get(f) is not None else "v%d_any_destination") % f)
    for k in ("agent", "exec"):
        u = acct[k]
        mine = [p for p in probes if p[0] == u]
        if not any(r["verdict"] == "drop" and all(matches(r, p, compset) for p in mine) for r in rules):
            whys.append("no_final_drop:" + k)
    return "whys", sorted(whys)


def parse_reading(rd):
    """'VERDICT N a,b[ reason=x][ framing=bad] rc=R' -> dict"""
    toks = rd.split(" ")
    out = {"raw": rd, "rc": None, "framing": "framing=bad" in toks, "extra_reason": any(t.startswith("reason=") for t in toks)}
    if toks and toks[-1].startswith("rc="):
        out["rc"] = int(toks[-1][3:])
    out["verdict"] = toks[0] if len(toks) > 3 else ""
    out["n"] = toks[1] if len(toks) > 3 else ""
    out["whys"] = re.split(r",(?![^\[]*\])", toks[2]) if len(toks) > 3 else []   # no split inside [a,b]
    return out


def judge(exp, rd):
    kind, want = exp
    p = parse_reading(rd)
    if p["framing"]:
        return "FRAMING"
    if kind == "exact":
        return "ok" if rd == want else ("FAIL_OPEN" if p["verdict"] == "PASS" else "REASON_DIFF")
    if kind == "closed":
        if p["verdict"] == "FAIL" and p["n"] == "1" and p["whys"][0].startswith("unknown_") and p["rc"] == 1:
            return "ok"
        return "FAIL_OPEN" if p["verdict"] == "PASS" else "REASON_DIFF"
    if not want:
        return "ok" if (p["verdict"] == "PASS" and p["n"] == "0" and p["whys"] == ["none"] and p["rc"] == 0) \
            else "OVER_FLAG"
    if p["verdict"] == "PASS":
        return "FAIL_OPEN"
    ok = p["verdict"] == "FAIL" and p["n"] == str(len(want)) and sorted(p["whys"]) == want and p["rc"] == 1 \
        and not p["extra_reason"]
    return "ok" if ok else "REASON_DIFF"


# --------------------------- worker (inside the namespace) ---------------------
def load_reading():
    spec = importlib.util.spec_from_file_location("invmut", os.path.join(HERE, "invariant-mutate.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m.reading


def sh(cmd, inp=None):
    p = subprocess.run(cmd, input=inp, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")


def nrules():
    rc, o, _ = sh(["nft", "-j", "list", "table"] + T.split())
    if rc:
        return -1
    return sum("rule" in x for x in json.loads(o)["nftables"])


def agent_drop_handle():
    rc, o, _ = sh(["nft", "-j", "-a", "list", "chain"] + T.split() + ["out"])
    for x in json.loads(o)["nftables"]:
        r = x.get("rule")
        if r and len(r["expr"]) == 3 and "drop" in r["expr"][2] and "counter" in r["expr"][1]:
            m = r["expr"][0].get("match", {})
            if m.get("left") == {"meta": {"key": "skuid"}} and m.get("right") == AU:
                return r["handle"]
    return None


def worker(cases_path, lo, hi, outdir, checker, result_path):
    reading = load_reading()
    cases = [unjson(c) for c in json.load(open(cases_path))[lo:hi]]
    run = tempfile.mkdtemp(prefix="invin.")
    sys.path.insert(0, G)
    import swwindow as W
    now = int(W.wall_high(run))
    t = W.mint(run, (now - 60, now + 7 * 86400))
    p = W.token_path(run)
    with open(p + ".tmp", "w") as f:
        f.write(json.dumps(t))
    os.replace(p + ".tmp", p)
    sh(["ip", "link", "set", "lo", "up"])
    res = []
    for c in cases:
        ga, gx = STATES[c["state"]]
        decl = c["decl"]
        v4 = [x for x in decl if fam_of(x) == 4] or ["172.16.0.0/12"]
        zones = [shape_value(v4[0], "addr_in"), astr(4, interval(v4[-1])[2] - 1) if interval(v4[-1])[2] - interval(v4[-1])[1] > 1 else shape_value(v4[-1], "addr_in")]
        zones = sorted(set(zones))
        st = {"dns": {"accounts": {"agent": {"uid": AU, "gid": ga}, "exec": {"uid": XU, "gid": gx}},
                      "upstreams": [UPSTREAM], "zones": {"comp.example.": zones}}}
        with open(os.path.join(run, "state.json"), "w") as f:
            json.dump(st, f)
        rc, o, e = sh([sys.executable, "-I", SWNS, "dns-egress", "--run", run])
        if rc or "dns_comp_fill=open" not in o:
            res.append({"id": c["id"], "status": "LOADER_FAIL", "detail": (o + e)[:200]})
            continue
        before = nrules()
        if c["json"] is not None:
            jp = os.path.join(run, "case.json")
            with open(jp, "w") as f:
                json.dump(c["json"], f)
            mrc, _, merr = sh(["nft", "-j", "-f", jp])
        else:
            script = "\n".join(c["script"]).replace("{AGENT_DROP}", str(agent_drop_handle())) + "\n"
            mrc, _, merr = sh(["nft", "-f", "-"], script.encode())
        after = nrules()
        landed = mrc == 0 and after == before + c["added"]
        rc, j, _ = sh(["nft", "-j", "list", "table"] + T.split())
        sp = os.path.join(run, "state.json")
        p = subprocess.run([sys.executable, "-I", checker, sp] + decl, input=(j.rstrip("\n") + "\n").encode(),
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        rd = reading(p.stdout.decode("utf-8", "replace").rstrip("\n"), p.returncode)
        r = {"id": c["id"], "landed": landed, "mrc": mrc, "merr": merr.strip().splitlines()[0][:160] if merr.strip() else "",
             "reading": rd}
        if c["expect"] == "refused":
            r["status"] = "REFUSED_EXPECTED" if mrc != 0 and after == before else "REFUSAL_NOT_SEEN"
        elif not landed:
            r["status"] = "REFUSED_UNEXPECTED"
        else:
            exp = oracle(c, {"agent": AU, "exec": XU}, zones)
            r["oracle"] = exp[1] if exp[0] != "closed" else "unknown_*"
            r["status"] = judge(exp, rd)
            if outdir:
                n = "gen." + c["id"]
                with open(os.path.join(outdir, n + ".in"), "w") as f:
                    f.write(j.rstrip("\n") + "\n")
                shutil.copy(sp, os.path.join(outdir, n + ".state"))
                with open(os.path.join(outdir, n + ".args"), "w") as f:
                    f.write(" ".join(decl) + "\n")
                with open(os.path.join(outdir, n + ".reading"), "w") as f:
                    f.write(rd + "\n")
        res.append(r)
    sh(["nft", "delete", "table"] + T.split())
    shutil.rmtree(run, ignore_errors=True)
    with open(result_path, "w") as f:
        json.dump(res, f)
    return 0


# --------------------------- driver -----------------------------------------
def sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def jsonable(c):
    def conv(x):
        if isinstance(x, set):
            return sorted(x)
        if isinstance(x, dict):
            return {str(k): conv(v) for k, v in x.items()}
        if isinstance(x, (list, tuple)):
            return [conv(v) for v in x]
        return x
    return conv(c)


def unjson(c):
    for r in c["rules"]:
        if r["uids"] is not None:
            r["uids"] = set(r["uids"])
        if r.get("fam") is not None:
            r["fam"] = set(r["fam"])
        for k in ("l4", "dport"):
            if r[k] is not None:
                r[k] = set(r[k])
        r["dst"] = {int(f): (v if v in (None, "compset") else [tuple(x) for x in v]) for f, v in r["dst"].items()}
    return c


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", help="save every landed case as gen.<id>.{in,state,args,reading} here")
    ap.add_argument("--jobs", type=int, default=max(1, min(8, os.cpu_count() or 1)))
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--checker", default=CHECKER)
    ap.add_argument("--compare", help="a previous --out dir: print GEN-MISMATCH for each differing reading")
    ap.add_argument("--log")
    ap.add_argument("--worker", nargs=5, metavar=("CASES", "LO", "HI", "OUT", "RESULT"), help=argparse.SUPPRESS)
    a = ap.parse_args()
    if a.worker:
        cp, lo, hi, out, rp = a.worker
        return worker(cp, int(lo), int(hi), out if out != "-" else None, a.checker, rp)

    cases, allpairs, prod = all_cases()
    if a.list:
        for c in cases:
            print(c["id"], c["kind"], json.dumps(c["row"], sort_keys=True), " | ".join(c["script"]))
        print("INVARIANT-INPUTS cases=%d pairwise=%d product=%d explicit=%d pairs=%d (list only) rc=0" % (
            len(cases), sum(c["kind"] == "pairwise" for c in cases), len(prod),
            sum(c["kind"] == "explicit" for c in cases), len(allpairs)))
        return 0
    orig = sha(CHECKER)
    work = tempfile.mkdtemp(prefix="invin-drv.")
    out = a.out
    if out:
        os.makedirs(out, exist_ok=True)
    cpath = os.path.join(work, "cases.json")
    with open(cpath, "w") as f:
        json.dump([jsonable(c) for c in cases], f)
    n = len(cases)
    k = max(1, a.jobs)
    procs = []
    t0 = time.time()
    for w in range(k):
        lo, hi = n * w // k, n * (w + 1) // k
        rp = os.path.join(work, "res.%d.json" % w)
        cmd = ["unshare", "--user", "--map-root-user", "--net", "--mount", "--", sys.executable, "-I",
               os.path.abspath(__file__), "--checker", os.path.abspath(a.checker),
               "--worker", cpath, str(lo), str(hi), out or "-", rp]
        procs.append((subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE), rp))
    res = []
    for p, rp in procs:
        _, err = p.communicate()
        if p.returncode or not os.path.exists(rp):
            print("WORKER FAIL rc=%d %s" % (p.returncode, err.decode()[-300:]))
            print("INVARIANT-INPUTS verdict=FAIL reason=namespace rc=3")
            return 3
        res += json.load(open(rp))
    byid = {c["id"]: c for c in cases}
    log = a.log or (os.path.join(out, "inputs.log") if out else os.path.join(work, "inputs.log"))
    cnt = {}
    landed_rows = []
    lines = []
    for r in res:
        cnt[r["status"]] = cnt.get(r["status"], 0) + 1
        c = byid[r["id"]]
        if r.get("landed") and c["kind"] in ("pairwise", "product", "explicit") and c["expect"] != "refused":
            landed_rows.append(c)
        lines.append("GEN %s %s kind=%s oracle=%s checker=%r nft_rc=%s%s | %s" % (
            r["id"], r["status"], c["kind"], r.get("oracle"), r.get("reading"), r.get("mrc"),
            (" nft_err=%r" % r["merr"]) if r.get("merr") else "", " ; ".join(c["script"]) or json.dumps(c["json"])))
    # coverage re-measured over LANDED cases only
    names = [x for x, _ in AXES]
    seen = set()
    for c in landed_rows:
        if c["kind"] == "explicit":
            continue
        rw = c["row"]
        for p, q in itertools.combinations(names, 2):
            seen.add((p, rw[p], q, rw[q]))
    pairs_ok = len(allpairs & seen)
    cells = {(r["target"], r["shape"], r["container"], r["elempos"]) for r in prod}
    pcells = {(c["row"]["target"], c["row"]["shape"], c["row"]["container"], c["row"]["elempos"])
              for c in landed_rows if c["kind"] == "product"}
    mism = []
    if a.compare:
        for r in res:
            f = os.path.join(a.compare, "gen." + r["id"] + ".reading")
            if os.path.exists(f) and r.get("reading") is not None:
                if open(f).read().rstrip("\n") != r["reading"]:
                    mism.append("gen." + r["id"])
        for m in sorted(mism):
            lines.append("GEN-MISMATCH %s" % m)
    with open(log, "w") as f:
        f.write("\n".join(lines) + "\n")
    for l in lines:
        if " ok " not in l and " REFUSED_EXPECTED " not in l and not l.startswith("GEN-MISMATCH"):
            print(l)
    if a.compare:
        print("GEN-COMPARE mismatches=%d %s" % (len(mism), ",".join(sorted(mism))))
    ex = [c for c in cases if c["kind"] == "explicit"]
    ex_ok = sum(1 for r in res if byid[r["id"]]["kind"] == "explicit" and r["status"] in ("ok", "REFUSED_EXPECTED"))
    dis = {k: cnt.get(k, 0) for k in ("FAIL_OPEN", "OVER_FLAG", "REASON_DIFF", "FRAMING")}
    ndis = sum(dis.values())
    closed = sum(1 for r in res if r.get("oracle") == "unknown_*" and r["status"] == "ok")
    shaok = sha(CHECKER) == orig
    bad_other = cnt.get("LOADER_FAIL", 0) + cnt.get("REFUSAL_NOT_SEEN", 0)
    good = (ndis == 0 and cnt.get("REFUSED_UNEXPECTED", 0) == 0 and bad_other == 0 and pairs_ok == len(allpairs)
            and pcells == cells and ex_ok == len(ex) and shaok)
    if a.checker != CHECKER and os.path.abspath(a.checker) != os.path.abspath(CHECKER):
        good = good and True   # a mutant run: the verdict is informative only; --compare carries the result
    rc = 0 if good else 1
    print("INVARIANT-INPUTS verdict=%s cases=%d landed=%d refused_unexpected=%d refused_expected=%d agree=%d "
          "disagree=%d fail_open=%d over_flag=%d reason_diff=%d framing=%d fail_closed=%d loader_fail=%d "
          "pairs=%d/%d product=%d/%d explicit=%d/%d secs=%d log=%s checker_sha=%s rc=%d" % (
              "PASS" if good else "FAIL", n, len(landed_rows), cnt.get("REFUSED_UNEXPECTED", 0),
              cnt.get("REFUSED_EXPECTED", 0), cnt.get("ok", 0), ndis, dis["FAIL_OPEN"], dis["OVER_FLAG"],
              dis["REASON_DIFF"], dis["FRAMING"], closed, cnt.get("LOADER_FAIL", 0), pairs_ok, len(allpairs),
              len(pcells), len(cells), ex_ok, len(ex), time.time() - t0, log, "ok" if shaok else "CHANGED", rc))
    shutil.rmtree(work, ignore_errors=True)
    return rc


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""dns-invariant: is the live `inet swarnam_dns` table the one sw-ns renders?

usage: dns-invariant.py [--live-stdin] STATE_JSON [PREFIX...]

This checker judges NO leak. Its one question is canonical equality between
the live table and sw-ns's own rendered ruleset (Claim A of
DNS-LEAK-CONTRACT.md). Whether the rendered shape satisfies the leak contract
(Claim B) is carried by the real-packet reach arms of dev/window-smoke.sh,
never by this file. Build rules: DNS-LEAK-CONTRACT.md section 4.

  live side       `nft -j list table inet swarnam_dns`, read by this process.
  reference side  sw-ns.py `dns_egress_ruleset` over STATE_JSON's dns record
                  and sw-ns.py `dns_comp_fill` (the window predicate) as
                  evaluated NOW, loaded by the same nft binary into an empty
                  scratch network namespace (`unshare --net`) and read back
                  with the same `nft -j list table`. There is no text-to-JSON
                  translator here and the reference is never derived from the
                  live table or a recorded digest.

STATE_JSON is sw-ns's state file; its directory is the run directory the
window token is read from. PREFIX arguments are accepted and IGNORED (the old
CLI took competition prefixes; nothing here uses them: `prefix_args=ignored`).

--live-stdin reads the live listing from stdin instead (replay, for
dev/invariant-mutate.py). The fill predicate then cannot bracket the live
read, so the line says `live=stdin`; production callers use the default.

PASS only on full equality after the CLOSED erasure list below. Everything
else is FAIL: any difference, a read that failed, a reference that could not
be produced (no unshare, no scratch netns, nft refused), a predicate that
could not be evaluated, a predicate that changed between the render and the
end of the live read (never retried), an object kind or key this file does
not name, and any exception at all.

Erased, each at ONE fixed path, nowhere else:
  metainfo.version, metainfo.release_name      (json_schema_version compared)
  <table|chain|set|rule>.handle                (top of the object only)
  rule.expr[i].counter.packets / .bytes        (the statement and its place stay)
  element order of set.elem and of rule.expr[i].match.right.set
  set.elem missing == set.elem []
  the order of non-rule objects in the listing (rule order is compared)
A `handle`, `packets` or `bytes` key left anywhere after that is unknown: FAIL.

prints DIFF lines on a difference, then exactly one
  DNS-INVARIANT verdict=PASS|FAIL reason=<r> fill=<open|closed|unknown|n/a> live=<read|stdin> rules=<n> diffs=<n>[ prefix_args=ignored]
exit status 0 only with verdict=PASS.
"""
import collections
import importlib.util
import json
import os
import shutil
import subprocess
import sys

KINDS = ("metainfo", "table", "chain", "set", "rule")
RESIDUAL = ("handle", "packets", "bytes")
LOAD_AND_LIST = '"$0" -f - && exec "$0" -j list table "$1" "$2"'


class Fail(Exception):
    pass


def dumps(v):
    return json.dumps(v, sort_keys=True)


def residual(v):
    """an erasable key name anywhere it was NOT erased is unknown"""
    if isinstance(v, dict):
        for k in v:
            if k in RESIDUAL:
                raise Fail("unknown_key:" + k)
            residual(v[k])
    if isinstance(v, list):
        for x in v:
            residual(x)


def statement(s):
    """one rule statement with its erasures (counter values) applied"""
    if not isinstance(s, dict) or len(s) != 1:
        raise Fail("shape:statement")
    (k, b), = s.items()
    if k == "counter" and isinstance(b, dict):
        return {k: {x: b[x] for x in b if x not in ("packets", "bytes")}}
    return s


def ordered(s):
    """one erased rule statement, anonymous-set element order dropped"""
    (k, b), = s.items()
    if k == "match" and isinstance(b, dict) and isinstance(b.get("right"), dict) \
            and set(b["right"]) == {"set"} and isinstance(b["right"]["set"], list):
        return {k: dict(b, right={"set": sorted(dumps(e) for e in b["right"]["set"])})}
    return s


def canon(doc):
    """(sorted non-rule objects, rules in listing order) of one listing"""
    if not isinstance(doc, dict) or set(doc) != {"nftables"} or not isinstance(doc["nftables"], list):
        raise Fail("shape:document")
    objs, rules = [], []
    for o in doc["nftables"]:
        if not isinstance(o, dict) or len(o) != 1:
            raise Fail("shape:object")
        (kind, body), = o.items()
        if kind not in KINDS:
            raise Fail("unknown_kind:" + str(kind))
        if not isinstance(body, dict):
            raise Fail("shape:" + kind)
        if kind == "metainfo":
            body = {k: body[k] for k in body if k not in ("version", "release_name")}
        else:
            body = {k: body[k] for k in body if k != "handle"}
        if kind == "rule":
            if not isinstance(body.get("expr"), list):
                raise Fail("shape:rule_expr")
            body["expr"] = [statement(s) for s in body["expr"]]
        if kind == "set":
            body.setdefault("elem", [])
            if not isinstance(body["elem"], list):
                raise Fail("shape:set_elem")
        residual(body)
        if kind == "rule":
            body["expr"] = [ordered(s) for s in body["expr"]]
            rules.append(dumps(body))
        else:
            if kind == "set":
                body["elem"] = sorted(dumps(e) for e in body["elem"])
            objs.append(dumps({kind: body}))
    return sorted(objs), rules


def diff(ref, live):
    """DIFF lines for two canonical forms (a summary: it decides nothing)"""
    out = []
    ro, lo = collections.Counter(ref[0]), collections.Counter(live[0])
    for tag, d in (("ref_only", ro - lo), ("live_only", lo - ro)):
        for o in d.elements():
            out.append("DIFF object %s %s" % (tag, o[:240]))
    if ref[1] != live[1]:
        n = 0
        while n < len(ref[1]) and n < len(live[1]) and ref[1][n] == live[1][n]:
            n += 1
        out.append("DIFF rules ref=%d live=%d first_diff=%d" % (len(ref[1]), len(live[1]), n))
        for tag, side in (("ref", ref[1]), ("live", live[1])):
            out.append("DIFF rule %s %s" % (tag, side[n][:240] if n < len(side) else "<none>"))
    return out


def sw_ns():
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(__file__))), "sw-ns.py")
    spec = importlib.util.spec_from_file_location("sw_ns_reference", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def tool(name):
    path = shutil.which(name)
    if path is None:
        raise Fail("no_" + name)
    return path


def reference(nft, table, text):
    """the rendered text as nft and the kernel hold it, from an EMPTY scratch netns"""
    r = subprocess.run([tool("unshare"), "--net", "/bin/sh", "-c", LOAD_AND_LIST, nft, "inet", table],
                       input=text.encode(), capture_output=True)
    if r.returncode != 0:
        raise Fail("reference_unavailable:rc=%d" % r.returncode)
    return r.stdout


def read_live(nft, table):
    r = subprocess.run([nft, "-j", "list", "table", "inet", table], capture_output=True)
    if r.returncode != 0:
        raise Fail("live_unreadable:rc=%d" % r.returncode)
    return r.stdout


def judge(ref, live, info):
    """True only when the live listing canonically equals the reference one"""
    cl = canon(json.loads(live))
    info["rules"] = len(cl[1])
    cr = canon(json.loads(ref))
    if not cr[1]:
        raise Fail("reference_empty")           # a fence with no rule is no reference
    if cr == cl:
        return True
    info["diff"] = diff(cr, cl)
    return False


def check(state_path, live_stdin, info):
    ns = sw_ns()
    nft = tool("nft")
    run = os.path.dirname(os.path.abspath(state_path))
    with open(state_path) as f:
        st = json.load(f)
    d = st["dns"]
    fill = ns.dns_comp_fill(run)
    info["fill"] = str(fill[1])
    if fill[1] not in ("open", "closed"):
        raise Fail("fill_unknown")              # no predicate, no reference
    text = ns.dns_egress_ruleset(d["accounts"], st.get("links", {}), d["upstreams"], d["zones"], fill[0])
    ref = reference(nft, ns.DNS_EGRESS_TABLE, text)
    live = sys.stdin.buffer.read() if live_stdin else read_live(nft, ns.DNS_EGRESS_TABLE)
    if ns.dns_comp_fill(run) != fill:
        raise Fail("fill_flipped")              # never retried
    return judge(ref, live, info)


def main(argv):
    info = {"fill": "n/a", "rules": 0, "diff": []}
    args = [a for a in argv if a != "--live-stdin"]
    live_stdin = len(args) != len(argv)
    try:
        if not args:
            raise Fail("usage")
        reason = "none" if check(args[0], live_stdin, info) is True else "differs"
    except Fail as e:
        reason = str(e)
    except Exception as e:  # noqa: BLE001 -- anything unforeseen is a FAIL, never a PASS
        reason = "internal:" + type(e).__name__
    verdict = "PASS" if reason == "none" else "FAIL"
    for line in info["diff"]:
        print(line)
    print("DNS-INVARIANT verdict=%s reason=%s fill=%s live=%s rules=%d diffs=%d%s" % (
        verdict, reason, info["fill"], "stdin" if live_stdin else "read", info["rules"], len(info["diff"]),
        " prefix_args=ignored" if len(args) > 1 else ""))
    return 0 if verdict == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

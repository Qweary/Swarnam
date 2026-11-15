#!/usr/bin/env python3
"""dns-invariant: is the live `inet swarnam_dns` table the one sw-ns renders?

usage: dns-invariant.py STATE_JSON

This checker judges NO leak. Its one question is canonical equality between
the live table and sw-ns's own rendered ruleset (Claim A of
DNS-LEAK-CONTRACT.md). Whether the rendered shape satisfies the leak contract
(Claim B) is carried by the real-packet reach arms of dev/window-smoke.sh,
never by this file. Build rules: DNS-LEAK-CONTRACT.md section 4.

  live side       `nft -j list table inet swarnam_dns`, read by this process.
  reference side  sw-ns.py `dns_egress_ruleset` over STATE_JSON's dns record
                  (its internet_interface included: none recorded is FAIL,
                  reason internal:NsError, since sw-ns renders no unpinned
                  fence) and sw-ns.py `dns_comp_fill` (the window predicate) as
                  evaluated NOW, loaded by the same nft binary into an empty
                  scratch network namespace (`unshare --net`) and read back
                  with the same `nft -j list table`. Before it loads anything
                  the child proves it is NOT in this process's network
                  namespace and that the scratch ruleset is empty; otherwise
                  nothing is loaded (reason reference_not_isolated). A load
                  that does not return in time is killed with its whole
                  process group, so no nft is left behind in the scratch
                  namespace. There is
                  no text-to-JSON translator here and the reference is never
                  derived from the live table or a recorded digest.

STATE_JSON is sw-ns's state file; its directory is the run directory the
window token is read from. Any further argument is refused (the old CLI took
competition prefixes; nothing here checks them, so they FAIL:
usage:prefix_args_removed). Standard input is never read.

PASS only on full equality after the CLOSED erasure list below. Everything
else is FAIL: any difference, a read that failed or timed out, a reference
that could not be produced (no unshare, no isolated scratch netns, nft
refused), a predicate that could not be evaluated, a predicate that changed
between the render and the end of the live read (never retried), an object
kind, member name or statement this file does not name (even when both sides
carry it), a member name given twice, and any exception at all, SystemExit
and KeyboardInterrupt included.

Erased, each at ONE fixed path, nowhere else:
  metainfo.version, metainfo.release_name      (json_schema_version compared)
  <table|chain|set|rule>.handle                (top of the object only)
  rule.expr[i].counter.packets / .bytes        (the statement and its place stay)
  element order of set.elem and of rule.expr[i].match.right.set
  set.elem missing == set.elem []
  the order of non-rule objects in the listing (rule order is compared)

prints DIFF lines on a difference, then exactly one
  DNS-INVARIANT verdict=PASS|FAIL reason=<r> fill=<open|closed|unknown|n/a> live=read rules=<n> diffs=<n>
exit status 0 only with verdict=PASS. No token holds a space.
"""
import collections
import importlib.util
import json
import os
import shutil
import signal
import subprocess
import sys

# every member name this file knows, per object kind; any other is unknown
KEYS = {
    "metainfo": ("version", "release_name", "json_schema_version"),
    "table": ("family", "name", "handle", "flags", "comment"),
    "chain": ("family", "table", "name", "handle", "type", "hook", "prio", "policy", "dev", "flags", "comment"),
    "set": ("family", "table", "name", "handle", "type", "flags", "elem", "timeout", "gc-interval", "size", "policy",
            "auto-merge", "comment"),
    "rule": ("family", "table", "chain", "handle", "expr", "comment", "index"),
}
# the expressions the rendered fence is made of, each with exactly these members
LEAVES = {"meta": ("key",), "payload": ("protocol", "field"), "ct": ("key",), "prefix": ("addr", "len")}
TIMEOUT = 10
NOT_ISOLATED = 97
# $0 nft, $1 $2 the table, $3 the caller's network namespace
LOAD_AND_LIST = ('n=$(readlink /proc/self/ns/net) && [ -n "$n" ] && [ "$n" != "$3" ] '
                 '&& r=$("$0" list ruleset) && [ -z "$r" ] || exit %d\n'
                 '"$0" -f - && exec "$0" -j list table "$1" "$2"' % NOT_ISOLATED)


class Fail(Exception):
    pass


def dumps(v):
    return json.dumps(v, sort_keys=True)


def members(pairs):
    """one JSON object; a member name given twice is no listing"""
    d = dict(pairs)
    if len(d) != len(pairs):
        raise Fail("duplicate_key")
    return d


def scalar(v):
    return not isinstance(v, (dict, list))


def plain(v):
    """a member value with no object in it: a scalar or a list of scalars"""
    return scalar(v) or (isinstance(v, list) and all(scalar(x) for x in v))


def expression(v):
    """a value inside a statement or a set: every object in it is one this file names"""
    if isinstance(v, list):
        raise Fail("shape:expression")
    if scalar(v):
        return
    if len(v) != 1:
        raise Fail("unknown_key:" + "+".join(sorted(str(k) for k in v)))
    (k, b), = v.items()
    if k == "set" and isinstance(b, list):
        for x in b:
            expression(x)
    elif not (k in LEAVES and isinstance(b, dict) and sorted(b) == sorted(LEAVES[k]) and all(scalar(b[x]) for x in b)):
        raise Fail("unknown_key:" + str(k))


def statement(s):
    """one rule statement, known, with its erasures applied"""
    if not isinstance(s, dict) or len(s) != 1:
        raise Fail("shape:statement")
    (k, b), = s.items()
    if k in ("accept", "drop") and b is None:
        return s
    if k == "counter" and isinstance(b, dict) and all(x in ("packets", "bytes") for x in b):
        return {k: {}}                           # the statement and its place stay; its values go
    if k == "match" and isinstance(b, dict) and sorted(b) == ["left", "op", "right"] and scalar(b["op"]):
        expression(b["left"])
        expression(b["right"])
        if isinstance(b["right"], dict) and "set" in b["right"]:
            return {k: dict(b, right={"set": sorted(dumps(e) for e in b["right"]["set"])})}
        return s
    raise Fail("unknown_key:" + str(k))


def canon(text):
    """(sorted non-rule objects, rules in listing order) of one listing"""
    doc = json.loads(text, object_pairs_hook=members)
    if not isinstance(doc, dict) or set(doc) != {"nftables"} or not isinstance(doc["nftables"], list):
        raise Fail("shape:document")
    objs, rules = [], []
    for o in doc["nftables"]:
        if not isinstance(o, dict) or len(o) != 1:
            raise Fail("shape:object")
        (kind, body), = o.items()
        if kind not in KEYS:
            raise Fail("unknown_kind:" + str(kind))
        if not isinstance(body, dict):
            raise Fail("shape:" + kind)
        for k in body:
            if k not in KEYS[kind]:
                raise Fail("unknown_key:" + str(k))
            if k not in ("expr", "elem") and not plain(body[k]):
                raise Fail("shape:" + k)
        erased = ("version", "release_name") if kind == "metainfo" else ("handle",)
        body = {k: body[k] for k in body if k not in erased}
        if kind == "rule":
            if not isinstance(body.get("expr"), list):
                raise Fail("shape:rule_expr")
            body["expr"] = [statement(s) for s in body["expr"]]
            rules.append(dumps(body))
            continue
        if kind == "set":
            elem = body.get("elem", [])
            if not isinstance(elem, list):
                raise Fail("shape:set_elem")
            for e in elem:
                expression(e)
            body["elem"] = sorted(dumps(e) for e in elem)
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


def run_group(argv, data):
    """subprocess.run(argv, input=data, capture_output=True, timeout=TIMEOUT),
    except that the child leads its own session and a timeout kills its whole
    process group. Killing the shell alone leaves the nft it was waiting for
    running in the scratch netns. The group is killed before the child is
    reaped, so the group id is still the child's own."""
    with subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          start_new_session=True) as p:
        try:
            out, err = p.communicate(data, timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            raise
    return subprocess.CompletedProcess(argv, p.returncode, out, err)


def reference(nft, table, text):
    """the rendered text as nft and the kernel hold it, from an EMPTY scratch
    netns that is proven not to be this process's own before anything loads"""
    try:
        r = run_group([tool("unshare"), "--net", "/bin/sh", "-c", LOAD_AND_LIST, nft, "inet", table,
                       os.readlink("/proc/self/ns/net")], text.encode())
    except subprocess.TimeoutExpired:
        raise Fail("timeout:reference")
    if r.returncode == NOT_ISOLATED:
        raise Fail("reference_not_isolated")
    if r.returncode != 0:
        raise Fail("reference_unavailable:rc=%d" % r.returncode)
    return r.stdout


def read_live(nft, table):
    try:
        r = subprocess.run([nft, "-j", "list", "table", "inet", table], capture_output=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        raise Fail("timeout:live")
    if r.returncode != 0:
        raise Fail("live_unreadable:rc=%d" % r.returncode)
    return r.stdout


def judge(ref, live, info):
    """True only when the live listing canonically equals the reference one"""
    cl = canon(live)
    info["rules"] = len(cl[1])
    cr = canon(ref)
    if not cr[1]:
        raise Fail("reference_empty")           # a fence with no rule is no reference
    if cr == cl:
        return True
    info["diff"] = diff(cr, cl)
    return False


def check(state_path, info):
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
    # the recorded internet interface, exactly as apply_dns_egress passes it:
    # a state without one renders nothing (sw-ns raises), so it reads FAIL
    text = ns.dns_egress_ruleset(d["accounts"], st.get("links", {}), d["upstreams"], d["zones"], fill[0],
                                 inet_if=d.get("internet_interface"))
    ref = reference(nft, ns.DNS_EGRESS_TABLE, text)
    live = read_live(nft, ns.DNS_EGRESS_TABLE)
    if ns.dns_comp_fill(run) != fill:
        raise Fail("fill_flipped")              # never retried
    return judge(ref, live, info)


def main(argv):
    info = {"fill": "n/a", "rules": 0, "diff": []}
    try:
        if not argv:
            raise Fail("usage")
        if len(argv) != 1:
            raise Fail("usage:prefix_args_removed")
        reason = "none" if check(argv[0], info) is True else "differs"
    except Fail as e:
        reason = str(e)
    except BaseException as e:  # noqa: BLE001 -- anything at all, an exit included, is a FAIL, never a PASS
        reason = "internal:" + type(e).__name__
    reason = "_".join(reason.split())
    verdict = "PASS" if reason == "none" else "FAIL"
    for line in info["diff"]:
        print(line)
    print("DNS-INVARIANT verdict=%s reason=%s fill=%s live=read rules=%d diffs=%d" % (
        verdict, reason, info["fill"], info["rules"], len(info["diff"])))
    return 0 if verdict == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

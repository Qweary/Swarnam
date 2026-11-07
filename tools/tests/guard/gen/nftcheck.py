#!/usr/bin/env python3
"""Structure checks over `nft -j list ruleset` output, for the T1 arms.

Format-agnostic about table, set and chain names: every check takes regexes
(bound in tools/tests/guard/bind.sh), so a principal-keyed naming the code
author chose still binds. Every subcommand prints ONE number on stdout and
exits 0 when it could read the input, 3 when it could not; the arm decides
the verdict from the number, so an unreadable ruleset never reads as 0.

  nftcheck.py member <json> <set-re> <addr>
      number of named sets whose name matches <set-re> containing <addr>
  nftcheck.py chain-ref <json> <chain-re> <set-re> <verdict>
      number of rules in chains keyed by <chain-re> (chain name or hook
      device) that reference a named set matching <set-re> and end in
      <verdict> (accept|drop|any)
  nftcheck.py keyed-allow <json> <allow-re> <principal-re>
      number of named allow sets referenced from a chain or set keyed by the
      principal (P4-2: a named set referenced by a per-namespace rule)
  nftcheck.py anon-addr <json> <addr>
      number of rules carrying <addr> in an anonymous inline set or literal
      (an allow decision outside the named, principal-keyed structure)
"""
import ipaddress
import json
import re
import sys


def load(path):
    with open(path, "rb") as f:
        data = json.loads(f.read().decode("utf-8", "replace"))
    out = {"sets": [], "chains": [], "rules": []}
    for item in data.get("nftables", []):
        for k in ("set", "map"):
            if k in item:
                out["sets"].append(item[k])
        if "chain" in item:
            out["chains"].append(item["chain"])
        if "rule" in item:
            out["rules"].append(item["rule"])
    return out


def _elem_nets(elem):
    """Yield (lo, hi) integer ranges for one set element in nft JSON."""
    if isinstance(elem, dict):
        if "elem" in elem:
            yield from _elem_nets(elem["elem"].get("val"))
            return
        if "concat" in elem:
            # port-exact sets (infra endpoints): the address is the first field
            yield from _elem_nets(elem["concat"][0])
            return
        if "prefix" in elem:
            p = elem["prefix"]
            n = ipaddress.ip_network(f"{p['addr']}/{p['len']}", strict=False)
            yield int(n.network_address), int(n.broadcast_address)
            return
        if "range" in elem:
            a, b = elem["range"]
            yield int(ipaddress.ip_address(a)), int(ipaddress.ip_address(b))
            return
        return
    if isinstance(elem, str):
        try:
            n = ipaddress.ip_network(elem, strict=False)
        except ValueError:
            return
        yield int(n.network_address), int(n.broadcast_address)


def set_contains(s, addr):
    a = int(ipaddress.ip_address(addr))
    for e in s.get("elem", []) or []:
        for lo, hi in _elem_nets(e):
            if lo <= a <= hi:
                return True
    return False


def chain_keyed(c, rx):
    if rx.search(c.get("name", "")):
        return True
    dev = c.get("dev")
    devs = dev if isinstance(dev, list) else [dev] if dev else []
    return any(rx.search(d) for d in devs)


def _walk(o):
    if isinstance(o, dict):
        yield o
        for v in o.values():
            yield from _walk(v)
    elif isinstance(o, list):
        for v in o:
            yield from _walk(v)


def rule_set_refs(r):
    refs = []
    for o in _walk(r.get("expr", [])):
        right = o.get("right") if isinstance(o, dict) else None
        if isinstance(right, str) and right.startswith("@"):
            refs.append(right[1:])
    return refs


def rule_verdict(r):
    for e in r.get("expr", []):
        for v in ("accept", "drop", "reject"):
            if isinstance(e, dict) and v in e:
                return v
    return None


def main(argv):
    if len(argv) < 3:
        print(__doc__)
        return 3
    cmd, path = argv[1], argv[2]
    try:
        rs = load(path)
    except (OSError, ValueError) as e:
        print(f"unreadable: {e}", file=sys.stderr)
        return 3
    if cmd == "member":
        rx, addr = re.compile(argv[3]), argv[4]
        print(sum(1 for s in rs["sets"] if rx.search(s.get("name", "")) and set_contains(s, addr)))
        return 0
    if cmd == "chain-ref":
        crx, srx, want = re.compile(argv[3]), re.compile(argv[4]), argv[5]
        keyed = {(c.get("family"), c.get("table"), c.get("name")) for c in rs["chains"] if chain_keyed(c, crx)}
        n = 0
        for r in rs["rules"]:
            if (r.get("family"), r.get("table"), r.get("chain")) not in keyed:
                continue
            if not any(srx.search(x) for x in rule_set_refs(r)):
                continue
            v = rule_verdict(r)
            if want == "any" or v == want:
                n += 1
        print(n)
        return 0
    if cmd == "keyed-allow":
        arx, prx = re.compile(argv[3]), re.compile(argv[4])
        keyed = {(c.get("family"), c.get("table"), c.get("name")) for c in rs["chains"] if chain_keyed(c, prx)}
        named = set()
        for r in rs["rules"]:
            refs = [x for x in rule_set_refs(r) if arx.search(x)]
            if not refs:
                continue
            in_keyed_chain = (r.get("family"), r.get("table"), r.get("chain")) in keyed
            for x in refs:
                if in_keyed_chain or prx.search(x):
                    named.add((r.get("family"), r.get("table"), x))
        print(len(named))
        return 0
    if cmd == "anon-addr":
        a = int(ipaddress.ip_address(argv[3]))
        n = 0
        for r in rs["rules"]:
            hit = False
            for o in _walk(r.get("expr", [])):
                right = o.get("right") if isinstance(o, dict) else None
                cands = []
                if isinstance(right, dict) and "set" in right:
                    cands = right["set"]
                elif isinstance(right, (str, dict)) and not (isinstance(right, str) and right.startswith("@")):
                    cands = [right]
                for c in cands:
                    for lo, hi in _elem_nets(c):
                        if lo <= a <= hi:
                            hit = True
            if hit and rule_verdict(r) == "accept":
                n += 1
        print(n)
        return 0
    print(__doc__)
    return 3


if __name__ == "__main__":
    sys.exit(main(sys.argv))

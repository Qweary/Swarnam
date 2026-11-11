#!/usr/bin/env python3
"""dns-invariant: a COMPLETE structural check over the rendered DNS egress
fence (s4e4 R6-A, Geiger outsider round 5 M1uid M2tcp M3v6 M4pfx M5agent).

usage: nft -j list table inet swarnam_dns | dns-invariant.py STATE_JSON PREFIX...

STATE_JSON is sw-ns's state file (dns.accounts gives each DNS instance's own
uid); PREFIX... are the competition prefixes, IPv4 and IPv6. At least one
of EACH family is required: none at all, or a family with none, is a FAIL
(reason unknown_input:no_prefix | no_v4_prefix | no_v6_prefix), never a PASS.

The invariant, over EVERY rule in EVERY chain of the table, any uid, any
l4proto, ip and ip6:
  (1) no accept rule can admit a packet whose destination is inside a
      competition prefix, except a rule whose daddr match is the named set
      @exec_comp_dns4 and whose skuid match is exactly exec's own uid; and
  (2) each DNS uid (agent, exec) has a drop rule keyed on it with no other
      match (every protocol, both families), so the chain policy can never
      admit that uid's packet.
A chain's accept policy is the fall-through for uids this table does not
fence; (2) is what makes it unreachable for the two it does.

FAIL CLOSED: an object, chain, expression, match key, operator or value shape
this checker does not model is a FAIL (reason unknown_*), never a skip. An
`oifname "lo"` match is the one destination-free confinement it accepts (a
packet out of lo is delivered on this host, never to an off-host resolver).
The one ct match it models is `ct state established` (s4e5 S2, the shipped
lo shape); it confines no destination. What lo then reaches on this host
(a local relay) is outside this checker's premise: the reach arms own it.

prints one VIOL line per violation, then
  DNS-INVARIANT verdict=PASS|FAIL rules=<n> chains=<n> violations=<n> reason=<first|none>
"""
import ipaddress
import json
import sys

COMP_SET = "exec_comp_dns4"
RULE_KEYS = {"family", "table", "chain", "handle", "expr", "comment", "index"}


class Unknown(Exception):
    pass


def nets(v, sets):
    """a daddr right-hand side as (named_set_or_None, [ip_network])"""
    if isinstance(v, str):
        if v.startswith("@"):
            name = v[1:]
            if name == COMP_SET:
                return name, None
            if name not in sets:
                raise Unknown("unknown_set:" + name)
            return name, [n for e in sets[name] for n in nets(e, sets)[1]]
        return None, [ipaddress.ip_network(v, strict=False)]
    if isinstance(v, dict) and set(v) == {"prefix"}:
        p = v["prefix"]
        return None, [ipaddress.ip_network("%s/%d" % (p["addr"], p["len"]), strict=False)]
    if isinstance(v, dict) and set(v) == {"range"}:
        a, b = (ipaddress.ip_address(x) for x in v["range"])
        return None, list(ipaddress.summarize_address_range(a, b))
    if isinstance(v, dict) and set(v) == {"set"}:
        out = []
        for e in v["set"]:
            n, l = nets(e, sets)
            if n is not None:
                raise Unknown("unknown_value:set_in_set")
            out += l
        return None, out
    raise Unknown("unknown_value:daddr")


def uids(v):
    if isinstance(v, int) and not isinstance(v, bool):
        return frozenset([v])
    if isinstance(v, dict) and set(v) == {"set"} and all(isinstance(x, int) and not isinstance(x, bool) for x in v["set"]):
        return frozenset(v["set"])
    raise Unknown("unknown_value:skuid")


def fams(v):
    m = {"ipv4": "ipv4", "ipv6": "ipv6"}
    vs = v["set"] if isinstance(v, dict) and set(v) == {"set"} else [v]
    if not all(isinstance(x, str) and x in m for x in vs):
        raise Unknown("unknown_value:nfproto")
    return frozenset(vs)


def parse_rule(expr, sets):
    r = {"uids": None, "fam": None, "d4": None, "d6": None, "lo": False, "other": False, "verdict": None}
    for e in expr:
        if r["verdict"] is not None:
            raise Unknown("unknown_expr:after_verdict")
        if not isinstance(e, dict) or len(e) != 1:
            raise Unknown("unknown_expr:shape")
        (k, body), = e.items()
        if k in ("accept", "drop"):
            if body is not None:
                raise Unknown("unknown_expr:" + k)
            r["verdict"] = k
            continue
        if k == "counter":
            continue
        if k != "match":
            raise Unknown("unknown_expr:" + k)
        if set(body) != {"op", "left", "right"}:
            raise Unknown("unknown_op:%s" % body.get("op"))
        L, R = body["left"], body["right"]
        if isinstance(L, dict) and set(L) == {"ct"}:
            # s4e5 S2: the ONE ct match modelled is the shipped lo shape's
            # `ct state established` (op in, that single value). It confines
            # no destination and narrows a drop, so it counts as `other`;
            # any other ct key, operator or state value fails closed.
            if L["ct"] != {"key": "state"}:
                raise Unknown("unknown_match:ct")
            if body["op"] != "in":
                raise Unknown("unknown_op:ct:%s" % body["op"])
            if R != "established":
                raise Unknown("unknown_value:ct_state")
            r["other"] = True
            continue
        if body["op"] != "==":
            raise Unknown("unknown_op:%s" % body.get("op"))
        if isinstance(L, dict) and set(L) == {"meta"} and set(L["meta"]) == {"key"}:
            key = L["meta"]["key"]
            if key == "skuid":
                u = uids(R)
                r["uids"] = u if r["uids"] is None else r["uids"] & u
            elif key == "nfproto":
                f = fams(R)
                r["fam"] = f if r["fam"] is None else r["fam"] & f
            elif key == "l4proto":
                r["other"] = True
            elif key == "oifname":
                if R == "lo":
                    r["lo"] = True
                elif isinstance(R, str):
                    r["other"] = True        # any other interface confines nothing
                else:
                    raise Unknown("unknown_value:oifname")
            else:
                raise Unknown("unknown_match:meta." + str(key))
        elif isinstance(L, dict) and set(L) == {"payload"}:
            p = L["payload"]
            proto, field = p.get("protocol"), p.get("field")
            if set(p) != {"protocol", "field"}:
                raise Unknown("unknown_match:payload")
            if field == "daddr" and proto in ("ip", "ip6"):
                n, l = nets(R, sets)
                fam = "ipv4" if proto == "ip" else "ipv6"
                if l is not None and any(x.version != (4 if proto == "ip" else 6) for x in l):
                    raise Unknown("unknown_value:daddr_family")
                slot = "d4" if proto == "ip" else "d6"
                if r[slot] is not None:
                    raise Unknown("unknown_match:two_daddr")
                r[slot] = (n, l)
                r["fam"] = frozenset([fam]) if r["fam"] is None else r["fam"] & {fam}
            elif field == "dport" and proto in ("th", "udp", "tcp"):
                r["other"] = True
            else:
                raise Unknown("unknown_match:payload.%s.%s" % (proto, field))
        else:
            raise Unknown("unknown_match:left")
    if r["verdict"] is None:
        raise Unknown("unknown_expr:no_verdict")
    return r


def check(doc, state, prefixes):
    acct = state["dns"]["accounts"]
    dns_uids = {k: int(acct[k]["uid"]) for k in ("agent", "exec")}
    comp = [ipaddress.ip_network(p, strict=False) for p in prefixes]
    comp4 = [n for n in comp if n.version == 4]
    comp6 = [n for n in comp if n.version == 6]
    # s4e5 D1-B: a family with no declared prefix would make every accept of
    # that family read clean (fail open on the documented CLI): FAIL closed
    if not comp:
        raise Unknown("unknown_input:no_prefix")
    if not comp4:
        raise Unknown("unknown_input:no_v4_prefix")
    if not comp6:
        raise Unknown("unknown_input:no_v6_prefix")
    viol, sets, chains, rules = [], {}, {}, []
    for o in doc.get("nftables", []):
        if not isinstance(o, dict) or len(o) != 1:
            raise Unknown("unknown_object:shape")
        (k, b), = o.items()
        if k in ("metainfo", "table"):
            continue
        if k == "set":
            if b.get("name") == COMP_SET and b.get("type") != "ipv4_addr":
                raise Unknown("unknown_value:comp_set_type")
            if set(b.get("flags", [])) - {"interval", "constant"}:
                raise Unknown("unknown_value:set_flags")
            sets[b["name"]] = b.get("elem", [])
        elif k == "chain":
            if b.get("hook") != "output" or b.get("type") != "filter":
                raise Unknown("unknown_chain:%s" % b.get("name"))
            if b.get("policy") not in ("accept", "drop"):
                raise Unknown("unknown_chain:policy")
            chains[b["name"]] = b
        elif k == "rule":
            if set(b) - RULE_KEYS:
                raise Unknown("unknown_rule_key:" + ",".join(sorted(set(b) - RULE_KEYS)))
            rules.append(b)
        else:
            raise Unknown("unknown_object:" + k)
    if COMP_SET not in sets:
        viol.append(("-", "comp_set_missing"))
    final = {k: False for k in dns_uids}
    for b in rules:
        if b.get("chain") not in chains:
            raise Unknown("unknown_chain:%s" % b.get("chain"))
        r = parse_rule(b["expr"], sets)
        h = b.get("handle")
        if r["uids"] is not None and not r["uids"]:
            continue                                  # matches no uid at all
        if r["fam"] is not None and not r["fam"]:
            continue                                  # ip and ip6 at once: matches nothing
        if r["verdict"] == "drop":
            if r["fam"] is None and r["d4"] is None and r["d6"] is None and not r["lo"] and not r["other"]:
                for k, u in dns_uids.items():
                    if r["uids"] is None or u in r["uids"]:
                        final[k] = True
            continue
        if r["lo"]:
            continue                                  # local delivery only
        fam = r["fam"] or frozenset(["ipv4", "ipv6"])
        if "ipv4" in fam:
            if r["d4"] is None:
                viol.append((h, "v4_any_destination"))
            elif r["d4"][0] == COMP_SET:
                if r["uids"] != frozenset([dns_uids["exec"]]):
                    viol.append((h, "comp_set_not_exec_uid:%s" % (sorted(r["uids"]) if r["uids"] else "any")))
            elif any(a.overlaps(c) for a in r["d4"][1] for c in comp4):
                viol.append((h, "comp_v4_destination"))
        if "ipv6" in fam:
            if r["d6"] is None:
                viol.append((h, "v6_any_destination"))
            elif any(a.overlaps(c) for a in r["d6"][1] for c in comp6):
                viol.append((h, "comp_v6_destination"))
    for k, ok in final.items():
        if not ok:
            viol.append(("-", "no_final_drop:" + k))
    return viol, len(rules), len(chains)


def main():
    state = json.load(open(sys.argv[1]))
    try:
        doc = json.loads(sys.stdin.read())
        viol, nr, nc = check(doc, state, sys.argv[2:])
    except Unknown as e:
        print("DNS-INVARIANT verdict=FAIL rules=0 chains=0 violations=1 reason=%s" % e)
        return 1
    except (ValueError, KeyError, TypeError, AttributeError) as e:
        print("DNS-INVARIANT verdict=FAIL rules=0 chains=0 violations=1 reason=unknown_input:%s" % type(e).__name__)
        return 1
    if nr == 0 or nc == 0:
        viol.append(("-", "empty_table"))
    for h, why in viol:
        print("VIOL handle=%s why=%s" % (h, why))
    print("DNS-INVARIANT verdict=%s rules=%d chains=%d violations=%d reason=%s" % (
        "FAIL" if viol else "PASS", nr, nc, len(viol), viol[0][1] if viol else "none"))
    return 1 if viol else 0


if __name__ == "__main__":
    sys.exit(main())

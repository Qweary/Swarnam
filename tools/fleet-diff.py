#!/usr/bin/env python3
"""
fleet-diff.py — turn a fleet of per-team probes into a differencing finding.

WHY THIS EXISTS
    Every one of the 2026 season's best teaching findings was a differencing
    finding — "0 of 32 teams detected in 5.5 hours", "1 of 32 after 12 min" —
    and every one was reconstructed retroactively from PCAP after the event was
    over. The swarm already generates those observations and then dissolves
    them into prose. This reads the ledger that stops them dissolving.

    "28 of 30 teams never changed the root password" is a quantified,
    defensible, organizer-presentable statement. It is also just a groupby.

STDLIB ONLY. Reads; never writes.

Exit: 0 ok · 2 ledger problem · 3 usage
"""
import argparse
import os
import sys
from collections import defaultdict, Counter
from difflib import SequenceMatcher

DEFAULT = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       os.pardir, "coordination", "fleet", "FLEET-OBSERVATIONS.tsv")

# A team is "vulnerable to this probe" if it EVER succeeded, so SUCCESS wins any
# collision. After that, the more informative observation wins. REMEDIATED
# outranks DENIED because "it worked, then stopped" is a finding about the team's
# response; a bare DENIED is not.
PRECEDENCE = ["SUCCESS", "REMEDIATED", "DENIED", "FILTERED", "NOTPRESENT", "ERROR"]
KNOWN = set(PRECEDENCE)


def load(path):
    if not os.path.exists(path):
        print(f"fleet-diff: ledger not found: {path}", file=sys.stderr)
        print("fleet-diff: copy coordination/fleet/FLEET-OBSERVATIONS.template.tsv "
              "to FLEET-OBSERVATIONS.tsv and start appending.", file=sys.stderr)
        sys.exit(2)
    rows, problems = [], []
    for n, raw in enumerate(open(path, encoding="utf-8"), 1):
        line = raw.rstrip("\n")
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        f = line.split("\t")
        if f[0].strip() == "timestamp":
            continue                                    # header
        if len(f) < 5:
            problems.append(f"line {n}: {len(f)} field(s), need >=5 "
                            f"(is it TAB separated?)")
            continue
        ts, team, host, probe, result = (x.strip() for x in f[:5])
        detail = f[5].strip() if len(f) > 5 else ""
        if result not in KNOWN:
            problems.append(f"line {n}: result {result!r} is not in the canonical "
                            f"vocabulary {sorted(KNOWN)} — it will not group")
        if not team or not probe:
            problems.append(f"line {n}: empty team or probe_id")
            continue
        rows.append((ts, team, host, probe, result, detail))
    return rows, problems


def collapse(rows):
    """One result per (team, probe). Returns {probe: {team: (result, host, ts)}}"""
    best = defaultdict(dict)
    for ts, team, host, probe, result, _d in rows:
        cur = best[probe].get(team)
        rank = PRECEDENCE.index(result) if result in KNOWN else len(PRECEDENCE)
        if cur is None or rank < cur[3]:
            best[probe][team] = (result, host, ts, rank)
    return {p: {t: v[:3] for t, v in d.items()} for p, d in best.items()}


def drift_pairs(probes, threshold=0.82):
    """Near-identical probe_ids are the one thing that defeats this ledger."""
    out = []
    ps = sorted(probes)
    for i, a in enumerate(ps):
        for b in ps[i + 1:]:
            if SequenceMatcher(None, a, b).ratio() >= threshold:
                out.append((a, b))
    return out


def main():
    ap = argparse.ArgumentParser(prog="fleet-diff.py")
    ap.add_argument("ledger", nargs="?", default=DEFAULT)
    ap.add_argument("--min-teams", type=int, default=3,
                    help="below this a probe_id is reported SUSPECT-ID (default 3)")
    ap.add_argument("--probe", help="only this probe_id")
    a = ap.parse_args()

    rows, problems = load(a.ledger)
    print(f"FLEET-DIFF  ledger={a.ledger}")
    print(f"            {len(rows)} observation(s)")
    if not rows:
        print("\nNO OBSERVATIONS. The ledger parsed cleanly and is empty — that is "
              "not an error, and it is also not a finding.")
        for p in problems:
            print(f"  LEDGER-WARN {p}")
        sys.exit(0)

    by_probe = collapse(rows)
    teams_all = sorted({r[1] for r in rows})
    print(f"            {len(teams_all)} team(s): {', '.join(teams_all)}")
    print(f"            {len(by_probe)} distinct probe_id(s)\n")

    for p in problems:
        print(f"  LEDGER-WARN {p}")
    for x, y in drift_pairs(by_probe.keys()):
        print(f"  ⚠ DRIFT?    {x!r} and {y!r} are near-identical. If they are the "
              f"same probe, the grouping is SPLIT and the finding is being halved.")
    if problems or drift_pairs(by_probe.keys()):
        print()

    order = sorted(by_probe, key=lambda p: (-len(by_probe[p]), p))
    for probe in order:
        if a.probe and probe != a.probe:
            continue
        per_team = by_probe[probe]
        n = len(per_team)
        counts = Counter(r for r, _h, _t in per_team.values())
        summary = " | ".join(f"{k} {v}" for k, v in
                             sorted(counts.items(), key=lambda kv: -kv[1]))
        flag = f"   ⚠ SUSPECT-ID (only {n} team(s))" if n < a.min_teams else ""
        print(f"probe: {probe:<32} n={n:<4} {summary}{flag}")

        if len(counts) > 1:
            majority, mcount = counts.most_common(1)[0]
            devs = sorted(t for t, (r, _h, _t) in per_team.items() if r != majority)
            print(f"  majority {majority} ({mcount}/{n}); "
                  f"deviants ({len(devs)}): {' '.join(devs)}")
            for t in devs:
                r, h, _ts = per_team[t]
                print(f"    {t:<6} {r:<11} {h}")
        else:
            only = next(iter(counts))
            if n < a.min_teams:
                print(f"  all {n} team(s) {only} — NOT a fleet finding; too few "
                      f"teams to differ against. Check for a probe_id typo first.")
            else:
                print(f"  UNIFORM — all {n} team(s) {only}."
                      f"{' A fleet-wide finding.' if only in ('SUCCESS', 'DENIED') else ''}")
        print()

    # A SUSPECT-ID probe must NEVER produce a paste-ready teaching line: that is
    # precisely how a probe_id typo gets published as a finding.
    succ, held = [], []
    for p, d in by_probe.items():
        s_n = sum(1 for r, _h, _t in d.values() if r == "SUCCESS")
        if not s_n:
            continue
        (succ if len(d) >= a.min_teams else held).append((p, s_n, len(d)))
    if succ:
        print("TEACHING LINES (paste-ready):")
        for p, s_n, n in sorted(succ, key=lambda x: -x[1] / x[2]):
            print(f"  {s_n} of {n} teams were vulnerable to {p}")
    if held:
        print("\nWITHHELD — too few teams to be a finding (resolve the probe_id first):")
        for p, s_n, n in sorted(held):
            print(f"  {p}: {s_n}/{n}")
    sys.exit(0)


if __name__ == "__main__":
    try:
        main()
    except BrokenPipeError:
        os._exit(0)

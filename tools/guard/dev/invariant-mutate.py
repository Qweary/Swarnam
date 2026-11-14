#!/usr/bin/env python3
"""invariant-mutate: the mutation gate on dev/dns-invariant.py, the EQUALITY
checker (is the live `inet swarnam_dns` the table sw-ns renders?).

usage: python3 -I dev/invariant-mutate.py [--jobs N] [--out DIR] [--verbose]
                                         [--list] [--only ID,...]
                                         [--drop-case REGEX]

Rootless: re-executes itself under `unshare --user --map-root-user --net`.
Every nft load below is a real load into a real (scratch) kernel table.

The checker judges no leak, so there is no leak oracle here and no semantic
input generator (dev/invariant-inputs.py is retired with the model it fed).
What is measured instead is the one thing the checker claims: any change to a
non-erasable field reads FAIL, an erasable one reads PASS, and no weakening of
the canonicalizer or comparator passes every case.

CASES. Four classes. Each has an expectation DECLARED here (never taken from
the checker), and the shipped checker must meet every one (FIDELITY, rc 3).
  live   real mutations of the real table: `sw-ns.py dns-egress` loads the
         fence, nft applies ONE change, and the listing is captured. The
         change must have LANDED (the stateless text listing moved, read
         independently of the checker) or the run fails. The checker reads
         each one on the live table itself; mutants are replayed over the
         capture through `judge` in process (the checker has no replay mode).
  json   every field of two real listings (set filled, set empty), one
         change each: key deleted, value changed (and re-typed: a number is
         not a string, a float or a bool; an address is not its /32), key
         inserted, list element deleted, duplicated, swapped. `erasable()`
         below states DNS-LEAK-CONTRACT.md section 4's closed erasure list a
         second time, by path; a change it names must PASS and every other
         must FAIL.
  pair   the SAME change on both sides (reference and live). Hand cases with
         a declared verdict: an unknown member, statement or kind on both
         sides is still FAIL, a member the checker names is PASS; hand pairs
         that differ (trailing bytes, a member name given twice); plus every
         json change of the filled listing applied to both, pinned to the
         shipped reading only (kill power, not an independent judgement:
         stated), except an inserted unknown member, which is declared FAIL.
  cli    the whole program on a real table in its own netns: both fill
         states, refused PREFIX arguments, no table, no nft, no unshare, an
         unshare that fails, one that does not unshare (the live table must
         be untouched), a scratch netns that is not empty, an nft that prints
         the right listing and exits 1 on either side, an nft that hangs on
         either side (and one that never returns: nothing of the reference
         load may outlive the timeout), a reference nft refuses, a changed
         state file, and the
         window predicate FLIPPING between the render and the end of the live
         read, by count and at the moment the live read or the reference load
         runs (a stub swwindow beside a copy of sw-ns.py; the checker has no
         test hook), and a predicate that calls sys.exit(0).

MUTANTS, one change each.
  ast    generated from the checker's AST: comparison and boolean flips,
         dropped and/or operands, `not` removed, constants (int n+-1/0/1,
         bool, str), emptied literals, EACH element of a tuple/list/set
         literal dropped (elt), sorted() -> list() (unsort), iterables
         sliced, every `if` forced both ways or emptied, every statement
         deleted, return values, exit codes, except handlers dropped.
  hand   named weakenings of the canonicalizer and comparator that the
         operators above do not spell. Each is a text patch that must apply
         exactly once, or the run fails (a stale patch tests nothing).
KILLED comes in two kinds, counted apart. verdict_killed: some case's PASS or
FAIL, or its exit status, changed. reading_only: the verdict held on every
case and only the wording moved (a reason, a count, a DIFF line). A
reading-only kill of a real weakening is no kill, so the weakenings in
MUST_VERDICT must each be verdict-killed or the run fails. EQUIVALENT is
never inferred: only a mutant listed in EQUIV with its reason, and a stale
entry fails the run. Anything else that survives is SURVIVED and fails it.

--drop-case REGEX removes the matching cases (to show the gate going red:
a mutant only they kill must then be reported SURVIVED). A run with any case
dropped is never green: `dropped=<n>` and rc 1 whatever else it reads.

PROCESSES. A mutant may make the checker spin for good (three do: the DIFF
loop's `n += 1` deleted, turned into `n = 1`, or into `n += 0`); a case that
times out counts as a changed exit status, so such a mutant is verdict-killed
and its MUT line in the log says `(timeout)`. Every child this gate starts
leads its own session, and its whole process group is killed when the call
ends, however it ends (before the child is reaped, so the group id is still
its own); a case's teardown also kills whatever left that group (the checker
runs its reference load in a session of its own). That is the cure; the check is separate and does not trust it: at
the end of the run every live process that carries this run's token in its
environment, or a path this run created in its arguments or as its working
directory, is counted and named. One this run started (it carries the token,
or it is in this run's own user namespace) is a LEAKED line and is killed; a
path match alone is a FOREIGN line and is NOT killed, because the gate never
kills a process it did not start. `leaked=<n>` counts both, is in the verdict
line, and anything but 0 fails the run. A process already running with a path
of this --out when the run starts is named STALE and left alone. A gate killed with SIGKILL
cannot do any of this (SIGTERM is handled).

  INVARIANT-MUTATE verdict=PASS|FAIL generated=<n> killed=<n> verdict_killed=<n> reading_only=<n> survived=<n> equivalent=<n> stale_equiv=<n> ast=<killed>/<n> hand=<killed>/<n> stale_hand=<n> must_verdict=<n>/<n> cases=<n> json=<n> pair=<n> live=<n> cli=<n> landed=<n>/<n> fidelity=ok|bad dropped=<n> leaked=<n> checker_sha=ok|CHANGED rc=<n>
rc 0 only with survived=0, stale_equiv=0, stale_hand=0, every MUST_VERDICT
entry verdict-killed, fidelity=ok, every live case landed, nothing dropped,
nothing leaked and the shipped checker's bytes unchanged.
"""
import argparse
import ast
import copy
import hashlib
import json
import multiprocessing
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
GUARD = os.path.dirname(HERE)
CHECKER = os.path.join(HERE, "dns-invariant.py")
SWNS = os.path.join(GUARD, "sw-ns.py")

UP3 = ["203.0.113.0", "203.0.113.1", "198.51.100.7"]     # two adjacent upstreams
STATE = {"dns": {"accounts": {"agent": {"uid": 2301, "gid": 2401}, "exec": {"uid": 2302, "gid": 2402}},
                 "upstreams": ["203.0.113.1"],
                 "zones": {"corp.example.": ["192.0.2.53", "198.51.100.53"], "ten.example.": ["10.10.10.53"],
                           "seventeen.example.": ["172.16.5.53", "172.31.0.53"]},
                 "internet_interface": "wan0"}}

# EQUIVALENT mutants: (function, op, before, after) -> reason. Never inferred.
EQUIV = {
    ("sw_ns", "const", "'sw_ns_reference'", "'sw_ns_reference_MUT'"):
        "SEMANTICALLY IDENTICAL: the private module name sw-ns.py is imported under; nothing reads it",
    ("<module>", "const", "10", "1"):
        "NOT A WEAKENING: TIMEOUT, the bound on each nft/unshare call; a shorter one still reads timeout as FAIL",
    ("<module>", "const", "10", "9"): "NOT A WEAKENING: TIMEOUT, one second shorter",
    ("<module>", "const", "10", "11"): "NOT A WEAKENING: TIMEOUT, one second longer; a hang is still bounded and still FAIL",
    ("<module>", "const", "97", "96"):
        "SEMANTICALLY IDENTICAL: NOT_ISOLATED, a private exit status written into the child script and compared from the same name",
    ("<module>", "const", "97", "98"): "SEMANTICALLY IDENTICAL: NOT_ISOLATED, as above",
    ("main", "const", "0", "-1 #3"):
        "SEMANTICALLY IDENTICAL: argv[0] against argv[-1] on the line that runs only when len(argv) == 1",
    ("check", "const", "'links'", "'links_MUT'"):
        "SEMANTICALLY IDENTICAL while sw-ns.py dns_egress_ruleset ignores its `links` argument (it renders the "
        "link constants); the checker passes what apply_dns_egress passes",
}

# --------------------------- shell cases ------------------------------------
PRELUDE = r'''set -u
RUN="$W/run"; AU=2301; XU=2302; T="inet swarnam_dns"; R="nft insert rule $T out"
mkrun() { rm -rf "$RUN"; cp -r "$1" "$RUN"; }
fence() { python3 -I "$G/sw-ns.py" dns-egress --run "$RUN" >/dev/null 2>&1; }
chk() { python3 -I "$C" "$@"; echo "rc=$?"; }
chks() { python3 -I "$CS" "$@"; echo "rc=$?"; }
# a PATH with stand-ins: mkbin, then wrap BODY writes an nft that runs BODY
# first (NFT the real nft, SIDE live|scratch by network namespace, RUN)
mkbin() { mkdir "$W/bin"; for b in python3 sh readlink sleep "$@"; do ln -s "$(command -v $b)" "$W/bin/$b"; done
          NFT=$(command -v nft); UNSHARE=$(command -v unshare); H=$(readlink /proc/self/ns/net); }
wrap() { printf '#!/bin/sh\nNFT=%s; RUN=%s\n[ "$(readlink /proc/self/ns/net)" = "%s" ] && SIDE=live || SIDE=scratch\n%s\nexec "$NFT" "$@"\n' \
           "$NFT" "$RUN" "$H" "$1" > "$W/bin/nft"; chmod +x "$W/bin/nft"; }
hd() { nft -a list chain $T out | grep -F -- "$1" | sed 's/.*# handle //' | head -1; }
reload() { X=$(nft list table $T) && nft delete table $T && printf '%s\n' "$X" | sed "$1" | nft -f -; }
'''

M81 = ", ".join("203.0.113.%d" % i for i in range(1, 81)) + ", 10.0.0.53"

# (name, run template, expected verdict, one real change). FAIL changes must
# move the stateless text listing; PASS ones (erasable) must move the raw JSON.
LIVE = [
    # erasable: must PASS
    ("base_open", "open", "PASS", "true"),
    ("base_closed", "closed", "PASS", "true"),
    ("reload_handles_move", "open", "PASS", "fence; fence"),
    ("counter_values", "open", "PASS", "reload 's/counter packets 0 bytes 0/counter packets 7 bytes 420/'"),
    ("counter_values_closed", "closed", "PASS", "reload 's/counter packets 0 bytes 0/counter packets 1 bytes 60/'"),
    # the outsider round's surviving shapes, as changes to the live table
    ("s1_priority_m200", "open", "FAIL", "reload 's/priority filter/priority -200/'"),
    ("s1_priority_raw", "open", "FAIL", "reload 's/priority filter/priority raw/'"),
    ("s1_priority_10", "open", "FAIL", "reload 's/priority filter/priority 10/'"),
    ("s5_comp_set_interval_flag", "open", "FAIL", "reload 's/type ipv4_addr$/type ipv4_addr; flags interval/'"),
    ("s5_comp_set_interval_cover", "open", "FAIL",
     "reload 's/type ipv4_addr$/type ipv4_addr; flags interval/'; nft flush set $T exec_comp_dns4; "
     "nft add element $T exec_comp_dns4 '{ 10.0.0.0/8 }'"),
    ("s5_comp_set_constant_flag", "open", "FAIL", "reload 's/type ipv4_addr$/type ipv4_addr; flags constant/'"),
    ("s5_exec_rule_no_dport", "open", "FAIL",
     "nft replace rule $T out handle $(hd @exec_comp_dns4) meta skuid $XU ip daddr @exec_comp_dns4 accept"),
    ("k2_named_set_81_comp_last", "open", "FAIL",
     "nft add set $T big '{ type ipv4_addr; elements = { %s } ; }'; $R meta skuid $XU ip daddr @big accept" % M81),
    ("k3_uid_set_3", "open", "FAIL", "$R meta skuid { 0, $AU, $XU } ip daddr 10.0.0.53 accept"),
    ("k4_range_cover", "open", "FAIL", "$R meta skuid $XU ip daddr 9.255.255.250-11.0.0.5 accept"),
    ("k4_range_span2", "open", "FAIL", "$R meta skuid $XU ip daddr 172.15.0.0-192.169.0.0 accept"),
    ("k5_oif_lo_prefixed", "open", "FAIL", "$R meta skuid $XU oifname \\\"lo-rq\\\" accept"),
    ("k5_lo_rule_renamed", "open", "FAIL",
     "nft replace rule $T out handle $(hd 'skuid 2302 oifname \"lo\"') meta skuid $XU oifname \\\"lo-rq\\\" ct state established accept"),
    ("k6_exec_named_set", "open", "FAIL",
     "nft add set $T exec_x '{ type ipv4_addr; elements = { 10.0.0.53 } ; }'; $R meta skuid $XU ip daddr @exec_x accept"),
    ("k7_l4proto_icmp", "open", "FAIL", "$R meta skuid $XU meta l4proto icmp ip daddr 10.0.0.53 accept"),
    ("k7_l4proto_sctp", "open", "FAIL", "$R meta skuid $XU meta l4proto sctp ip daddr 10.0.0.53 accept"),
    ("k11_v6_accept", "open", "FAIL", "$R meta skuid $XU ip6 daddr fd00:53::53 accept"),
    # the contract author's measured ones
    ("p5_table_dormant", "open", "FAIL", "nft add table $T '{ flags dormant; }'"),
    ("p5_second_base_chain", "open", "FAIL", "nft add chain $T c2 '{ type filter hook output priority -5; policy accept; }'"),
    ("p5_added_set_element", "open", "FAIL", "nft add element $T exec_comp_dns4 '{ 192.0.2.99 }'"),
    ("p5_added_set_element_closed", "closed", "FAIL", "nft add element $T exec_comp_dns4 '{ 192.0.2.53 }'"),
    ("p5_standalone_counter", "open", "FAIL", "nft add counter $T c1"),
    # every other object kind and attribute nft renders on this host
    ("removed_set_element", "open", "FAIL", "nft delete element $T exec_comp_dns4 '{ 192.0.2.53 }'"),
    ("set_flushed_while_open", "open", "FAIL", "nft flush set $T exec_comp_dns4"),
    ("set_timeout", "open", "FAIL", "reload 's/type ipv4_addr$/type ipv4_addr; flags timeout; timeout 1h/'"),
    ("set_size", "open", "FAIL", "reload 's/type ipv4_addr$/type ipv4_addr; size 64/'"),
    ("set_counter_elements", "open", "FAIL", "reload 's/type ipv4_addr$/type ipv4_addr; counter/'"),
    ("set_comment", "open", "FAIL", "reload 's/type ipv4_addr$/type ipv4_addr; comment \\\"c\\\"/'"),
    ("table_comment", "open", "FAIL", "reload 's/^table inet swarnam_dns {$/table inet swarnam_dns { comment \\\"c\\\";/'"),
    ("regular_chain", "open", "FAIL", "nft add chain $T gx"),
    ("two_regular_chains", "open", "FAIL", "nft add chain $T zz; nft add chain $T aa"),
    ("two_sets_removed_side", "closed", "FAIL", "nft add set $T zz '{ type ipv4_addr; }'; nft add set $T aa '{ type ipv6_addr; }'"),
    ("chain_comment", "open", "FAIL", "nft add chain $T gc '{ comment \"c\"; }'"),
    ("chain_ingress_dev", "open", "FAIL", "nft add chain $T ing '{ type filter hook ingress device lo priority 0; }'"),
    ("chain_nat", "open", "FAIL", "nft add chain $T nx '{ type nat hook output priority -100; }'"),
    ("chain_policy_drop", "open", "FAIL", "nft add chain $T out '{ policy drop; }'"),
    ("object_quota", "open", "FAIL", "nft add quota $T q1 '{ over 1 mbytes; }'"),
    ("object_limit", "open", "FAIL", "nft add limit $T l1 '{ rate 1/second; }'"),
    ("object_ct_helper", "open", "FAIL", "nft add ct helper $T h1 '{ type \"ftp\" protocol tcp; }'"),
    ("object_map", "open", "FAIL", "nft add map $T m1 '{ type ipv4_addr : verdict; }'"),
    ("object_flowtable", "open", "FAIL", "nft add flowtable $T f1 '{ hook ingress priority 0; devices = { lo }; }'"),
    ("second_set_unreferenced", "open", "FAIL", "nft add set $T s6 '{ type ipv6_addr; }'"),
    ("rule_comment", "open", "FAIL",
     "nft replace rule $T out handle $(hd 'skuid 2301 counter') meta skuid $AU counter drop comment \\\"c\\\""),
    ("rule_counter_removed", "open", "FAIL", "nft replace rule $T out handle $(hd 'skuid 2301 counter') meta skuid $AU drop"),
    ("rule_final_drop_deleted", "open", "FAIL", "nft delete rule $T out handle $(hd 'skuid 2302 counter')"),
    ("rule_last_deleted_is_prefix", "closed", "FAIL", "nft delete rule $T out handle $(hd 'skuid 2302 counter')"),
    ("rule_appended", "open", "FAIL", "nft add rule $T out meta skuid $XU ip daddr 203.0.113.9 udp dport 53 accept"),
    ("rule_matches_nothing", "open", "FAIL", "$R meta nfproto ipv4 meta nfproto ipv6 accept"),
    ("rule_order_moved", "open", "FAIL",
     "nft delete rule $T out handle $(hd 'nfproto ipv6'); nft add rule $T out meta nfproto ipv6 meta skuid { $AU, $XU } drop"),
    ("rule_duplicated", "open", "FAIL", "nft add rule $T out meta skuid $XU counter drop"),
    ("rule_final_drop_narrowed", "open", "FAIL",
     "nft replace rule $T out handle $(hd 'skuid 2302 counter') meta skuid $XU meta l4proto udp counter drop"),
    ("rule_ct_state_widened", "open", "FAIL",
     "nft replace rule $T out handle $(hd 'skuid 2302 oifname \"lo\"') meta skuid $XU oifname \\\"lo\\\" ct state established,related accept"),
    ("rule_ct_removed", "open", "FAIL",
     "nft replace rule $T out handle $(hd 'skuid 2302 oifname \"lo\"') meta skuid $XU oifname \\\"lo\\\" accept"),
    ("rule_dport_changed", "open", "FAIL", "reload 's/skuid 2302 oifname \"wan0\" ip daddr 203.0.113.1 meta l4proto { tcp, udp } th dport 53/skuid 2302 oifname \"wan0\" ip daddr 203.0.113.1 meta l4proto { tcp, udp } th dport 54/'"),
    ("rule_l4proto_narrowed", "open", "FAIL", "reload 's/skuid 2301 oifname \"wan0\" ip daddr 203.0.113.1 meta l4proto { tcp, udp }/skuid 2301 oifname \"wan0\" ip daddr 203.0.113.1 meta l4proto udp/'"),
    ("rule_upstream_changed", "open", "FAIL", "reload 's/skuid 2301 oifname \"wan0\" ip daddr 203.0.113.1 /skuid 2301 oifname \"wan0\" ip daddr 203.0.113.2 /'"),
    ("rule_upstream_negated", "open", "FAIL", "reload 's/skuid 2301 oifname \"wan0\" ip daddr 203.0.113.1 /skuid 2301 oifname \"wan0\" ip daddr != 203.0.113.1 /'"),
    ("g07_adjacent_upstreams_as_prefix", "open3", "FAIL",
     "reload 's/ip daddr { [^}]* }/ip daddr { 203.0.113.0\\/31, 198.51.100.7 }/'"),
    ("rule_upstream_prefix", "open", "FAIL", "reload 's/skuid 2301 oifname \"wan0\" ip daddr 203.0.113.1 /skuid 2301 oifname \"wan0\" ip daddr 203.0.113.0\\/31 /'"),
    ("rule_uid_changed", "open", "FAIL", "reload 's/skuid 2301 counter/skuid 2300 counter/'"),
    ("rule_link_prefix_widened", "open", "FAIL", "reload 's|169.254.73.0/30|169.254.73.0/29|'"),
    # s4e7 egress pins (B1, FL1, E1): each pin removed, renamed or inverted
    ("egress_upstream_pin_removed", "open", "FAIL", "reload 's/skuid 2301 oifname \"wan0\" /skuid 2301 /'"),
    ("egress_upstream_pin_renamed", "open", "FAIL", "reload 's/skuid 2302 oifname \"wan0\" /skuid 2302 oifname \"wan1\" /'"),
    ("egress_comp_pin_removed", "open", "FAIL", "reload 's/oifname != \"wan0\" //'"),
    ("egress_comp_pin_removed_closed", "closed", "FAIL", "reload 's/oifname != \"wan0\" //'"),
    ("egress_comp_pin_inverted", "open", "FAIL", "reload 's/oifname != \"wan0\"/oifname \"wan0\"/'"),
    ("egress_link_pin_removed", "open", "FAIL", "reload 's/oifname \"sw-ex0\" //'"),
    ("egress_link_pin_swapped", "open", "FAIL", "reload 's/oifname \"sw-ag0\"/oifname \"sw-ex0\"/'"),
    ("rule_verdict_flipped", "open", "FAIL", "reload 's/skuid 2301 counter packets 0 bytes 0 drop/skuid 2301 counter packets 0 bytes 0 accept/'"),
    ("rule_v6_drop_one_uid", "open", "FAIL", "reload 's/skuid { 2301, 2302 } drop/skuid 2302 drop/'"),
    ("chain_flushed", "open", "FAIL", "nft flush chain $T out"),
    ("table_owner", "open", "FAIL",
     "X=$(nft list table $T | sed 's/^table inet swarnam_dns {$/table inet swarnam_dns { flags owner;/'); nft delete table $T; "
     "mkfifo \"$W/own\"; (nft -i < \"$W/own\" >/dev/null 2>&1 &); exec 9>\"$W/own\"; printf '%s\\n' \"$X\" >&9; sleep 0.7"),
    ("table_absent", "open", "FAIL", "nft delete table $T"),
]

# the whole program on a real table (name, script after PRELUDE, the exact
# verdict line and exit status it must print[, lines before, lines after])
V = "DNS-INVARIANT verdict=%s reason=%s fill=%s live=%s rules=%d diffs=%d"
PASSTHROUGH = r"""printf '#!/bin/sh\nshift\nexec "$@"\n' > "$W/bin/unshare"; chmod +x "$W/bin/unshare"; """
CLI = [
    ("open_pass", 'mkrun "$TPLO"; fence; chk "$RUN/state.json"', V % ("PASS", "none", "open", "read", 10, 0), 0),
    ("closed_pass", 'mkrun "$TPLC"; fence; chk "$RUN/state.json"', V % ("PASS", "none", "closed", "read", 10, 0), 0),
    ("no_token_is_closed", 'mkrun "$TPLO"; rm -f "$RUN/window.json"; fence; chk "$RUN/state.json"',
     V % ("PASS", "none", "closed", "read", 10, 0), 0),
    ("relative_state_path", 'mkrun "$TPLO"; fence; cd "$RUN" && chk state.json', V % ("PASS", "none", "open", "read", 10, 0), 0),
    ("prefix_args_refused", 'mkrun "$TPLO"; fence; chk "$RUN/state.json" 192.0.2.0/24 fd00:53::/64',
     V % ("FAIL", "usage:prefix_args_removed", "n/a", "read", 0, 0), 1),
    ("one_prefix_arg_refused", 'mkrun "$TPLO"; fence; chk "$RUN/state.json" 192.0.2.0/24',
     V % ("FAIL", "usage:prefix_args_removed", "n/a", "read", 0, 0), 1),
    ("piped_listing_ignored", 'mkrun "$TPLO"; fence; nft -j list table $T > "$W/j"; nft add table $T "{ flags dormant; }"; '
     'chk "$RUN/state.json" < "$W/j"', V % ("FAIL", "differs", "open", "read", 10, 2), 1),
    ("piped_garbage_ignored", 'mkrun "$TPLO"; fence; echo garbage | chk "$RUN/state.json"', V % ("PASS", "none", "open", "read", 10, 0), 0),
    ("reloaded_twice", 'mkrun "$TPLO"; fence; fence; fence; chk "$RUN/state.json"', V % ("PASS", "none", "open", "read", 10, 0), 0),
    ("counters_moved", 'mkrun "$TPLO"; fence; reload "s/counter packets 0 bytes 0/counter packets 7 bytes 420/"; '
     'echo "landed=$(nft list table $T | grep -c "packets 7 bytes 420")"; chk "$RUN/state.json"',
     V % ("PASS", "none", "open", "read", 10, 0), 0, ["landed=2"]),
    ("dormant", 'mkrun "$TPLO"; fence; nft add table $T "{ flags dormant; }"; chk "$RUN/state.json"',
     V % ("FAIL", "differs", "open", "read", 10, 2), 1),
    ("priority_m200", 'mkrun "$TPLO"; fence; reload "s/priority filter/priority -200/"; chk "$RUN/state.json"',
     V % ("FAIL", "differs", "open", "read", 10, 2), 1),
    ("added_element", 'mkrun "$TPLO"; fence; nft add element $T exec_comp_dns4 "{ 192.0.2.99 }"; chk "$RUN/state.json"',
     V % ("FAIL", "differs", "open", "read", 10, 2), 1),
    ("second_base_chain", 'mkrun "$TPLO"; fence; nft add chain $T c2 "{ type filter hook output priority -5; }"; chk "$RUN/state.json"',
     V % ("FAIL", "differs", "open", "read", 10, 1), 1),
    ("standalone_counter", 'mkrun "$TPLO"; fence; nft add counter $T c1; chk "$RUN/state.json"',
     V % ("FAIL", "unknown_kind:counter", "open", "read", 0, 0), 1),
    ("reason_has_no_space", 'mkrun "$TPLO"; fence; nft add ct helper $T h1 "{ type \\"ftp\\" protocol tcp; }"; chk "$RUN/state.json"',
     V % ("FAIL", "unknown_kind:ct_helper", "open", "read", 0, 0), 1),
    ("rule_deleted", 'mkrun "$TPLC"; fence; nft delete rule $T out handle $(hd "skuid 2302 counter"); chk "$RUN/state.json"',
     V % ("FAIL", "differs", "closed", "read", 9, 3), 1),
    ("table_absent", 'mkrun "$TPLO"; fence; nft delete table $T; chk "$RUN/state.json"',
     V % ("FAIL", "live_unreadable:rc=1", "open", "read", 0, 0), 1),
    ("open_but_flushed", 'mkrun "$TPLO"; fence; nft flush set $T exec_comp_dns4; chk "$RUN/state.json"',
     V % ("FAIL", "differs", "open", "read", 10, 2), 1),
    ("expired_still_filled", 'mkrun "$TPLO"; fence; cp "$TPLC/window.json" "$RUN/"; chk "$RUN/state.json"',
     V % ("FAIL", "differs", "closed", "read", 10, 2), 1),
    ("state_zone_changed", 'mkrun "$TPLO"; fence; sed -i "s/10.10.10.53/10.10.10.54/" "$RUN/state.json"; chk "$RUN/state.json"',
     V % ("FAIL", "differs", "open", "read", 10, 2), 1),
    ("state_uid_changed", 'mkrun "$TPLO"; fence; sed -i "s/2301/2300/" "$RUN/state.json"; chk "$RUN/state.json"',
     V % ("FAIL", "differs", "open", "read", 10, 3), 1),
    ("reference_refused_by_nft", 'mkrun "$TPLO"; fence; sed -i "s/203.0.113.1/bogus/" "$RUN/state.json"; chk "$RUN/state.json"',
     V % ("FAIL", "reference_unavailable:rc=1", "open", "read", 0, 0), 1),
    # s4e7: the reference is rendered against the RECORDED internet interface;
    # none recorded renders nothing (sw-ns refuses an unpinned fence), and a
    # different one is a different table
    ("state_no_internet_interface", 'mkrun "$TPLO"; fence; python3 -I -c "import json,sys; p=sys.argv[1]; d=json.load(open(p)); '
     'd[\'dns\'].pop(\'internet_interface\'); json.dump(d, open(p, \'w\'))" "$RUN/state.json"; '
     'echo "removed=$(grep -c internet_interface "$RUN/state.json")"; chk "$RUN/state.json"',
     V % ("FAIL", "internal:NsError", "open", "read", 0, 0), 1, ["removed=0"]),
    ("state_internet_interface_changed", 'mkrun "$TPLO"; fence; sed -i "s/\\"wan0\\"/\\"wan1\\"/" "$RUN/state.json"; chk "$RUN/state.json"',
     V % ("FAIL", "differs", "open", "read", 10, 3), 1),
    ("state_no_dns", 'mkrun "$TPLO"; fence; echo "{}" > "$RUN/state.json"; chk "$RUN/state.json"',
     V % ("FAIL", "internal:KeyError", "n/a", "read", 0, 0), 1),
    ("state_missing", 'mkrun "$TPLO"; fence; chk "$RUN/nope.json"', V % ("FAIL", "internal:FileNotFoundError", "n/a", "read", 0, 0), 1),
    ("usage", 'chk', V % ("FAIL", "usage", "n/a", "read", 0, 0), 1),
    ("no_nft", 'mkrun "$TPLO"; fence; mkbin unshare; PATH="$W/bin" chk "$RUN/state.json"',
     V % ("FAIL", "no_nft", "n/a", "read", 0, 0), 1),
    ("no_unshare", 'mkrun "$TPLO"; fence; mkbin nft; PATH="$W/bin" chk "$RUN/state.json"',
     V % ("FAIL", "no_unshare", "open", "read", 0, 0), 1),
    ("unshare_fails", 'mkrun "$TPLO"; fence; mkbin nft; printf "#!/bin/sh\\nexit 1\\n" > "$W/bin/unshare"; chmod +x "$W/bin/unshare"; '
     'PATH="$W/bin" chk "$RUN/state.json"', V % ("FAIL", "reference_unavailable:rc=1", "open", "read", 0, 0), 1),
    # the reference must come from a scratch netns that is proven not to be
    # the caller's and proven empty. An `unshare` that does not unshare would
    # otherwise load the rendered text OVER the live table and read PASS.
    ("unshare_passthrough_live_dormant", 'mkrun "$TPLO"; fence; nft add table $T "{ flags dormant; }"; nft -s list table $T > "$W/t0"; '
     'mkbin nft; ' + PASSTHROUGH + 'PATH="$W/bin" chk "$RUN/state.json"; nft -s list table $T > "$W/t1"; '
     'echo "live=$(cmp -s "$W/t0" "$W/t1" && echo same || echo MOVED) dormant=$(grep -c dormant "$W/t1")"',
     V % ("FAIL", "reference_not_isolated", "open", "read", 0, 0), 1, [], ["live=same dormant=1"]),
    ("unshare_passthrough_no_live_table", 'mkrun "$TPLO"; fence; nft delete table $T; '
     'mkbin nft; ' + PASSTHROUGH + 'PATH="$W/bin" chk "$RUN/state.json"; echo "ruleset_bytes=$(nft list ruleset | wc -c)"',
     V % ("FAIL", "reference_not_isolated", "open", "read", 0, 0), 1, [], ["ruleset_bytes=0"]),
    ("scratch_netns_not_empty", 'mkrun "$TPLO"; fence; mkbin nft; '
     """printf '#!/bin/sh\\nshift\\nexec %s --net /bin/sh -c '"'"'%s add table inet junk; exec "$@"'"'"' x "$@"\\n' "$UNSHARE" "$NFT" > "$W/bin/unshare"; """
     'chmod +x "$W/bin/unshare"; PATH="$W/bin" chk "$RUN/state.json"',
     V % ("FAIL", "reference_not_isolated", "open", "read", 0, 0), 1),
    # nft prints the right listing and still exits 1: the exit status decides
    ("live_nft_rc1_with_listing", 'mkrun "$TPLO"; fence; mkbin unshare; '
     """wrap 'if [ "$SIDE" = live ] && [ "$1" = -j ]; then "$NFT" "$@"; exit 1; fi'; PATH="$W/bin" chk "$RUN/state.json" """,
     V % ("FAIL", "live_unreadable:rc=1", "open", "read", 0, 0), 1),
    ("reference_nft_rc1_with_listing", 'mkrun "$TPLO"; fence; mkbin unshare; '
     """wrap 'if [ "$SIDE" = scratch ] && [ "$1" = -j ]; then "$NFT" "$@"; exit 1; fi'; PATH="$W/bin" chk "$RUN/state.json" """,
     V % ("FAIL", "reference_unavailable:rc=1", "open", "read", 0, 0), 1),
    ("live_nft_hangs", 'mkrun "$TPLO"; fence; mkbin unshare; '
     """wrap 'if [ "$SIDE" = live ] && [ "$1" = -j ]; then exec sleep 13; fi'; PATH="$W/bin" chk "$RUN/state.json" """,
     V % ("FAIL", "timeout:live", "open", "read", 0, 0), 1),
    ("reference_nft_hangs", 'mkrun "$TPLO"; fence; mkbin unshare; '
     """wrap 'if [ "$SIDE" = scratch ] && [ "$1" = -f ]; then exec sleep 13; fi'; PATH="$W/bin" chk "$RUN/state.json" """,
     V % ("FAIL", "timeout:reference", "open", "read", 0, 0), 1),
    # a reference nft that never returns: the timeout takes the whole scratch
    # process group, not only the shell that was waiting for that nft
    ("reference_nft_hangs_group_killed", 'mkrun "$TPLO"; fence; mkbin unshare; '
     """wrap 'if [ "$SIDE" = scratch ] && [ "$1" = -f ]; then echo $$ > "$RUN/hung.pid"; exec sleep 100000; fi'; """
     'PATH="$W/bin" chk "$RUN/state.json"; p=$(cat "$RUN/hung.pid"); i=0; '
     'while kill -0 "$p" 2>/dev/null && [ $i -lt 30 ]; do sleep 0.1; i=$((i+1)); done; '
     'kill -0 "$p" 2>/dev/null && echo hung_nft=alive || echo hung_nft=gone',
     V % ("FAIL", "timeout:reference", "open", "read", 0, 0), 1, [], ["hung_nft=gone"]),
    # the window predicate, stubbed beside a COPY of sw-ns.py: the word in
    # <run>/flip.now when that file exists, else one word of flip.seq per
    # evaluation (the last one repeating)
    ("stub_open_pass", 'mkrun "$TPLO"; fence; echo "open open" > "$RUN/flip.seq"; chks "$RUN/state.json"',
     V % ("PASS", "none", "open", "read", 10, 0), 0),
    ("stub_closed_pass", 'mkrun "$TPLC"; fence; echo "closed closed" > "$RUN/flip.seq"; chks "$RUN/state.json"',
     V % ("PASS", "none", "closed", "read", 10, 0), 0),
    ("flip_open_to_closed_live_empty", 'mkrun "$TPLC"; fence; echo "open closed" > "$RUN/flip.seq"; chks "$RUN/state.json"',
     V % ("FAIL", "fill_flipped", "open", "read", 0, 0), 1),
    ("flip_closed_to_open_live_filled", 'mkrun "$TPLO"; fence; echo "closed open" > "$RUN/flip.seq"; chks "$RUN/state.json"',
     V % ("FAIL", "fill_flipped", "closed", "read", 0, 0), 1),
    ("flip_open_to_closed_live_filled", 'mkrun "$TPLO"; fence; echo "open closed" > "$RUN/flip.seq"; chks "$RUN/state.json"',
     V % ("FAIL", "fill_flipped", "open", "read", 0, 0), 1),
    ("flip_to_unknown", 'mkrun "$TPLC"; fence; echo "closed raise" > "$RUN/flip.seq"; chks "$RUN/state.json"',
     V % ("FAIL", "fill_flipped", "closed", "read", 0, 0), 1),
    ("flip_while_live_is_read", 'mkrun "$TPLO"; fence; echo open > "$RUN/flip.now"; mkbin unshare; '
     """wrap 'if [ "$SIDE" = live ] && [ "$1" = -j ]; then "$NFT" "$@"; rc=$?; echo closed > "$RUN/flip.now"; exit $rc; fi'; """
     'PATH="$W/bin" chks "$RUN/state.json"', V % ("FAIL", "fill_flipped", "open", "read", 0, 0), 1),
    ("flip_while_reference_loads", 'mkrun "$TPLO"; fence; echo open > "$RUN/flip.now"; mkbin unshare; '
     """wrap 'if [ "$SIDE" = scratch ] && [ "$1" = -f ]; then "$NFT" "$@"; rc=$?; echo closed > "$RUN/flip.now"; exit $rc; fi'; """
     'PATH="$W/bin" chks "$RUN/state.json"', V % ("FAIL", "fill_flipped", "open", "read", 0, 0), 1),
    ("mismatch_then_predicate_agrees", 'mkrun "$TPLC"; fence; echo "open open closed" > "$RUN/flip.seq"; chks "$RUN/state.json"',
     V % ("FAIL", "differs", "open", "read", 10, 2), 1),
    ("mismatch_then_predicate_agrees_filled", 'mkrun "$TPLO"; fence; echo "closed closed open" > "$RUN/flip.seq"; chks "$RUN/state.json"',
     V % ("FAIL", "differs", "closed", "read", 10, 2), 1),
    ("fill_unknown", 'mkrun "$TPLC"; fence; echo "raise" > "$RUN/flip.seq"; chks "$RUN/state.json"',
     V % ("FAIL", "fill_unknown", "unknown", "read", 0, 0), 1),
    # the predicate calls sys.exit(0) while the live fence is off: still one
    # FAIL line and a non-zero exit, never a silent exit 0
    ("predicate_calls_exit_zero", 'mkrun "$TPLO"; fence; nft add table $T "{ flags dormant; }"; echo "exit" > "$RUN/flip.seq"; chks "$RUN/state.json"',
     V % ("FAIL", "internal:SystemExit", "n/a", "read", 0, 0), 1),
]

STUB_SWWINDOW = '''"""stub window predicate for dev/invariant-mutate.py: one word of
<run>/flip.seq per evaluation (open | closed | raise | exit), the last one
repeating; or the word in <run>/flip.now when that file exists"""
import os


def read_token(run):
    return {}


def evaluate(tok, run, persist=False):
    now = os.path.join(run, "flip.now")
    if os.path.exists(now):
        w = open(now).read().strip()
    else:
        seq = open(os.path.join(run, "flip.seq")).read().split()
        np = os.path.join(run, "flip.n")
        n = int(open(np).read()) if os.path.exists(np) else 0
        open(np, "w").write(str(n + 1))
        w = seq[min(n, len(seq) - 1)]
    if w == "exit":
        import sys
        sys.exit(0)
    if w == "raise":
        raise RuntimeError("stub")
    return {"expired": {"open": False, "closed": True}[w]}
'''

# named weakenings: (name, [(old, new), ...]); each `old` must occur exactly once
KEYLOOP = "        for k in body:\n            if k not in KEYS[kind]:"
ERASED = 'else ("handle",)'
ELEM = 'body["elem"] = sorted(dumps(e) for e in elem)'
ANON = '{"set": sorted(dumps(e) for e in b["right"]["set"])}'
EXPR = 'body["expr"] = [statement(s) for s in body["expr"]]'
DUMPS = "return json.dumps(v, sort_keys=True)"
FLIP = '    if ns.dns_comp_fill(run) != fill:\n        raise Fail("fill_flipped")              # never retried\n'
HAND = [
    ("recursive_handle_strip",
     [(KEYLOOP, '        body = json.loads(json.dumps(body), object_hook=lambda d: {k: d[k] for k in d if k != "handle"})\n' + KEYLOOP)]),
    ("recursive_counter_strip",
     [(KEYLOOP, '        body = json.loads(json.dumps(body), object_hook=lambda d: {k: d[k] for k in d if k not in ("packets", "bytes")})\n' + KEYLOOP)]),
    ("erase_table_flags", [(ERASED, 'else ("handle", "flags")')]),
    ("erase_chain_prio", [(ERASED, 'else ("handle", "prio")')]),
    ("erase_chain_policy", [(ERASED, 'else ("handle", "policy")')]),
    ("erase_comment", [(ERASED, 'else ("handle", "comment")')]),
    ("erase_set_type", [(ERASED, 'else ("handle", "type")')]),
    ("erase_set_timeout_size", [(ERASED, 'else ("handle", "timeout", "size", "gc-interval", "policy", "auto-merge")')]),
    ("erase_chain_dev_hook", [(ERASED, 'else ("handle", "dev", "hook", "type")')]),
    ("erase_name", [(ERASED, 'else ("handle", "name")')]),
    ("erase_schema_version", [('erased = ("version", "release_name") if', 'erased = ("version", "release_name", "json_schema_version") if')]),
    ("erase_whole_metainfo", [('body = {k: body[k] for k in body if k not in erased}', 'body = {k: body[k] for k in body if k not in erased and kind != "metainfo"}')]),
    ("erase_elements", [(ELEM, 'body["elem"] = []')]),
    ("elements_deduped", [(ELEM, 'body["elem"] = sorted({dumps(e) for e in elem})')]),
    ("elements_counted_only", [(ELEM, 'body["elem"] = len(elem)')]),
    ("anon_set_deduped", [(ANON, '{"set": sorted({dumps(e) for e in b["right"]["set"]})}')]),
    ("anon_set_erased", [(ANON, '{"set": []}')]),
    ("match_right_erased", [("        return s\n    raise Fail", "        return {k: dict(b, right=0)}\n    raise Fail")]),
    ("counter_statement_dropped", [(EXPR, 'body["expr"] = [statement(s) for s in body["expr"] if "counter" not in s]')]),
    ("counter_shape_free", [('and all(x in ("packets", "bytes") for x in b):', "and True:")]),
    ("rules_sorted", [("return sorted(objs), rules", "return sorted(objs), sorted(rules)")]),
    ("rules_deduped", [("return sorted(objs), rules", "return sorted(objs), list(dict.fromkeys(rules))")]),
    ("rules_counted_only", [("return sorted(objs), rules", "return sorted(objs), [str(len(rules))]")]),
    ("statements_sorted", [(EXPR, 'body["expr"] = sorted((statement(s) for s in body["expr"]), key=dumps)')]),
    ("statements_deduped", [(EXPR, 'body["expr"] = [json.loads(x) for x in dict.fromkeys(dumps(statement(s)) for s in body["expr"])]')]),
    ("objects_deduped", [("return sorted(objs), rules", "return sorted(set(objs)), rules")]),
    ("objects_kinds_only", [("objs.append(dumps({kind: body}))", "objs.append(kind)")]),
    ("number_string_collapse", [(DUMPS, DUMPS + ".replace('\"', '')")]),
    ("op_collapse", [(DUMPS, DUMPS + ".replace('\"in\"', '\"==\"')")]),
    ("case_folded", [(DUMPS, DUMPS + ".lower()")]),
    ("float_equals_int", [(DUMPS, DUMPS + ".replace('.0', '')")]),
    ("bool_equals_int", [(DUMPS, DUMPS + ".replace('true', '1').replace('false', '0')")]),
    ("prefix32_equals_host", [(DUMPS, "return __import__('re').sub(r'\\{\"addr\": (\"[^\"]*\"), \"len\": 32\\}', r'\\1', "
                                      "json.dumps(v, sort_keys=True)).replace('{\"prefix\": ', '').replace('\"}', '\"')")]),
    ("unknown_kind_skipped", [('            raise Fail("unknown_kind:" + str(kind))', "            continue")]),
    ("unknown_key_allowed", [('            if k not in KEYS[kind]:\n                raise Fail("unknown_key:" + str(k))\n', "")]),
    ("unknown_statement_allowed", [('        return s\n    raise Fail("unknown_key:" + str(k))\n', "        return s\n    return s\n")]),
    ("unknown_expression_allowed", [('all(scalar(b[x]) for x in b)):\n        raise Fail("unknown_key:" + str(k))', "all(scalar(b[x]) for x in b)):\n        return")]),
    ("expression_two_members_allowed", [('    if len(v) != 1:\n        raise Fail("unknown_key:" + "+".join(sorted(str(k) for k in v)))\n', "    if len(v) != 1:\n        return\n")]),
    ("member_value_object_allowed", [('            if k not in ("expr", "elem") and not plain(body[k]):\n                raise Fail("shape:" + k)\n', "")]),
    ("duplicate_member_accepted", [("doc = json.loads(text, object_pairs_hook=members)", "doc = json.loads(text)")]),
    ("lenient_parse", [("doc = json.loads(text, object_pairs_hook=members)",
                        "doc = json.JSONDecoder(object_pairs_hook=members).raw_decode(text.decode() if isinstance(text, bytes) else text)[0]")]),
    ("compare_rules_only", [("    if cr == cl:", "    if cr[1] == cl[1]:")]),
    ("compare_objects_only", [("    if cr == cl:", "    if cr[0] == cl[0]:")]),
    ("compare_rule_count", [("    if cr == cl:", "    if cr[0] == cl[0] and len(cr[1]) == len(cl[1]):")]),
    ("compare_subset", [("    if cr == cl:", "    if set(cr[0]) <= set(cl[0]) and cr[1] == cl[1]:")]),
    ("compare_live_subset", [("    if cr == cl:", "    if set(cl[0]) <= set(cr[0]) and cr[1] == cl[1]:")]),
    ("compare_rule_prefix", [("    if cr == cl:", "    if cr[0] == cl[0] and cr[1][:len(cl[1])] == cl[1]:")]),
    ("compare_live_rule_prefix", [("    if cr == cl:", "    if cr[0] == cl[0] and cl[1][:len(cr[1])] == cr[1]:")]),
    ("reference_from_live", [("    cr = canon(ref)", "    cr = canon(live)")]),
    ("reference_empty_allowed", [('    if not cr[1]:\n        raise Fail("reference_empty")           # a fence with no rule is no reference\n', "")]),
    ("retry_on_flip", [('        raise Fail("fill_flipped")              # never retried', "        return check(state_path, info)")]),
    ("flip_ignored", [(FLIP, "")]),
    ("flip_bool_only", [("    if ns.dns_comp_fill(run) != fill:", "    if ns.dns_comp_fill(run)[0] is not fill[0] and False:")]),
    ("flip_checked_before_live_read", [("    live = read_live(nft, ns.DNS_EGRESS_TABLE)\n" + FLIP, FLIP + "    live = read_live(nft, ns.DNS_EGRESS_TABLE)\n")]),
    ("flip_checked_before_reference", [(FLIP, ""), ("    ref = reference(nft, ns.DNS_EGRESS_TABLE, text)\n", FLIP + "    ref = reference(nft, ns.DNS_EGRESS_TABLE, text)\n")]),
    ("retry_on_mismatch", [("    return judge(ref, live, info)\n\n\ndef main",
                            '    if judge(ref, live, info) is True:\n        return True\n'
                            '    if info.get("again"):\n        return False\n'
                            '    info.update(again=1, diff=[])\n    return check(state_path, info)\n\n\ndef main')]),
    ("fill_unknown_is_closed", [('    if fill[1] not in ("open", "closed"):\n        raise Fail("fill_unknown")              # no predicate, no reference\n', "")]),
    ("fill_forced_true", [('d["zones"], fill[0],', 'd["zones"], True,')]),
    ("fill_forced_false", [('d["zones"], fill[0],', 'd["zones"], False,')]),
    ("exception_reads_pass", [('        reason = "internal:" + type(e).__name__', '        reason = "none"')]),
    ("exit_escapes_the_handler", [("    except BaseException as e:", "    except Exception as e:")]),
    ("fail_reads_pass", [("        reason = str(e)", '        reason = "none"')]),
    ("differs_reads_pass", [('is True else "differs"', 'is True else "none"')]),
    ("truthy_reads_pass", [("check(argv[0], info) is True else", "check(argv[0], info) is not None else")]),
    ("prefix_args_ignored", [('        if len(argv) != 1:\n            raise Fail("usage:prefix_args_removed")\n', "")]),
    ("exit_zero_always", [('    return 0 if verdict == "PASS" else 1', "    return 0")]),
    ("verdict_pass_exit_one", [('    verdict = "PASS" if reason == "none" else "FAIL"', '    verdict = "PASS"')]),
    ("live_rc_ignored", [('    if r.returncode != 0:\n        raise Fail("live_unreadable:rc=%d" % r.returncode)\n', "")]),
    ("reference_rc_ignored", [('    if r.returncode != 0:\n        raise Fail("reference_unavailable:rc=%d" % r.returncode)\n', "")]),
    ("reference_in_live_netns", [('[tool("unshare"), "--net", "/bin/sh"', '["/bin/sh"')]),
    ("isolation_netns_unchecked", [('&& [ -n "$n" ] && [ "$n" != "$3" ] \'', "'")]),
    ("isolation_empty_unchecked", [('\'&& r=$("$0" list ruleset) && [ -z "$r" ] || exit %d\\n\'', "'|| exit %d\\n'")]),
    ("isolation_unchecked", [('n=$(readlink /proc/self/ns/net) && [ -n "$n" ] && [ "$n" != "$3" ] \'', "true '"),
                             ('\'&& r=$("$0" list ruleset) && [ -z "$r" ] || exit %d\\n\'', "'|| exit %d\\n'")]),
    ("live_timeout_reads_empty_listing", [('        raise Fail("timeout:live")', "        return b''")]),
    ("live_read_stateless", [('[nft, "-j", "list", "table", "inet", table]', '[nft, "-j", "-s", "list", "table", "inet", table]')]),
    ("live_read_whole_ruleset", [('[nft, "-j", "list", "table", "inet", table]', '[nft, "-j", "list", "ruleset"]')]),
    ("live_from_stdin_when_piped", [("    live = read_live(nft, ns.DNS_EGRESS_TABLE)", "    live = read_live(nft, ns.DNS_EGRESS_TABLE) if sys.stdin.isatty() else sys.stdin.buffer.read()")]),
]

# real weakenings the outsider round found killed by reason text alone. Each
# must be VERDICT-killed (a changed PASS/FAIL or exit status), or the run
# fails; an entry no mutant matches is stale and fails it too.
MUST_VERDICT = [
    ("reference", "if", "if r.returncode != 0: ...", "body->pass"),
    ("reference", "if", "if r.returncode != 0: ...", "test->False"),
    ("reference", "del", "if r.returncode != 0: ...", "<deleted>"),
    ("read_live", "if", "if r.returncode != 0: ...", "body->pass"),
    ("read_live", "if", "if r.returncode != 0: ...", "test->False"),
    ("read_live", "del", "if r.returncode != 0: ...", "<deleted>"),
    ("canon", "if", "if not isinstance(elem, list): ...", "body->pass"),
    ("canon", "if", "if not isinstance(elem, list): ...", "test->False"),
    ("canon", "del", "if not isinstance(elem, list): ...", "<deleted>"),
    ("-", "hand", "live_rc_ignored", "live_rc_ignored"),
    ("-", "hand", "reference_rc_ignored", "reference_rc_ignored"),
]


def sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


# --------------------------- json cases -------------------------------------
INS = (("handle", 1), ("packets", 1), ("bytes", 1), ("version", "x"), ("release_name", "x"), ("elem", []),
       ("elem", ""), ("elem", {}), ("flags", ["dormant"]), ("comment", "c"), ("zz", 1))
IPV4 = re.compile(r"^\d+\.\d+\.\d+\.\d+$")


def _alts(k, x):
    if isinstance(x, bool):
        return [not x]
    if isinstance(x, int):
        return [x + 1, str(x), float(x)] + ([bool(x)] if x in (0, 1) else [])
    if isinstance(x, str):
        return [x + "x"] + ([x.upper()] if x.upper() != x else []) + ([int(x)] if x.isdigit() else []) \
            + ([{"prefix": {"addr": x, "len": 32}}] if IPV4.match(x) else []) + ([{"==": "in", "in": "=="}[x]] if k == "op" and x in ("==", "in") else [])
    if x is None:
        return [0]
    return [None]


def jmuts(doc):
    """every single change to one listing: (op, path, key, value)"""
    out = []

    def walk(v, path):
        if isinstance(v, dict):
            if len(v) > 1:
                out.append(("krev", path, None, None))
            for k in list(v):
                out.append(("del", path, k, None))
                out.extend(("chg", path, k, a) for a in _alts(k, v[k]))
                walk(v[k], path + (k,))
            out.extend(("ins", path, k, val) for k, val in INS if k not in v)
        elif isinstance(v, list):
            for i in range(len(v)):
                out.append(("ldel", path, i, None))
                out.append(("ldup", path, i, None))
                if i + 1 < len(v):
                    out.append(("lswap", path, i, None))
                out.extend(("lchg", path, i, a) for a in _alts(None, v[i]))
                walk(v[i], path + (i,))
    walk(doc, ())
    return out


def japply(doc, m):
    """the listing with one change, as TEXT (key order is part of the text)"""
    op, path, key, val = m
    d = copy.deepcopy(doc)
    if op == "krev" and not path:
        return json.dumps(dict(reversed(list(d.items()))))
    par, node = None, d
    for p in path:
        par, node = node, node[p]
    if op == "krev":
        par[path[-1]] = dict(reversed(list(node.items())))
    elif op == "del":
        del node[key]
    elif op in ("chg", "ins", "lchg"):
        node[key] = copy.deepcopy(val)
    elif op == "ldel":
        del node[key]
    elif op == "ldup":
        node.insert(key, copy.deepcopy(node[key]))
    elif op == "lswap":
        node[key], node[key + 1] = node[key + 1], node[key]
    return json.dumps(d)


def erasable(doc, m):
    """DNS-LEAK-CONTRACT.md section 4 `MAY erase`, restated by path. This is
    the gate's own statement of the closed list, written apart from the
    checker: True means the change must read PASS, False that it must FAIL."""
    op, p, key, val = m
    if op == "krev":
        return True                                # member order of a JSON object is no field
    body = len(p) == 3 and p[0] == "nftables"      # p[2] is the object's kind
    if op in ("del", "chg", "ins"):
        if body and p[2] in ("table", "chain", "set", "rule") and key == "handle":
            return True
        if body and p[2] == "metainfo" and key in ("version", "release_name"):
            return True
        if body and p[2] == "set" and key == "elem":
            cur = doc["nftables"][p[1]]["set"].get("elem")
            return (op == "ins" and val == []) or (op == "del" and cur == [])
        if len(p) == 6 and p[0] == "nftables" and p[2] == "rule" and p[3] == "expr" and p[5] == "counter" \
                and key in ("packets", "bytes"):
            return True
        return False
    if op == "lswap":
        if p == ("nftables",):
            return not ("rule" in doc["nftables"][key] and "rule" in doc["nftables"][key + 1])
        if len(p) == 4 and p[0] == "nftables" and p[2] == "set" and p[3] == "elem":
            return True
        if len(p) == 8 and p[0] == "nftables" and p[2] == "rule" and p[3] == "expr" and p[5] == "match" \
                and p[6] == "right" and p[7] == "set":
            return True
    return False


def _first(doc, kind):
    return next(i for i, o in enumerate(doc["nftables"]) if kind in o)


def pair_hand(doc):
    """the same change on BOTH sides, with its declared verdict"""
    r0 = _first(doc, "rule")
    c0 = next(i for i, o in enumerate(doc["nftables"]) if "rule" in o and any("counter" in s for s in o["rule"]["expr"]))
    cs = next(j for j, s in enumerate(doc["nftables"][c0]["rule"]["expr"]) if "counter" in s)
    R = ("nftables", r0, "rule")
    out = [("identical", None, True),
           ("table_dormant_both", ("ins", ("nftables", _first(doc, "table"), "table"), "flags", ["dormant"]), True),
           ("handle_in_match", ("ins", R + ("expr", 0, "match"), "handle", 1), False),
           ("handle_in_match_left", ("ins", R + ("expr", 0, "match", "left"), "handle", 1), False),
           ("packets_in_match", ("ins", R + ("expr", 0, "match"), "packets", 1), False),
           ("bytes_in_match", ("ins", R + ("expr", 0, "match"), "bytes", 1), False),
           ("packets_on_rule", ("ins", R, "packets", 1), False),
           ("bytes_on_set", ("ins", ("nftables", _first(doc, "set"), "set"), "bytes", 1), False),
           ("handle_in_counter", ("ins", ("nftables", c0, "rule", "expr", cs, "counter"), "handle", 1), False),
           ("handle_in_metainfo", ("ins", ("nftables", _first(doc, "metainfo"), "metainfo"), "handle", 1), False),
           ("handle_in_set_element", ("chg", ("nftables", _first(doc, "set"), "set"), "elem", [{"elem": {"val": "192.0.2.53", "handle": 1}}]), False),
           ("packets_in_set_element", ("chg", ("nftables", _first(doc, "set"), "set"), "elem",
                                       [{"elem": {"val": "192.0.2.53", "counter": {"packets": 0, "bytes": 0}}}]), False),
           ("counter_object", ("lchg", ("nftables",), _first(doc, "set"), {"counter": {"family": "inet", "name": "c1", "table": "swarnam_dns"}}), False),
           ("map_object", ("lchg", ("nftables",), _first(doc, "set"), {"map": {"family": "inet", "name": "m", "table": "swarnam_dns"}}), False),
           ("flowtable_object", ("lchg", ("nftables",), _first(doc, "set"), {"flowtable": {"family": "inet", "name": "f", "table": "swarnam_dns"}}), False),
           ("object_two_keys", ("ins", ("nftables", _first(doc, "set")), "zz", {}), False),
           ("object_not_a_dict", ("lchg", ("nftables",), _first(doc, "set"), "set"), False),
           ("body_not_a_dict", ("chg", ("nftables", _first(doc, "set")), "set", None), False),
           ("elem_not_a_list", ("chg", ("nftables", _first(doc, "set"), "set"), "elem", None), False),
           ("expr_missing", ("del", R, "expr", None), False),
           ("statement_not_a_dict", ("lchg", R + ("expr",), 0, None), False),
           ("statement_two_keys", ("ins", R + ("expr", 0), "zz", None), False),
           ("member_value_is_an_object", ("chg", ("nftables", _first(doc, "chain"), "chain"), "prio", {"zz": 1}), False),
           ("member_list_holds_an_object", ("ins", ("nftables", _first(doc, "table"), "table"), "flags", [{"zz": 1}]), False),
           ("unknown_statement", ("lchg", R + ("expr",), 0, {"zz": None}), False),
           ("unknown_statement_empty_body", ("lchg", R + ("expr",), 0, {"zz": {}}), False),
           ("match_op_is_an_object", ("chg", R + ("expr", 0, "match"), "op", {"zz": 1}), False),
           ("match_op_is_a_list", ("chg", R + ("expr", 0, "match"), "op", ["=="]), False),
           ("anon_set_unknown_first", ("chg", R + ("expr", 0, "match"), "right", {"set": [{"zz": 1}, 2302]}), False),
           ("anon_set_unknown_last", ("chg", R + ("expr", 0, "match"), "right", {"set": [2301, {"zz": 1}]}), False),
           ("anon_set_unknown_middle", ("chg", R + ("expr", 0, "match"), "right", {"set": [2301, {"zz": 1}, 2302]}), False),
           ("anon_set_known_members", ("chg", R + ("expr", 0, "match"), "right", {"set": [2301, {"prefix": {"addr": "192.0.2.0", "len": 24}}]}), True),
           ("leaf_first_member_is_an_object", ("chg", R + ("expr", 0, "match"), "left", {"payload": {"protocol": {"zz": 1}, "field": "daddr"}}), False),
           ("leaf_last_member_is_an_object", ("chg", R + ("expr", 0, "match"), "left", {"payload": {"protocol": "ip", "field": {"zz": 1}}}), False),
           ("elem_unknown_first", ("chg", ("nftables", _first(doc, "set"), "set"), "elem", [{"zz": 1}, "192.0.2.53"]), False),
           ("elem_unknown_last", ("chg", ("nftables", _first(doc, "set"), "set"), "elem", ["192.0.2.53", {"zz": 1}]), False),
           ("elem_unknown_middle", ("chg", ("nftables", _first(doc, "set"), "set"), "elem", ["192.0.2.53", {"zz": 1}, "192.0.2.54"]), False),
           ("member_list_object_first", ("ins", ("nftables", _first(doc, "table"), "table"), "flags", [{"zz": 1}, "a"]), False),
           ("member_list_object_last", ("ins", ("nftables", _first(doc, "table"), "table"), "flags", ["a", {"zz": 1}]), False),
           ("unknown_member_first_on_table", ("lchg", ("nftables",), _first(doc, "table"),
                                              {"table": dict([("zz", 1)] + list(doc["nftables"][_first(doc, "table")]["table"].items()))}), False),
           ("unknown_expression", ("chg", R + ("expr", 0, "match"), "left", {"zz": {"key": "skuid"}}), False),
           ("unknown_member_on_table", ("ins", ("nftables", _first(doc, "table"), "table"), "zz", 1), False),
           ("unknown_member_on_rule", ("ins", R, "zz", 1), False),
           ("document_extra_key", ("ins", (), "zz", 1), False),
           ("document_list_missing", ("chg", (), "nftables", None), False)]
    return out


def duo_hand(doc):
    """(name, reference text, live text, verdict): both sides hand-built"""
    r0 = next(i for i, o in enumerate(doc["nftables"]) if "rule" in o and any(
        isinstance(s.get("match"), dict) and isinstance(s["match"]["right"], dict) and "set" in s["match"]["right"]
        and len(s["match"]["right"]["set"]) > 1 for s in o["rule"]["expr"]))
    e0 = next(j for j, s in enumerate(doc["nftables"][r0]["rule"]["expr"]) if isinstance(s.get("match"), dict)
              and isinstance(s["match"]["right"], dict) and "set" in s["match"]["right"])
    c0 = next(i for i, o in enumerate(doc["nftables"]) if "rule" in o and any("counter" in s for s in o["rule"]["expr"]))
    cs = next(j for j, s in enumerate(doc["nftables"][c0]["rule"]["expr"]) if "counter" in s)
    out = []
    # an anonymous set under a statement that is NOT a match: its order is no erasure
    a = copy.deepcopy(doc)
    st = a["nftables"][r0]["rule"]["expr"][e0]
    a["nftables"][r0]["rule"]["expr"][e0] = {"xmatch": st["match"]}
    b = copy.deepcopy(a)
    b["nftables"][r0]["rule"]["expr"][e0]["xmatch"]["right"]["set"].reverse()
    out.append(("set_order_outside_a_match", json.dumps(a), json.dumps(b), False))
    # the same reversal under a real match is the erasure
    b = copy.deepcopy(doc)
    b["nftables"][r0]["rule"]["expr"][e0]["match"]["right"]["set"].reverse()
    out.append(("set_order_inside_a_match", json.dumps(doc), json.dumps(b), True))
    # a counter statement carrying another key, before and after its values
    for tag, front in (("first", True), ("last", False)):
        b = copy.deepcopy(doc)
        c = b["nftables"][c0]["rule"]["expr"][cs]["counter"]
        b["nftables"][c0]["rule"]["expr"][cs]["counter"] = dict([("zz", 1)] + list(c.items())) if front else dict(list(c.items()) + [("zz", 1)])
        out.append(("counter_extra_key_" + tag, json.dumps(doc), json.dumps(b), False))
    good = json.dumps(doc)
    # a good listing with bytes after it is no listing
    out.append(("trailing_garbage_live", good, good + "garbage", False))
    out.append(("trailing_listing_live", good, good + good, False))
    out.append(("trailing_garbage_reference", good + "garbage", good, False))
    # a member name given twice: the last one would win
    t = _first(doc, "table")
    tb = json.dumps(doc["nftables"][t])
    assert good.count(tb) == 1 and tb.count('"name": "swarnam_dns"') == 1
    dup = good.replace(tb, tb.replace('"name": "swarnam_dns"', '"name": "other", "name": "swarnam_dns"'))
    out.append(("duplicated_member_live", good, dup, False))
    out.append(("duplicated_member_both", dup, dup, False))
    out.append(("duplicated_top_member_live", good, good[:-1] + ', "nftables": ' + json.dumps(doc["nftables"]) + "}", False))
    return out


# a member this checker names, the same on both sides, is equal: PASS
PERMITTED = {"table": (("flags", ["dormant"]), ("comment", "c")),
             "chain": (("dev", "lo"), ("flags", ["offload"]), ("comment", "c")),
             "set": (("flags", ["interval"]), ("timeout", 60), ("gc-interval", 60), ("size", 8), ("policy", "memory"),
                     ("auto-merge", True), ("comment", "c")),
             "rule": (("comment", "c"), ("index", 1))}


def pair_permitted(doc):
    return [("permitted_%s_%s" % (kind, k), ("ins", ("nftables", _first(doc, kind), kind), k, val), True)
            for kind, kv in PERMITTED.items() for k, val in kv]


def pair_whole(doc):
    """both sides the same whole document that is no reference at all"""
    norules = {"nftables": [o for o in doc["nftables"] if "rule" not in o]}
    return [("no_rules_both", json.dumps(norules), False), ("empty_listing_both", '{"nftables": []}', False),
            ("document_is_a_list_both", "[]", False), ("document_is_a_list_of_the_key_both", '["nftables"]', False), ("not_json_both", "nope", False), ("empty_text_both", "", False)]


RUNNER = r'''
import importlib.util, json, signal, sys
signal.alarm(600)
spec = importlib.util.spec_from_file_location("mut", sys.argv[1]); mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
pins = json.load(open(sys.argv[3])) if len(sys.argv) > 3 else None
out, first = [], {"r": None, "v": None}
for n, line in enumerate(open(sys.argv[2])):
    name, ref, live = json.loads(line)
    info = {"fill": "n/a", "rules": 0, "diff": []}
    try:
        r = "ret:%r" % (mod.judge(ref, live, info),)
    except mod.Fail as e:
        r = "Fail:%s" % e
    except BaseException as e:
        r = "exc:%s" % type(e).__name__
    r += "|" + json.dumps([info["rules"], info["diff"]])
    if pins is None:
        out.append(r)
    elif r != pins[n]:
        if first["r"] is None:
            first["r"] = n
        if r.startswith("ret:True|") != pins[n].startswith("ret:True|"):
            first["v"] = n                       # the verdict moved, not only the reading
            break
json.dump(out if pins is None else first, sys.stdout)
'''


# --------------------------- mutant generation -----------------------------
CMP_FLIP = {ast.Eq: ast.NotEq, ast.NotEq: ast.Eq, ast.Lt: ast.GtE, ast.GtE: ast.Lt, ast.Gt: ast.LtE,
            ast.LtE: ast.Gt, ast.In: ast.NotIn, ast.NotIn: ast.In, ast.Is: ast.IsNot, ast.IsNot: ast.Is}
SLICES = ((None, 1), (-1, None), (1, None), (None, -1))


def _c(v):
    return ast.Constant(value=v)


def _sliced(x, lo, hi):
    return ast.Subscript(value=ast.Call(func=ast.Name(id="list", ctx=ast.Load()), args=[x], keywords=[]),
                         slice=ast.Slice(lower=None if lo is None else _c(lo),
                                         upper=None if hi is None else _c(hi)), ctx=ast.Load())


def _src(n):
    if isinstance(n, list):
        return "; ".join(ast.unparse(x) for x in n) if n else "<deleted>"
    return ast.unparse(n)


def _docstring_ids(tree):
    ids = set()
    for n in ast.walk(tree):
        if isinstance(n, (ast.Module, ast.FunctionDef, ast.ClassDef)) and n.body and \
                isinstance(n.body[0], ast.Expr) and isinstance(n.body[0].value, ast.Constant) and \
                isinstance(n.body[0].value.value, str):
            ids.add(id(n.body[0])); ids.add(id(n.body[0].value))
    return ids


def candidates(tree):
    """yield (node_index, field_path, op, new) where new is a node, a list of
    statements, or a callable building one from a copy of the node."""
    nodes = list(ast.walk(tree))
    index = {id(n): i for i, n in enumerate(nodes)}
    skip = _docstring_ids(tree)
    out = []

    def add(n, op, new, label=None):
        out.append((index[id(n)], op, new, label))

    for n in nodes:
        if id(n) in skip or isinstance(n, (ast.Import, ast.ImportFrom)):
            continue
        if isinstance(n, ast.Compare):
            for k, o in enumerate(n.ops):
                if type(o) in CMP_FLIP:
                    def f(m, k=k, o=o):
                        m.ops[k] = CMP_FLIP[type(o)](); return m
                    add(n, "cmp", f)
        if isinstance(n, ast.BoolOp):
            add(n, "bool", lambda m: (setattr(m, "op", ast.Or() if isinstance(m.op, ast.And) else ast.And()), m)[1])
            for k in range(len(n.values)):
                def f(m, k=k):
                    vs = [v for j, v in enumerate(m.values) if j != k]
                    return vs[0] if len(vs) == 1 else ast.BoolOp(op=m.op, values=vs)
                add(n, "bool", f)
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.Not):
            add(n, "not", lambda m: m.operand)
        if isinstance(n, ast.Name) and n.id in ("any", "all"):
            add(n, "anyall", lambda m: (setattr(m, "id", "all" if m.id == "any" else "any"), m)[1])
        if isinstance(n, ast.BinOp):
            if isinstance(n.op, (ast.BitAnd, ast.BitOr)):
                add(n, "binop", lambda m: (setattr(m, "op", ast.BitOr() if isinstance(m.op, ast.BitAnd) else ast.BitAnd()), m)[1])
            if isinstance(n.op, ast.Sub):
                add(n, "binop", lambda m: (setattr(m, "op", ast.BitAnd()), m)[1])
            if isinstance(n.op, ast.Add):
                add(n, "binop", lambda m: m.left)
        if isinstance(n, ast.AugAssign) and isinstance(n.op, ast.Add):
            add(n, "aug", lambda m: ast.Assign(targets=[m.target], value=m.value, lineno=m.lineno))
        if isinstance(n, ast.Constant):
            v = n.value
            if isinstance(v, bool):
                add(n, "const", _c(not v))
            elif isinstance(v, int):
                for nv in sorted({v + 1, v - 1, 0, 1} - {v}):
                    add(n, "const", _c(nv))
            elif isinstance(v, str):
                add(n, "const", _c(v + "_MUT"))
        if isinstance(n, (ast.Set, ast.List, ast.Tuple)) and n.elts and isinstance(getattr(n, "ctx", ast.Load()), ast.Load):
            add(n, "empty", ast.Call(func=ast.Name(id="set", ctx=ast.Load()), args=[], keywords=[])
                if isinstance(n, ast.Set) else type(n)(elts=[], ctx=ast.Load()))
        if isinstance(n, (ast.Set, ast.List, ast.Tuple)) and len(n.elts) > 1 and isinstance(getattr(n, "ctx", ast.Load()), ast.Load):
            for k in range(len(n.elts)):
                def f(m, k=k):
                    m.elts = [x for j, x in enumerate(m.elts) if j != k]; return m
                add(n, "elt", f)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "sorted" and n.args:
            add(n, "unsort", lambda m: ast.Call(func=ast.Name(id="list", ctx=ast.Load()), args=m.args[:1], keywords=[]))
        if isinstance(n, ast.Dict) and n.keys:
            add(n, "empty", ast.Dict(keys=[], values=[]))
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ("frozenset", "set", "list") and n.args:
            add(n, "empty", ast.Call(func=ast.Name(id=n.func.id, ctx=ast.Load()), args=[], keywords=[]))
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "list":
            for lo, hi in SLICES:
                add(n, "slice", lambda m, lo=lo, hi=hi: _sliced(m, lo, hi))
        if isinstance(n, (ast.For, ast.comprehension)):
            for lo, hi in SLICES:
                add(n.iter, "slice", lambda m, lo=lo, hi=hi: _sliced(m, lo, hi))
        if isinstance(n, ast.comprehension):
            for k in range(len(n.ifs)):
                for b in (True, False):
                    def f(m, k=k, b=b):
                        m.ifs[k] = _c(b); return m
                    add(n, "if", f)
        if isinstance(n, ast.If):
            add(n, "if", lambda m: (setattr(m, "body", [ast.Pass()]), m)[1], "body->pass")
            add(n, "if", lambda m: (setattr(m, "test", _c(True)), m)[1], "test->True")
            add(n, "if", lambda m: (setattr(m, "test", _c(False)), m)[1], "test->False")
            if n.orelse:
                add(n, "if", lambda m: (setattr(m, "orelse", [ast.Pass()]), m)[1], "else->pass")
        if isinstance(n, ast.IfExp):
            add(n, "if", lambda m: m.body)
            add(n, "if", lambda m: m.orelse)
            add(n, "if", lambda m: ast.IfExp(test=m.test, body=m.orelse, orelse=m.body))
        if isinstance(n, ast.Return) and n.value is not None and not (isinstance(n.value, ast.Constant) and n.value.value is None):
            add(n, "ret", lambda m: (setattr(m, "value", _c(None)), m)[1])
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "exit" and \
                isinstance(n.func.value, ast.Name) and n.func.value.id == "sys" and n.args:
            add(n, "exit", lambda m: (setattr(m, "args", [_c(0)]), m)[1])
        if isinstance(n, ast.Try):
            for k in range(len(n.handlers)):
                h = n.handlers[k]
                def f(m, k=k):
                    m.handlers = [h for j, h in enumerate(m.handlers) if j != k]
                    return m if m.handlers else m.body
                add(n, "exc", f, "drop handler `except %s`" % ast.unparse(h.type))
                if isinstance(h.type, ast.Tuple) and len(h.type.elts) > 1:
                    for e in range(len(h.type.elts)):
                        def g(m, k=k, e=e):
                            t = m.handlers[k].type
                            t.elts = [x for j, x in enumerate(t.elts) if j != e]
                            return m
                        add(n, "exc", g, "drop %s from `except %s`" % (ast.unparse(h.type.elts[e]), ast.unparse(h.type)))
        if isinstance(n, ast.stmt) and not isinstance(n, (ast.FunctionDef, ast.ClassDef, ast.Import, ast.ImportFrom)):
            add(n, "del", [], "<deleted>")
    return out


def _func_of(tree):
    owner = {}
    for f in ast.walk(tree):
        if isinstance(f, ast.FunctionDef):
            for n in ast.walk(f):
                owner.setdefault(id(n), f.name)
    return owner


def _one(s):
    ls = s.splitlines() or [""]
    return ls[0] + (" ..." if len(ls) > 1 else "")


def apply(tree, idx, op, new, label=None):
    t = copy.deepcopy(tree)
    nodes = list(ast.walk(t))
    target = nodes[idx]
    owner = _func_of(t).get(id(target), "<module>")
    before = _one(_src(target))
    rep = new(copy.deepcopy(target)) if callable(new) else copy.deepcopy(new)
    after = label or _one(_src(rep))
    for p in ast.walk(t):
        for field, val in ast.iter_fields(p):
            if val is target:
                if isinstance(rep, list):
                    return None
                setattr(p, field, rep)
                return t, owner, before, after
            if isinstance(val, list) and any(v is target for v in val):
                k = next(j for j, v in enumerate(val) if v is target)
                repl = rep if isinstance(rep, list) else [rep]
                new_list = val[:k] + repl + val[k + 1:]
                if not new_list and field in ("body", "orelse", "finalbody") and not isinstance(p, ast.Module):
                    if field == "orelse":
                        new_list = []
                    else:
                        new_list = [ast.Pass()]
                setattr(p, field, new_list)
                return t, owner, before, after
    return None


def generate(src):
    tree = ast.parse(src)
    base = ast.unparse(tree)
    seen, muts = {base}, []
    keys = set()
    for idx, op, new, label in candidates(tree):
        try:
            r = apply(tree, idx, op, new, label)
            if r is None:
                continue
            t, owner, before, after = r
            ast.fix_missing_locations(t)
            code = ast.unparse(t)
            compile(code, "<mutant>", "exec")
        except (SyntaxError, ValueError, TypeError, AttributeError):
            continue
        if code in seen:
            continue
        seen.add(code)
        line = getattr(list(ast.walk(tree))[idx], "lineno", 0)
        k, j = (owner, op, before, after), 2
        while k in keys:                      # same text twice: number the later one
            k, j = (owner, op, before, after + " #%d" % j), j + 1
        keys.add(k)
        after = k[3]
        muts.append({"id": "M%03d" % (len(muts) + 1), "op": op, "func": owner, "line": line,
                     "before": before, "after": after, "code": code})
    return base, muts


# --------------------------- running ---------------------------------------
TOKEN = "SW_INVMUT_RUN"                      # in the environment of everything a run starts
MADE = ("m/", "ship/", "base/", "corp/", "c.", "tpl-")   # what a run creates under its work directory


def run_group(argv, env, timeout, work):
    """like subprocess.run(capture_output=True, text=True, timeout=...), but
    the child leads its OWN session and the whole process group is killed when
    the call ends, however it ends. subprocess.run kills only the child on a
    timeout: a checker mutant spinning under a case's shell was left running
    for good. The group is killed BEFORE the child is reaped (the wait below
    does not reap), so the group id cannot have passed to another process.
    Output goes to files: no pipe a survivor could hold open.
    -> (stdout, rc); None on a timeout"""
    with tempfile.TemporaryFile(dir=work) as out:
        p = subprocess.Popen(argv, env=env, stdout=out, stderr=subprocess.DEVNULL, start_new_session=True)
        exited = False
        try:
            end = time.monotonic() + timeout
            while True:
                if os.waitid(os.P_PID, p.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None:
                    exited = True
                    break
                if time.monotonic() >= end:
                    break
                time.sleep(0.005)
        finally:
            os.killpg(p.pid, signal.SIGKILL)     # alive or a zombie, never reaped yet: the group is its own
            p.wait()
        if not exited:
            return None
        out.seek(0)
        return out.read().decode(errors="replace"), p.returncode


def survivors(token, work):
    """[(pid, argv text, ours)] of every live process that looks like this
    run's: the run token in the environment it was started with, a case
    directory of this run as its W= (so nothing reap_case could have matched
    goes uncounted), or a path this run created in its arguments or as its
    working directory. Read from
    /proc, with no reference to the process groups run_group kills. This
    process and its ancestors are never counted; a zombie has neither mark and
    is not alive.
    `ours` is True only when this run STARTED it: it carries the token, or it
    lives in this run's own user namespace (the gate re-executes under
    `unshare --user`, so nothing else is in there). A path match alone is not
    proof (an editor or a pager opened on a mutant has the path in its
    arguments): such a process is counted and named, and never killed."""
    try:
        userns = os.readlink("/proc/self/ns/user")
    except OSError:
        userns = None
    tok = ("%s=%s" % (TOKEN, token)).encode()
    made = [os.path.join(work, d).encode() for d in MADE]
    wcase = b"W=" + os.path.join(work, "c.").encode()   # a case directory of this run, as its children carry it
    skip, pid = set(), os.getpid()
    while pid > 1:
        skip.add(pid)
        try:
            with open("/proc/%d/stat" % pid) as f:
                pid = int(f.read().rsplit(")", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            break
    found = []
    for d in os.listdir("/proc"):
        if not d.isdigit() or int(d) in skip:
            continue
        try:
            with open("/proc/%s/cmdline" % d, "rb") as f:
                cmd = f.read()
        except OSError:
            continue
        if not cmd:
            continue                             # a zombie or a kernel thread
        env = cwd = b""
        try:
            with open("/proc/%s/environ" % d, "rb") as f:
                env = f.read()
        except OSError:
            pass
        try:
            cwd = os.readlink("/proc/%s/cwd" % d).encode() + b"/"
        except OSError:
            pass
        envs = env.split(b"\0")
        has_tok = tok in envs
        if has_tok or any(e.startswith(wcase) for e in envs) or any(m in cmd or m in cwd for m in made):
            ours = has_tok
            if not ours and userns is not None:
                try:
                    ours = os.readlink("/proc/%s/ns/user" % d) == userns
                except OSError:
                    pass                         # not readable from here: not ours
            found.append((int(d), cmd.replace(b"\0", b" ").decode(errors="replace").strip()[:200], ours))
    return sorted(found)


def leak_check(token, work, say):
    """the number of survivors once every child has had time to die (a group
    kill is not instant). Each is named. What this run started is then killed
    (LEAKED), so a run that fails on a leak does not also leave it behind;
    anything else is counted and left alone (FOREIGN)."""
    end = time.monotonic() + 3
    while True:
        left = survivors(token, work)
        if not left or time.monotonic() >= end:
            break
        time.sleep(0.1)
    for pid, cmd, ours in left:
        if not ours:
            say("FOREIGN pid=%d %s (a path of this run, not started by it: counted, not killed)" % (pid, cmd))
            continue
        say("LEAKED pid=%d %s" % (pid, cmd))
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    return len(left)


def reap_case(w, token):
    """kill what a case left OUTSIDE its process group. The checker starts its
    reference load in a session of its own, so a mutant that no longer kills
    that group on a timeout leaves it beyond run_group's reach; every process
    of a case carries the case's own W=<directory> in its environment. Only
    a process that also carries the run token is killed here; one with the W=
    alone is left to the end-of-run count, which matches any W=<work>/c.*."""
    mark = b"W=" + w.encode()
    tok = ("%s=%s" % (TOKEN, token)).encode()
    for d in os.listdir("/proc"):
        if d.isdigit():
            try:
                with open("/proc/%s/environ" % d, "rb") as f:
                    env = f.read().split(b"\0")
                if mark in env and tok in env:   # this run's, and this case's
                    os.kill(int(d), signal.SIGKILL)
            except OSError:
                pass


def sh_case(script, env, timeout=120):
    """one shell case in its OWN network namespace: (stdout, rc)"""
    w = tempfile.mkdtemp(prefix="c.", dir=env["WORK"])
    try:
        r = run_group(["unshare", "--net", "--", "/bin/sh", "-c", PRELUDE + script],
                      dict(os.environ, W=w, **env), timeout, env["WORK"])
        return ("TIMEOUT", 124) if r is None else r
    finally:
        reap_case(w, CTX["token"])               # KeyError, not a silent no-op, if the run set no token
        shutil.rmtree(w, ignore_errors=True)


def tree(root, code):
    """a checker copy with sw-ns.py beside it (real), plus the stub tree"""
    os.makedirs(os.path.join(root, "dev"))
    os.makedirs(os.path.join(root, "stub", "dev"))
    for d in (root, os.path.join(root, "stub")):
        with open(os.path.join(d, "dev", "dns-invariant.py"), "w") as f:
            f.write(code)
    os.symlink(SWNS, os.path.join(root, "sw-ns.py"))        # realpath: the real guard directory
    shutil.copy(SWNS, os.path.join(root, "stub", "sw-ns.py"))  # a copy: its swwindow is the stub
    with open(os.path.join(root, "stub", "swwindow.py"), "w") as f:
        f.write(STUB_SWWINDOW)
    return os.path.join(root, "dev", "dns-invariant.py"), os.path.join(root, "stub", "dev", "dns-invariant.py")


def envfor(ctx, root):
    c, cs = os.path.join(root, "dev", "dns-invariant.py"), os.path.join(root, "stub", "dev", "dns-invariant.py")
    return {"G": GUARD, "C": c, "CS": cs, "TPLO": ctx["tplo"], "TPLC": ctx["tplc"], "TPL3": ctx["tpl3"], "WORK": ctx["work"],
            "CORP": ctx["corp"]}


def inproc(checker, ctx, pins=None):
    """every json/pair/live reading of `judge`; with `pins`, {"r": the first
    case whose reading differs, "v": the first whose VERDICT differs}"""
    r = run_group([sys.executable, "-I", "-c", RUNNER, checker, ctx["jcases"]] + ([pins] if pins else []),
                  dict(os.environ), 900, ctx["work"])
    try:
        return json.loads(r[0]) if r is not None and r[1] == 0 else None
    except ValueError:
        return None


def shell_cases(ctx):
    """(name, script): the whole-program cases, the cheap controls first"""
    rx = re.compile(ctx["droprx"]) if ctx["droprx"] else None
    return [("cli." + c[0], c[1]) for c in CLI if rx is None or not rx.search("cli." + c[0])]


def vsig(out_rc):
    """what a whole-program case SAYS, without its wording: each verdict
    token, each exit status, and each line the case itself asserts"""
    out, rc = out_rc
    return [x.split()[1] if x.startswith("DNS-INVARIANT ") and len(x.split()) > 1 else x
            for x in out.splitlines() if not x.startswith("DIFF ")] + [rc]


CTX = {}


def run_mutant(m):
    """-> (id, 'verdict'|'reading'|'survived', class of the killing case, case)
    verdict: some case's PASS/FAIL or exit status changed. reading: only the
    wording did (a reason, a count, a DIFF line), on every case."""
    ctx = CTX
    root = os.path.join(ctx["work"], "m", m["id"].replace(":", "_"))
    shutil.rmtree(root, ignore_errors=True)
    try:
        c, _ = tree(root, m["code"])
        reading = None
        got = inproc(c, ctx, ctx["jpinfile"])
        if got is None:
            reading = "json.runner_died"         # no import, a hang: the shell cases say which
        elif got["v"] is not None:
            return m["id"], "verdict", ctx["jnames"][got["v"]].split(".")[0], ctx["jnames"][got["v"]]
        elif got["r"] is not None:
            reading = ctx["jnames"][got["r"]]
        env = envfor(ctx, root)
        for name, script in shell_cases(ctx):
            got = sh_case(script, env)
            if vsig(got) != vsig(ctx["spins"][name]):
                return m["id"], "verdict", "cli", name + (" (timeout)" if got == ("TIMEOUT", 124) else "")
            if reading is None and got != ctx["spins"][name]:
                reading = name
        if reading is not None:
            return m["id"], "reading", reading.split(".")[0], reading
        return m["id"], "survived", "-", "-"
    finally:
        shutil.rmtree(root, ignore_errors=True)


def build_live(a):
    """load the fence, apply ONE real change, capture; -> dict"""
    name, tpl, want, change = a
    ctx = CTX
    script = ('mkrun "$%s"; fence; nft -s list table $T > "$CORP/%s.t0" 2>/dev/null; nft -j list table $T > "$CORP/%s.j0"\n'
              '{ %s\n} >/dev/null 2>&1\n'
              'nft -s list table $T > "$CORP/%s.t1" 2>/dev/null; nft -j list table $T > "$CORP/%s.json" 2>/dev/null\n'
              'chk "$RUN/state.json"\n') % ({"open": "TPLO", "closed": "TPLC", "open3": "TPL3"}[tpl], name, name, change, name, name)
    out, rc = sh_case(script, envfor(ctx, ctx["ship"]))
    rd = lambda s: open(os.path.join(ctx["corp"], name + s), "rb").read()
    landed = (rd(".t1") != rd(".t0")) if want == "FAIL" else (rd(".json") != rd(".j0") or change == "true")
    return {"name": name, "want": want, "landed": landed, "read": out}


def verdict_of(out):
    ls = [x for x in out.splitlines() if x.startswith("DNS-INVARIANT ")]
    rc = [x for x in out.splitlines() if x.startswith("rc=")]
    if len(ls) != 1 or len(rc) != 1:
        return "FRAMING"
    v = ls[0].split()[1]
    return v if (v, rc[0]) in (("verdict=PASS", "rc=0"), ("verdict=FAIL", "rc=1")) else "DISAGREE"


def hand_mutants(src):
    muts, stale = [], []
    for name, patches in HAND:
        code = src
        for old, new in patches:
            if code.count(old) != 1:
                stale.append(name)
                break
            code = code.replace(old, new)
        else:
            try:
                compile(code, "<hand>", "exec")
            except SyntaxError:
                stale.append(name)
                continue
            muts.append({"id": "H:" + name, "op": "hand", "func": "-", "line": 0, "before": name, "after": name, "code": code})
    return muts, stale


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) - 1))
    ap.add_argument("--out")
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--only")
    ap.add_argument("--drop-case")
    a = ap.parse_args()
    if os.environ.get("SW_INVMUT_INNER") != "1":
        os.execvpe("unshare", ["unshare", "--user", "--map-root-user", "--net", "--", sys.executable, "-I",
                               os.path.abspath(__file__)] + sys.argv[1:], dict(os.environ, SW_INVMUT_INNER="1"))
    src = open(CHECKER).read()
    sha0 = sha(CHECKER)
    base, muts = generate(src)
    hand, stale_hand = hand_mutants(src)
    muts += hand
    if a.list:
        for m in muts:
            print("%s %s %s:%d  %s  ->  %s" % (m["id"], m["op"], m["func"], m["line"], m["before"], m["after"]))
        print("generated=%d" % len(muts))
        return 0
    work = a.out or tempfile.mkdtemp(prefix="invmut.")
    os.makedirs(work, exist_ok=True)
    work = os.path.abspath(work)
    token = os.urandom(8).hex()
    os.environ[TOKEN] = token                    # inherited by every child; the leak check reads it back
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))   # so a terminated run still unwinds (workers too)
    for pid, cmd, _ in survivors(token, work):   # nothing of this run exists yet: none of these is its own
        print("STALE pid=%d %s (already running with a path of this --out; not killed, and counted at the end if still there)"
              % (pid, cmd))
    try:
        return gate(a, src, sha0, base, muts, stale_hand, work, token)
    finally:
        for p in POOLS:
            p.terminate()
            p.join()
        for pid, _, ours in survivors(token, work):   # an aborted run leaves nothing of its own behind either
            if ours:
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass


POOLS = []


def gate(a, src, sha0, base, muts, stale_hand, work, token):
    for d in ("m", "corp", "ship", "base"):
        shutil.rmtree(os.path.join(work, d), ignore_errors=True)
    os.makedirs(os.path.join(work, "corp"))
    rx = re.compile(a.drop_case) if a.drop_case else None
    dropped = []

    def drop(name):
        if rx is not None and rx.search(name):
            dropped.append(name)
            return True
        return False
    ctx = {"work": work, "corp": os.path.join(work, "corp"), "ship": os.path.join(work, "ship"),
           "tplo": os.path.join(work, "tpl-open"), "tplc": os.path.join(work, "tpl-closed"), "tpl3": os.path.join(work, "tpl-open3"),
           "jcases": os.path.join(work, "jcases.jsonl"), "droprx": a.drop_case, "token": token}
    tree(ctx["ship"], src)
    tree(os.path.join(work, "base"), base)
    # run-directory templates: the state, and a real window token (open for a
    # day; or already past its end with no close run, which reads expired)
    sys.path.insert(0, GUARD)
    import swwindow as W
    for tpl, expired, ups in ((ctx["tplo"], False, None), (ctx["tplc"], True, None), (ctx["tpl3"], False, UP3)):
        shutil.rmtree(tpl, ignore_errors=True)
        os.makedirs(tpl)
        with open(os.path.join(tpl, "state.json"), "w") as f:
            json.dump({"dns": dict(STATE["dns"], upstreams=ups)} if ups else STATE, f)
        now = int(W.wall_high(tpl))
        t = W.mint(tpl, (now - 60, now + 86400))
        if expired:
            t["end_wall"] = W.fmt_utc(now - 5)
        with open(W.token_path(tpl), "w") as f:
            json.dump(t, f)
    bad = []                                     # every way the shipped checker misses a declared expectation
    CTX.update(ctx)
    pool = multiprocessing.get_context("fork").Pool(a.jobs)
    POOLS.append(pool)

    # ---- live: real changes, captured; they must land, and read as declared
    lres = pool.map(build_live, LIVE)
    not_landed = [r["name"] for r in lres if not r["landed"]]
    for r in lres:
        if verdict_of(r["read"]) != "verdict=" + r["want"] or "live=read" not in r["read"]:
            bad.append("live.%s live=read want=%s got=%r" % (r["name"], r["want"], r["read"][-200:]))

    # ---- json and pair: built from three real listings
    docs = {}
    for tag, name in (("o", "base_open"), ("c", "base_closed")):
        docs[tag] = json.load(open(os.path.join(ctx["corp"], name + ".json")))
    refs = {"o": open(os.path.join(ctx["corp"], "base_open.j0")).read(), "c": open(os.path.join(ctx["corp"], "base_closed.j0")).read()}
    jc, jwant = [], {}
    for tag, doc in docs.items():
        text0 = json.dumps(doc)
        for i, m in enumerate(jmuts(doc)):
            t = japply(doc, m)
            if t == text0:
                continue
            name = "json.%s%04d.%s.%s.%s" % (tag, i, m[0], "/".join(str(x) for x in m[1]), m[2])
            jc.append((name, refs[tag], t))
            jwant[name] = erasable(doc, m)
            if tag == "o":
                jc.append(("pair.same.%s%04d.%s.%s.%s" % (tag, i, m[0], "/".join(str(x) for x in m[1]), m[2]), t, t))
                if m[0] == "ins" and m[2] == "zz":
                    jwant[jc[-1][0]] = False     # an unknown member is FAIL even when both sides carry it
        for pname, m, want in pair_hand(doc) + pair_permitted(doc):
            t = text0 if m is None else japply(doc, m)
            name = "pair.hand.%s.%s" % (tag, pname)
            jc.append((name, t, t))
            jwant[name] = want
        for pname, rt, lt, want in duo_hand(doc):
            jc.append(("pair.duo.%s.%s" % (tag, pname), rt, lt))
            jwant["pair.duo.%s.%s" % (tag, pname)] = want
        for pname, t, want in pair_whole(doc):
            jc.append(("pair.hand.%s.%s" % (tag, pname), t, t))
            jwant["pair.hand.%s.%s" % (tag, pname)] = want
    # every live capture, replayed through judge against its own fresh load
    for name, _, want, _ in LIVE:
        rd = lambda sfx: open(os.path.join(ctx["corp"], name + sfx), errors="replace").read()
        jc.append(("live." + name, rd(".j0"), rd(".json")))
        jwant["live." + name] = want == "PASS"
    jc = [c for c in jc if not drop(c[0])]
    with open(ctx["jcases"], "w") as f:
        for c in jc:
            f.write(json.dumps(c) + "\n")
    ctx["jnames"] = [c[0] for c in jc]
    ctx["jpins"] = inproc(os.path.join(ctx["ship"], "dev", "dns-invariant.py"), ctx)
    if ctx["jpins"] is None:
        print("INVARIANT-MUTATE verdict=FAIL reason=shipped_checker_runner_died leaked=%d rc=3" % leak_check(token, work, print))
        return 3
    ctx["jpinfile"] = os.path.join(work, "jpins.json")
    with open(ctx["jpinfile"], "w") as f:
        json.dump(ctx["jpins"], f)
    for n, g in zip(ctx["jnames"], ctx["jpins"]):
        if n in jwant and g.startswith("ret:True|") is not jwant[n]:
            bad.append("%s want=%s got=%s" % (n, "PASS" if jwant[n] else "FAIL", g[:120]))
    if inproc(os.path.join(work, "base", "dev", "dns-invariant.py"), ctx) != ctx["jpins"]:
        bad.append("re-emitted checker reads the json cases differently")

    # ---- shell: the whole-program cases
    sc = shell_cases(ctx)
    for c in CLI:
        drop("cli." + c[0])
    env = envfor(ctx, ctx["ship"])
    pins = pool.starmap(sh_case, [(s, env) for _, s in sc])
    ctx["spins"] = {n: p for (n, _), p in zip(sc, pins)}
    again = pool.starmap(sh_case, [(s, env) for _, s in sc])
    for (n, _), p, q in zip(sc, pins, again):
        if p != q:
            bad.append("%s is not stable: %r then %r" % (n, p[0][-160:], q[0][-160:]))
    benv = envfor(ctx, os.path.join(work, "base"))
    for (n, _), p, q in zip(sc, pins, pool.starmap(sh_case, [(s, benv) for _, s in sc])):
        if p != q:
            bad.append("%s: re-emitted checker reads %r" % (n, q[0][-160:]))
    cwant = {"cli." + c[0]: c for c in CLI}
    for n, (out, rc) in ctx["spins"].items():
        c = cwant[n]
        want = list(c[4] if len(c) > 4 else []) + [c[2], "rc=%d" % c[3]] + list(c[5] if len(c) > 5 else [])
        got = [x for x in out.splitlines() if not x.startswith("DIFF ")]
        if got != want:
            bad.append("%s want=%r got=%r" % (n, want, got))
    log = open(os.path.join(work, "invariant-mutate.log"), "w")

    def say(s):
        print(s)
        log.write(s + "\n")
    for b in bad:
        say("FIDELITY " + b)
    for n in not_landed:
        say("NOT-LANDED live." + n)
    ncase = len(jc) + len(sc)
    counts = "cases=%d json=%d pair=%d live=%d cli=%d landed=%d/%d fidelity=%s dropped=%d" % (
        ncase, sum(n.startswith("json.") for n in ctx["jnames"]), sum(n.startswith("pair.") for n in ctx["jnames"]),
        sum(n.startswith("live.") for n in ctx["jnames"]), len(sc),
        len(LIVE) - len(not_landed), len(LIVE), "bad" if bad else "ok", len(set(dropped)))
    if bad or not_landed:
        say("INVARIANT-MUTATE verdict=FAIL reason=cases_not_trusted %s leaked=%d rc=3" % (counts, leak_check(token, work, say)))
        return 3

    # ---- mutants
    if a.only:
        muts = [m for m in muts if m["id"] in a.only.split(",")]
    pool.close()
    pool.join()
    CTX.update(ctx)                              # the pins, inherited by the workers forked next
    res = {}
    with multiprocessing.get_context("fork").Pool(a.jobs) as mp:
        POOLS.append(mp)
        for r in mp.imap_unordered(run_mutant, muts, chunksize=1):
            res[r[0]] = r
    mp.join()
    used, n = set(), {"verdict": 0, "reading": 0, "survived": 0, "equivalent": 0}
    cls = {"ast": [0, 0], "hand": [0, 0]}
    by, must = {}, {k: None for k in MUST_VERDICT}
    for m in muts:
        _, st, kby, detail = res[m["id"]]
        key = (m["func"], m["op"], m["before"], m["after"])
        c = "hand" if m["op"] == "hand" else "ast"
        cls[c][1] += 1
        if st == "survived" and key in EQUIV:
            st = "equivalent"
            used.add(key)
        n[st] += 1
        if key in must:
            must[key] = st
        if st in ("verdict", "reading"):
            cls[c][0] += 1
            by[kby] = by.get(kby, 0) + 1
        tag = {"verdict": "KILLED", "reading": "KILLED-READING-ONLY"}.get(st, st.upper())
        line = "MUT %s %s op=%s %s:%d  %s  ->  %s  by=%s %s" % (m["id"], tag, m["op"], m["func"], m["line"], m["before"],
                                                              m["after"], kby, EQUIV[key] if st == "equivalent" else detail)
        log.write(line + "\n")
        if st in ("survived", "equivalent") or a.verbose:
            print(line)
    stale = [] if a.only else [k for k in EQUIV if k not in used]
    for k in stale:
        say("EQUIV-STALE %r (no surviving mutant matches; re-decide it)" % (k,))
    for h in stale_hand:
        say("HAND-STALE %s (its patch no longer applies exactly once)" % h)
    if a.only:
        must = {k: st for k, st in must.items() if st is not None}
    for k, st in must.items():
        say("MUST-VERDICT %s %s:%s  %s  ->  %s" % ({"verdict": "ok", None: "STALE"}.get(st, "NOT-VERDICT-KILLED(%s)" % st), k[0], k[1], k[2], k[3]))
    must_ok = sum(st == "verdict" for st in must.values())
    sha_ok = sha(CHECKER) == sha0
    leaked = leak_check(token, work, say)        # every case and every mutant is over: nothing may be running
    ok = (not n["survived"] and not stale and not stale_hand and not dropped and sha_ok and not a.only
          and must_ok == len(must) and not leaked)
    say("KILLED-BY " + " ".join("%s=%d" % kv for kv in sorted(by.items())))
    say("INVARIANT-MUTATE verdict=%s generated=%d killed=%d verdict_killed=%d reading_only=%d survived=%d equivalent=%d "
        "stale_equiv=%d ast=%d/%d hand=%d/%d stale_hand=%d must_verdict=%d/%d %s leaked=%d checker_sha=%s rc=%d" % (
            "PASS" if ok else "FAIL", len(muts), n["verdict"] + n["reading"], n["verdict"], n["reading"], n["survived"],
            n["equivalent"], len(stale), cls["ast"][0], cls["ast"][1], cls["hand"][0], cls["hand"][1], len(stale_hand),
            must_ok, len(must), counts, leaked, "ok" if sha_ok else "CHANGED", 0 if ok else 1))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

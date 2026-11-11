#!/usr/bin/env python3
"""invariant-mutate: AUTOMATED mutation + branch/condition coverage of
dev/dns-invariant.py under window-smoke part I (s4e5 D1-A reframe).

Hand-named mutant shapes found the go-red set incomplete on a new axis each
time. This tool generates the mutants MECHANICALLY from the checker's AST, so
the arm set is measured against every operator below, not against the shapes
someone thought of.

usage: python3 -I dev/invariant-mutate.py [--corpus DIR] [--inputs DIR]
                                         [--live-confirm N] [--jobs N] [--list]
                                         [--verbose]

1. CORPUS. One live `dev/window-smoke.sh` run with SW_INV_SPY=<tmp> captures,
   for every part-I arm, the real `nft -j list table inet swarnam_dns` input
   the checker read, its state file, its prefixes and the arm's reading
   (`verdict violations whys rc=<exit>`). Every inv.* arm of that run must
   read ok. (--corpus DIR reuses a saved capture instead.)
   s4e5 D1-B: PLUS the generated input space. dev/invariant-inputs.py loads
   a pairwise-complete covering array and the full destination sub-space
   into the real kernel, judges the shipped checker against an independent
   oracle (it must PASS, rc 0), and saves every case as gen.<id>.*; those
   cases are replayed here exactly like the captured arms, so a mutant is
   killed by an INPUT axis the hand-made fixture never varied. (--inputs DIR
   reuses a saved generation.) Kills on them are named gen.<id>.
2. FIDELITY. The shipped checker, and the shipped checker re-emitted from its
   own AST (ast.unparse, the form every mutant is written in), are replayed
   over the corpus; every replayed reading must equal the live one byte for
   byte, or nothing below is trusted (rc 3).
3. MUTANTS, one change each, from the AST of the checker:
     cmp      == != < <= > >= in/not in, is/is not flipped
     bool     and<->or; each operand of an and/or dropped
     not      a `not` removed
     net      overlaps / subnet_of / supernet_of swapped
     anyall   any <-> all
     binop    & <-> |, set - -> &, str + -> left operand only
     aug      `x += y` -> `x = y`
     const    int n -> n+1, n-1, 0, 1; bool flipped; str -> str+"_MUT"
     empty    a set/list/tuple/dict literal, or frozenset()/set()/list() of
              something, emptied
     slice    every for/comprehension iterable and every list(...) result
              sliced [:1] [-1:] [1:] [:-1] (first/last element only, first/
              last element dropped)
     if       each if: body -> pass, test forced True, test forced False,
              else/elif branch -> pass; each conditional expression forced
              both ways and its arms swapped; comprehension filters forced
     del      every statement deleted (raise, continue, return, every
              viol.append, every assignment)
     ret      every `return <value>` -> `return None`
     exit     sys.exit(<x>) -> sys.exit(0)
     exc      each except handler deleted; each type in a handler's tuple
              dropped
   A mutant whose emitted source equals the original's, or another mutant's,
   is not counted twice (identical code cannot be told apart by any test).
4. KILL. Each mutant is written to its own temp file (the shipped checker is
   never written) and replayed over the corpus exactly as window-smoke's
   inv() runs it (`python3 -I <checker> STATE PREFIX...` on stdin, the same
   awk reading, ` rc=<exit>` appended). KILLED = some arm's reading differs
   from the live one, i.e. that window-smoke arm would read MISMATCH; the
   killing arms are listed. After every mutant the shipped checker's sha256
   is re-verified (restored from the saved bytes and flagged if it changed).
5. EQUIVALENT is never inferred: only a mutant in the EQUIV table below, each
   entry with its stated reason (unreachable from real `nft -j` output, with
   what nft refused, or semantically identical), is EQUIVALENT. Every other
   surviving mutant is SURVIVED and fails the run. A table entry no generated
   mutant matches is STALE and fails the run too.
6. LIVE CONFIRM. Every SURVIVED mutant, and N killed ones (spread over the
   list), are run through the FULL live window-smoke with SW_INVARIANT=<the
   mutant copy>; its set of MISMATCHing inv.* arms must equal the replay's
   prediction (default N=3), AND dev/invariant-inputs.py --checker <the
   mutant> --compare <the generation> must report exactly the predicted
   gen.* kills on the real kernel.
7. COVERAGE. The shipped checker, instrumented by AST (every if / elif /
   conditional-expression test, every and/or operand, every comprehension
   filter, every any()/all() element, every for loop entered-or-empty, every
   except handler entered-or-not), is replayed over the corpus. Every
   condition must be seen True AND False, unless the direction is in the
   UNREACH table with its reason.

Output: one MUT line per mutant, one COV line per condition, then
  INVARIANT-MUTATE generated=N killed=K survived=S equivalent=E stale_equiv=n
    fidelity=ok|FAIL live_confirm=a/b cov_conditions=c cov_both=d
    cov_unreachable=u cov_uncovered=x unreach_stale=y checker_sha=ok|RESTORED rc=R
rc 0 only when survived=0, stale_equiv=0, fidelity=ok, every live confirm
agreed, cov_uncovered=0, unreach_stale=0 and the checker hash held (and
never with --no-live); 1 otherwise; 3 when the
corpus or the fidelity check could not be established. Stdlib only.
"""
import argparse
import ast
import copy
import hashlib
import io
import os
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
CHECKER = os.path.join(HERE, "dns-invariant.py")
SMOKE = os.path.join(HERE, "window-smoke.sh")
INPUTS = os.path.join(HERE, "invariant-inputs.py")

# ---------------------------------------------------------------------------
# EQUIVALENT mutants. Key: (function, operator, original source, mutated
# source) as this tool prints them on the MUT line. Each needs a reason that
# a reader can re-check. "nft refused" claims were probed on both nft input
# paths (text CLI and `nft -j -f`) in a rootless user+net namespace.
# ---------------------------------------------------------------------------
EQUIV_REASONS = {
    'E1': "UNREACHABLE: a statement after the verdict. nft refuses it on both input paths (text `accept counter`, `drop accept`; JSON [skuid, accept, counter]): 'Statement after terminal statement has no effect'",
    'SHAPE_EXPR': 'UNREACHABLE: nft -j emits every rule expression as a one-key object; a malformed one would also crash the unpack below, which prints no verdict line (fails closed)',
    'SHAPE_OBJ': 'UNREACHABLE: nft -j emits every top-level object as a one-key object; a malformed one would also crash the unpack below (no verdict line)',
    'RULE_CHAIN': 'UNREACHABLE: a rule can only be listed in a chain nft also lists, and every chain other than a filter/output base chain already raises at its own chain object',
    'E5': 'UNREACHABLE: nft refuses `ip daddr @nosuch` (set does not exist) and lists every named set in the table',
    'E2': "UNREACHABLE: nft refuses a set reference inside a set on both paths: 'Set reference cannot be part of another set'",
    'VBODY': 'UNREACHABLE: nft emits a verdict as `"accept": null` / `"drop": null`, even for JSON input `{"accept":{"x":1}}` (probed)',
    'MATCHKEYS': 'UNREACHABLE: nft -j emits a match as exactly {op, left, right}',
    'LEFT': 'UNREACHABLE: nft -j emits a match\'s left side as an object, and a meta left side as exactly {"key"}',
    'E4': 'UNREACHABLE: nft refuses a JSON base chain with policy other than accept/drop ("policy":"continue" refused) and emits "policy": "accept" for a base chain given none',
    'E3': 'UNREACHABLE: nft refuses an IPv6 value under `ip daddr` and an IPv4 value under `ip6 daddr` (address/datatype mismatch: `ip daddr ::1`, `ip daddr @s6` with an ipv6_addr set, JSON `ip daddr "fd00:53::53"`), so no element ever has the other version',
    'E6': 'UNREACHABLE: across every captured input nft -j emits rule keys only from {family, table, chain, handle, expr, comment} (comment pinned by inv.rule_comment); JSON input `userdata`/`index` are not emitted back',
    'VALSHAPE': 'UNREACHABLE: nft emits every daddr value, anonymous-set element and named-set element as a string or an object (`ip daddr 5` lists as "0.0.0.5"), so the dropped isinstance(v, dict) guard never sees a non-dict',
    'SKUIDBOOL': 'UNREACHABLE: nft emits skuid as a JSON integer (a name such as `root` lists as 0), never true/false, so the bool exclusion never fires',
    'SKUIDSHAPE': 'UNREACHABLE: a skuid value that is neither an integer nor an object is never emitted, so the dropped isinstance(v, dict) guard never sees a non-dict',
    'NFNAME': 'UNREACHABLE: nft names only nfproto 2 ("ipv4") and 10 ("ipv6"); 0,1,3,4,5,7,12,255 all list as integers (probed), so no string outside m reaches the check',
    'MAIN': "SEMANTICALLY IDENTICAL: the checker is only ever run as a script, where __name__ is '__main__'",
    'METAINFO': 'SEMANTICALLY IDENTICAL on real output: nft -j always emits the metainfo object first, and the loop skips metainfo',
    'EXC': "UNREACHABLE for TypeError and AttributeError only: no path found from nft output (Geiger N48 and S4E5 probes; every value shape nft emits is caught by an Unknown raise first: skuid/nfproto sets with ranges hit the type checks before hashing). KeyError IS reachable and is NOT claimed: nft accepts a JSON rule with \"expr\": [] and lists it with no expr key (gen.x.M087_rule_without_expr kills the dropped-KeyError mutant). An uncaught TypeError/AttributeError prints no verdict line and exits 1, so it still fails closed",
    'MVAL': 'SEMANTICALLY IDENTICAL: the values of the fams() map are never read (it is used only for membership)',
    'FALLTHRU': 'SEMANTICALLY IDENTICAL on stdout and exit status: the fail-closed line is already printed; falling through reaches the unbound `nr`, and the uncaught UnboundLocalError exits 1 (traceback on stderr only)',
    'HANDLE': "SEMANTICALLY IDENTICAL for the verdict: changes only the diagnostic handle= field of a VIOL line, which no consumer reads (window-smoke's reading takes why= only; handles differ per load)",
    'REDUNDANT': "SEMANTICALLY IDENTICAL: every daddr match sets r['fam'] (line 138), so `r['fam'] is None` already implies d4 and d6 are None; the dropped conjunct is redundant",
    'NCZERO': "SEMANTICALLY IDENTICAL: nc == 0 with nr > 0 cannot reach this line (every rule's chain must be listed, or unknown_chain raises first), so `nr == 0 or nc == 0` equals `nr == 0`",
    'STRICT': 'UNREACHABLE: nft emits a single address as a plain string (no /len) and a prefix with host bits cleared (`ip daddr 172.16.5.53/12` lists as 172.16.0.0/12), so strict parsing never differs',
    'L138': "SEMANTICALLY IDENTICAL on real output (S4E5 D1-B, corrected): the `else` of the daddr family update IS reached, because nft KEEPS a `meta nfproto` before `ip daddr` when a statement sits between them (`meta nfproto ipv4 counter ip daddr ...`; gen.x.M906_nfproto_counter_daddr and every nfproto_kept generated case). But only a CONSISTENT family gets there: nft refuses a conflicting one on both paths, through a counter and through a set ('conflicting network layer protocols specified': gen.x.refuse_nfproto6_counter_ipdaddr, gen.x.refuse_nfprotoset_counter_ipdaddr), so r['fam'] there already equals {fam}, and `&`, `|` and replacing it by frozenset([fam]) all give {fam}. (The earlier ground, that nft drops every nfproto before a daddr, was false: Geiger S4E5 M906.)",
}
EQUIV = {
    ('<module>', 'if', "if __name__ == '__main__': ...", 'test->True'): EQUIV_REASONS['MAIN'],  # M004
    ('check', 'slice', "doc.get('nftables', [])", "list(doc.get('nftables', []))[1:]"): EQUIV_REASONS['METAINFO'],  # M063
    ('main', 'exc', 'try: ...', 'drop TypeError from `except (ValueError, KeyError, TypeError, AttributeError)`'): EQUIV_REASONS['EXC'],  # M088
    ('main', 'exc', 'try: ...', 'drop AttributeError from `except (ValueError, KeyError, TypeError, AttributeError)`'): EQUIV_REASONS['EXC'],  # M089
    ('<module>', 'const', "'index'", "'index_MUT'"): EQUIV_REASONS['E6'],  # M110
    ('nets', 'bool', "isinstance(v, dict) and set(v) == {'prefix'}", "set(v) == {'prefix'}"): EQUIV_REASONS['VALSHAPE'],  # M118
    ('nets', 'bool', "isinstance(v, dict) and set(v) == {'range'}", "set(v) == {'range'}"): EQUIV_REASONS['VALSHAPE'],  # M124
    ('nets', 'bool', "isinstance(v, dict) and set(v) == {'set'}", "set(v) == {'set'}"): EQUIV_REASONS['VALSHAPE'],  # M130
    ('uids', 'bool', 'isinstance(v, int) and (not isinstance(v, bool))', 'isinstance(v, int)'): EQUIV_REASONS['SKUIDBOOL'],  # M142
    ('uids', 'bool', "isinstance(v, dict) and set(v) == {'set'} and all((isinstance(x, int) and (not isinstance(x, bool)) for x in v['set']))", "set(v) == {'set'} and all((isinstance(x, int) and (not isinstance(x, bool)) for x in v['set']))"): EQUIV_REASONS['SKUIDSHAPE'],  # M145
    ('parse_rule', 'if', "if r['verdict'] is not None: ...", 'body->pass'): EQUIV_REASONS['E1'],  # M156
    ('parse_rule', 'if', "if r['verdict'] is not None: ...", 'test->False'): EQUIV_REASONS['E1'],  # M158
    ('parse_rule', 'del', "if r['verdict'] is not None: ...", '<deleted>'): EQUIV_REASONS['E1'],  # M159
    ('parse_rule', 'if', 'if not isinstance(e, dict) or len(e) != 1: ...', 'body->pass'): EQUIV_REASONS['SHAPE_EXPR'],  # M160
    ('parse_rule', 'if', 'if not isinstance(e, dict) or len(e) != 1: ...', 'test->False'): EQUIV_REASONS['SHAPE_EXPR'],  # M162
    ('parse_rule', 'del', 'if not isinstance(e, dict) or len(e) != 1: ...', '<deleted>'): EQUIV_REASONS['SHAPE_EXPR'],  # M163
    ('check', 'if', 'if not isinstance(o, dict) or len(o) != 1: ...', 'body->pass'): EQUIV_REASONS['SHAPE_OBJ'],  # M189
    ('check', 'if', 'if not isinstance(o, dict) or len(o) != 1: ...', 'test->False'): EQUIV_REASONS['SHAPE_OBJ'],  # M191
    ('check', 'del', 'if not isinstance(o, dict) or len(o) != 1: ...', '<deleted>'): EQUIV_REASONS['SHAPE_OBJ'],  # M192
    ('check', 'if', "if b.get('chain') not in chains: ...", 'body->pass'): EQUIV_REASONS['RULE_CHAIN'],  # M204
    ('check', 'if', "if b.get('chain') not in chains: ...", 'test->False'): EQUIV_REASONS['RULE_CHAIN'],  # M206
    ('check', 'del', "if b.get('chain') not in chains: ...", '<deleted>'): EQUIV_REASONS['RULE_CHAIN'],  # M207
    ('main', 'bool', 'nr == 0 or nc == 0', 'nr == 0'): EQUIV_REASONS['NCZERO'],  # M244
    ('nets', 'if', 'if name not in sets: ...', 'body->pass'): EQUIV_REASONS['E5'],  # M256
    ('nets', 'if', 'if name not in sets: ...', 'test->False'): EQUIV_REASONS['E5'],  # M258
    ('nets', 'del', 'if name not in sets: ...', '<deleted>'): EQUIV_REASONS['E5'],  # M259
    ('nets', 'if', 'if n is not None: ...', 'body->pass'): EQUIV_REASONS['E2'],  # M269
    ('nets', 'if', 'if n is not None: ...', 'test->False'): EQUIV_REASONS['E2'],  # M271
    ('nets', 'del', 'if n is not None: ...', '<deleted>'): EQUIV_REASONS['E2'],  # M272
    ('fams', 'const', "'ipv4'", "'ipv4_MUT' #2"): EQUIV_REASONS['MVAL'],  # M284
    ('fams', 'const', "'ipv6'", "'ipv6_MUT' #2"): EQUIV_REASONS['MVAL'],  # M285
    ('parse_rule', 'bool', 'not isinstance(e, dict) or len(e) != 1', 'not isinstance(e, dict) and len(e) != 1'): EQUIV_REASONS['SHAPE_EXPR'],  # M300
    ('parse_rule', 'bool', 'not isinstance(e, dict) or len(e) != 1', 'len(e) != 1'): EQUIV_REASONS['SHAPE_EXPR'],  # M301
    ('parse_rule', 'bool', 'not isinstance(e, dict) or len(e) != 1', 'not isinstance(e, dict)'): EQUIV_REASONS['SHAPE_EXPR'],  # M302
    ('parse_rule', 'if', 'if body is not None: ...', 'body->pass'): EQUIV_REASONS['VBODY'],  # M304
    ('parse_rule', 'if', 'if body is not None: ...', 'test->False'): EQUIV_REASONS['VBODY'],  # M306
    ('parse_rule', 'del', 'if body is not None: ...', '<deleted>'): EQUIV_REASONS['VBODY'],  # M307
    ('parse_rule', 'bool', "set(body) != {'op', 'left', 'right'} or body['op'] != '=='", "body['op'] != '=='"): EQUIV_REASONS['MATCHKEYS'],  # M313
    ('parse_rule', 'bool', "isinstance(L, dict) and set(L) == {'meta'} and (set(L['meta']) == {'key'})", "set(L) == {'meta'} and set(L['meta']) == {'key'}"): EQUIV_REASONS['LEFT'],  # M317
    ('parse_rule', 'bool', "isinstance(L, dict) and set(L) == {'meta'} and (set(L['meta']) == {'key'})", "isinstance(L, dict) and set(L) == {'meta'}"): EQUIV_REASONS['LEFT'],  # M319
    ('check', 'bool', 'not isinstance(o, dict) or len(o) != 1', 'not isinstance(o, dict) and len(o) != 1'): EQUIV_REASONS['SHAPE_OBJ'],  # M353
    ('check', 'bool', 'not isinstance(o, dict) or len(o) != 1', 'len(o) != 1'): EQUIV_REASONS['SHAPE_OBJ'],  # M354
    ('check', 'bool', 'not isinstance(o, dict) or len(o) != 1', 'not isinstance(o, dict)'): EQUIV_REASONS['SHAPE_OBJ'],  # M355
    ('main', 'del', 'return 1', '<deleted>'): EQUIV_REASONS['FALLTHRU'],  # M406
    ('main', 'del', 'return 1', '<deleted> #2'): EQUIV_REASONS['FALLTHRU'],  # M410
    ('parse_rule', 'bool', "isinstance(L, dict) and set(L) == {'payload'}", "set(L) == {'payload'}"): EQUIV_REASONS['LEFT'],  # M469
    ('check', 'if', "if b.get('policy') not in ('accept', 'drop'): ...", 'body->pass'): EQUIV_REASONS['E4'],  # M502
    ('check', 'if', "if b.get('policy') not in ('accept', 'drop'): ...", 'test->False'): EQUIV_REASONS['E4'],  # M504
    ('check', 'del', "if b.get('policy') not in ('accept', 'drop'): ...", '<deleted>'): EQUIV_REASONS['E4'],  # M505
    ('check', 'const', "'handle'", "'handle_MUT'"): EQUIV_REASONS['HANDLE'],  # M513
    ('check', 'bool', "r['fam'] is None and r['d4'] is None and (r['d6'] is None) and (not r['lo']) and (not r['other'])", "r['fam'] is None and r['d6'] is None and (not r['lo']) and (not r['other'])"): EQUIV_REASONS['REDUNDANT'],  # M521
    ('check', 'bool', "r['fam'] is None and r['d4'] is None and (r['d6'] is None) and (not r['lo']) and (not r['other'])", "r['fam'] is None and r['d4'] is None and (not r['lo']) and (not r['other'])"): EQUIV_REASONS['REDUNDANT'],  # M522
    ('main', 'const', '0', '-1 #3'): EQUIV_REASONS['NCZERO'],  # M550
    ('uids', 'bool', 'isinstance(x, int) and (not isinstance(x, bool))', 'isinstance(x, int)'): EQUIV_REASONS['SKUIDBOOL'],  # M562
    ('fams', 'bool', 'isinstance(x, str) and x in m', 'isinstance(x, str)'): EQUIV_REASONS['NFNAME'],  # M572
    ('parse_rule', 'const', "'unknown_expr:after_verdict'", "'unknown_expr:after_verdict_MUT'"): EQUIV_REASONS['E1'],  # M578
    ('parse_rule', 'const', "'unknown_expr:shape'", "'unknown_expr:shape_MUT'"): EQUIV_REASONS['SHAPE_EXPR'],  # M581
    ('parse_rule', 'if', "if l is not None and any((x.version != (4 if proto == 'ip' else 6) for x in l)): ...", 'body->pass'): EQUIV_REASONS['E3'],  # M616
    ('parse_rule', 'if', "if l is not None and any((x.version != (4 if proto == 'ip' else 6) for x in l)): ...", 'test->False'): EQUIV_REASONS['E3'],  # M618
    ('parse_rule', 'del', "if l is not None and any((x.version != (4 if proto == 'ip' else 6) for x in l)): ...", '<deleted>'): EQUIV_REASONS['E3'],  # M619
    ('check', 'const', "'unknown_object:shape'", "'unknown_object:shape_MUT'"): EQUIV_REASONS['SHAPE_OBJ'],  # M646
    ('check', 'if', 'if set(b) - RULE_KEYS: ...', 'body->pass'): EQUIV_REASONS['E6'],  # M660
    ('check', 'if', 'if set(b) - RULE_KEYS: ...', 'test->False'): EQUIV_REASONS['E6'],  # M662
    ('check', 'del', 'if set(b) - RULE_KEYS: ...', '<deleted>'): EQUIV_REASONS['E6'],  # M663
    ('check', 'const', "'-'", "'-_MUT'"): EQUIV_REASONS['HANDLE'],  # M666
    ('main', 'const', "'-'", "'-_MUT'"): EQUIV_REASONS['HANDLE'],  # M693
    ('nets', 'binop', "'unknown_set:' + name", "'unknown_set:'"): EQUIV_REASONS['E5'],  # M705
    ('nets', 'const', "'unknown_value:set_in_set'", "'unknown_value:set_in_set_MUT'"): EQUIV_REASONS['E2'],  # M715
    ('parse_rule', 'binop', "'unknown_expr:' + k", "'unknown_expr:' #2"): EQUIV_REASONS['VBODY'],  # M719
    ('parse_rule', 'if', "frozenset([fam]) if r['fam'] is None else r['fam'] & {fam}", 'frozenset([fam])'): EQUIV_REASONS['L138'],  # M760
    ('check', 'const', "'unknown_chain:%s'", "'unknown_chain:%s_MUT'"): EQUIV_REASONS['RULE_CHAIN'],  # M779
    ('check', 'const', "'-'", "'-_MUT' #2"): EQUIV_REASONS['HANDLE'],  # M795
    ('nets', 'const', "'unknown_set:'", "'unknown_set:_MUT'"): EQUIV_REASONS['E5'],  # M805
    ('nets', 'const', 'False', 'True'): EQUIV_REASONS['STRICT'],  # M806
    ('nets', 'const', 'False', 'True #2'): EQUIV_REASONS['STRICT'],  # M809
    ('parse_rule', 'const', "'unknown_expr:'", "'unknown_expr:_MUT' #2"): EQUIV_REASONS['VBODY'],  # M811
    ('parse_rule', 'binop', "r['fam'] & {fam}", "r['fam'] | {fam}"): EQUIV_REASONS['L138'],  # M843
    ('check', 'const', "'unknown_chain:policy'", "'unknown_chain:policy_MUT'"): EQUIV_REASONS['E4'],  # M855
    ('check', 'empty', 'set(b)', 'set()'): EQUIV_REASONS['E6'],  # M857
    ('check', 'const', "'chain'", "'chain_MUT' #3"): EQUIV_REASONS['RULE_CHAIN'],  # M859
    ('parse_rule', 'const', "'unknown_value:daddr_family'", "'unknown_value:daddr_family_MUT'"): EQUIV_REASONS['E3'],  # M902
    ('check', 'binop', "'unknown_rule_key:' + ','.join(sorted(set(b) - RULE_KEYS))", "'unknown_rule_key:'"): EQUIV_REASONS['E6'],  # M913
    ('parse_rule', 'slice', 'l', 'list(l)[:1]'): EQUIV_REASONS['E3'],  # M942
    ('parse_rule', 'slice', 'l', 'list(l)[-1:]'): EQUIV_REASONS['E3'],  # M943
    ('parse_rule', 'slice', 'l', 'list(l)[1:]'): EQUIV_REASONS['E3'],  # M944
    ('parse_rule', 'slice', 'l', 'list(l)[:-1]'): EQUIV_REASONS['E3'],  # M945
    ('check', 'const', "'unknown_rule_key:'", "'unknown_rule_key:_MUT'"): EQUIV_REASONS['E6'],  # M954
    ('check', 'const', "','", "',_MUT'"): EQUIV_REASONS['E6'],  # M987
    ('check', 'binop', 'set(b) - RULE_KEYS', 'set(b) & RULE_KEYS #2'): EQUIV_REASONS['E6'],  # M988
    ('check', 'empty', 'set(b)', 'set() #2'): EQUIV_REASONS['E6'],  # M992
}

# Branch directions no real loader output can take, with the reason.
# Key: (function, condition source, "T"|"F"). An entry whose direction IS
# taken (or names no condition) is STALE and fails the run.
UNREACH = {
    ('nets', 'name not in sets', 'T'): 'E5: nft refuses a reference to a set that does not exist',
    ('nets', 'nonempty(nets(e, sets)[1])', 'F'): "every element nft emits yields >= 1 network (an address, a prefix, or a range nft accepted: 'Range negative size' is refused)",
    ('nets', 'isinstance(v, dict)', 'F'): 'nft emits daddr values and set elements only as strings (handled above) or objects',
    ('nets', "nonempty(v['range'])", 'F'): 'nft emits a range as a two-element list',
    ('nets', 'n is not None', 'T'): 'E2: nft refuses a set reference inside a set',
    ('nets', "nonempty(v['set'])", 'F'): 'nft refuses an empty anonymous set (`ip daddr { }`: syntax error)',
    ('uids', 'not isinstance(v, bool)', 'F'): 'skuid is emitted as an integer, never true/false',
    ('uids', 'not isinstance(x, bool)', 'F'): 'skuid set elements are integers or ranges, never true/false',
    ('uids', "nonempty(v['set'])", 'F'): 'nft refuses an empty anonymous set',
    ('uids', 'isinstance(v, dict)', 'F'): 'a skuid value is emitted as an integer (handled above) or an object',
    ('fams', 'x in m', 'F'): 'nft names only nfproto 2 and 10 (ipv4, ipv6); other values list as integers, which fail isinstance first',
    ('fams', 'nonempty(vs)', 'F'): 'nft refuses an empty anonymous set; a scalar is wrapped as a one-element list',
    ('parse_rule', "r['verdict'] is not None", 'T'): 'E1: nft refuses a statement after the verdict',
    ('parse_rule', 'not isinstance(e, dict)', 'T'): 'nft emits every expression as an object',
    ('parse_rule', 'len(e) != 1', 'T'): 'nft emits every expression as a one-key object',
    ('parse_rule', 'not isinstance(e, dict) or len(e) != 1', 'T'): 'nft emits every expression as a one-key object',
    ('parse_rule', 'body is not None', 'T'): 'nft emits verdicts as null bodies (JSON input with a body is emitted back as null)',
    ('parse_rule', "set(body) != {'op', 'left', 'right'}", 'T'): 'nft emits a match as exactly {op, left, right}',
    ('parse_rule', 'isinstance(L, dict)', 'F'): "nft emits a match's left side as an object",
    ('parse_rule', "set(L['meta']) == {'key'}", 'F'): 'nft emits a meta left side as exactly {key}',
    ('parse_rule', "x.version != (4 if proto == 'ip' else 6)", 'T'): 'E3: nft refuses a value of the other IP version under ip/ip6 daddr',
    ('parse_rule', "any((x.version != (4 if proto == 'ip' else 6) for x in l))", 'T'): 'E3, as above',
    ('parse_rule', "l is not None and any((x.version != (4 if proto == 'ip' else 6) for x in l))", 'T'): 'E3, as above',
    ('parse_rule', 'nonempty(expr)', 'F'): 'a rule nft lists has a non-empty expr list or NO expr key at all: JSON `"expr": []` is accepted and listed without the key, so b["expr"] raises KeyError before parse_rule is called (gen.x.M087_rule_without_expr; S4E5 corrected reason: the text CLI refusing an empty rule was not the ground)',
    ('check', "nonempty(('agent', 'exec'))", 'F'): 'a constant two-element tuple',
    ('check', 'not isinstance(o, dict)', 'T'): 'nft emits every top-level object as an object',
    ('check', 'len(o) != 1', 'T'): 'nft emits every top-level object with one key',
    ('check', 'not isinstance(o, dict) or len(o) != 1', 'T'): 'nft emits every top-level object as a one-key object',
    ('check', "b.get('policy') not in ('accept', 'drop')", 'T'): 'E4: nft refuses other policies and emits accept for a base chain given none',
    ('check', 'set(b) - RULE_KEYS', 'T'): 'E6: nft emits no rule key outside RULE_KEYS',
    ('check', "nonempty(doc.get('nftables', []))", 'F'): 'nft -j always emits the metainfo object; a missing table emits nothing at all (JSONDecodeError, inv.table_absent)',
    ('check', 'nonempty(dns_uids)', 'F'): 'a constant two-key dict',
    ('check', "b.get('chain') not in chains", 'T'): 'a rule is only listed in a chain nft also lists',
    ('check', "r['d4'] is None", 'F'): "evaluated only when r['fam'] is None, which (line 138) implies d4 is None",
    ('check', "r['d6'] is None", 'F'): "evaluated only when r['fam'] is None, which implies d6 is None",
    ('check', 'nonempty(dns_uids.items())', 'F'): 'a constant two-key dict',
    ('check', "frozenset(['ipv4', 'ipv6'])", 'F'): 'a constant non-empty frozenset',
    ('check', 'nonempty(comp4)', 'F'): 'S4E5 D1-B: an empty comp4 raises the PREFIX guard (unknown_input:no_v4_prefix, inv.prefix_v6_only) before any rule is checked, so the per-rule overlap iteration never sees it empty',
    ('check', 'nonempty(comp6)', 'F'): 'S4E5 D1-B: an empty comp6 raises the PREFIX guard (unknown_input:no_v6_prefix, inv.prefix_v4_only) before any rule is checked',
    ('check', 'nonempty(final.items())', 'F'): 'a constant two-key dict',
    ('main', 'nc == 0', 'T'): 'evaluated only when nr != 0, and a listed rule implies a listed chain (else unknown_chain raised first)',
    ('<module>', "__name__ == '__main__'", 'F'): 'the checker is only run as a script',
}


def sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


# --------------------------- reading (window-smoke inv()) ------------------
def reading(stdout, rc):
    """window-smoke's awk over the checker's stdout, then ` rc=<exit>`. s4e5
    D1-B: the verdict line must be the LAST stdout line and the only one
    (the docstring contract "VIOL lines, then the verdict line"); otherwise
    the reading ends ` framing=bad` (Geiger O09/O10)."""
    out, w, fw, v, nv, last = "", "", "", {}, 0, ""
    for line in stdout.split("\n"):
        if line.startswith("VIOL "):
            i = line.find(" why=")
            x = line[i + 5:] if i >= 0 else line[4:]
            x = x.replace(" ", "")
            if w == "":
                fw = x
            w = w + ("" if w == "" else ",") + x
        if line.startswith("DNS-INVARIANT "):
            nv += 1
            i = line.find(" reason=")
            r = line[i + 8:] if i >= 0 else line[7:]
            r = r.replace(" ", "")
            for f in line.split()[1:]:
                p = f.split("=")
                v[p[0]] = p[1] if len(p) > 1 else ""
            extra = " reason=" + r if w != "" and r != fw else ""
            out = "%s %s %s%s" % (v.get("verdict", ""), v.get("violations", ""), r if w == "" else w, extra)
        last = line
    if nv:
        out += "" if nv == 1 and last.startswith("DNS-INVARIANT ") else " framing=bad"
    return out + " rc=%d" % rc


def load_corpus(d):
    arms = []
    for f in sorted(os.listdir(d)):
        if not f.endswith(".in"):
            continue
        n = f[:-3]
        with open(os.path.join(d, n + ".args")) as a, open(os.path.join(d, n + ".reading")) as r, \
                open(os.path.join(d, n + ".in"), "rb") as i:
            arms.append({"name": n, "state": os.path.join(d, n + ".state"), "args": a.read().split(),
                         "want": r.read().rstrip("\n"), "input": i.read(), "path": os.path.join(d, n + ".in")})
    return arms


RUNNER = r"""
import io, json, sys
src, arms = open(sys.argv[1]).read(), json.load(open(sys.argv[2]))
code = compile(src, sys.argv[1], "exec")
out = {}
for a in arms:
    so, si, sa = sys.stdout, sys.stdin, sys.argv
    buf = io.StringIO()
    sys.stdout, sys.stdin = buf, io.StringIO(open(a["in"], "rb").read().decode("utf-8", "replace"))
    sys.argv = [sys.argv[1], a["state"]] + a["args"]
    rc = 0
    try:
        exec(code, {"__name__": "__main__", "__file__": sys.argv[0]})
    except SystemExit as e:
        rc = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
    except BaseException:
        rc = 1                                   # an uncaught exception: python exits 1
    finally:
        sys.stdout, sys.stdin, sys.argv = so, si, sa
    out[a["name"]] = [buf.getvalue(), rc]
print(json.dumps(out))
"""


def replay_inproc(path, arms, work):
    """one interpreter per mutant runs every arm in-process (fresh globals per
    arm); FIDELITY checks this path against the live readings too"""
    import json
    lst = os.path.join(work, "arms.json")
    if not os.path.exists(lst):
        with open(lst, "w") as f:
            json.dump([{"name": a["name"], "in": a["path"], "state": a["state"], "args": a["args"]} for a in arms], f)
        with open(os.path.join(work, "runner.py"), "w") as f:
            f.write(RUNNER)
    try:
        p = subprocess.run([sys.executable, "-I", os.path.join(work, "runner.py"), path, lst],
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=300)
        res = json.loads(p.stdout.decode())
    except (subprocess.TimeoutExpired, ValueError):
        return {a["name"]: "TIMEOUT_OR_CRASH" for a in arms}
    return {n: reading(o.rstrip("\n"), rc) for n, (o, rc) in res.items()}


def replay(path, arms):
    got = {}
    for a in arms:
        try:
            p = subprocess.run([sys.executable, "-I", path, a["state"]] + a["args"], input=a["input"],
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30)
            got[a["name"]] = reading(p.stdout.decode("utf-8", "replace").rstrip("\n"), p.returncode)
        except subprocess.TimeoutExpired:
            got[a["name"]] = "TIMEOUT"           # the smoke would hang: never a PASS
    return got


# --------------------------- mutant generation -----------------------------
CMP_FLIP = {ast.Eq: ast.NotEq, ast.NotEq: ast.Eq, ast.Lt: ast.GtE, ast.GtE: ast.Lt, ast.Gt: ast.LtE,
            ast.LtE: ast.Gt, ast.In: ast.NotIn, ast.NotIn: ast.In, ast.Is: ast.IsNot, ast.IsNot: ast.Is}
NETS = ("overlaps", "subnet_of", "supernet_of")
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
        if isinstance(n, ast.Attribute) and n.attr in NETS:
            for a in NETS:
                if a != n.attr:
                    add(n, "net", lambda m, a=a: (setattr(m, "attr", a), m)[1])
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


# --------------------------- coverage ---------------------------------------
class Instrument(ast.NodeTransformer):
    def __init__(self):
        self.conds = []
        self.func = "<module>"

    def _new(self, node, kind, src=None):
        self.conds.append({"id": len(self.conds), "func": self.func, "line": getattr(node, "lineno", 0),
                           "kind": kind, "src": src if src is not None else ast.unparse(node), "seen": set()})
        return len(self.conds) - 1

    def _wrap(self, node, kind, src=None):
        k = self._new(node, kind, src)
        return ast.Call(func=ast.Name(id="__cov", ctx=ast.Load()), args=[_c(k), node], keywords=[])

    def visit_FunctionDef(self, node):
        old, self.func = self.func, node.name
        self.generic_visit(node)
        self.func = old
        return node

    def visit_If(self, node):
        src = ast.unparse(node.test)
        self.generic_visit(node)
        node.test = self._wrap(node.test, "if", src)
        return node

    def visit_IfExp(self, node):
        src = ast.unparse(node.test)
        self.generic_visit(node)
        node.test = self._wrap(node.test, "ifexp", src)
        return node

    def visit_BoolOp(self, node):
        srcs = [ast.unparse(v) for v in node.values]
        self.generic_visit(node)
        node.values = [self._wrap(v, "operand", s) for v, s in zip(node.values, srcs)]
        return node

    def visit_comprehension(self, node):
        srcs = [ast.unparse(i) for i in node.ifs] + [ast.unparse(node.iter)]
        self.generic_visit(node)
        node.ifs = [self._wrap(i, "filter", s) for i, s in zip(node.ifs, srcs)]
        node.iter = self._loop(node.iter, "comp-iter", srcs[-1])
        return node

    def visit_Call(self, node):
        gen = isinstance(node.func, ast.Name) and node.func.id in ("any", "all") and node.args and \
            isinstance(node.args[0], ast.GeneratorExp)
        src = ast.unparse(node.args[0].elt) if gen else None
        self.generic_visit(node)
        if gen:
            node.args[0].elt = self._wrap(node.args[0].elt, node.func.id + "-elt", src)
        return node

    def _loop(self, it, kind, src=None):
        k = self._new(it, kind, "nonempty(%s)" % (src if src is not None else ast.unparse(it)))
        return ast.Call(func=ast.Name(id="__covit", ctx=ast.Load()), args=[_c(k), it], keywords=[])

    def visit_For(self, node):
        src = ast.unparse(node.iter)
        self.generic_visit(node)
        node.iter = self._loop(node.iter, "for", src)
        return node

    def visit_Try(self, node):
        self.generic_visit(node)
        for h in node.handlers:
            k = self._new(h, "except", "entered(except %s)" % (ast.unparse(h.type) if h.type else ""))
            h.body.insert(0, ast.Expr(ast.Call(func=ast.Name(id="__cov", ctx=ast.Load()), args=[_c(k), _c(True)], keywords=[])))
            node.body.append(ast.Expr(ast.Call(func=ast.Name(id="__cov", ctx=ast.Load()), args=[_c(k), _c(False)], keywords=[])))
        return node


def coverage(src, arms):
    ins = Instrument()
    tree = ins.visit(ast.parse(src))
    ast.fix_missing_locations(tree)
    code = compile(tree, CHECKER, "exec")
    conds = ins.conds

    def cov(k, v):
        conds[k]["seen"].add("T" if v else "F")
        return v

    def covit(k, it):
        lst = list(it)
        conds[k]["seen"].add("T" if lst else "F")
        return lst

    bad = []
    for a in arms:
        so, oi, oa = sys.stdout, sys.stdin, sys.argv
        buf = io.StringIO()
        sys.stdout, sys.stdin = buf, io.StringIO(a["input"].decode("utf-8", "replace"))
        sys.argv = ["dns-invariant.py", a["state"]] + a["args"]
        rc = 0
        try:
            exec(code, {"__name__": "__main__", "__cov": cov, "__covit": covit})
        except SystemExit as e:
            rc = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
        except Exception:
            rc = 1
        finally:
            sys.stdout, sys.stdin, sys.argv = so, oi, oa
        if reading(buf.getvalue().rstrip("\n"), rc) != a["want"]:
            bad.append(a["name"])
    return conds, bad


# --------------------------- live confirmation ------------------------------
def live_gen(mpath, gdir):
    p = subprocess.run([sys.executable, "-I", INPUTS, "--checker", mpath, "--compare", gdir,
                        "--log", os.path.join(os.path.dirname(mpath), os.path.basename(mpath) + ".gen.log")],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=1800)
    m = re.search(r"^GEN-COMPARE mismatches=(\d+) ?(\S*)$", p.stdout.decode("utf-8", "replace"), re.M)
    return sorted(x for x in (m.group(2).split(",") if m else ["<no-compare-line>"]) if x)


def live(mpath):
    env = dict(os.environ, SW_INVARIANT=mpath)
    env.pop("SW_INV_SPY", None)
    p = subprocess.run(["bash", SMOKE], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=900)
    txt = p.stdout.decode("utf-8", "replace")
    mism = sorted(m.group(1) for m in re.finditer(r"^ARM (inv\.\S+) want=.* MISMATCH$", txt, re.M))
    verdict = ([l for l in txt.splitlines() if l.startswith("WINDOW-SMOKE ")] or ["WINDOW-SMOKE <none>"])[-1]
    return mism, verdict, p.returncode


def capture(d):
    env = dict(os.environ, SW_INV_SPY=d)
    env.pop("SW_INVARIANT", None)
    p = subprocess.run(["bash", SMOKE], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=900)
    txt = p.stdout.decode("utf-8", "replace")
    inv_arms = re.findall(r"^ARM inv\.\S+ want=.* (ok|MISMATCH)$", txt, re.M)
    verdict = ([l for l in txt.splitlines() if l.startswith("WINDOW-SMOKE ")] or ["WINDOW-SMOKE <none>"])[-1]
    return verdict, p.returncode, len(inv_arms), inv_arms.count("MISMATCH")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus")
    ap.add_argument("--inputs", help="reuse a saved dev/invariant-inputs.py --out generation")
    ap.add_argument("--live-confirm", type=int, default=3)
    ap.add_argument("--jobs", type=int, default=max(1, min(8, os.cpu_count() or 1)))
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--keep", action="store_true", help="keep the temp work dir (mutant files, captured corpus)")
    ap.add_argument("--no-live", action="store_true", help="skip LIVE CONFIRM (iteration only; never a verdict)")
    ap.add_argument("--verbose", action="store_true")
    a = ap.parse_args()

    with open(CHECKER, "rb") as f:
        orig_bytes = f.read()
    orig_sha = hashlib.sha256(orig_bytes).hexdigest()
    src = orig_bytes.decode()
    base, muts = generate(src)
    if a.list:
        for m in muts:
            print("%s %s %s:%d  %s  ->  %s" % (m["id"], m["op"], m["func"], m["line"], m["before"], m["after"]))
        print("INVARIANT-MUTATE generated=%d (list only) rc=0" % len(muts))
        return 0

    work = tempfile.mkdtemp(prefix="invmut.")
    corpus = a.corpus
    if not corpus:
        corpus = os.path.join(work, "corpus")
        os.mkdir(corpus)
        v, rc, n_inv, n_bad = capture(corpus)
        print("CORPUS live window-smoke: %s rc=%d inv_arms=%d inv_mismatches=%d" % (v, rc, n_inv, n_bad))
        if n_inv == 0 or n_bad:
            print("INVARIANT-MUTATE generated=%d killed=0 survived=0 equivalent=0 fidelity=FAIL reason=corpus_not_clean rc=3" % len(muts))
            return 3
    smoke_arms = load_corpus(corpus)
    gdir = a.inputs
    if not gdir:
        gdir = os.path.join(work, "gen")
        p = subprocess.run([sys.executable, "-I", INPUTS, "--out", gdir, "--jobs", str(a.jobs)],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=3600)
        gv = ([l for l in p.stdout.decode("utf-8", "replace").splitlines() if l.startswith("INVARIANT-INPUTS ")]
              or ["INVARIANT-INPUTS <none>"])[-1]
        print("INPUTS %s" % gv)
        if p.returncode != 0:
            print("INVARIANT-MUTATE generated=%d killed=0 survived=0 equivalent=0 fidelity=FAIL reason=inputs_not_clean rc=3" % len(muts))
            return 3
    gen_arms = load_corpus(gdir)
    arms = smoke_arms + gen_arms
    print("CORPUS arms=%d smoke=%d gen=%d dir=%s inputs=%s" % (len(arms), len(smoke_arms), len(gen_arms), corpus, gdir))

    # FIDELITY: the shipped checker and its ast.unparse form reproduce every live reading
    bpath = os.path.join(work, "base.py")
    with open(bpath, "w") as f:
        f.write(base)
    fid_bad = []
    for path, how in ((CHECKER, "subprocess"), (CHECKER, "inproc"), (bpath, "inproc")):
        g = replay(path, arms) if how == "subprocess" else replay_inproc(path, arms, work)
        fid_bad += ["%s/%s:%s" % (os.path.basename(path), how, n) for n in sorted(g) if g[n] != next(x["want"] for x in arms if x["name"] == n)]
    fidelity = "ok" if arms and not fid_bad else "FAIL"
    print("FIDELITY %s bad=%s" % (fidelity, ",".join(fid_bad) or "none"))
    if fidelity != "ok":
        print("INVARIANT-MUTATE generated=%d killed=0 survived=0 equivalent=0 fidelity=FAIL rc=3" % len(muts))
        return 3
    want = {x["name"]: x["want"] for x in arms}

    restored = [False]

    def run(m):
        p = os.path.join(work, m["id"] + ".py")
        with open(p, "w") as f:
            f.write(m["code"])
        got = replay_inproc(p, arms, work)
        m["path"] = p
        m["kills"] = sorted((n if n.startswith("gen.") else "inv." + n) for n in got if got[n] != want[n])
        return m

    with ThreadPoolExecutor(a.jobs) as ex:
        for m in ex.map(run, muts):
            if sha(CHECKER) != orig_sha:                     # never written; verified anyway
                with open(CHECKER, "wb") as f:
                    f.write(orig_bytes)
                restored[0] = True

    used = set()
    killed = survived = equivalent = 0
    for m in muts:
        key = (m["func"], m["op"], m["before"], m["after"])
        if m["kills"]:
            m["result"] = "KILLED"; killed += 1
        elif key in EQUIV:
            m["result"] = "EQUIVALENT"; equivalent += 1; used.add(key)
        else:
            m["result"] = "SURVIVED"; survived += 1
    stale = [k for k in EQUIV if k not in used]

    for m in muts:
        if m["result"] == "KILLED" and not a.verbose:
            arms_s = ",".join(m["kills"][:4]) + ("" if len(m["kills"]) <= 4 else ",+%d" % (len(m["kills"]) - 4))
        else:
            arms_s = ",".join(m["kills"]) or "none"
        print("MUT %s %s op=%s %s:%d  %s  ->  %s  arms=%s" % (m["id"], m["result"], m["op"], m["func"], m["line"],
                                                           m["before"], m["after"], arms_s))
        if m["result"] == "EQUIVALENT":
            print("    EQUIVALENT because: %s" % EQUIV[(m["func"], m["op"], m["before"], m["after"])])
    for k in stale:
        print("EQUIV-STALE %r (no generated mutant matches; re-decide it)" % (k,))

    # LIVE CONFIRM: survivors + a spread sample of killed mutants
    kl = [m for m in muts if m["result"] == "KILLED"]
    sample = [kl[i * len(kl) // a.live_confirm] for i in range(a.live_confirm)] if kl and a.live_confirm > 0 else []
    conf = [m for m in muts if m["result"] == "SURVIVED"] + sample
    if a.no_live:
        conf = []
        print("LIVE skipped (--no-live): this run is NOT a verdict")
    agree = 0
    for m in conf:
        mism, v, rc = live(m["path"])
        gmism = live_gen(m["path"], gdir)
        if sha(CHECKER) != orig_sha:
            with open(CHECKER, "wb") as f:
                f.write(orig_bytes)
            restored[0] = True
        pi = [k for k in m["kills"] if k.startswith("inv.")]
        pg = [k for k in m["kills"] if k.startswith("gen.")]
        ok = mism == pi and gmism == pg
        agree += ok
        diff = sorted((set(mism) ^ set(pi)) | (set(gmism) ^ set(pg)))
        print("LIVE %s predicted_inv_mismatches=%d live_inv_mismatches=%d predicted_gen=%d live_gen=%d %s%s | %s rc=%d checker_sha=%s" % (
            m["id"], len(pi), len(mism), len(pg), len(gmism), "agree" if ok else "DISAGREE",
            "" if ok else " differ=" + ",".join(diff[:20]), v, rc, "ok" if sha(CHECKER) == orig_sha else "BAD"))

    # COVERAGE
    conds, cov_bad = coverage(src, arms)
    both = unreach = uncovered = 0
    present = {(c["func"], c["src"], d) for c in conds for d in sorted({"T", "F"} - c["seen"])}
    ustale = [k for k in UNREACH if k not in present]
    for k in ustale:
        print("UNREACH-STALE %r (direction taken, or no such condition; re-decide it)" % (k,))
    for c in conds:
        miss = sorted({"T", "F"} - c["seen"])
        named = [d for d in miss if (c["func"], c["src"], d) in UNREACH]
        unnamed = [d for d in miss if d not in named]
        if not miss:
            both += 1; st = "BOTH"
        elif unnamed:
            uncovered += 1; st = "UNCOVERED:" + "".join(unnamed)
        else:
            unreach += 1; st = "UNREACHABLE:" + "".join(named)
        print("COV %-12s %-9s %s:%d  %s  seen=%s" % (st, c["kind"], c["func"], c["line"], c["src"], "".join(sorted(c["seen"])) or "-"))
        for d in named:
            print("    unreachable %s because: %s" % (d, UNREACH[(c["func"], c["src"], d)]))
    if cov_bad:
        print("COV-FIDELITY FAIL instrumented readings differ: %s" % ",".join(cov_bad))
    final_ok = sha(CHECKER) == orig_sha and not restored[0]
    if not a.keep:
        import shutil
        shutil.rmtree(work, ignore_errors=True)
    rc = 0 if (not a.no_live and survived == 0 and not stale and not ustale and agree == len(conf) and uncovered == 0 and not cov_bad and final_ok) else 1
    print("INVARIANT-MUTATE generated=%d killed=%d survived=%d equivalent=%d stale_equiv=%d fidelity=%s "
          "live_confirm=%d/%d cov_conditions=%d cov_both=%d cov_unreachable=%d cov_uncovered=%d unreach_stale=%d checker_sha=%s rc=%d" % (
              len(muts), killed, survived, equivalent, len(stale), fidelity if not cov_bad else "FAIL", agree, len(conf),
              len(conds), both, unreach, uncovered, len(ustale), "ok" if final_ok else "RESTORED", rc))
    return rc


if __name__ == "__main__":
    sys.exit(main())

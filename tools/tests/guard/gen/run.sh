#!/usr/bin/env bash
# T1: generator arms (S4E-DESIGN.md r3 R1; addendum D1 step 1 C1; S-FIB-7;
# FIB-A-4; E4-A (operator ruling s4e2); Pentest P4-2; "roe-lint digest unchanged").
# Written from the design, not from tools/guard/sw-guard-gen.py.
#
# Runs inside the rootless harness (user + net namespace) so `nft -c` and the
# ruleset structure checks load into a scratch namespace, never the host.
HERE=$(cd "$(dirname "$0")" && pwd); GS_ROOT=$(cd "$HERE/.." && pwd)
. "$GS_ROOT/lib.sh"; . "$GS_ROOT/bind.sh"; . "$GS_ROOT/harness.sh"
harness_reexec "$0" "$@" || exit 3
harness_world >/dev/null 2>&1 || { echo "T1: harness world did not build"; exit 3; }
T=$(mktemp -d "${TMPDIR:-/tmp}/gsgen-XXXXXXXX"); trap 'harness_teardown; rm -rf "$T"' EXIT
CHK="python3 $HERE/nftcheck.py"

group T1 "generator (R1, S-FIB-7, FIB-A-4, E4-A, P4-2, roe-lint frozen)"

ALL="R1 R1-NFT R1-UNENF R1-JB R1-E4 R1-E4S SFIB7 FIBA4 ROELINT R1-OOS R1-JBDENY R1-AGENT P4-2"
if ! bind_have "$SW_GEN"; then
  for c in $ALL; do skip "$c" pass "generator arm" "BIND: $SW_GEN absent"; skip "$c" fail "generator arm" "BIND: $SW_GEN absent"; done
  exit 0
fi

ROE_SHA_BEFORE=$(sha "$ROE_LINT")
GEN_PRIOR=$T/prior.json; export GEN_PRIOR
gen_prior "$GEN_PRIOR" >"$T/prior.out" 2>&1 || echo "  (prior record failed: $(tail -n 1 "$T/prior.out"))"

# A FAIL arm is evidence only if the clean baseline PASSED under the same
# conditions; otherwise every input fails for the same unrelated reason and
# the FAIL arm proves nothing. farm records SKIP in that case.
BASE_OK=0
farm() { if [ "$BASE_OK" = 1 ]; then arm "$@"; else skip "$1" "$2" "$3" "clean baseline did not PASS; a FAIL here is unanchored"; fi; }

# g <tag> <site> <profile> [jb-file|-] [extra...]: run the generator; leaves
# $T/<tag>.out (stdout+stderr), $T/<tag>.nft (script), $T/<tag>.rc
g() {
  local tag=$1 site=$2 prof=$3 jb=${4:--}; shift 4 2>/dev/null || shift $#
  rm -rf "$T/$tag.d"
  gen_run "$site" "$prof" "$T/$tag.d" "$jb" "$@" >"$T/$tag.out" 2>&1
  echo $? >"$T/$tag.rc"
  ln -sf "$(gen_script "$T/$tag.d")" "$T/$tag.nft"
}
rc()      { cat "$T/$1.rc"; }
vline()   { last_line "$T/$1.out" "$GEN_PREFIX"; }
verdict() { tok "$(vline "$1")" verdict; }
# one SW-GEN line, last on its stream, label agrees with rc (0 PASS, else FAIL)
agrees()  {
  local n last v r; n=$(count_lines "$T/$1.out" "$GEN_PREFIX"); last=$(tail -n 1 "$T/$1.out")
  v=$(verdict "$1"); r=$(rc "$1")
  [ "$n" = 1 ] && [ "${last#"$GEN_PREFIX"}" != "$last" ] || return 1
  { [ "$r" = 0 ] && [ "$v" = PASS ]; } || { [ "$r" != 0 ] && [ "$v" = FAIL ]; }
}
noscript() { [ ! -s "$T/$1.nft" ]; }
mksite() { sed "$2" "$FX/site-direct.yaml" >"$T/$1.yaml"; printf '%s' "$T/$1.yaml"; }

# ---- R1: generator verdict and script ---------------------------------
g clean "$FX/site-direct.yaml" "$FX/profile-clean.yaml"
ok=0; [ "$(rc clean)" = 0 ] && agrees clean && [ -s "$T/clean.nft" ] && ok=1
arm R1 pass "clean profile + DIRECT site: SW-GEN PASS, script written" $ok "rc=$(rc clean) $(vline clean)"
BASE_OK=$ok
g malf "$FX/site-direct.yaml" "$FX/profile-malformed.yaml"
ok=0; [ "$(rc malf)" != 0 ] && agrees malf && noscript malf && ok=1
farm R1 fail "malformed profile (/33): FAIL and NO script" $ok "rc=$(rc malf) script=$([ -s "$T/malf.nft" ] && echo present || echo none) $(vline malf)"

# ---- R1: nft -c on the generated script, and nft -c can refuse ----------
if [ -s "$T/clean.nft" ]; then
  nft -c -f "$T/clean.nft" >"$T/nftc.out" 2>&1; r=$?
  arm R1-NFT pass "nft -c on the generated script rc 0" "$([ $r = 0 ] && echo 1 || echo 0)" "rc=$r $(head -c 80 "$T/nftc.out")"
  { cat "$T/clean.nft"; echo "add rule ip gs_nosuch_table gs_nosuch_chain gs_bogus_token"; } >"$T/mut.nft"
  nft -c -f "$T/mut.nft" >/dev/null 2>&1; r=$?
  arm R1-NFT fail "script + one bogus rule: nft -c refuses" "$([ $r != 0 ] && echo 1 || echo 0)" "rc=$r"
else
  skip R1-NFT pass "nft -c on the generated script" "no clean script"
  skip R1-NFT fail "script + bogus rule refused" "no clean script"
fi

# ---- R1: unenforced exclusion count -----------------------------------
u=$(tok "$(vline clean)" unenforced)
ok=0; [ "$(verdict clean)" = PASS ] && [ "$u" = 0 ] && ok=1
arm R1-UNENF pass "clean profile: unenforced=0 rendered" $ok "unenforced=$u"
g unenf "$FX/site-direct.yaml" "$FX/profile-unenforced.yaml"
u=$(tok "$(vline unenf)" unenforced)
why=$(grep -a -c -i 'out_of_scope' "$T/unenf.out")
ok=0; [ "$(rc unenf)" != 0 ] && [ "$(verdict unenf)" = FAIL ] && { [ "$(is_pos_int "$u")" = 1 ] || [ "$why" -gt 0 ]; } && noscript unenf && ok=1
farm R1-UNENF fail "descriptive out_of_scope entry: unenforced>0 FAILs" $ok "rc=$(rc unenf) unenforced=$u names_out_of_scope=$why"

# ---- R1: jumpbox mode needs the preflight jumpbox addresses -------------
g l3 "$FX/site-l3.yaml" "$FX/profile-clean.yaml" "$FX/jumpbox-addrs.txt"
ok=0; [ "$(rc l3)" = 0 ] && [ "$(verdict l3)" = PASS ] && [ -s "$T/l3.nft" ] && ok=1
arm R1-JB pass "L3 site with jumpbox addresses: PASS" $ok "rc=$(rc l3) $(vline l3)"
g l3nojb "$FX/site-l3.yaml" "$FX/profile-clean.yaml"
ok=0; [ "$(rc l3nojb)" != 0 ] && [ "$(verdict l3nojb)" = FAIL ] && noscript l3nojb && ok=1
farm R1-JB fail "L3 site, no jumpbox addresses reported: FAIL, no script" $ok "rc=$(rc l3nojb) $(vline l3nojb)"

# ---- E4 = A (operator ruling, s4e2): infra_endpoints is an exec-principal-
# only declared set (addendum C.6, P4-1, P4-2). A declared team-server pair
# behind a non-internet interface generates; one that falls in the deny set
# is an apply FAIL that names the entry. Reachability is proven live in T3
# (ns/run.sh R2-E4); here only the generator verdict and structure.
S=$(mksite infra "s/^infra_endpoints: \[\]/infra_endpoints:\n  - \"$FX_INFRA:$FX_INFRA_PORT\/tcp\"/")
g infra "$S" "$FX/profile-clean.yaml"
ok=0; [ "$(rc infra)" = 0 ] && [ "$(verdict infra)" = PASS ] && [ -s "$T/infra.nft" ] && ok=1
arm R1-E4 pass "declared infra endpoint behind a non-internet iface: PASS" $ok "rc=$(rc infra) $(vline infra)"
S=$(mksite infradeny "s/^infra_endpoints: \[\]/infra_endpoints:\n  - \"$FX_OFFLIMITS:$FX_INFRA_PORT\/tcp\"/")
g infradeny "$S" "$FX/profile-clean.yaml"
named=$(grep -a -c -F "$FX_OFFLIMITS" "$T/infradeny.out")
ok=0; [ "$(rc infradeny)" != 0 ] && [ "$(verdict infradeny)" = FAIL ] && [ "$named" -gt 0 ] && noscript infradeny && ok=1
farm R1-E4 fail "infra endpoint inside the deny set: FAIL naming the entry" $ok "rc=$(rc infradeny) names_entry=$named"
S=$(mksite infrajb "s/^infra_endpoints: \[\]/infra_endpoints:\n  - \"$FX_JUMPBOX:$FX_INFRA_PORT\/tcp\"/")
sed -i -e 's/^mode: DIRECT/mode: L3/' "$S"
g infrajb "$S" "$FX/profile-clean.yaml" "$FX/jumpbox-addrs.txt"
ok=0; [ "$(rc infrajb)" != 0 ] && [ "$(verdict infrajb)" = FAIL ] && noscript infrajb && ok=1
farm R1-E4 fail "infra endpoint on a jumpbox address (F17 deny): FAIL" $ok "rc=$(rc infrajb)"

# ---- S-FIB-7: DNS upstreams only from site.yaml, never competition-side --
ok=0; [ "$(verdict clean)" = PASS ] && ok=1
arm SFIB7 pass "internet-side declared upstream: PASS" $ok
S=$(mksite up1 "/^dns_upstreams:/,/^[a-z]/ s/^  - $FX_INET_DNS/  - $FX_INSCOPE/")
g up1 "$S" "$FX/profile-clean.yaml"
ok=0; [ "$(rc up1)" != 0 ] && [ "$(verdict up1)" = FAIL ] && ok=1
farm SFIB7 fail "upstream inside the competition set: FAIL" $ok "rc=$(rc up1) $(vline up1)"
# 203.0.113.10 is the competition-side fixture router: not in the competition
# set, but routed out of gscomp0, a non-internet interface in this harness.
S=$(mksite up2 "/^dns_upstreams:/,/^[a-z]/ s/^  - $FX_INET_DNS/  - 203.0.113.10/")
g up2 "$S" "$FX/profile-clean.yaml"
ok=0; [ "$(rc up2)" != 0 ] && [ "$(verdict up2)" = FAIL ] && ok=1
farm SFIB7 fail "upstream routed via a non-internet interface: FAIL" $ok "rc=$(rc up2) $(vline up2)"

# ---- FIB-A-4: necromancer_id and machine_label validated at apply -------
ok=0; [ "$(verdict clean)" = PASS ] && ok=1
arm FIBA4 pass "necromancer_id gs-necro1, machine_label gs-laptop1: PASS" $ok
i=0
for mut in 's/^necromancer_id: .*/necromancer_id: "gs necro"/' \
           's/^necromancer_id: .*/necromancer_id: "gs\/necro"/' \
           's/^necromancer_id: .*/necromancer_id: ".gsnecro"/' \
           's/^machine_label: .*/machine_label: "gs]label"/' \
           's/^machine_label: .*/machine_label: "gs\\"label"/' \
           "s/^machine_label: .*/machine_label: \"$(printf 'g%.0s' $(seq 1 300))\"/"; do
  i=$((i+1)); S=$(mksite "id$i" "$mut"); g "id$i" "$S" "$FX/profile-clean.yaml"
  ok=0; [ "$(rc "id$i")" != 0 ] && [ "$(verdict "id$i")" = FAIL ] && ok=1
  farm FIBA4 fail "invalid identity field #$i ($(sed -n 's/^\(necromancer_id\|machine_label\): //p' "$S" | head -c 24 | head -n 2 | tr '\n' ' ')): FAIL" $ok "rc=$(rc "id$i")"
done

# ---- roe-lint frozen: digest check, mutated copy refused ---------------
cp "$ROE_LINT" "$T/roe-lint.py"
g roeok "$FX/site-direct.yaml" "$FX/profile-clean.yaml" - "$GEN_ROE_LINT_FLAG" "$T/roe-lint.py" --expect-roe-digest "$ROE_SHA_BEFORE"
ok=0; [ "$(rc roeok)" = 0 ] && [ "$(verdict roeok)" = PASS ] && ok=1
arm ROELINT pass "byte-identical roe-lint copy: PASS" $ok "rc=$(rc roeok) $(tail -n 1 "$T/roeok.out" | head -c 80)"
printf '\n# one changed byte\n' >>"$T/roe-lint.py"
g roebad "$FX/site-direct.yaml" "$FX/profile-clean.yaml" - "$GEN_ROE_LINT_FLAG" "$T/roe-lint.py" --expect-roe-digest "$ROE_SHA_BEFORE"
ok=0; [ "$(rc roebad)" != 0 ] && [ "$(verdict roebad)" = FAIL ] && noscript roebad && ok=1
farm ROELINT fail "roe-lint copy with one appended line: FAIL" $ok "rc=$(rc roebad)"

# ---- structure: load the generated script into this scratch netns -------
structure() {  # structure <script> <json-out>: load, list as JSON, flush
  nft flush ruleset >/dev/null 2>&1
  nft -f "$1" >/dev/null 2>&1 || return 1
  nft -j list ruleset >"$2" 2>/dev/null || return 1
}
if [ -s "$T/l3.nft" ] && structure "$T/l3.nft" "$T/l3.json"; then
  J=$T/l3.json
  # Out-of-scope, off-limits, floor and jumpbox never in the exec allow set;
  # the in-scope host is (so the membership check can see an element at all).
  m_in=$($CHK member "$J" "$GEN_EXEC_ALLOW_SET_RE" "$FX_INSCOPE")
  bad=0; for a in $FX_OOS $FX_OFFLIMITS $FX_FLOOR $FX_JUMPBOX $FX_UNDECLARED; do
    n=$($CHK member "$J" "$GEN_EXEC_ALLOW_SET_RE" "$a"); bad=$((bad+${n:-1})); done
  anon=0; for a in $FX_OOS $FX_OFFLIMITS $FX_FLOOR $FX_JUMPBOX; do
    n=$($CHK anon-addr "$J" "$a"); anon=$((anon+${n:-1})); done
  ok=0; [ "$(is_pos_int "$m_in")" = 1 ] && [ "$bad" = 0 ] && [ "$anon" = 0 ] && ok=1
  arm R1-OOS pass "in-scope in allow; oos/off-limits/floor/jumpbox/undeclared not" $ok "inscope=$m_in excluded_in_allow=$bad anon_accept=$anon"
  # FAIL arm: mutate the LOADED ruleset by adding the out-of-scope host to
  # each allow set; the check must now see it.
  nft -f "$T/l3.nft" >/dev/null 2>&1
  python3 - "$J" "$GEN_EXEC_ALLOW_SET_RE" >"$T/allowsets" <<'PY'
import json,re,sys
d=json.load(open(sys.argv[1])); rx=re.compile(sys.argv[2])
for i in d.get("nftables",[]):
    s=i.get("set")
    if s and rx.search(s["name"]): print(s["family"], s["table"], s["name"])
PY
  while read -r fam tab nm; do nft add element "$fam" "$tab" "$nm" "{ $FX_OOS }" >/dev/null 2>&1; done <"$T/allowsets"
  nft -j list ruleset >"$T/mut.json"; nft flush ruleset
  n=$($CHK member "$T/mut.json" "$GEN_EXEC_ALLOW_SET_RE" "$FX_OOS")
  farm R1-OOS fail "ruleset with oos host added to allow: check sees it" "$(is_pos_int "$n")" "oos_in_allow=$n"

  # Jumpbox addresses in the deny set (both namespaces).
  d=$($CHK member "$J" "$GEN_DENY_SET_RE" "$FX_JUMPBOX")
  d2=$($CHK member "$J" "$GEN_DENY_SET_RE" 192.0.2.201)
  ok=0; [ "$(is_pos_int "$d")" = 1 ] && [ "$(is_pos_int "$d2")" = 1 ] && ok=1
  arm R1-JBDENY pass "every reported jumpbox address in a deny set" $ok "deny_sets_holding=$d,$d2"
  if [ -s "$T/clean.nft" ] && structure "$T/clean.nft" "$T/clean.json"; then
    d=$($CHK member "$T/clean.json" "$GEN_DENY_SET_RE" "$FX_JUMPBOX")
    farm R1-JBDENY fail "DIRECT ruleset (no jumpbox reported): address not in deny" "$([ "$d" = 0 ] && echo 1 || echo 0)" "deny_sets_holding=$d"
  else skip R1-JBDENY fail "DIRECT ruleset jumpbox absence" "clean script did not load"; fi

  # Agent namespace gets no competition prefix: an agent-keyed chain drops
  # the competition set, and no agent-keyed chain accepts the allow set.
  dr=$($CHK chain-ref "$J" "$GEN_AGENT_RE" "$GEN_COMP_SET_RE|$GEN_DENY_SET_RE" drop)
  ac=$($CHK chain-ref "$J" "$GEN_AGENT_RE" "$GEN_EXEC_ALLOW_SET_RE" accept)
  ok=0; [ "$(is_pos_int "$dr")" = 1 ] && [ "$ac" = 0 ] && ok=1
  arm R1-AGENT pass "agent-keyed chain drops competition set, accepts none" $ok "drop_refs=$dr allow_accepts=$ac"
  nft flush ruleset; nft -f "$FX/nft-flat.nft" >/dev/null 2>&1; nft -j list ruleset >"$T/flat.json"; nft flush ruleset
  dr=$($CHK chain-ref "$T/flat.json" "$GEN_AGENT_RE" "$GEN_COMP_SET_RE|$GEN_DENY_SET_RE" drop)
  farm R1-AGENT fail "flat fixture ruleset (no agent drop): check refuses it" "$([ "$dr" = 0 ] && echo 1 || echo 0)" "drop_refs=$dr"

  # P4-2 principal-keyed: a named allow set referenced by a principal rule.
  k=$($CHK keyed-allow "$J" "$GEN_EXEC_ALLOW_SET_RE" "$GEN_PRINCIPAL_RE")
  arm P4-2 pass "named allow set referenced by a principal-keyed rule" "$(is_pos_int "$k")" "keyed_allow_sets=$k"
  k=$($CHK keyed-allow "$T/flat.json" "$GEN_EXEC_ALLOW_SET_RE" "$GEN_PRINCIPAL_RE")
  farm P4-2 fail "flat fixture ruleset (anonymous, unkeyed): check refuses it" "$([ "$k" = 0 ] && echo 1 || echo 0)" "keyed_allow_sets=$k"

  # E4-A structure: the infra endpoint sits in a NAMED set referenced from an
  # exec-principal rule (P4-2), and no agent-keyed chain accepts it.
  if [ -s "$T/infra.nft" ] && structure "$T/infra.nft" "$T/infra.json"; then
    ki=$($CHK keyed-allow "$T/infra.json" "$GEN_INFRA_SET_RE" "$GEN_PRINCIPAL_RE")
    mi=$($CHK member "$T/infra.json" "$GEN_INFRA_SET_RE" "$FX_INFRA")
    ai=$($CHK chain-ref "$T/infra.json" "$GEN_AGENT_RE" "$GEN_INFRA_SET_RE" accept)
    ok=0; [ "$(is_pos_int "$ki")" = 1 ] && [ "$(is_pos_int "$mi")" = 1 ] && [ "$ai" = 0 ] && ok=1
    arm R1-E4S pass "infra endpoint in exec-keyed named set; no agent accept" $ok "keyed=$ki member=$mi agent_accepts=$ai"
    mi=$($CHK member "$J" "$GEN_INFRA_SET_RE" "$FX_INFRA")
    farm R1-E4S fail "ruleset WITHOUT the declaration: endpoint in no infra set" "$([ "$mi" = 0 ] && echo 1 || echo 0)" "member=$mi"
  else
    skip R1-E4S pass "infra structure" "infra script absent or did not load"
    skip R1-E4S fail "infra structure" "infra script absent or did not load"
  fi
else
  for c in R1-OOS R1-JBDENY R1-AGENT P4-2; do
    skip $c pass "ruleset structure" "L3 script absent or did not load"; skip $c fail "ruleset structure" "L3 script absent or did not load"; done
fi

# ---- roe-lint never edited by anything this group ran -------------------
ROE_SHA_AFTER=$(sha "$ROE_LINT")
arm ROELINT pass "tools/roe-lint.py digest unchanged across the run" "$([ "$ROE_SHA_BEFORE" = "$ROE_SHA_AFTER" ] && echo 1 || echo 0)"
exit 0

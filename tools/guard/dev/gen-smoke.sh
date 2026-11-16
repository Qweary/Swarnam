#!/usr/bin/env bash
# Author's smoke check for C1 (not the T1 suite). Every arm prints one line;
# the last line counts arms that behaved as expected.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
GEN="$HERE/../sw-guard-gen.py"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
pass=0; total=0
base=(--profile "$HERE/fixture-profile.yaml" --prior "$HERE/fixture-prior.json"
      --jumpbox-addrs "$HERE/fixture-jumpbox.txt" --route-oracle "$HERE/fixture-routes.json"
      --accounts "$HERE/fixture-accounts.json" --subuid-file "$HERE/fixture-subuid" --operator-uid 1000)
arm() {  # name expect_rc site_file [extra args...]
  local name="$1" want="$2" site="$3"; shift 3
  total=$((total+1))
  out="$(python3 "$GEN" gen "${base[@]}" --site "$site" --out "$W/out-$name" "$@" 2>&1)"; rc=$?
  out="$(printf '%s\n' "$out" | tail -1)"
  files=$(ls "$W/out-$name" 2>/dev/null | wc -l)
  if [ "$rc" = "$want" ] && { [ "$want" = 0 ] || [ "$files" = 0 ]; }; then pass=$((pass+1)); r=ok; else r=BAD; fi
  echo "arm=$name want=$want rc=$rc files=$files $r :: ${out:0:160}"
}
mut() { sed "$1" "$HERE/fixture-site.yaml" > "$W/$2.yaml"; echo "$W/$2.yaml"; }

arm pass 0 "$HERE/fixture-site.yaml"
arm direct 0 "$(mut 's/^mode: L3/mode: DIRECT/' direct)"
arm tcponly 1 "$(mut 's/^mode: L3/mode: TCP-ONLY/' tcponly)"
arm upstream_in_comp 1 "$(mut 's/  - 192.0.2.53/  - 198.51.100.77/' upc)"
arm upstream_not_inet 1 "$(mut 's/  - 192.0.2.53/  - 192.0.2.54/' upr)"
arm infra_in_deny 1 "$(mut 's/198.51.100.200:443/203.0.113.50:443/' infd)"
arm infra_jumpbox 1 "$(mut 's/198.51.100.200:443/192.0.2.10:22/' infj)"
arm infra_bad_form 1 "$(mut 's/198.51.100.200:443\/tcp/198.51.100.0\/24/' infb)"
arm bad_label 1 "$(mut 's/^necromancer_id: .*/necromancer_id: "a b]"/' lab)"
arm unknown_key 1 "$(mut '$a competition_interfaces: [x]' unk)"
arm link_overlap 1 "$(mut '$a competition_prefixes: [198.51.100.0/24, 203.0.113.0/24, 169.254.73.0/24]' lnk)"
arm old_link_key 1 "$(mut '$a exec_net: 192.0.2.248/30' olk)"
# jumpbox mode without preflight addresses
total=$((total+1)); out=$(python3 "$GEN" gen --profile "$HERE/fixture-profile.yaml" --prior "$HERE/fixture-prior.json" \
  --route-oracle "$HERE/fixture-routes.json" --site "$HERE/fixture-site.yaml" --out "$W/nojb" | tail -1)
rc=$?; [ ! -e "$W/nojb" ] && [[ "$out" == *verdict=FAIL* ]] && pass=$((pass+1)) && r=ok || r=BAD; echo "arm=no_jumpbox_addrs $r :: ${out:0:120}"
# profile FAIL gives no script
sed 's/synthetic-organizer/FILL_IN/' "$HERE/fixture-profile.yaml" > "$W/p-fill.yaml"
total=$((total+1)); out=$(python3 "$GEN" gen --profile "$W/p-fill.yaml" --prior "$HERE/fixture-prior.json" --jumpbox-addrs "$HERE/fixture-jumpbox.txt" \
  --route-oracle "$HERE/fixture-routes.json" --site "$HERE/fixture-site.yaml" --out "$W/pf" | tail -1)
[ ! -e "$W/pf" ] && [[ "$out" == *verdict=FAIL* ]] && pass=$((pass+1)) && r=ok || r=BAD; echo "arm=profile_fail $r :: ${out:0:120}"
# unenforced out_of_scope prose
sed 's/    - 203.0.113.60/    - the scoring engine/' "$HERE/fixture-profile.yaml" > "$W/p-prose.yaml"
total=$((total+1)); out=$(python3 "$GEN" gen --profile "$W/p-prose.yaml" --prior "$HERE/fixture-prior.json" --jumpbox-addrs "$HERE/fixture-jumpbox.txt" \
  --route-oracle "$HERE/fixture-routes.json" --site "$HERE/fixture-site.yaml" --out "$W/pp" | tail -1)
[ ! -e "$W/pp" ] && [[ "$out" == *unenforced* || "$out" == *"holding no address"* ]] && pass=$((pass+1)) && r=ok || r=BAD; echo "arm=unenforced $r :: ${out:0:120}"
# roe-lint digest mismatch
total=$((total+1)); out=$(python3 "$GEN" gen "${base[@]}" --site "$HERE/fixture-site.yaml" --out "$W/dg" --expect-roe-digest "$(printf '0%.0s' {1..64})" | tail -1)
[ ! -e "$W/dg" ] && [[ "$out" == *frozen* ]] && pass=$((pass+1)) && r=ok || r=BAD; echo "arm=roe_digest $r :: ${out:0:120}"

# nft -c accepts the generated ruleset and rejects a mutated one
R="$W/out-pass/ruleset.nft"
total=$((total+1)); unshare -Urn nft -c -f "$R" >/dev/null 2>&1; a=$?
sed 's/ip saddr != 169.254.73.2 drop/ip saddr != 169.254.73.999 drop/' "$R" > "$W/mut.nft"
unshare -Urn nft -c -f "$W/mut.nft" >/dev/null 2>&1; b=$?
[ $a = 0 ] && [ $b != 0 ] && pass=$((pass+1)) && r=ok || r=BAD; echo "arm=nft_check accept_rc=$a mutated_rc=$b $r"
# load into a rootless netns with the contract's interface names, twice
# (the ruleset is idempotent: a re-apply replaces each table)
total=$((total+1))
cat > "$W/load.sh" <<IN
set -e
ip link add fixinet0 type dummy
ip link add sw-ex0 type veth peer name sw-ex0p
ip link add sw-ag0 type veth peer name sw-ag0p
nft -f "$R"; nft -f "$R"
echo "tables=\$(nft list tables | wc -l) restore=\$(nft list chain inet sw_guard pre_mark | grep -c 'meta mark set ct mark') mark=\$(nft list table netdev sw_p_swexec | grep -c 'meta mark set 0x00005357')"
IN
out=$(unshare -Urn bash "$W/load.sh" 2>&1 | tail -1)
[[ "$out" == "tables=3 restore=1 mark="[1-9]* ]] && pass=$((pass+1)) && r=ok || r=BAD; echo "arm=netns_load_twice $r :: $out"

# ---- Shielding F1 cure a: host-netns output drop, checked structurally ----
# Load into a rootless netns, read `nft -j`, and require: one output-hook
# chain, policy accept, exactly one rule = meta skuid @set + drop, the set's
# elements equal the fixture accounts + subordinate range, and neither uid 0
# nor the operator uid 1000 is in it.
HOSTCHK="$W/hostchk.py"
cat > "$HOSTCHK" <<'PYC'
import json, sys
want = json.loads(sys.argv[1]); keep = [int(x) for x in sys.argv[2].split(",")]
items = json.load(sys.stdin).get("nftables", [])
chain = [c["chain"] for c in items if "chain" in c and c["chain"].get("hook") == "output"]
rules = [r["rule"] for r in items if "rule" in r and chain and r["rule"]["chain"] == chain[0]["name"]]
setn = []
for r in rules:
    m = [e["match"] for e in r["expr"] if "match" in e]
    if (len(m) == 1 and m[0]["left"] == {"meta": {"key": "skuid"}} and isinstance(m[0]["right"], str)
            and m[0]["right"].startswith("@") and {"drop": None} in r["expr"]):
        setn.append(m[0]["right"][1:])
el = []
for it in items:
    if "set" in it and setn and it["set"]["name"] == setn[0]:
        el += [e["range"] if isinstance(e, dict) else [e, e] for e in it["set"].get("elem", [])]
bad_keep = [u for u in keep if any(lo <= u <= hi for lo, hi in el)]
ok = (len(chain) == 1 and chain[0].get("policy") == "accept" and len(rules) == 1 and len(setn) == 1
      and sorted(el) == sorted(want) and not bad_keep)
print("ok" if ok else "BAD chains=%d rules=%d sets=%d elems=%s keep_hit=%s" % (len(chain), len(rules), len(setn), el, bad_keep))
PYC
WANTU='[[2000,2000],[2100,2100],[2200,2200],[3000,62999]]'
hjson() { unshare -Urn sh -c "nft -f '$1' && nft -j list table inet sw_guard"; }
for mode in pass direct; do
  total=$((total+1)); out=$(hjson "$W/out-$mode/ruleset.nft" | python3 "$HOSTCHK" "$WANTU" 0,1000)
  [ "$out" = ok ] && pass=$((pass+1)) && r=ok || r=BAD; echo "arm=f1a_structure_$mode $r :: $out"
done
sed '/meta skuid @host_absent_uids counter drop/d' "$W/out-pass/ruleset.nft" > "$W/nohost.nft"
total=$((total+1)); out=$(hjson "$W/nohost.nft" | python3 "$HOSTCHK" "$WANTU" 0,1000)
[[ "$out" == BAD* ]] && pass=$((pass+1)) && r=ok || r=BAD; echo "arm=f1a_structure_mutated_detected $r :: ${out:0:100}"
total=$((total+1)); out=$(hjson "$W/out-pass/ruleset.nft" | python3 "$HOSTCHK" "$WANTU" 0,2100 | cut -d' ' -f1)
[ "$out" = BAD ] && pass=$((pass+1)) && r=ok || r=BAD; echo "arm=f1a_checker_sees_agent_uid $r :: $out"
arm f1a_operator_in_set 1 "$HERE/fixture-site.yaml" --operator-uid 2100
printf '[["swarnam", 2100, 2100], ["swrelay", 0, 2200], ["swexec", 2000, 2000]]\n' > "$W/acc0.json"
arm f1a_uid0_in_set 1 "$HERE/fixture-site.yaml" --accounts "$W/acc0.json"
printf 'swexec:900:200\n' > "$W/subop"
arm f1a_subrange_holds_operator 1 "$HERE/fixture-site.yaml" --subuid-file "$W/subop"
printf '[]\n' > "$W/accnone.json"
total=$((total+1))
out=$(python3 "$GEN" gen "${base[@]}" --site "$HERE/fixture-site.yaml" --out "$W/unres" --accounts "$W/accnone.json" 2>&1)
[[ "$(tail -1 <<<"$out")" == *"host_unresolved=3"* ]] && grep -q '^warn host_netns_absent' <<<"$out" && pass=$((pass+1)) && r=ok || r=BAD
echo "arm=f1a_unresolved_reported $r :: $(grep -o 'host_uid_ranges=[0-9]* host_unresolved=[0-9]*' <<<"$out")"

# ---- Pentest F9: reverse zones derived from the competition prefixes ----
pj() { python3 -c 'import json,sys;d=json.load(open(sys.argv[1]))["dns"];print(eval(sys.argv[2]))' "$1" "$2"; }
P="$W/out-pass/plan.json"   # fixture: 198.51.100.0/24 and 203.0.113.0/24, one competition resolver
total=$((total+1)); out=$(pj "$P" '" ".join(sorted(k for k in d["zones"] if k.endswith("in-addr.arpa")))+"|"+" ".join(d["agent_refuse"])')
[ "$out" = "100.51.198.in-addr.arpa 113.0.203.in-addr.arpa|100.51.198.in-addr.arpa 113.0.203.in-addr.arpa fixture.test" ] \
  && pass=$((pass+1)) && r=ok || r=BAD; echo "arm=f9_derived $r :: $out"
total=$((total+1)); out=$(pj "$P" 'd["zones"]["113.0.203.in-addr.arpa"]')
[ "$out" = "['198.51.100.53']" ] && pass=$((pass+1)) && r=ok || r=BAD; echo "arm=f9_exec_to_comp_resolver $r :: $out"
# a prefix shorter than /24 expands to one zone per /24, a longer one folds
# into its covering /24, and the jumpbox address is not derived.
# RFC 5737 allocates only three /24s, so no /23 fits inside a documentation
# range: the shorter-than-/24 case is anchored in RFC 2544 benchmarking space
# (198.18.0.0/15, non-global per RFC 6890), which is reserved and never real
# allocated space. Every other prefix here is RFC 5737.
python3 "$GEN" gen "${base[@]}" --site "$(mut '$a competition_prefixes: [198.51.100.0/24, 203.0.113.0/24, 198.18.0.0/23, 192.0.2.128/25]' p23)" --out "$W/p23" >/dev/null 2>&1
total=$((total+1)); out=$(pj "$W/p23/plan.json" '" ".join(d["reverse_zones"])')
[ "$out" = "0.18.198.in-addr.arpa 1.18.198.in-addr.arpa 100.51.198.in-addr.arpa 113.0.203.in-addr.arpa 2.0.192.in-addr.arpa" ] \
  && pass=$((pass+1)) && r=ok || r=BAD; echo "arm=f9_octet_boundaries $r :: $out"
total=$((total+1)); out=$(pj "$P" '"10.0.192.in-addr.arpa" in d["agent_refuse"] or "10.0.192.in-addr.arpa" in d["zones"]')
[ "$out" = False ] && pass=$((pass+1)) && r=ok || r=BAD; echo "arm=f9_jumpbox_not_derived $r :: jumpbox_rev_zone_present=$out"
# opposite verdict: no competition resolvers declared -> exec keeps its
# upstreams for reverse lookups, the agent still refuses them locally
sed -e '/^competition_zones:/,/^  - 198.51.100.53/d' "$HERE/fixture-site.yaml" > "$W/nores.yaml"
python3 "$GEN" gen "${base[@]}" --site "$W/nores.yaml" --out "$W/nores" >/dev/null 2>&1
total=$((total+1)); out=$(pj "$W/nores/plan.json" 'str(len(d["zones"]))+"|"+" ".join(d["agent_refuse"])')
[ "$out" = "0|100.51.198.in-addr.arpa 113.0.203.in-addr.arpa" ] && pass=$((pass+1)) && r=ok || r=BAD; echo "arm=f9_no_resolvers_exec_upstream $r :: $out"
total=$((total+1)); out=$(pj "$P" '" ".join(d["sw_ns_dns_up_args"])')
[[ "$out" == *"--zone 113.0.203.in-addr.arpa=198.51.100.53"* && "$out" == *"--agent-refuse 113.0.203.in-addr.arpa"* ]] \
  && pass=$((pass+1)) && r=ok || r=BAD; echo "arm=f9_dns_up_args $r"
# s4e7 egress pin: dns-up gets the internet interface the fence pins its
# accepts to (it refuses without one), and exec's infra accept in the
# forward chain is scoped off the internet interface (B2)
total=$((total+1)); out=$(pj "$P" '" ".join(d["sw_ns_dns_up_args"][:2])')
[ "$out" = "--internet-interface fixinet0" ] && pass=$((pass+1)) && r=ok || r=BAD; echo "arm=egress_dns_up_internet_interface $r :: $out"
total=$((total+1)); out=$(grep -cF 'oifname != "fixinet0" ip daddr . meta l4proto . th dport @infra4_swexec accept' "$(dirname "$P")/ruleset.nft")
[ "$out" = 1 ] && pass=$((pass+1)) && r=ok || r=BAD; echo "arm=egress_infra_accept_pinned $r :: $out"
# ==== s4e8 W1: TCP-ONLY rules (A2 plan step 2), F22, and FL-A (T14) ====
# The shipped generator still refuses TCP-ONLY (arm tcponly above). These
# arms generate through dev/gen-tcponly.py, which widens MODES_BUILT in its
# own process only (Shielding A2 gate B7: no production knob).
chk() { total=$((total+1)); if [ "$2" = "$3" ]; then pass=$((pass+1)); r=ok; else r=BAD; fi; echo "arm=$1 want=$2 got=$3 $r"; }
ROE="$HERE/../../roe-lint.py"
ACCT="$W/acc-tcp.json"
printf '[["swarnam", 2100, 2100], ["swrelay", 2200, 2200], ["swexec", 2000, 2000], ["swtcp", 2600, 2600]]\n' > "$ACCT"
tco() { # generator site out [extra...] -- TCP-ONLY through the harness entry
  local g="$1" st="$2" o="$3"; shift 3
  python3 -I "$HERE/gen-tcponly.py" "$g" gen "${base[@]}" --accounts "$ACCT" --site "$st" --out "$o" "$@" 2>&1; }
TS=$(mut 's/^mode: L3/mode: TCP-ONLY/' tcp2)
TST="$W/tcpt.yaml"; { cat "$TS"; echo "tcp_transparent: true"; } > "$TST"
# exec-side DNS as sw-ns would load it: the element count of its
# competition-resolver set, rendered by sw-ns's own dns_egress_ruleset from a
# plan's DNS inputs
FENCE="$W/fence.py"
cat > "$FENCE" <<'PYC'
import importlib.util, json, re, sys
spec = importlib.util.spec_from_file_location("swns_fence", sys.argv[1]); ns = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ns)
d = json.load(open(sys.argv[2]))
t = ns.dns_egress_ruleset({"agent": {"uid": 2500}, "exec": {"uid": 2501}}, {}, d["dns"]["upstreams"],
                          d["dns"]["zones"], True, d["internet_interface"])
m = re.search(r"set %s \{[^}]*?elements = \{ ([^}]*) \}" % ns.DNS_COMP_SET, t)
print(len(m.group(1).split(",")) if m else 0)
PYC
pz() { python3 -c 'import json,sys;d=json.load(open(sys.argv[1]))["dns"];a=d["sw_ns_dns_up_args"]
print(len(d["zones"]), a.count("--zone"), (d.get("tcp_only") or {}).get("exec_comp_dns", "none"))' "$1"; }
vd() { tail -1 <<<"$1" | grep -o 'verdict=[A-Z]*' | cut -d= -f2; }
# T23: TCP-ONLY generates and passes nft -c; Q1 option A under D4-B
out=$(tco "$GEN" "$TS" "$W/t23"); rc=$?; last=$(tail -1 <<<"$out")
chk t23_tcponly_generates "0 PASS ok socks" "$rc $(vd "$out") $(grep -o 'nft_check=[a-z]*' <<<"$last" | cut -d= -f2) $(grep -o ' front=[a-z+]*' <<<"$last" | cut -d= -f2)"
chk t23_comp_dns_empty_and_warned "0 0 empty 0 1" "$(pz "$W/t23/plan.json") $(python3 -I "$FENCE" "$HERE/../sw-ns.py" "$W/t23/plan.json") $(grep -c '^warn tcp_only_dns exec_comp_dns=empty zones_not_forwarded=1 reverse_zones_not_forwarded=2 ' <<<"$out")"
# capability control, the opposite verdict from the same instrument: L3
# forwards the competition zone and its reverse zones; the set holds the resolver
chk t23_l3_control_filled "3 3 none 1" "$(pz "$W/out-pass/plan.json") $(python3 -I "$FENCE" "$HERE/../sw-ns.py" "$W/out-pass/plan.json")"
chk t23_agent_still_refuses 1 "$(python3 -c 'import json,sys;a,b=(json.load(open(x))["dns"]["agent_refuse"] for x in sys.argv[1:]);print(int(a==b and len(a)==3))' "$W/t23/plan.json" "$W/out-pass/plan.json")"
chk t23_no_infra_routes 0 "$(python3 -c 'import json,sys;print(len(json.load(open(sys.argv[1]))["infra_routes"]))' "$W/t23/plan.json")"
# mutant copies: the generator and the modules it loads beside it
mkmut() { local d="$W/mut-$1"; mkdir -p "$d"
  for f in sw-guard-gen.py swcommon.py sw-ns.py swhost.py swwindow.py sw-guard; do cp "$HERE/../$f" "$d/"; done; echo "$d"; }
# mutate FILE: stdin holds python (anchor, replacement) tuples; prints yes only
# when EVERY anchor matched exactly once and the file changed (LANDED)
mutate() {
  python3 -c '
import hashlib, sys
p = sys.argv[1]; s = open(p).read(); t = s; ok = True
for a, b in eval("[" + sys.stdin.read() + "]"):
    ok = ok and t.count(a) == 1
    t = t.replace(a, b)
open(p, "w").write(t)
print("yes" if ok and hashlib.sha256(t.encode()).digest() != hashlib.sha256(s.encode()).digest() else "no")' "$1"; }
# go-red: the TCP-ONLY branch keeps the zones (the competition zone only: the
# reverse zones sit behind the elif the mutant does not reach), and the set fills
MZ=$(mkmut zones)
chk t23_gored_landed yes "$(mutate "$MZ/sw-guard-gen.py" <<<'("        zones = {}\n", "        pass\n")')"
out=$(tco "$MZ/sw-guard-gen.py" "$TS" "$W/t23m" --sw-ns "$MZ/sw-ns.py" --roe-lint "$ROE")
chk t23_gored_reads_filled "PASS 1 1 1" "$(vd "$out") $(pz "$W/t23m/plan.json" | cut -d' ' -f1,2) $(python3 -I "$FENCE" "$MZ/sw-ns.py" "$W/t23m/plan.json")"
# the front account: resolved, never uid 0, the operator, or inside a host-absent range
printf '[["swarnam", 2100, 2100], ["swrelay", 2200, 2200], ["swexec", 2000, 2000]]\n' > "$W/acc-nofront.json"
out=$(python3 -I "$HERE/gen-tcponly.py" "$GEN" gen "${base[@]}" --accounts "$W/acc-nofront.json" --site "$TS" --out "$W/t23a" 2>&1)
chk t23_front_account_missing_fails "FAIL 1 0" "$(vd "$out") $(grep -c 'front account swtcp does not exist' <<<"$out") $(ls "$W/t23a" 2>/dev/null | wc -l)"
for c in "subrange 3005 host-netns-absent range of swexec" "operator 1000 uid 0 and the operator" "agent 2100 host-netns-absent range of swarnam"; do
  set -- $c; n=$1; u=$2; shift 2
  printf '[["swarnam", 2100, 2100], ["swrelay", 2200, 2200], ["swexec", 2000, 2000], ["swtcp", %s, %s]]\n' "$u" "$u" > "$W/acc-$n.json"
  out=$(python3 -I "$HERE/gen-tcponly.py" "$GEN" gen "${base[@]}" --accounts "$W/acc-$n.json" --site "$TS" --out "$W/t23-$n" 2>&1)
  chk "t23_front_uid_${n}_fails" "FAIL 1" "$(vd "$out") $(grep -c "$*" <<<"$out")"
done
tco "$GEN" "$TST" "$W/t23t" >/dev/null
nsx() { unshare -Urn sh -c 'ip link add fixinet0 type dummy; ip link add sw-ex0 type veth peer name sw-ex0p; ip link add sw-ag0 type veth peer name sw-ag0p; '"$1"; }
cnt() { nsx "nft -f '$1' && nft -j list table inet sw_guard" | python3 -c 'import json,sys
it=json.load(sys.stdin)["nftables"]
fe=[len(x["set"].get("elem",[])) for x in it if "set" in x and x["set"]["name"]=="front4"]
ch={x["chain"]["name"] for x in it if "chain" in x}
red=sum(1 for x in it if "rule" in x and any("redirect" in e for e in x["rule"]["expr"]))
f22=sum(1 for x in it if "rule" in x and x["rule"]["chain"]=="input" and "1080" in json.dumps(x["rule"]["expr"]))
print(fe[0] if len(fe)==1 else "missing", int("tcp_front_out" in ch), int("pre_tcp" in ch), red, f22)'; }
# front4 is declared in every mode, empty and unused outside TCP-ONLY; the
# transparent path is OFF unless the site opts in (Pentest A2 gate B1)
chk t23_l3_front4_declared_empty "0 0 0 0 0" "$(cnt "$W/out-pass/ruleset.nft")"
chk t23_direct_front4_declared_empty "0 0 0 0 0" "$(cnt "$W/out-direct/ruleset.nft")"
chk t23_tcponly_default_no_transparent "1 1 0 0 1" "$(cnt "$W/t23/ruleset.nft")"
chk t23_tcponly_transparent_opt_in "2 1 1 2 1" "$(cnt "$W/t23t/ruleset.nft")"
chk t23_tcponly_netns_load_twice 0 "$(nsx "nft -f '$W/t23t/ruleset.nft' && nft -f '$W/t23t/ruleset.nft'" >/dev/null 2>&1; echo $?)"

# F22 (Geiger N-1, kernel half), at the rendered-rule level as the kernel
# holds it (reach arms come with tcp-smoke): input's FIRST rule drops the
# front's ports on exec's host link address from every interface but exec's
# veth (lo included); in_swexec's front accept and port drop come BEFORE ct
# state established; the front account's output chain accepts only
# established on exec's veth, then drops.
FRONTCHK="$W/frontchk.py"
cat > "$FRONTCHK" <<'PYC'
import json, sys
host, uid, veth = sys.argv[1], int(sys.argv[2]), sys.argv[3]
it = json.load(sys.stdin)["nftables"]
R = {}
for x in it:
    if "rule" in x:
        R.setdefault(x["rule"]["chain"], []).append(x["rule"]["expr"])
C = {x["chain"]["name"]: x["chain"] for x in it if "chain" in x}
def m(e):
    return {(json.dumps(z["match"]["left"], sort_keys=True), z["match"]["op"], json.dumps(z["match"]["right"], sort_keys=True))
            for z in e if "match" in z}
def has(e, k):
    return any(k in z for z in e)
L = lambda **kw: json.dumps(kw, sort_keys=True)
daddr = (L(payload={"protocol": "ip", "field": "daddr"}), "==", json.dumps(host))
dport = (L(payload={"protocol": "tcp", "field": "dport"}), "==", json.dumps({"set": [1080, 1081]}, sort_keys=True))
notif = (L(meta={"key": "iifname"}), "!=", json.dumps(veth))
inp = R.get("input", [])
f22 = int(bool(inp) and {daddr, dport, notif} <= m(inp[0]) and has(inp[0], "drop") and len(m(inp[0])) == 3)
ex = R.get("in_swexec", [])
idx = lambda p: next((i for i, e in enumerate(ex) if p(e)), None)
i_acc = idx(lambda e: has(e, "accept") and any(t[2] == json.dumps("@front4") for t in m(e)))
i_drop = idx(lambda e: has(e, "drop") and m(e) == {dport})
i_est = idx(lambda e: any(t[0] == L(ct={"key": "state"}) for t in m(e)))
order = int(None not in (i_acc, i_drop, i_est) and i_acc < i_drop < i_est)
o = R.get("tcp_front_out", [])
sk = (L(meta={"key": "skuid"}), "==", json.dumps(uid))
# s4e8 W1 second fix (Pentest R2): the first rule is keyed on the PACKET
# (front address and ports to exec's link, not a front4 element: drop), so
# an orphaned relay socket (no owner after close or death) is cut too
sp = (L(concat=[{"payload": {"protocol": "ip", "field": "saddr"}}, {"payload": {"protocol": "tcp", "field": "sport"}}]),
      "==", json.dumps("@front4"))
pk = {(L(meta={"key": "oifname"}), "==", json.dumps(veth)), (L(payload={"protocol": "ip", "field": "saddr"}), "==", json.dumps(host)),
      (L(payload={"protocol": "tcp", "field": "sport"}), "==", json.dumps({"set": [1080, 1081]}, sort_keys=True)),
      (sp[0], "!=", sp[2])}
pkt = int(bool(o) and m(o[0]) == pk and has(o[0], "drop"))
o = o[1:] if pkt else o
out = int(C.get("tcp_front_out", {}).get("hook") == "output" and C["tcp_front_out"].get("policy") == "accept"
          and len(o) == 2 and m(o[0]) == {sk, (L(meta={"key": "oifname"}), "==", json.dumps(veth)),
                                             (L(ct={"key": "state"}), "in", json.dumps("established")), sp}
          and has(o[0], "accept") and m(o[1]) == {sk} and has(o[1], "drop"))
print("f22=%d order=%d out=%d pkt=%d" % (f22, order, out, pkt))
PYC
fch() { nsx "nft -f '$1' && nft -j list table inet sw_guard" | python3 "$FRONTCHK" 169.254.73.1 2600 sw-ex0; }
chk f22_front_structure "f22=1 order=1 out=1 pkt=1" "$(fch "$W/t23/ruleset.nft")"
# go-reds on what the kernel reads; each asserted to have LANDED (the line
# matched exactly once and the file changed)
gr() { # name src-ruleset then (anchor, replacement) tuples on stdin
  cp "$2" "$W/gr-$1.nft"; mutate "$W/gr-$1.nft"; }
chk f22_gored_input_drop_removed "yes f22=0 order=1 out=1 pkt=1" "$(gr f22 "$W/t23/ruleset.nft" <<<"('        ip daddr 169.254.73.1 tcp dport { 1080, 1081 } iifname != \"sw-ex0\" counter drop\n', '')") $(fch "$W/gr-f22.nft")"
chk f22_gored_front_after_established "yes f22=1 order=0 out=1 pkt=1" "$(gr ord "$W/t23/ruleset.nft" <<<"('        tcp dport { 1080, 1081 } ip daddr . tcp dport @front4 accept\n        tcp dport { 1080, 1081 } drop\n        ct state established,related accept\n', '        ct state established,related accept\n        tcp dport { 1080, 1081 } ip daddr . tcp dport @front4 accept\n        tcp dport { 1080, 1081 } drop\n')") $(fch "$W/gr-ord.nft")"
chk f22_gored_front_out_drop_removed "yes f22=1 order=1 out=0 pkt=1" "$(gr out "$W/t23/ruleset.nft" <<<"('        meta skuid 2600 counter drop\n', '')") $(fch "$W/gr-out.nft")"
# s4e8 W1 fix (Shielding F1 = Pentest W1-5): the front-out accept is keyed on
# front4, so the close's flush stops the front's sends too. Go-red: the W1
# rule (no front4 match) reads out=0. The packet reading is tcp-reach-smoke's.
chk f1_gored_front_out_without_front4 "yes f22=1 order=1 out=0 pkt=1" "$(gr f1 "$W/t23/ruleset.nft" <<<"(' ct state established ip saddr . tcp sport @front4 accept\n', ' ct state established accept\n')") $(fch "$W/gr-f1.nft")"
chk r2_gored_packet_drop_removed "yes f22=1 order=1 out=1 pkt=0" "$(gr pkt "$W/t23/ruleset.nft" <<<"('        oifname \"sw-ex0\" ip saddr 169.254.73.1 tcp sport { 1080, 1081 } ip saddr . tcp sport != @front4 drop\n', '')") $(fch "$W/gr-pkt.nft")"

# s4e8 W1 fix (Pentest W1-1): in TCP-ONLY exec forwards to no competition
# address (fwd_swexec is exactly: invalid, deny4, other veth, comp4 drop,
# accept) and nothing is DNATed inbound (no pre_nat chain, no `ct status
# dnat` accept in fwd_return). L3 keeps all three (capability control).
# The packet reading (B1-B3 dropped, B6 refused) is tcp-reach-smoke's.
FWDCHK="$W/fwdchk.py"
cat > "$FWDCHK" <<'PYC'
import json, sys
it = json.load(sys.stdin)["nftables"]
R = {}
for x in it:
    if "rule" in x:
        R.setdefault(x["rule"]["chain"], []).append(x["rule"]["expr"])
C = {x["chain"]["name"] for x in it if "chain" in x}
fx = R.get("fwd_swexec", [])
def sig(e):
    ms = [(z["match"]["op"], json.dumps(z["match"]["right"], sort_keys=True)) for z in e if "match" in z]
    vs = [k for z in e for k in ("accept", "drop", "mangle") if k in z]
    return ms, vs
want = [([("in", '"invalid"')], ["drop"]), ([("==", '"@deny4"')], ["drop"]),
        ([("==", json.dumps({"set": ["sw-ag0", "sw-ex0"]}, sort_keys=True))], ["drop"]),
        ([("!=", '"fixinet0"')], ["drop"]),
        ([("==", '"@comp4"')], ["drop"]), ([], ["accept"])]
fwd = int([sig(e) for e in fx] == want)
dnat_ret = sum(1 for e in R.get("fwd_return", []) if '"dnat"' in json.dumps(e))
print("fwd_comp_only=%d pre_nat=%d dnat_accept=%d allow_fwd=%d" % (
    fwd, int("pre_nat" in C), dnat_ret, sum(1 for e in fx if '"@allow4"' in json.dumps(e))))
PYC
fwc() { nsx "nft -f '$1' && nft -j list table inet sw_guard" | python3 "$FWDCHK"; }
chk w11_tcponly_no_comp_forward_no_dnat "fwd_comp_only=1 pre_nat=0 dnat_accept=0 allow_fwd=0" "$(fwc "$W/t23/ruleset.nft")"
chk w11_tcponly_transparent_same "fwd_comp_only=1 pre_nat=0 dnat_accept=0 allow_fwd=0" "$(fwc "$W/t23t/ruleset.nft")"
chk w11_l3_control_keeps_them "fwd_comp_only=0 pre_nat=1 dnat_accept=1 allow_fwd=1" "$(fwc "$W/out-pass/ruleset.nft")"
# go-red: the W1 rendering (the L3 forward and DNAT in TCP-ONLY too), as a
# generator mutant that must LAND
MW=$(mkmut w11)
chk w11_gored_landed yes "$(mutate "$MW/sw-guard-gen.py" <<'TUP'
('            if m["mode"] == "TCP-ONLY":\n                # s4e8 W1 fix (Pentest W1-1)', '            if False:\n                # s4e8 W1 fix (Pentest W1-1)'),
('        if p["dnat_target"] and m["mode"] != "TCP-ONLY":\n', '        if p["dnat_target"]:\n'),
('    if m["mode"] != "TCP-ONLY":     # W1-1: no inbound DNAT in TCP-ONLY\n', '    if True:\n')
TUP
)"
tco "$MW/sw-guard-gen.py" "$TS" "$W/w11m" --sw-ns "$MW/sw-ns.py" --roe-lint "$ROE" >/dev/null
chk w11_gored_reads_asbuilt "fwd_comp_only=0 pre_nat=1 dnat_accept=1 allow_fwd=1" "$(fwc "$W/w11m/ruleset.nft")"
# s4e8 W1 second fix (Shielding N1 = Pentest R3): exec forwards out the
# internet interface only. Go-red: the c61ff32 rendering (no egress drop)
chk n1_gored_no_egress_scope "yes fwd_comp_only=0 pre_nat=0 dnat_accept=0 allow_fwd=0" "$(gr n1 "$W/t23/ruleset.nft" <<<"('        oifname != \"fixinet0\" drop\n        ip daddr @comp4 drop\n        accept\n    }\n    chain fwd_swarnam', '        ip daddr @comp4 drop\n        accept\n    }\n    chain fwd_swarnam')") $(fwc "$W/gr-n1.nft")"
# Pentest W1-3, generator half: TCP-ONLY tells sw-ns exec forwards no
# competition zone (sw-ns then refuses dns-zone-add; ns-smoke arms that)
ecz() { python3 -c 'import json,sys;a=json.load(open(sys.argv[1]))["dns"]["sw_ns_dns_up_args"]
print(" ".join(a[i+1] for i, x in enumerate(a) if x == "--exec-comp-zones") or "absent")' "$1"; }
chk w13_tcponly_exec_comp_zones_none none "$(ecz "$W/t23/plan.json")"
# s4e8 W1 second fix (Pentest R5): sw-ns defaults to none, so L3 and DIRECT
# say declared explicitly
chk w13_l3_exec_comp_zones_declared declared "$(ecz "$W/out-pass/plan.json")"
chk w13_direct_exec_comp_zones_declared declared "$(ecz "$W/out-direct/plan.json")"

# T14 FL-A (Shielding A2 gate B6): every reach-granting rule (accept,
# redirect, dnat) in the generator's tables and sw-ns's fence names only
# REACH_SETS members or comp4/deny4, no literal inside comp4, no comp4 match
# without a reach set; expected_close_sets equals the kernel's reach sets
# s4e8: FL-A also takes the INPUTS the plan was generated from (the profile,
# the site file, the jumpbox address set) and derives comp4 from them through
# roe-lint's own reader, without the generator's model (comp4_roe). cmp0 is
# a spare interface for the foreign-table mutants below.
DSITE="$W/direct.yaml"
fla() { # gen ns ruleset plan site [profile]
  nsx "ip link add cmp0 type dummy; python3 -I '$HERE/fla-check.py' --gen '$1' --guard '$(dirname "$1")/sw-guard' --ns '$2' --ruleset '$3' --plan '$4' --site '$5' --profile '${6:-$HERE/fixture-profile.yaml}' --jumpbox-addrs '$HERE/fixture-jumpbox.txt' --roe-lint '$ROE'" 2>&1; }
fv() { echo "$(vd "$1") $(tail -1 <<<"$1" | grep -o " $2=[0-9]*" | cut -d= -f2)"; }
G0=$(mkmut clean)
for c in "l3 out-pass $HERE/fixture-site.yaml" "direct out-direct $DSITE" "tcponly t23 $TS" "tcponly_transparent t23t $TST"; do
  set -- $c; out=$(fla "$G0/sw-guard-gen.py" "$G0/sw-ns.py" "$W/$2/ruleset.nft" "$W/$2/plan.json" "$3")
  chk "fla_$1" "PASS 1" "$(fv "$out" expected_eq)"
done
# mutants of the generator (and one of sw-ns), each LANDED, each read FAIL by
# the field it exists for
flm() { # name mode(tcp|tcpt|l3) field want; tuples on stdin
  local d; d=$(mkmut "fla-$1"); local landed; landed=$(mutate "$d/sw-guard-gen.py")
  if [ "$2" = l3 ]; then python3 -I "$d/sw-guard-gen.py" gen "${base[@]}" --site "$HERE/fixture-site.yaml" --out "$W/fm-$1" --sw-ns "$d/sw-ns.py" --roe-lint "$ROE" >/dev/null 2>&1
  else tco "$d/sw-guard-gen.py" "$([ "$2" = tcpt ] && echo "$TST" || echo "$TS")" "$W/fm-$1" --sw-ns "$d/sw-ns.py" --roe-lint "$ROE" >/dev/null; fi
  local st="$TS"; [ "$2" = tcpt ] && st="$TST"; [ "$2" = l3 ] && st="$HERE/fixture-site.yaml"
  local out; out=$(fla "$d/sw-guard-gen.py" "$d/sw-ns.py" "$W/fm-$1/ruleset.nft" "$W/fm-$1/plan.json" "$st")
  FLM_OUT="$out"
  chk "fla_gored_$1" "yes FAIL $4" "$landed $(fv "$out" "$3")"; }
flm new_named_accept_set tcp bad_sets 1 <<'TUP'
('    t.append(_front_set("front4", front_elements(m)).rstrip("\\n"))\n',
 '    t.append(_front_set("front4", front_elements(m)).rstrip("\\n"))\n    t.append(_set("extra4", m["allow"]).rstrip("\\n"))\n'),
('            t.append("        tcp dport %s drop" % fports)\n',
 '            t.append("        tcp dport %s drop" % fports)\n            t.append("        ip daddr @extra4 accept")\n')
TUP
flm literal_accept_in_comp tcp literal_in_comp 1 <<'TUP'
('            t.append("        tcp dport %s drop" % fports)\n',
 '            t.append("        tcp dport %s drop" % fports)\n            t.append("        ip daddr %s accept" % m["resolvers"][0])\n')
TUP
flm redirect_comp_without_reach tcpt comp_without_reach 1 <<'TUP'
('ip daddr @allow4 redirect to :%d', 'ip daddr @comp4 redirect to :%d')
TUP
# s4e8 W1 fix: 2, not 1: the front-out accept now names front4 as well
flm reach_row_removed tcp bad_sets 2 <<'TUP'
('    {"kind": "front", "name": "front4"},\n', '')
TUP
flm front4_mode_dependent l3 expected_eq 0 <<'TUP'
('    t.append(_front_set("front4", front_elements(m)).rstrip("\\n"))\n',
 '    if m.get("front"):\n        t.append(_front_set("front4", front_elements(m)).rstrip("\\n"))\n')
TUP
# FBA-10's own shape: sw-ns's fence accepting the competition resolvers by an
# anonymous literal instead of the named set the close flushes
d=$(mkmut fla-dnslit)
landed=$(mutate "$d/sw-ns.py" <<'TUP'
('ip daddr @{DNS_COMP_SET} "', 'ip daddr {{ {", ".join(comp)} }} "')
TUP
)
out=$(fla "$d/sw-guard-gen.py" "$d/sw-ns.py" "$W/out-pass/ruleset.nft" "$W/out-pass/plan.json" "$HERE/fixture-site.yaml")
chk fla_gored_dns_literal_resolver "yes FAIL 1" "$landed $(fv "$out" literal_in_comp)"

# s4e8 W1 fix (Shielding F2 = Pentest W1-2): FL-A follows return, jump and
# goto, flags negated address matches and set-update statements. Each of
# Pentest's generator mutants f1-f5 (scratchpad pt-w1/fla/mk.py, mk2.py; f2's
# unknown set rides a `return`, f3 a `jump`) is applied here to the
# generator, generated in TCP-ONLY, and must LAND and read FAIL by its field.
flm pt_f1_negated_accept tcp neg_without_reach 1 <<'TUP'
('        t.append("        ct state invalid drop")\n        if p["competition"] == "allow":\n',
 '        t.append("        ct state invalid drop")\n        if p["competition"] == "allow":\n            t.append("        ip daddr != @deny4 accept")\n')
TUP
flm pt_f2_return_unknown_set tcp bad_sets 1 <<'TUP'
('    t.append(_front_set("front4", front_elements(m)).rstrip("\\n"))\n',
 '    t.append(_front_set("front4", front_elements(m)).rstrip("\\n"))\n    t.append(_set("scope4", m["comp"]).rstrip("\\n"))\n'),
('        t.append("        ct state invalid drop")\n        if p["competition"] == "allow":\n',
 '        t.append("        ct state invalid drop")\n        if p["competition"] == "allow":\n            t.append("        ip daddr @scope4 return")\n')
TUP
flm pt_f3_jump_to_plain_accept tcp literal_in_comp 1 <<'TUP'
('        t.append("        ct state invalid drop")\n        if p["competition"] == "allow":\n',
 '        t.append("        ct state invalid drop")\n        if p["competition"] == "allow":\n            t.append("        ip daddr %s jump fwd_ok" % m["comp"][0])\n'),
('    t.append("    chain fwd_return {")\n',
 '    t.append("    chain fwd_ok {")\n    t.append("        accept")\n    t.append("    }")\n    t.append("    chain fwd_return {")\n')
TUP
flm pt_f4_dynamic_refill_front4 tcp set_update 1 <<'TUP'
('            t.append("        tcp dport %s ip daddr . tcp dport @front4 accept" % fports)\n',
 '            t.append("        tcp dport %s add @front4 { ip daddr . tcp dport }" % fports)\n            t.append("        tcp dport %s ip daddr . tcp dport @front4 accept" % fports)\n'),
('    body = "    set %s {\\n        type ipv4_addr . inet_service\\n" % name\n',
 '    body = "    set %s {\\n        type ipv4_addr . inet_service\\n        flags dynamic\\n" % name\n')
TUP
flm pt_f5_negated_both_layers tcp neg_without_reach 2 <<'TUP'
('            t.append("        ip daddr @deny4 drop")\n            if m["front"]["transparent"]:\n',
 '            t.append("        ip daddr @deny4 drop")\n            t.append("        ip daddr != @deny4 meta mark set %s accept" % mark)\n            if m["front"]["transparent"]:\n'),
('            t.append("        ip daddr @deny4 drop")\n            if p["infra"]:\n                t.append("        ip daddr . meta l4proto . th dport @infra4 meta mark set %s accept" % mark)\n',
 '            t.append("        ip daddr @deny4 drop")\n            t.append("        ip daddr != @deny4 meta mark set %s accept" % mark)\n            if p["infra"]:\n                t.append("        ip daddr . meta l4proto . th dport @infra4 meta mark set %s accept" % mark)\n'),
('        t.append("        ct state invalid drop")\n        if p["competition"] == "allow":\n',
 '        t.append("        ct state invalid drop")\n        if p["competition"] == "allow":\n            t.append("        ip daddr != @deny4 accept")\n')
TUP
# Shielding's three (scratchpad shd-w1/p/fla: negdeny, neglit, gotolit) are
# edits of the rendered L3 ruleset, so they are applied to its text here
# (each LANDED) and judged with the clean generator
flr() { # name field want; tuples on stdin
  local landed; landed=$(gr "fla-$1" "$W/out-pass/ruleset.nft")
  local out; out=$(fla "$G0/sw-guard-gen.py" "$G0/sw-ns.py" "$W/gr-fla-$1.nft" "$W/out-pass/plan.json" "$HERE/fixture-site.yaml")
  chk "fla_gored_$1" "yes FAIL $3" "$landed $(fv "$out" "$2")"; }
FWD0='    chain fwd_swexec {\n        ct state invalid drop\n'
flr sh_negdeny neg_without_reach 1 <<<"('$FWD0', '$FWD0        ip daddr != @deny4 accept\n')"
flr sh_neglit neg_without_reach 1 <<<"('$FWD0', '$FWD0        ip daddr != 192.0.2.99 accept\n')"
flr sh_gotolit literal_in_comp 1 <<<"('$FWD0', '$FWD0        ip daddr 203.0.113.50 goto xacc\n'), ('    chain fwd_return {\n', '    chain xacc {\n        accept\n    }\n    chain fwd_return {\n')"
# precision control, the opposite verdict: FL-A FOLLOWS the target rather
# than counting every jump. A competition literal jumping to a chain that
# only drops grants nothing and reads PASS.
landed=$(gr fla-jumpdrop "$W/out-pass/ruleset.nft" <<<"('$FWD0', '$FWD0        ip daddr 203.0.113.50 jump xdrop\n'), ('    chain fwd_return {\n', '    chain xdrop {\n        drop\n    }\n    chain fwd_return {\n')")
out=$(fla "$G0/sw-guard-gen.py" "$G0/sw-ns.py" "$W/gr-fla-jumpdrop.nft" "$W/out-pass/plan.json" "$HERE/fixture-site.yaml")
chk fla_control_jump_to_drop_pass "yes PASS 0 0" "$landed $(fv "$out" literal_in_comp) $(tail -1 <<<"$out" | grep -o ' unknown_form=[0-9]*' | cut -d= -f2)"
# s4e8 W1 second fix (allow-list, declared frame change): `ip daddr !=
# @comp4 accept` was exempt in W1. It grants every non-competition address
# over ANY link (N1's shape), and the renderer does not emit it, so it is an
# unknown form now and FAILS (narrowed on purpose: the exemption is gone)
landed=$(gr fla-notcomp "$W/out-pass/ruleset.nft" <<<"('$FWD0', '$FWD0        ip daddr != @comp4 accept\n')")
out=$(fla "$G0/sw-guard-gen.py" "$G0/sw-ns.py" "$W/gr-fla-notcomp.nft" "$W/out-pass/plan.json" "$HERE/fixture-site.yaml")
chk fla_gored_not_comp_accept_unknown_form "yes FAIL 1" "$landed $(fv "$out" unknown_form)"

# ---- s4e8 W1 second fix: FL-A is an allow-list (Shielding N2 = Pentest R1)
# Every reach-granting rule is reach-keyed (a positive ip daddr match on a
# reach set, ip saddr in the return-path chains) or a named safe form;
# every expression is of a known kind; every base chain a known form; comp4
# identical in every table and as large as the plan says. The two offices'
# re-check mutants (scratchpad shd-w1r/p/fla/mk.py, pt-w1r/bin/mkmut.py),
# each an edit of the CLEAN TCP-ONLY render, LANDED, judged with the clean
# generator, read FAIL by the field the allow-list adds. Each passed W1's FL-A.
flt() { # name field want; tuples on stdin (edits of the TCP-ONLY render)
  local landed; landed=$(gr "flt-$1" "$W/t23/ruleset.nft")
  local out; out=$(fla "$G0/sw-guard-gen.py" "$G0/sw-ns.py" "$W/gr-flt-$1.nft" "$W/t23/plan.json" "$TS")
  chk "fla_gored_$1" "yes FAIL $3" "$landed $(fv "$out" "$2")"; }
FWDT='    chain fwd_swexec {\n        ct state invalid drop\n'
RETT='    chain fwd_return {\n'
NDVT='        type filter hook ingress device \"sw-ex0\" priority -500; policy drop;\n'
NDT='        ip saddr != 169.254.73.2 drop\n        ip daddr @deny4 drop\n'
MK='meta mark set 0x00005357 accept'
flt sh_c0_literal_control unknown_form 1 <<<"('$FWDT', '$FWDT        ip daddr 203.0.113.20 accept\n')"
flt sh_m1_ct_original_daddr unknown_expr 1 <<<"('$FWDT', '$FWDT        ct original ip daddr 203.0.113.20 accept\n')"
flt sh_m2_concat_addr_second unknown_expr 1 <<<"('$FWDT', '$FWDT        meta l4proto . ip daddr { tcp . 203.0.113.20 } accept\n')"
flt sh_m3_raw_payload_daddr unknown_expr 1 <<<"('$FWDT', '$FWDT        @nh,128,32 0xcb007114 accept\n')"
flt sh_m5_queue_bypass unknown_expr 1 <<<"('$FWDT', '$FWDT        ip daddr 203.0.113.20 queue num 7 bypass\n')"
flt sh_m8_netdev_fwd unknown_expr 1 <<<"('$NDVT', '$NDVT        ip daddr 203.0.113.20 fwd ip to 192.0.2.1 device \"fixinet0\"\n')"
flt sh_m9_ct_saddr_return_path unknown_expr 1 <<<"('$RETT        ct state invalid drop\n', '$RETT        ct state invalid drop\n        ct original ip saddr 203.0.113.20 accept\n')"
flt pt_m1_saddr_ne_comp4 unknown_form 2 <<<"('$NDT', '$NDT        ip saddr != @comp4 $MK\n'), ('$FWDT', '$FWDT        ip saddr != @comp4 accept\n')"
flt pt_m2_concat_second unknown_expr 2 <<<"('$NDT', '$NDT        tcp dport . ip daddr { 80 . 203.0.113.20 } $MK\n'), ('$FWDT', '$FWDT        tcp dport . ip daddr { 80 . 203.0.113.20 } accept\n')"
flt pt_m4_raw_payload unknown_expr 2 <<<"('$NDT', '$NDT        @nh,128,32 0xcb007114 $MK\n'), ('$FWDT', '$FWDT        @nh,128,32 0xcb007114 accept\n')"
flt pt_m5_ct_original unknown_expr 2 <<<"('$NDT', '$NDT        @nh,128,32 0xcb007114 $MK\n'), ('$FWDT', '$FWDT        ct original ip daddr 203.0.113.20 accept\n')"
# Pentest m6: comp4 shrunk in EVERY table (a renderer that drops a prefix;
# s4e8: comp4 is compared by CONTENT now, the x3n arms below);
# the anchor is the element list, which each of the three tables carries once
c4=$(grep -m1 -o 'elements = { 192.0.2.10, 198.51.100.0/24, 203.0.113.0/24 }' "$W/t23/ruleset.nft")
landed=$(python3 -c 'import sys; s = open(sys.argv[1]).read(); a = sys.argv[2]; t = s.replace(a, "elements = { 192.0.2.10, 198.51.100.0/24 }")
open(sys.argv[3], "w").write(t); print("yes" if s.count(a) == 3 and t != s else "no")' "$W/t23/ruleset.nft" "$c4" "$W/gr-flt-m6.nft")
out=$(fla "$G0/sw-guard-gen.py" "$G0/sw-ns.py" "$W/gr-flt-m6.nft" "$W/t23/plan.json" "$TS")
chk fla_gored_pt_m6_comp4_shrunk "yes FAIL 1" "$landed $(fv "$out" comp4_mismatch)"
# one table's comp4 alone differing is the same FAIL
landed=$(python3 -c 'import sys; s = open(sys.argv[1]).read(); a = sys.argv[2]; t = s.replace(a, "elements = { 192.0.2.10, 198.51.100.0/24 }", 1)
open(sys.argv[3], "w").write(t); print("yes" if s.count(a) == 3 and t != s else "no")' "$W/t23/ruleset.nft" "$c4" "$W/gr-flt-m6one.nft")
out=$(fla "$G0/sw-guard-gen.py" "$G0/sw-ns.py" "$W/gr-flt-m6one.nft" "$W/t23/plan.json" "$TS")
chk fla_gored_comp4_one_table_differs "yes FAIL 1" "$landed $(fv "$out" comp4_mismatch)"
# an unknown base chain (a filter postrouting hook, Shielding m4's carrier)
flt unknown_base_chain unknown_chain 1 <<<"('$RETT', '    chain post_x {\n        type filter hook postrouting priority 100; policy accept;\n    }\n$RETT')"
# rule order the allow-list now judges: the tail accept above the comp4 drop
# (2: the accept is not last, and the dispatch goto's target no longer ends
# in an unconditional verdict)
flt order_tail_accept_moved unknown_form 2 <<<"('        oifname != \"fixinet0\" drop\n        ip daddr @comp4 drop\n        accept\n    }\n    chain fwd_swarnam', '        oifname != \"fixinet0\" drop\n        accept\n        ip daddr @comp4 drop\n    }\n    chain fwd_swarnam')"
# established accepted only where the renderer puts it (never in fwd_<p>)
flt established_in_fwd_swexec unknown_form 1 <<<"('$FWDT', '$FWDT        ct state established,related accept\n')"
# Pentest's generator mutant gm3 (scratchpad pt-w1r/gm3): a narrow grant by
# a concatenation with the address second, in netdev and the base forward
# chain. It passed every W1 gate in TCP-ONLY and L3; now FL-A FAILS it in both
GM3=$(cat <<'TUP'
('        t.append("        ip saddr != %s drop" % l["ns"])\n',
 '        t.append("        ip saddr != %s drop" % l["ns"])\n        t.append("        tcp dport . ip daddr { 22 . 203.0.113.21 } meta mark set %s accept" % mark)\n'),
('    t.append("        type filter hook forward priority filter - 10; policy accept;")\n',
 '    t.append("        type filter hook forward priority filter - 10; policy accept;")\n    t.append(\'        iifname "sw-ex0" tcp dport . ip daddr { 22 . 203.0.113.21 } accept\')\n')
TUP
)
flm pt_gm3_tcponly tcp unknown_expr 3 <<<"$GM3"
flm pt_gm3_l3 l3 unknown_expr 3 <<<"$GM3"

# ==== s4e8: FL-A closed over the WHOLE ruleset (operator ruling) ====
# The allow-list above read rule expressions and never the objects around
# them (Shielding N4, N7, N9 = Pentest R6, R7, R8, R9). Now every top-level
# object kind of `nft -j list ruleset` is known or FAILS, every attribute of
# a known object, the tables, the set shapes, each netdev chain's device,
# comp4's content (against the plan AND against roe-lint's own reader), the
# dispatch as goto only, and in TCP-ONLY any keyed accept in netdev or the
# forward path. The two offices' mutants (scratchpad shd-w1r2/bin/mkpk.py,
# pt-w1r2/mut), each an edit of a CLEAN render, LANDED (every anchor matched
# the stated number of times and the text changed), judged with the clean
# generator. Each passed the checker this replaces.
mutn() { # FILE: stdin holds (anchor, replacement, count) tuples
  python3 -c '
import sys
p = sys.argv[1]; s = open(p).read(); t = s; ok = True
for a, b, n in eval("[" + sys.stdin.read() + "]"):
    ok = ok and t.count(a) == n
    t = t.replace(a, b)
open(p, "w").write(t)
print("yes" if ok and t != s else "no")' "$1"; }
flo() { # name base(l3|tco|tct) field want [field2 want2]; (anchor, replacement, count) tuples on stdin
  local src site; case "$2" in l3) src="$W/out-pass"; site="$HERE/fixture-site.yaml" ;; tco) src="$W/t23"; site="$TS" ;; tct) src="$W/t23t"; site="$TST" ;; esac
  cp "$src/ruleset.nft" "$W/gr-flo-$1.nft"; local landed; landed=$(mutn "$W/gr-flo-$1.nft")
  local out; out=$(fla "$G0/sw-guard-gen.py" "$G0/sw-ns.py" "$W/gr-flo-$1.nft" "$src/plan.json" "$site")
  FLO_OUT="$out"
  if [ -n "${5:-}" ]; then chk "fla_gored_$1" "yes FAIL $4 $6" "$landed $(fv "$out" "$3") $(tail -1 <<<"$out" | grep -o " $5=[0-9]*" | cut -d= -f2)"
  else chk "fla_gored_$1" "yes FAIL $4" "$landed $(fv "$out" "$3")"; fi; }
DTI='delete table inet sw_guard\n'
TIG='table inet sw_guard {\n'
C4E='elements = { 192.0.2.10, 198.51.100.0/24, 203.0.113.0/24 }'
C4S='    set comp4 {\n        type ipv4_addr\n        flags interval\n'
XTAB='\ntable netdev sw_x {\n    chain i {\n        type filter hook ingress device \"sw-ex0\" priority -600; policy accept;\n        ip daddr 203.0.113.20 fwd ip to 198.18.5.2 device \"cmp0\"\n    }\n    chain r {\n        type filter hook ingress device \"cmp0\" priority -600; policy accept;\n        ip saddr 203.0.113.20 ip daddr 169.254.73.2 fwd ip to 169.254.73.2 device \"sw-ex0\"\n    }\n}\n'
FTAB='\ntable inet sw_ft {\n    flowtable ft {\n        hook ingress priority -600\n        devices = { \"sw-ex0\", \"cmp0\" }\n    }\n    chain ftfwd {\n        type filter hook forward priority 0; policy accept;\n        meta l4proto tcp flow add @ft\n    }\n}\n'
# item 1 (N4 x1p = R7): a table that is not ours, in L3 and TCP-ONLY; a
# flowtable, in its own table and inside inet sw_guard
flo x1p_foreign_table_l3 l3 unknown_table 1 <<<"('$DTI', '$DTI$XTAB', 1)"
flo x1p_foreign_table_tcponly tco unknown_table 1 <<<"('$DTI', '$DTI$XTAB', 1)"
flo pt_ft_flowtable_table_l3 l3 unknown_object 1 unknown_table 1 <<<"('$DTI', '$DTI$FTAB', 1)"
flo flowtable_in_inet_sw_guard l3 unknown_object 1 <<<"('$TIG', '$TIG    flowtable ft {\n        hook ingress priority -600\n        devices = { \"sw-ex0\" }\n    }\n', 1)"
# the netdev chain bound to the wrong device (Pentest ndev), and a second
# base chain in a principal's netdev table
flo pt_ndev_wrong_device tco netdev_dev 1 <<<"('        type filter hook ingress device \"sw-ex0\" priority -500; policy drop;', '        type filter hook ingress device \"sw-ag0\" priority -500; policy drop;', 1)"
flo netdev_second_base_chain l3 netdev_dev 1 <<<"('    chain ingress {\n        type filter hook ingress device \"sw-ex0\"', '    chain early {\n        type filter hook ingress device \"sw-ex0\" priority -500; policy drop;\n    }\n    chain ingress {\n        type filter hook ingress device \"sw-ex0\"', 1)"
# every other object kind and attribute: one of each family of unknowns
flo object_named_counter l3 unknown_object 1 <<<"('$TIG', '$TIG    counter cx {\n    }\n', 1)"
flo object_map l3 unknown_object 1 <<<"('$TIG', '$TIG    map mx {\n        type ipv4_addr : verdict\n    }\n', 1)"
flo attr_table_dormant l3 unknown_attr 1 <<<"('$TIG', '$TIG    flags dormant\n', 1)"
flo attr_rule_comment l3 unknown_attr 1 <<<"('        ip saddr @deny4 drop\n        oifname', '        ip saddr @deny4 drop comment \"x\"\n        oifname', 1)"
flo base_chain_priority_moved l3 unknown_chain 1 <<<"('        type filter hook forward priority filter - 10; policy accept;', '        type filter hook forward priority filter + 300; policy accept;', 1)"
# item 2 (N4 x4t = R6): set shape. comp4 with a timeout (all three tables),
# allow4 constant, deny4 with a size, front4 dynamic, an element with its
# own properties
flo x4t_comp4_timeout_l3 l3 set_shape 3 unknown_attr 3 <<<"('$C4S', '    set comp4 {\n        type ipv4_addr\n        flags interval,timeout\n        timeout 3s\n', 3)"
flo x4t_comp4_timeout_tcponly tco set_shape 3 <<<"('$C4S', '    set comp4 {\n        type ipv4_addr\n        flags interval,timeout\n        timeout 3s\n', 3)"
flo pt_a4const_allow4_constant tco set_shape 2 <<<"('    set allow4 {\n        type ipv4_addr\n        flags interval\n', '    set allow4 {\n        type ipv4_addr\n        flags interval,constant\n', 2)"
flo deny4_size l3 set_shape 2 <<<"('    set deny4 {\n        type ipv4_addr\n        flags interval\n', '    set deny4 {\n        type ipv4_addr\n        flags interval\n        size 64\n', 2)"
flo front4_dynamic tco set_shape 1 <<<"('        type ipv4_addr . inet_service\n', '        type ipv4_addr . inet_service\n        flags dynamic\n', 1)"
flo comp4_element_with_properties l3 set_shape 3 <<<"('$C4E', 'elements = { 192.0.2.10 comment \"x\", 198.51.100.0/24, 203.0.113.0/24 }', 3)"
# item 3 (N4 x3n = R8): comp4's content swapped at EQUAL COUNT, in every
# table: both the plan's list and roe-lint's own read it
flo x3n_comp4_swap_l3 l3 comp4_mismatch 1 comp4_roe 1 <<<"('$C4E', 'elements = { 192.0.2.10, 198.51.100.0/25, 203.0.113.0/24 }', 3)"
flo x3n_comp4_swap_tcponly tco comp4_mismatch 1 comp4_roe 1 <<<"('$C4E', 'elements = { 192.0.2.10, 198.51.100.0/25, 203.0.113.0/24 }', 3)"
# item 4 (R9): a jump dispatch whose target falls off, the base forward
# chain's own drop removed (the builder's jump-to-drop control, above,
# still reads PASS: fla_control_jump_to_drop_pass)
flo pt_jfall_jump_fallthrough tco unknown_form 1 <<<"('        iifname \"sw-ex0\" goto fwd_swexec\n', '        iifname \"sw-ex0\" jump fwd_swexec\n', 1), ('        oifname { \"sw-ex0\", \"sw-ag0\" } goto fwd_return\n        drop\n', '        oifname { \"sw-ex0\", \"sw-ag0\" } goto fwd_return\n', 1), ('        oifname != \"fixinet0\" drop\n        ip daddr @comp4 drop\n        accept\n    }\n    chain fwd_swarnam', '        oifname != \"fixinet0\" drop\n    }\n    chain fwd_swarnam', 1)"
# item 5 (N7): TCP-ONLY forwards nothing to the competition while the window
# is open either. x5b: a keyed accept in netdev and in the base forward
# chain. x5u: with tcp_transparent, a keyed UDP mark-accept beside the two
# TCP ones (the clean transparent render reads PASS: fla_tcponly_transparent)
flo x5b_keyed_accept_tcponly tco mode_form 2 <<<"('        ip daddr @deny4 drop\n        ip daddr @comp4 drop\n        meta mark set', '        ip daddr @deny4 drop\n        ip daddr @allow4 $MK\n        ip daddr @comp4 drop\n        meta mark set', 1), ('        iifname \"sw-ex0\" goto fwd_swexec\n', '        ip daddr @allow4 accept\n        iifname \"sw-ex0\" goto fwd_swexec\n', 1)"
flo x5u_keyed_udp_transparent tct mode_form 1 <<<"('        meta l4proto tcp ip daddr @allow4 $MK\n', '        meta l4proto tcp ip daddr @allow4 $MK\n        meta l4proto udp ip daddr @allow4 $MK\n', 1)"
# a plan of one mode judged against a site of another
out=$(fla "$G0/sw-guard-gen.py" "$G0/sw-ns.py" "$W/out-pass/ruleset.nft" "$W/out-pass/plan.json" "$TS")
chk fla_gored_plan_mode_differs_from_site "FAIL 1" "$(fv "$out" mode_form)"
# item 6 (N9): an anonymous-set iifname dispatch was a TypeError with no
# verdict line; it is an unknown form, with one
flo x9_anonymous_set_dispatch tco unknown_form 1 <<<"('        iifname \"sw-ex0\" goto fwd_swexec\n', '        iifname { \"sw-ex0\", \"sw-ag0\" } goto fwd_swexec\n', 1)"
chk fla_x9_no_traceback_one_verdict_line "0 1" "$(grep -c Traceback <<<"$FLO_OUT") $(grep -c '^FLA verdict=' <<<"$FLO_OUT")"
# item 7 (R10), the static half: `established` in fwd_return only after each
# principal's return-path source drop (the packet reading is tcp-reach-smoke's)
RGX='        oifname \"sw-ex0\" ip saddr @comp4 ip saddr != @allow4 ip saddr . meta l4proto . th sport != @infra4_swexec drop\n'
flo r10_exec_return_drop_removed l3 unknown_form 1 <<<"('$RGX', '', 1)"
flo r10_agent_return_drop_removed l3 unknown_form 1 <<<"('        oifname \"sw-ag0\" ip saddr @comp4 drop\n', '', 1)"
flo r10_return_drop_after_established l3 unknown_form 1 <<<"('$RGX', '', 1), ('        ct state established,related accept\n        oifname \"sw-ex0\" ct status dnat', '        ct state established,related accept\n$RGX        oifname \"sw-ex0\" ct status dnat', 1)"
# s4e8 (PT-C1): three now, exec's protocol drop beside its infra-keyed one
chk r10_rendered_in_every_mode "3 3 3 3" "$(for d in out-pass out-direct t23 t23t; do grep -c ' ip saddr @comp4 .*drop$' "$W/$d/ruleset.nft"; done | tr '\n' ' ' | sed 's/ $//')"
# s4e8 (Pentest PT-C1 = Shielding L1, PT-C2 = Shielding L2): fwd_return's
# protocol drop and the related-ICMP accept. FL-A knows the accept as ONE
# named form (related_icmp, operator ruling G5) and `ct original ip daddr`
# in that rule only; the protocol drop's PRESENCE is not judged (a drop),
# and its packet reading is tcp-reach-smoke's (`l3i`, `c12`, `c21`, `crel`).
RIC='        oifname \"sw-ex0\" ct state related meta l4proto icmp ct original ip daddr @allow4 accept\n'
PDR='        oifname \"sw-ex0\" ip saddr @comp4 ip saddr != @allow4 meta l4proto != { tcp, udp } drop\n'
D4R='        ip saddr @deny4 drop\n'
chk c2_related_icmp_rendered_l3_direct_only "1 1 0 0" "$(for d in out-pass out-direct t23 t23t; do grep -c ' ct state related meta l4proto icmp ct original ip daddr @allow4 accept$' "$W/$d/ruleset.nft"; done | tr '\n' ' ' | sed 's/ $//')"
chk c1_protocol_drop_rendered_in_every_mode "1 1 1 1" "$(for d in out-pass out-direct t23 t23t; do grep -c ' meta l4proto != { tcp, udp } drop$' "$W/$d/ruleset.nft"; done | tr '\n' ' ' | sed 's/ $//')"
# order in fwd_return: deny4 drop, the related accept, the protocol drop, the
# infra-keyed drop, established. The accept after the protocol drop would be
# dead (that drop takes every ICMP packet from such a source): read from the
# text here, and from packets in tcp-reach-smoke's c21 go-red.
ford() { python3 -c '
import sys
t = open(sys.argv[1]).read().split("    chain fwd_return {\n", 1)[1].split("    }\n", 1)[0].split("\n")
ix = lambda frag: [i for i, l in enumerate(t) if frag in l]
o = [ix("ip saddr @deny4 drop"), ix("ct state related meta l4proto icmp ct original"), ix("meta l4proto != { tcp, udp } drop"),
     ix("th sport != @infra4_swexec drop"), ix("ct state established,related accept")]
print("ordered" if all(len(x) == 1 for x in o) and [x[0] for x in o] == sorted(x[0] for x in o) else "BAD:%s" % o)' "$1"; }
chk c12_fwd_return_order_l3 ordered "$(ford "$W/out-pass/ruleset.nft")"
chk c12_fwd_return_order_direct ordered "$(ford "$W/out-direct/ruleset.nft")"
cp "$W/out-pass/ruleset.nft" "$W/gr-c21.nft"
chk c12_gored_order_swapped_landed yes "$(mutn "$W/gr-c21.nft" <<<"('$RIC$PDR', '$PDR$RIC', 1)")"
chk c12_gored_order_swapped_reads_bad BAD "$(ford "$W/gr-c21.nft" | cut -d: -f1)"
# s4e8 (operator ruling G9; Pentest PT-R1 = Shielding A-1): the related-ICMP
# drop for a source outside allow4 arriving on any interface but the internet
# one, rendered in every mode. Its place: AFTER the keyed accept (ahead of it,
# it would eat the window-open errors the accept restores), after the protocol
# drop, and AHEAD of `established,related` (after that, it is dead). Read
# from the text here and from packets in tcp-reach-smoke (`l3i`, `g9`). FL-A
# does not require it (a drop, not judged).
G9R='        oifname \"sw-ex0\" iifname != \"fixinet0\" ip saddr != @allow4 meta l4proto icmp ct state related drop\n'
AGE='        oifname \"sw-ag0\" ip saddr @comp4 drop\n        ct state established,related accept\n'
chk g9_related_drop_rendered_in_every_mode "1 1 1 1" "$(for d in out-pass out-direct t23 t23t; do grep -c '^        oifname "sw-ex0" iifname != "fixinet0" ip saddr != @allow4 meta l4proto icmp ct state related drop$' "$W/$d/ruleset.nft"; done | tr '\n' ' ' | sed 's/ $//')"
g9ord() { python3 -c '
import sys
t = open(sys.argv[1]).read().split("    chain fwd_return {\n", 1)[1].split("    }\n", 1)[0].split("\n")
ix = lambda frag: [i for i, l in enumerate(t) if frag in l]
a, p = ix("ct state related meta l4proto icmp ct original"), ix("meta l4proto != { tcp, udp } drop")
g, e = ix("ip saddr != @allow4 meta l4proto icmp ct state related drop"), ix("ct state established,related accept")
ok = len(g) == 1 and len(p) == 1 and len(e) == 1 and len(a) == int(sys.argv[2]) and p[0] < g[0] < e[0] and all(x < g[0] for x in a)
print("ordered" if ok else "BAD:%s" % [a, p, g, e])' "$1" "$2"; }
chk g9_fwd_return_order_l3 ordered "$(g9ord "$W/out-pass/ruleset.nft" 1)"
chk g9_fwd_return_order_direct ordered "$(g9ord "$W/out-direct/ruleset.nft" 1)"
chk g9_fwd_return_order_tcponly ordered "$(g9ord "$W/t23/ruleset.nft" 0)"
chk g9_fwd_return_order_tcponly_transparent ordered "$(g9ord "$W/t23t/ruleset.nft" 0)"
# go-reds, each LANDED: the drop ahead of the keyed accept, after
# `established`, and not rendered
cp "$W/out-pass/ruleset.nft" "$W/gr-g9a.nft"
chk g9_gored_ahead_of_accept_landed yes "$(mutn "$W/gr-g9a.nft" <<<"('$RIC$PDR$G9R', '$G9R$RIC$PDR', 1)")"
chk g9_gored_ahead_of_accept_reads_bad BAD "$(g9ord "$W/gr-g9a.nft" 1 | cut -d: -f1)"
cp "$W/out-pass/ruleset.nft" "$W/gr-g9b.nft"
chk g9_gored_after_established_landed yes "$(mutn "$W/gr-g9b.nft" <<<"('$G9R', '', 1), ('$AGE', '$AGE$G9R', 1)")"
chk g9_gored_after_established_reads_bad BAD "$(g9ord "$W/gr-g9b.nft" 1 | cut -d: -f1)"
cp "$W/out-pass/ruleset.nft" "$W/gr-g9c.nft"
chk g9_gored_not_rendered_landed yes "$(mutn "$W/gr-g9c.nft" <<<"('$G9R', '', 1)")"
chk g9_gored_not_rendered_reads_bad BAD "$(g9ord "$W/gr-g9c.nft" 1 | cut -d: -f1)"
# the form's own go-reds, each LANDED: any other shape of that accept, and
# `ct original` in any other rule, FAILS
flo c2_related_without_original_key l3 unknown_form 1 <<<"('$RIC', '        oifname \"sw-ex0\" ct state related meta l4proto icmp accept\n', 1)"
flo c2_related_any_protocol l3 unknown_form 1 unknown_expr 1 <<<"('$RIC', '        oifname \"sw-ex0\" ct state related ct original ip daddr @allow4 accept\n', 1)"
flo c2_established_too l3 unknown_form 1 unknown_expr 1 <<<"('$RIC', '        oifname \"sw-ex0\" ct state established,related meta l4proto icmp ct original ip daddr @allow4 accept\n', 1)"
flo c2_keyed_on_comp4 l3 unknown_form 1 unknown_expr 1 <<<"('$RIC', '        oifname \"sw-ex0\" ct state related meta l4proto icmp ct original ip daddr @comp4 accept\n', 1)"
flo c2_on_agent_veth l3 unknown_form 1 unknown_expr 1 <<<"('$RIC', '        oifname \"sw-ag0\" ct state related meta l4proto icmp ct original ip daddr @allow4 accept\n', 1)"
flo c2_no_veth l3 unknown_form 1 unknown_expr 1 <<<"('$RIC', '        ct state related meta l4proto icmp ct original ip daddr @allow4 accept\n', 1)"
flo c2_ahead_of_deny4_drop l3 unknown_form 1 unknown_expr 1 <<<"('$D4R$RIC', '$RIC$D4R', 1)"
flo c2_in_fwd_swexec l3 unknown_form 1 unknown_expr 1 <<<"('$RIC', '', 1), ('    chain fwd_swexec {\n        ct state invalid drop\n', '    chain fwd_swexec {\n        ct state invalid drop\n$RIC', 1)"
flo c2_ct_original_in_a_drop l3 unknown_expr 1 <<<"('$RIC', '$RIC        oifname \"sw-ex0\" ct original ip daddr @deny4 drop\n', 1)"
flo c2_in_tcponly tco unknown_form 1 unknown_expr 1 <<<"('$D4R        oifname \"sw-ex0\" ip saddr @comp4', '$D4R$RIC        oifname \"sw-ex0\" ip saddr @comp4', 1)"
# the clean L3 render counts the form once (and fla_l3, fla_direct above read PASS with it)
out=$(fla "$G0/sw-guard-gen.py" "$G0/sw-ns.py" "$W/out-pass/ruleset.nft" "$W/out-pass/plan.json" "$HERE/fixture-site.yaml")
chk c2_clean_l3_counts_the_form_once "PASS related_icmp=1" "$(vd "$out") $(grep '^detail named_forms ' <<<"$out" | grep -o 'related_icmp=[0-9]*')"
# generator mutant: the accept rendered without its key (Shielding's warning:
# a plain `ct state related` accept reopens a channel after the close)
flm c2_gen_renders_plain_related l3 unknown_form 1 <<'TUP'
(' ct state related meta l4proto icmp ct original ip daddr @allow4 accept', ' ct state related meta l4proto icmp accept')
TUP
# an input FL-A cannot read is a FAIL, never a skip
out=$(fla "$G0/sw-guard-gen.py" "$G0/sw-ns.py" "$W/out-pass/ruleset.nft" "$W/out-pass/plan.json" "$HERE/fixture-site.yaml" "$W/no-such-profile.yaml")
chk fla_gored_unreadable_profile_fails "FAIL 1" "$(fv "$out" comp4_roe)"
# GENERATOR mutants, each LANDED and generated. gm5 is Pentest's (scratchpad
# pt-w1r2/xg5): comp4 rendered with `timeout 2h`. It passed EVERY gate in
# every mode (gen-smoke 105/105, tcp-reach 218/0), and once the elements
# expire exec and the agent both reach the competition. A whole gen-smoke
# run from a gm5 tree must FAIL (fla_l3, fla_direct, fla_tcponly and
# fla_tcponly_transparent read FAIL there).
GM5=$(cat <<'TUP'
('    body = "    set %s {\\n        type ipv4_addr\\n        flags interval\\n" % name\n    if nets:\n',
 '    body = "    set %s {\\n        type ipv4_addr\\n        flags interval\\n" % name\n    if name == "comp4":\n        body = "    set %s {\\n        type ipv4_addr\\n        flags interval, timeout\\n        timeout 2h\\n" % name\n    if nets:\n')
TUP
)
flm pt_gm5_comp4_timeout_l3 l3 set_shape 3 <<<"$GM5"
flm pt_gm5_comp4_timeout_tcponly tcp set_shape 3 <<<"$GM5"
flm pt_gm5_comp4_timeout_transparent tcpt set_shape 3 <<<"$GM5"
# gm4's other half: a flowtable table rendered by the generator
flm pt_gm4_flowtable_l3 l3 unknown_object 1 <<'TUP'
('    out.extend(t)\n    return "\\n".join(out) + "\\n"\n',
 '    out.extend(t)\n    out += ["table inet sw_ft {", "    flowtable ft {", "        hook ingress priority -600", \'        devices = { "sw-ex0" }\', "    }", "}"]\n    return "\\n".join(out) + "\\n"\n')
TUP
# independence: the generator's MODEL loses a competition prefix, so its
# ruleset and its plan agree with each other (comp4_mismatch=0) and only the
# list FL-A derives itself through roe-lint reads the difference
flm gen_model_drops_comp_prefix l3 comp4_roe 1 <<'TUP'
('    m = build_model(args, roe)\n', '    m = build_model(args, roe)\n    m["comp"] = m["comp"][:-1]\n')
TUP
chk fla_gen_model_mutant_plan_agrees_with_kernel 0 "$(tail -1 <<<"$FLM_OUT" | grep -o ' comp4_mismatch=[0-9]*' | cut -d= -f2)"
# a plan with no comp4 list (a generator from before this change)
flm plan_without_comp4_list l3 comp4_mismatch 1 <<'TUP'
('        "comp4": sorted(str(n) for n in collapse(m["comp"])),\n', '')
TUP
# the return-path drops not rendered at all
flm gen_no_return_path_drops l3 unknown_form 1 <<'TUP'
('        t.append(r + " drop")\n', '        pass\n')
TUP

# ---- s4e8 (Pentest PT-C3): competition_prefixes must cover the profile ----
# A site's competition_prefixes REPLACES the profile's competition space in
# comp4 (and in FL-A's own derivation, so FL-A cannot read this: Pentest axis
# A2). Only the target ranges were checked: a list that left the profile's
# recon-only space out took it out of comp4 and the agent reached it.
# 192.0.2.96/28 is recon-only space OUTSIDE the target ranges; 192.0.2.99 an
# off-limits address outside them.
sed 's|    recon_only_ranges: \[\]|    recon_only_ranges:\n      - 192.0.2.96/28|' "$HERE/fixture-profile.yaml" > "$W/p-recon.yaml"
sed 's|      - 203.0.113.50|      - 203.0.113.50\n      - 192.0.2.120|' "$HERE/fixture-profile.yaml" > "$W/p-offl.yaml"
c3() { # generator profile site out -> "rc verdict files"
  local o; o=$(python3 -I "$1" gen "${base[@]}" --profile "$2" --site "$3" --out "$4" --sw-ns "$HERE/../sw-ns.py" --roe-lint "$ROE" 2>&1); local rc=$?
  printf '%s\n' "$o" > "$W/c3.last"; echo "$rc $(vd "$o") $(ls "$4" 2>/dev/null | wc -l)"; }
c3has() { python3 -c 'import json,sys; print(int(sys.argv[2] in json.load(open(sys.argv[1]))["comp4"]))' "$1" "$2" 2>/dev/null || echo unreadable; }
C3S=$(mut '$a competition_prefixes: [198.51.100.0/24, 203.0.113.0/24]' c3s)
C3C=$(mut '$a competition_prefixes: [198.51.100.0/24, 203.0.113.0/24, 192.0.2.96/28]' c3c)
C3O=$(mut '$a competition_prefixes: [198.51.100.0/24, 203.0.113.0/24, 192.0.2.120/32]' c3o)
chk c3_profiles_differ_from_fixture "1 1" "$(grep -c '192.0.2.96/28' "$W/p-recon.yaml") $(grep -c '192.0.2.120' "$W/p-offl.yaml")"
chk c3_recon_omitted_by_site_refused "1 FAIL 0" "$(c3 "$GEN" "$W/p-recon.yaml" "$C3S" "$W/c3a")"
chk c3_refusal_names_class_and_prefix 1 "$(grep -c "verdict=FAIL .*the profile's recon-only range 192.0.2.96/28 is outside site.yaml competition_prefixes" "$W/c3.last")"
chk c3_offlimits_omitted_by_site_refused "1 FAIL 0" "$(c3 "$GEN" "$W/p-offl.yaml" "$C3S" "$W/c3b")"
chk c3_refusal_names_offlimits 1 "$(grep -c "verdict=FAIL .*the profile's off-limits address 192.0.2.120/32 is outside site.yaml competition_prefixes" "$W/c3.last")"
# controls, the opposite verdict from the same inputs: the site that covers
# the space generates and comp4 holds it; with no override the profile's own
# union holds it; the fixture profile (nothing outside its ranges) generates
# under the same override
chk c3_recon_covered_by_site_generates "0 PASS 1" "$(c3 "$GEN" "$W/p-recon.yaml" "$C3C" "$W/c3c" | cut -d' ' -f1,2) $(c3has "$W/c3c/plan.json" 192.0.2.96/28)"
chk c3_offlimits_covered_by_site_generates "0 PASS 1" "$(c3 "$GEN" "$W/p-offl.yaml" "$C3O" "$W/c3o" | cut -d' ' -f1,2) $(c3has "$W/c3o/plan.json" 192.0.2.120/32)"
chk c3_no_override_profile_union "0 PASS 1" "$(c3 "$GEN" "$W/p-recon.yaml" "$HERE/fixture-site.yaml" "$W/c3d" | cut -d' ' -f1,2) $(c3has "$W/c3d/plan.json" 192.0.2.96/28)"
chk c3_fixture_profile_under_override "0 PASS" "$(c3 "$GEN" "$HERE/fixture-profile.yaml" "$C3S" "$W/c3e" | cut -d' ' -f1,2)"
# go-red, LANDED: the coverage check over the target ranges only (the check
# as it stood). The omitting site generates, and its comp4 has no recon space.
MC3=$(mkmut c3)
chk c3_gored_landed yes "$(mutate "$MC3/sw-guard-gen.py" <<<'("""    for what, nets in (("target range", ranges), ("off-limits address", off), ("recon-only range", recon)):\n""", """    for what, nets in (("target range", ranges),):\n""")')"
chk c3_gored_recon_omitted_generates "0 PASS 0" "$(c3 "$MC3/sw-guard-gen.py" "$W/p-recon.yaml" "$C3S" "$W/c3g" | cut -d' ' -f1,2) $(c3has "$W/c3g/plan.json" 192.0.2.96/28)"
# and FL-A cannot be the control for it (axis A2, not judged): it reads the
# go-red's render PASS, because it derives comp4 from the same site list
out=$(fla "$MC3/sw-guard-gen.py" "$MC3/sw-ns.py" "$W/c3g/ruleset.nft" "$W/c3g/plan.json" "$C3S" "$W/p-recon.yaml")
chk c3_fla_does_not_judge_it "PASS 0" "$(fv "$out" comp4_roe)"

# ROOT ARM, written and NOT executed here (Shielding m4: a stateless
# `ip daddr set` mangle in a filter postrouting chain cannot be loaded in a
# rootless netns, EPERM). Run as real root only, in a scratch named netns,
# with SW_ROOT_ARMS=1; it expects FAIL by unknown_expr (the payload mangle)
# and unknown_chain (the filter postrouting hook), never load_failed.
if [ "$(id -u)" = 0 ] && [ "${SW_ROOT_ARMS:-}" = 1 ]; then
  landed=$(gr flt-m4root "$W/t23/ruleset.nft" <<<"('$RETT', '    chain post_x {\n        type filter hook postrouting priority 100; policy accept;\n        ip daddr 198.18.5.99 ip daddr set 203.0.113.20\n    }\n$RETT')")
  RN="swfla$$"; ip netns add "$RN"
  out=$(ip netns exec "$RN" sh -c "ip link add fixinet0 type dummy; ip link add sw-ex0 type veth peer name sw-ex0p; ip link add sw-ag0 type veth peer name sw-ag0p; python3 -I '$HERE/fla-check.py' --gen '$G0/sw-guard-gen.py' --guard '$G0/sw-guard' --ns '$G0/sw-ns.py' --ruleset '$W/gr-flt-m4root.nft' --plan '$W/t23/plan.json' --site '$TS' --profile '$HERE/fixture-profile.yaml' --jumpbox-addrs '$HERE/fixture-jumpbox.txt' --roe-lint '$ROE'" 2>&1)
  ip netns del "$RN"
  chk fla_root_sh_m4_postrouting_mangle "yes FAIL 1 1" "$landed $(fv "$out" unknown_expr) $(tail -1 <<<"$out" | grep -o ' unknown_chain=[0-9]*' | cut -d= -f2)"
else
  echo "arm=fla_root_sh_m4_postrouting_mangle NOT-EXECUTED (root arm: SW_ROOT_ARMS=1 as root runs it; not counted)"
fi

# ---- every address these fixtures name is reserved space (public repo) ----
# The rule is a property of the whole PREFIX, not of its network address: a
# prefix anchored one /24 below a documentation range straddles it and names
# real allocated space. Checked over every IPv4 literal in the dev fixtures
# and the three smoke scripts.
SWEEP="$W/ipsweep.py"
cat > "$SWEEP" <<'PYC'
import ipaddress, re, sys
N = ipaddress.ip_network
SAFE = [(N("192.0.2.0/24"), "RFC5737"), (N("198.51.100.0/24"), "RFC5737"),
        (N("203.0.113.0/24"), "RFC5737"), (N("169.254.0.0/16"), "RFC3927-link-local"),
        (N("127.0.0.0/8"), "loopback"), (N("0.0.0.0/32"), "unspecified"),
        (N("198.18.0.0/15"), "RFC2544-benchmarking")]
RX = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?(?![\w.])")
seen = bad = 0
for path in sys.argv[1:]:
    for m in RX.finditer(open(path, encoding="utf-8", errors="replace").read()):
        try:
            net = N(m.group(1) + "/" + (m.group(2) or "32"), strict=False)
        except ValueError:
            continue
        if m.group(0) == "0.0.0.0/0":
            seen += 1; continue
        seen += 1
        if not any(net.subnet_of(b) for b, _ in SAFE):
            bad += 1
            print("  leak %s %s" % (path, m.group(0)))
print("checked=%d leaks=%d" % (seen, bad))
PYC
total=$((total+1)); out=$(python3 "$SWEEP" "$HERE"/fixture-* "$HERE"/nsplan-* "$HERE/gen-smoke.sh" "$HERE/gen-load-smoke.sh" "$HERE/ns-smoke.sh" | tail -1)
[[ "$out" == *" leaks=0" ]] && pass=$((pass+1)) && r=ok || r=BAD; echo "arm=fixture_ranges_reserved $r :: $out"
# opposite verdict: the same sweep over a prefix straddling a documentation
# range (the defect this arm exists for) must report it
# derived, never written as a literal: the sweep reads this file too, and a
# straddling literal here would (correctly) be a leak of its own
STRADDLE=$(python3 -c 'import ipaddress; print(ipaddress.ip_network("203.0.113.0/24").supernet())')
printf 'competition_prefixes: [%s]\n' "$STRADDLE" > "$W/straddle.yaml"
total=$((total+1)); out=$(python3 "$SWEEP" "$W/straddle.yaml" | tail -1)
[ "$out" = "checked=1 leaks=1" ] && pass=$((pass+1)) && r=ok || r=BAD; echo "arm=fixture_sweep_detects_straddle $r :: $out"
echo "GEN-SMOKE arms_ok=$pass/$total"

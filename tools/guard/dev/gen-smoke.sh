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

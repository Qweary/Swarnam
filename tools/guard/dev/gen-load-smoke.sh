#!/usr/bin/env bash
# Author's composite check: the C1 ruleset generated from a from-scratch
# profile matching ns-smoke's fixture plan, run through C3's own rootless
# harness and traffic arms. C3's files are not modified: ns-smoke is copied to
# a temp dir with its synthetic ruleset replaced by the generated one, and
# four c1.* arms are injected that load the generated ruleset and mutated
# copies of it.
# ns-smoke reaches the guard tree as "$HERE/.." (sw-guard, the modules beside
# it, units/), so the copy runs from <temp>/dev and the files its arms read
# there are staged at <temp>/ by name, each compared with its source. A file
# an arm reads that is not staged is a MISMATCH in ns-smoke, never a skip.
# The generated ruleset also carries the host-netns output drop (Shielding F1
# cure a), keyed on dev/nsplan-accounts.json + dev/nsplan-subuid, which match
# ns-smoke's harness uids, so ns-smoke's f1a.* arms run (they are NOT RUN on
# the dev synthetic ruleset). The DNS instances start from the plan's own
# dns-up args, so ns-smoke's f9.* arms measure the generator's derivation.
# Last line: GEN-LOAD-SMOKE verdict=PASS|FAIL c1_arms=<ok>/4 f1a_arms=<ok>/<n> f9_arms=<ok>/<n> ns_smoke=<verdict>
# PASS only if generation, injection, all four c1 arms and ns-smoke all pass;
# any failure of a step exits non-zero with a FAIL line, never falling through
# to an unmodified copy.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
B="$(mktemp -d)"; trap 'rm -rf "$B"' EXIT
W="$B/dev"
C1_WANT=4
F1A_WANT=17
F9_WANT=14
die() { echo "GEN-LOAD-SMOKE verdict=FAIL c1_arms=0/$C1_WANT f1a_arms=0/$F1A_WANT f9_arms=0/$F9_WANT reason=$1"; exit 1; }
mkdir "$W" "$B/units" || die no_stage_dir

gen=$(python3 "$HERE/../sw-guard-gen.py" gen --profile "$HERE/nsplan-profile.yaml" --site "$HERE/nsplan-site.yaml" \
  --prior "$HERE/fixture-prior.json" --route-oracle "$HERE/nsplan-routes.json" --out "$W/gen" \
  --accounts "$HERE/nsplan-accounts.json" --subuid-file "$HERE/nsplan-subuid" --operator-uid 1000 | tail -1)
echo "$gen"
[[ "$gen" == "SW-GEN verdict=PASS"* ]] || die generator_failed
cp "$HERE/ns-smoke.sh" "$HERE/abi-probe.py" "$HERE/dnsq.py" "$W/" || die copy_failed
for f in sw-guard sw-ns.py swhost.py swcommon.py swwindow.py sw-guard-gen.py units/unbound-qtype-allow.py; do
  cp "$HERE/../$f" "$B/$f" && cmp -s "$HERE/../$f" "$B/$f" || die "stage_failed_$f"
done
cp "$W/gen/ruleset.nft" "$W/synthetic-ruleset.nft" || die copy_failed
sed 's/0x00005357/0x00005358/g' "$W/gen/ruleset.nft" > "$W/mut-mark.nft"
grep -v 'meta mark set ct mark' "$W/gen/ruleset.nft" > "$W/mut-restore.nft"
sed 's/ip saddr != 169.254.73.2 drop/ip saddr != 169.254.73.999 drop/' "$W/gen/ruleset.nft" > "$W/mut-syntax.nft"
for f in mut-mark mut-restore mut-syntax; do cmp -s "$W/gen/ruleset.nft" "$W/$f.nft" && die "mutation_${f}_did_not_change_the_file"; done
chmod 644 "$W"/*.nft; chmod 755 "$B" "$B/units" "$W" "$W"/*.sh "$W"/*.py
# inject the c1 arms right after C3's load.pass arm
python3 - "$W/ns-smoke.sh" <<'PY' || die injector_failed
import sys
p = sys.argv[1]; s = open(p).read()
anchor = 'arm load.pass PASS "$(grep -o \'verdict=[A-Z]*\' <<<"$out" | cut -d= -f2)"\n'
if s.count(anchor) != 1:
    sys.exit("anchor not found exactly once")
extra = ''.join('out=$(python3 -I "$G" load --run "$RUN" --ruleset "$HERE/%s.nft"); arm c1.%s_refused FAIL "$(grep -o \'verdict=[A-Z]*\' <<<"$out" | cut -d= -f2)"; echo "  $out"\n' % (n, n)
                for n in ("mut-mark", "mut-restore", "mut-syntax"))
extra += 'out=$(python3 -I "$G" load --run "$RUN" --ruleset "$HERE/synthetic-ruleset.nft"); arm c1.reload_generated PASS "$(grep -o \'verdict=[A-Z]*\' <<<"$out" | cut -d= -f2)"\n'
open(p, "w").write(s.replace(anchor, anchor + extra))
PY
n=$(grep -c '^out=.* arm c1\.' "$W/ns-smoke.sh"); [ "$n" = "$C1_WANT" ] || die "injected_${n}_of_${C1_WANT}"
grep -q 'meta skuid @host_absent_uids counter drop' "$W/gen/ruleset.nft" || die generated_ruleset_has_no_host_drop
DNSA=$(python3 -c 'import json,sys;print(" ".join(json.load(open(sys.argv[1]))["dns"]["sw_ns_dns_up_args"]))' "$W/gen/plan.json") || die no_dns_args
[[ "$DNSA" == *in-addr.arpa* ]] || die plan_has_no_reverse_zones
echo "plan dns-up args: $DNSA"
SW_NS_DNS_ARGS="$DNSA" SW_NS="$HERE/../sw-ns.py" "$W/ns-smoke.sh" > "$W/ns.out" 2>&1
cat "$W/ns.out"
ok=$(grep -cE '^ARM c1\.[a-z_-]+ want=[A-Z]+ got=[A-Z]+ ok$' "$W/ns.out")
f1a=$(grep -cE '^ARM f1a\.[a-z_]+ want=[^ ]+ got=[^ ]+ ok$' "$W/ns.out")
f9=$(grep -cE '^ARM f9\.[a-z_]+ want=[^ ]+ got=[^ ]+ ok$' "$W/ns.out")
ns=$(grep -o 'NS-SMOKE verdict=[A-Z]*' "$W/ns.out" | tail -1 | cut -d= -f2); ns=${ns:-NONE}
v=FAIL; [ "$ok" = "$C1_WANT" ] && [ "$f1a" = "$F1A_WANT" ] && [ "$f9" = "$F9_WANT" ] && [ "$ns" = PASS ] && v=PASS
echo "GEN-LOAD-SMOKE verdict=$v c1_arms=$ok/$C1_WANT f1a_arms=$f1a/$F1A_WANT f9_arms=$f9/$F9_WANT ns_smoke=$ns"
[ "$v" = PASS ]

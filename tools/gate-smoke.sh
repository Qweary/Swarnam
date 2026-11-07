#!/usr/bin/env bash
# Re-aimable ROE gate smoke test. Run after ANY change to roe-lint.py. It tests
# gate BEHAVIOUR on a fixture profile, not the live engagement-profile.yaml:
# check the live profile's fitness with `python3 tools/roe-lint.py --profile`.
# A gate you have not watched produce DENY has not been checked.
#
# DEFAULT: the synthetic fixture profile (RFC 5737 documentation ranges), so a
# template tree with an unfilled engagement-profile.yaml is green and the arms
# pin gate BEHAVIOUR. The arms' addresses are written for that fixture.
#   usage: tools/gate-smoke.sh                  (fixture profile)
#          tools/gate-smoke.sh --live           (the live engagement-profile.yaml)
#          tools/gate-smoke.sh --profile <path> (any other profile file)
#          ROE_PROFILE=<path> tools/gate-smoke.sh   (same as --profile)
# Against a live or other profile the arms only agree if that profile declares
# the same ranges as the fixture, so mismatches there are about the profile's
# ranges, not necessarily the gate: use `roe-lint.py --profile` to check fitness.
cd "$(dirname "$0")/.." || exit 3
PROFILE=${ROE_PROFILE:-tools/tests/fixtures/roe-addrset-profile.yaml}
case "$1" in
  "") ;;
  --live) PROFILE=engagement-profile.yaml ;;
  --profile) [ -n "$2" ] || { echo "GATE SMOKE: USAGE  --profile needs a path"; exit 3; }; PROFILE=$2 ;;
  *) echo "GATE SMOKE: USAGE  unknown argument '$1' (use --live or --profile <path>)"; exit 3 ;;
esac
echo "profile: $PROFILE"
FAIL=0
# L <command> <want-rc>. Also checks the verdict line agrees with the exit
# status: exactly one `ROE-LINT:` line, last on stdout, label == rc.
_lbl() { case "$1" in 0) echo PASS;; 1) echo DENY;; 2) echo FAIL;; 3) echo USAGE;; *) echo "?";; esac; }
L() { printf '%-74s ' "$1"; out=$(python3 tools/roe-lint.py --profile-path "$PROFILE" --command "$1" 2>/dev/null)
      r=$?; n=$(printf '%s\n' "$out" | grep -c '^ROE-LINT:'); last=$(printf '%s\n' "$out" | tail -n 1)
      if [ "$r" != "$2" ]; then echo "rc=$r  ***MISMATCH, want $2***"; FAIL=$((FAIL+1))
      elif [ "$n" != 1 ] || { [ "$last" != "ROE-LINT: $(_lbl "$r")" ] && [ "${last#"ROE-LINT: $(_lbl "$r") "}" = "$last" ]; }; then
           echo "rc=$r  ***VERDICT/EXIT DISAGREE (lines=$n)***"; FAIL=$((FAIL+1))
      else echo "rc=$r  PASS"; fi; }

printf '%-74s ' "--profile"; python3 tools/roe-lint.py --profile-path "$PROFILE" --profile >/dev/null 2>&1
r=$?; [ "$r" = 0 ] && echo "rc=0  PASS" || { echo "rc=$r ***MISMATCH, want 0***"; FAIL=$((FAIL+1)); }

echo; echo "## core address rules"
L "nmap -sV 192.0.2.20" 0;  L "nmap -sV 198.51.100.20" 0; L "nmap -sV 203.0.113.20" 0
L "nmap -sV 192.0.2.1"  1;  L "nmap -sV 198.18.0.20" 1; L "nmap -sV 198.19.0.0/16" 1
L "nmap -sV dc01.team1.local" 2
L "ssh jumpbox 'nmap -sV -T2 -p 22,445 192.0.2.20'" 0
L "ssh jumpbox 'nmap -sV 192.0.2.1'"                1
L "ssh 198.18.0.85 'nmap -sV 192.0.2.20'"         1
L "nmap -sV 192.0.2.0/24"                           1
L "nmap -sV 192.0.2.0/24 --exclude 192.0.2.0,192.0.2.1,192.0.2.255" 0
L "nmap -sV 198.18.0.85"                             1

echo; echo "## recon-only range: recon permitted"
L "nmap -sV 203.0.113.12" 0; L "curl -s http://203.0.113.37/" 0
L "whatweb http://203.0.113.37" 0; L "smbclient -L //203.0.113.12 -N" 0
L "ldapsearch -x -H ldap://203.0.113.12 -s base" 0
L "ssh jumpbox 'nmap -sV -T2 -p 445 203.0.113.12'" 0

echo; echo "## recon-only range: action denied"
L "hydra -L u -P p 203.0.113.12 smb" 1; L "netexec smb 203.0.113.12 -u a -p b" 1
L "sqlmap -u http://203.0.113.37/?id=1" 1; L "nikto -h 203.0.113.37" 1
L "evil-winrm -i 203.0.113.12 -u Administrator -p pw" 1
L "curl -X POST -d 'a=1' http://203.0.113.103:8080/realms/master" 1
L "smbclient //203.0.113.12/C\$ -N" 1; L "weirdtool 203.0.113.12" 1
L "ssh jumpbox 'hydra -L u -P p 203.0.113.12 smb'" 1
L "hydra -L u -P p 203.0.113.12 192.0.2.12 smb" 1

echo; echo "## team subnets unaffected by the recon-only rule"
L "hydra -L u -P p 192.0.2.12 smb" 0; L "netexec smb 198.51.100.12 -u a -p b" 0
L "sqlmap -u http://192.0.2.37/?id=1" 0; L "nikto -h 192.0.2.37" 0
L "evil-winrm -i 192.0.2.12 -u Administrator -p pw" 0
L "curl -X POST -d 'a=1' http://192.0.2.103:8080/realms/master" 0

echo; echo "## address-set mode (synthetic fixture profile; independent of the live profile)"
bash tools/addrset-smoke.sh | tail -n 1
AS=${PIPESTATUS[0]}; FAIL=$((FAIL+AS))
[ "$AS" = 0 ] || echo "address-set smoke: $AS mismatch(es) — run tools/addrset-smoke.sh for detail"

echo
if [ "$FAIL" = 0 ]; then echo "GATE SMOKE: ALL PASS"; else echo "GATE SMOKE: $FAIL MISMATCH(ES) — investigate before scanning"; fi
exit $FAIL

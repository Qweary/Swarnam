#!/usr/bin/env bash
# Re-aimable ROE gate smoke test. Run after ANY change to engagement-profile.yaml
# or roe-lint.py. A gate you have not watched produce DENY has not been checked.
#   usage: tools/gate-smoke.sh
cd "$(dirname "$0")/.." || exit 3
FAIL=0
L() { printf '%-74s ' "$1"; python3 tools/roe-lint.py --command "$1" >/dev/null 2>&1
      r=$?; if [ "$r" = "$2" ]; then echo "rc=$r  PASS"
      else echo "rc=$r  ***MISMATCH, want $2***"; FAIL=$((FAIL+1)); fi; }

printf '%-74s ' "--profile"; python3 tools/roe-lint.py --profile >/dev/null 2>&1
r=$?; [ "$r" = 0 ] && echo "rc=0  PASS" || { echo "rc=$r ***MISMATCH, want 0***"; FAIL=$((FAIL+1)); }

echo; echo "## core address rules"
L "nmap -sV 192.0.2.20" 0;  L "nmap -sV 198.51.100.20" 0; L "nmap -sV 203.0.113.20" 0
L "nmap -sV 192.0.2.1"  1;  L "nmap -sV 198.18.0.20" 1; L "nmap -sV 8.8.8.8"       1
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

echo
if [ "$FAIL" = 0 ]; then echo "GATE SMOKE: ALL PASS"; else echo "GATE SMOKE: $FAIL MISMATCH(ES) — investigate before scanning"; fi
exit $FAIL

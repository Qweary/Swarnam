#!/usr/bin/env bash
# Address-set mode smoke test for roe-lint.py (design §2.4).
# Called by tools/gate-smoke.sh; runnable alone. Uses ONLY the synthetic
# fixture profile under tools/tests/fixtures/ (RFC 5737 documentation ranges),
# so no arm depends on the live engagement-profile.yaml.
#
# Every arm checks THREE things: the exit status, that exactly one `ROE-LINT:`
# line was printed, and that it is the last stdout line with the label that
# matches the exit status. Arms are paired so each verdict has an opposite-
# verdict control in the same run. A gate you have not watched produce DENY
# has not been checked.
#
#   usage: tools/addrset-smoke.sh            (exit = number of mismatches)
#   ROE_LINT=<path> tools/addrset-smoke.sh   (aim at a mutated copy to prove
#                                             the arms bite)
cd "$(dirname "$0")/.." || exit 3
GATE=${ROE_LINT:-tools/roe-lint.py}
FX=tools/tests/fixtures
PROF=$FX/roe-addrset-profile.yaml
BADPROF=$FX/roe-addrset-profile-malformed.yaml
BADYAML=$FX/roe-addrset-profile-badyaml.yaml
TMPD=$(mktemp -d "${TMPDIR:-/tmp}/roesmoke-XXXXXXXX") || exit 3  # no dot: a dotted path component reads as a name
trap 'rm -rf "$TMPD"' EXIT
FAIL=0
NARMS=0

label_for() { case "$1" in 0) echo PASS;; 1) echo DENY;; 2) echo FAIL;; 3) echo USAGE;; *) echo "?";; esac; }

# check_agreement <rc> <stdout-file> -> prints problem text, returns 1 on disagreement
check_agreement() {
  local rc=$1 out=$2 n last want
  n=$(grep -c '^ROE-LINT:' "$out")
  last=$(tail -n 1 "$out")
  want=$(label_for "$rc")
  if [ "$n" != 1 ]; then echo "verdict lines=$n (want 1)"; return 1; fi
  case "$last" in
    "ROE-LINT: $want"|"ROE-LINT: $want "*) return 0;;
    *) echo "last line '${last:0:60}' does not carry label $want for rc=$rc"; return 1;;
  esac
}

# record <desc> <want> <rc> <outfile>
record() {
  local desc=$1 want=$2 rc=$3 out=$4 why
  NARMS=$((NARMS+1))
  printf '%-66s ' "$desc"
  if [ "$rc" != "$want" ]; then
    echo "rc=$rc  ***MISMATCH, want $want***"; FAIL=$((FAIL+1)); return
  fi
  if ! why=$(check_agreement "$rc" "$out"); then
    echo "rc=$rc  ***VERDICT/EXIT DISAGREE: $why***"; FAIL=$((FAIL+1)); return
  fi
  echo "rc=$rc  PASS"
}

# A <desc> <want> <printf-format-of-set> [extra args]   -- set on stdin via `-`
A() { local desc=$1 want=$2 set=$3; shift 3
      printf "$set" | python3 "$GATE" --profile-path "$PROF" --addr-set - "$@" >"$TMPD/o" 2>/dev/null
      record "stdin: $desc" "$want" $? "$TMPD/o"; }
# F <desc> <want> <printf-format-of-set> [extra args]   -- set in a regular file
F() { local desc=$1 want=$2 set=$3; shift 3
      printf "$set" >"$TMPD/set"
      python3 "$GATE" --profile-path "$PROF" --addr-set "$TMPD/set" "$@" </dev/null >"$TMPD/o" 2>/dev/null
      record "file:  $desc" "$want" $? "$TMPD/o"; }
# AF: the same arm through both channels
AF() { A "$@"; F "$@"; }
# R <desc> <want> <args...>   -- raw invocation, stdin from /dev/null
R() { local desc=$1 want=$2; shift 2
      python3 "$GATE" "$@" </dev/null >"$TMPD/o" 2>/dev/null
      record "$desc" "$want" $? "$TMPD/o"; }

echo "## self-test: the agreement checker itself must catch a disagreement"
printf 'ROE-LINT: DENY  planted\n' >"$TMPD/fake"
NARMS=$((NARMS+1)); printf '%-66s ' "checker flags rc=0 with a DENY line (positive control)"
if check_agreement 0 "$TMPD/fake" >/dev/null; then echo "***CHECKER BLIND***"; FAIL=$((FAIL+1)); else echo "flagged  PASS"; fi
printf 'ROE-LINT: PASS\nROE-LINT: PASS\n' >"$TMPD/fake"
NARMS=$((NARMS+1)); printf '%-66s ' "checker flags two verdict lines (positive control)"
if check_agreement 0 "$TMPD/fake" >/dev/null; then echo "***CHECKER BLIND***"; FAIL=$((FAIL+1)); else echo "flagged  PASS"; fi

echo; echo "## PASS arms (controls for every DENY/FAIL below)"
AF "one in-scope address"                      0 '192.0.2.20\n'
AF "in-scope set across two ranges + duplicate" 0 '192.0.2.20\n198.51.100.20\n192.0.2.20\n'
AF "no trailing newline at EOF"                0 '192.0.2.20'
AF "jumpbox-local control: same addr, no --self" 0 '192.0.2.77\n'

echo; echo "## DENY arms"
AF "enumerated off-limits 198.51.100.50"       1 '198.51.100.50\n'
AF "recon-only range 203.0.113.20 (unconditional)" 1 '203.0.113.20\n'
AF "out of every declared range 198.18.0.5"    1 '198.18.0.5\n'
AF "derived floor .1 (gateway)"                1 '192.0.2.1\n'
AF "derived floor .0 (network)"                1 '192.0.2.0\n'
AF "derived floor .255 (broadcast)"            1 '192.0.2.255\n'
AF "absolute floor loopback"                   1 '127.0.0.1\n'
AF "absolute floor link-local/metadata"        1 '169.254.169.254\n'
AF "mixed in-scope + derived floor"            1 '192.0.2.20\n192.0.2.1\n'
AF "jumpbox-local address (--self) is DENY"    1 '192.0.2.77\n' --self 192.0.2.77
R  "control: recon-only addr PASSes a recon VERB in command mode" 0 \
   --profile-path "$PROF" --command "nmap -sV 203.0.113.20"

echo; echo "## FAIL arms: empty / malformed set"
AF "empty set"                                 2 ''
AF "blank-only set (one newline)"              2 '\n'
AF "two newlines"                              2 '\n\n'
AF "valid then a trailing blank line"          2 '192.0.2.20\n\n'
AF "CIDR"                                      2 '192.0.2.0/24\n'
AF "hostname"                                  2 'host.example\n'
AF "IPv6"                                      2 '2001:db8::1\n'
AF "leading zero octet"                        2 '192.0.2.020\n'
AF "leading whitespace"                        2 ' 192.0.2.20\n'
AF "trailing whitespace"                       2 '192.0.2.20 \n'
AF "CR line ending"                            2 '192.0.2.20\r\n'
AF "comment line"                              2 '# targets\n192.0.2.20\n'
AF "wildcard octet"                            2 '192.0.2.*\n'
AF "octet out of range 256"                    2 '192.0.2.256\n'
AF "three octets"                              2 '192.0.2\n'
AF "two addresses on one line"                 2 '192.0.2.20 192.0.2.21\n'
AF "mixed valid + malformed"                   2 '192.0.2.20\nnot-an-address\n'
AF "valid + off-limits + malformed (FAIL, nothing evaluated)" 2 '192.0.2.20\n198.51.100.50\n192.0.2\n'

echo; echo "## FAIL arms: line cap (4096) with its control"
for i in $(seq 1 4096); do echo 192.0.2.20; done >"$TMPD/cap"
python3 "$GATE" --profile-path "$PROF" --addr-set "$TMPD/cap" </dev/null >"$TMPD/o" 2>/dev/null
record "file:  4096 lines (at cap, control)" 0 $? "$TMPD/o"
echo 192.0.2.20 >>"$TMPD/cap"
python3 "$GATE" --profile-path "$PROF" --addr-set "$TMPD/cap" </dev/null >"$TMPD/o" 2>/dev/null
record "file:  4097 lines (over cap)" 2 $? "$TMPD/o"

echo; echo "## FAIL arms: channel and file safety"
printf '192.0.2.20\n' >"$TMPD/good"; ln -s "$TMPD/good" "$TMPD/link"
R "regular file (control for the symlink arm)" 0 --profile-path "$PROF" --addr-set "$TMPD/good"
R "symlinked set file is refused"              2 --profile-path "$PROF" --addr-set "$TMPD/link"
R "missing set file"                           2 --profile-path "$PROF" --addr-set "$TMPD/nope"
R "directory as set file"                      2 --profile-path "$PROF" --addr-set "$TMPD"
: >"$TMPD/empty"
printf 'nmap -sV 192.0.2.20' | python3 "$GATE" --profile-path "$PROF" --addr-set "$TMPD/empty" >"$TMPD/o" 2>/dev/null
record "stdin holds a passing COMMAND; empty set file -> FAIL" 2 $? "$TMPD/o"
printf 'nmap -sV 192.0.2.20' | python3 "$GATE" --profile-path "$PROF" >"$TMPD/o" 2>/dev/null
record "control: that same stdin command, no --addr-set -> PASS" 0 $? "$TMPD/o"

echo; echo "## FAIL arms: profile fitness gates the set in every mode"
R "addr-set, malformed off_limits entry"       2 --profile-path "$BADPROF" --addr-set "$TMPD/good"
R "control: same set, clean profile"           0 --profile-path "$PROF"    --addr-set "$TMPD/good"
R "--command, malformed off_limits entry"      2 --profile-path "$BADPROF" --command "nmap -sV 192.0.2.20"
R "control: same command, clean profile"       0 --profile-path "$PROF"    --command "nmap -sV 192.0.2.20"
R "--profile, malformed off_limits entry"      2 --profile-path "$BADPROF" --profile
R "control: --profile, clean profile"          0 --profile-path "$PROF"    --profile
R "missing profile"                            2 --profile-path "$TMPD/none.yaml" --addr-set "$TMPD/good"

echo; echo "## FAIL arms: closed profile schema (a misspelled key must not drop its rule)"
sed 's/^    recon_only_ranges:/    recon_only_rangs:/' "$PROF" >"$TMPD/misspelled.yaml"
sed 's/^    forbid_wildcard_targets: true/    forbid_wildcard_targets: "yes"/' "$PROF" >"$TMPD/wrongtype.yaml"
NARMS=$((NARMS+1)); printf '%-66s ' "precondition: misspelled fixture differs from the fixture"
if cmp -s "$PROF" "$TMPD/misspelled.yaml" || cmp -s "$PROF" "$TMPD/wrongtype.yaml"; then echo "***FIXTURE NOT CHANGED***"; FAIL=$((FAIL+1)); else echo "PASS"; fi
R "--profile, recon-only key misspelled"        2 --profile-path "$TMPD/misspelled.yaml" --profile
R "--command, recon-only key misspelled"        2 --profile-path "$TMPD/misspelled.yaml" --command "weirdtool 203.0.113.12"
R "--addr-set, recon-only key misspelled"       2 --profile-path "$TMPD/misspelled.yaml" --addr-set "$TMPD/good"
R "--profile, known key of the wrong type"      2 --profile-path "$TMPD/wrongtype.yaml" --profile
R "control: --profile, the fixture"             0 --profile-path "$PROF" --profile
R "control: --command, the fixture DENYs the unlisted verb" 1 --profile-path "$PROF" --command "weirdtool 203.0.113.12"
NARMS=$((NARMS+1)); printf '%-66s ' "static: every profile key the code reads is in the schema"
python3 - "$GATE" <<'PY' >/dev/null 2>&1
import importlib.util, re, sys
src = open(sys.argv[1]).read()
spec = importlib.util.spec_from_file_location("roe_lint", sys.argv[1])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
known = set().union(*[set(v) for v in m._PROFILE_SCHEMA.values()])
read = set(re.findall(r'(?:scope|roe|roles)\.get\("([a-z_]+)"', src))
sys.exit(0 if read and read <= known else 1)
PY
if [ $? = 0 ]; then echo "PASS"; else echo "***KEY READ WITHOUT SCHEMA***"; FAIL=$((FAIL+1)); fi
NARMS=$((NARMS+1)); printf '%-66s ' "static: recon wrappers/plumbing add no names beyond _TOOL_NOISE"
python3 - "$GATE" <<'PY' >/dev/null 2>&1
import importlib.util, sys
spec = importlib.util.spec_from_file_location("roe_lint", sys.argv[1])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
ok = (set(m._RECON_WRAPPERS) | m._RECON_PLUMBING | m._SHELL_KEYWORDS) <= m._TOOL_NOISE
sys.exit(0 if ok else 1)
PY
if [ $? = 0 ]; then echo "PASS"; else echo "***NAME ADDED***"; FAIL=$((FAIL+1)); fi
NARMS=$((NARMS+1)); printf '%-66s ' "static: the recon wrapper, filter and keyword sets are exactly these"
python3 - "$GATE" <<'PY' >/dev/null 2>&1
import importlib.util, sys
spec = importlib.util.spec_from_file_location("roe_lint", sys.argv[1])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
wrappers = {"ssh": 1, "timeout": 1, "sudo": 0, "doas": 0, "env": 0, "time": 0,
            "nohup": 0, "proxychains": 0, "proxychains4": 0}
filters = {"tee", "cat", "echo", "printf", "tr", "grep", "head", "tail", "sort", "uniq", "wc"}
keywords = {"then", "else", "fi", "do", "done", "while", "for", "if"}
ok = (m._RECON_WRAPPERS == wrappers and set(m._RECON_PLUMBING) == filters
      and set(m._SHELL_KEYWORDS) == keywords)
sys.exit(0 if ok else 1)
PY
if [ $? = 0 ]; then echo "PASS"; else echo "***SET CHANGED: a member was added or removed***"; FAIL=$((FAIL+1)); fi

echo; echo "## FAIL arms: multi-line parser error still ends on the verdict line"
# The arm is only meaningful if the fixture really produces a multi-line
# detail; the first record proves that (it fails if the detail collapses to
# one line, so the malformed-profile arms below cannot pass vacuously).
python3 "$GATE" --profile-path "$BADYAML" --command "nmap -sV 192.0.2.20" </dev/null >"$TMPD/o" 2>/dev/null
NARMS=$((NARMS+1)); nl=$(wc -l <"$TMPD/o")
printf '%-66s ' "precondition: YAML-error fixture yields multi-line detail"
if [ "$nl" -ge 4 ]; then echo "lines=$nl  PASS"; else echo "lines=$nl  ***FIXTURE NOT MULTI-LINE***"; FAIL=$((FAIL+1)); fi
R "--command, YAML parse error (multi-line detail)" 2 --profile-path "$BADYAML" --command "nmap -sV 192.0.2.20"
R "--profile, YAML parse error (multi-line detail)" 2 --profile-path "$BADYAML" --profile
R "--addr-set, YAML parse error (multi-line detail)" 2 --profile-path "$BADYAML" --addr-set "$TMPD/good"
R "--quiet --command, YAML parse error"            2 --profile-path "$BADYAML" --quiet --command "nmap -sV 192.0.2.20"
R "control: same command, clean profile"           0 --profile-path "$PROF" --command "nmap -sV 192.0.2.20"

echo; echo "## command mode on the fixture profile (gate-smoke's command set, re-aimed)"
# Mapping from tools/gate-smoke.sh: team range 1 -> 192.0.2.0/24, team range 2
# -> 198.51.100.0/24, recon-only -> 203.0.113.0/24, out-of-range and
# non-jumpbox hosts -> 198.18.0.0/15, hostname -> a reserved .example name.
# These arms pin command-mode behaviour whatever state the live profile is in.
# C <command> <want-rc>
C() { python3 "$GATE" --profile-path "$PROF" --command "$1" </dev/null >"$TMPD/o" 2>/dev/null
      record "cmd: $1" "$2" $? "$TMPD/o"; }
C "nmap -sV 192.0.2.20" 0;  C "nmap -sV 198.51.100.20" 0; C "nmap -sV 203.0.113.20" 0
C "nmap -sV 192.0.2.1"  1;  C "nmap -sV 198.18.0.20" 1;   C "nmap -sV 198.18.0.8" 1
C "nmap -sV 198.51.100.50" 1
C "nmap -sV dc01.team1.example" 2
C "ssh jumpbox 'nmap -sV -T2 -p 22,445 192.0.2.20'" 0
C "ssh jumpbox 'nmap -sV 192.0.2.1'"                1
C "ssh 198.18.0.85 'nmap -sV 192.0.2.20'"           1
C "nmap -sV 192.0.2.0/24"                           1
C "nmap -sV 192.0.2.0/24 --exclude 192.0.2.0,192.0.2.1,192.0.2.255" 0
C "nmap -sV 198.18.0.85"                            1
# recon-only range: recon permitted
C "nmap -sV 203.0.113.12" 0; C "curl -s http://203.0.113.37/" 0
C "whatweb http://203.0.113.37" 0; C "smbclient -L //203.0.113.12 -N" 0
C "ldapsearch -x -H ldap://203.0.113.12 -s base" 0
C "ssh jumpbox 'nmap -sV -T2 -p 445 203.0.113.12'" 0
# recon-only range: action denied
C "hydra -L u -P p 203.0.113.12 smb" 1; C "netexec smb 203.0.113.12 -u a -p b" 1
C "sqlmap -u http://203.0.113.37/?id=1" 1; C "nikto -h 203.0.113.37" 1
C "evil-winrm -i 203.0.113.12 -u Administrator -p pw" 1
C "curl -X POST -d 'a=1' http://203.0.113.103:8080/realms/master" 1
C "smbclient //203.0.113.12/C\$ -N" 1; C "weirdtool 203.0.113.12" 1
C "ssh jumpbox 'hydra -L u -P p 203.0.113.12 smb'" 1
C "hydra -L u -P p 203.0.113.12 192.0.2.12 smb" 1
# team ranges unaffected by the recon-only rule (controls for the block above)
C "hydra -L u -P p 192.0.2.12 smb" 0; C "netexec smb 198.51.100.12 -u a -p b" 0
C "sqlmap -u http://192.0.2.37/?id=1" 0; C "nikto -h 192.0.2.37" 0
C "evil-winrm -i 192.0.2.12 -u Administrator -p pw" 0
C "curl -X POST -d 'a=1' http://192.0.2.103:8080/realms/master" 0

echo; echo "## FAIL arms: unresolved expansion beside an in-scope literal (target set unknown)"
# Every FAIL arm here PASSed before the detector existed (an in-scope literal
# sits beside the expansion, and the out-of-scope text the expansion would
# produce is not a literal the scanner can see), so each one bites a mutant
# with the detector disabled. Each class has a PASS control in the next block.
C 'nmap -sV $T 192.0.2.20'                        2   # variable
C 'nmap -sV ${T} 192.0.2.20'                      2   # parameter expansion
C 'nmap -sV "$T" 192.0.2.20'                      2   # variable inside double quotes
C 'nmap -sV $1 192.0.2.20'                        2   # positional parameter
C 'nmap -sV $(cat hosts.txt) 192.0.2.20'          2   # command substitution
C 'nmap -sV "$(cat hosts.txt)" 192.0.2.20'        2   # ... inside double quotes
C 'nmap -sV `cat hosts.txt` 192.0.2.20'           2   # backticks
C 'nmap -sV 192.0.2.20 > >(tee scan.out)'         2   # process substitution
C 'nmap -sV 192.0.2.20 198.18.0.$((1+1))'         2   # arithmetic expansion
C 'nmap -sV 192.0.2.20 198.18.0.$[1+1]'           2   # legacy arithmetic
C 'nmap -sV 192.0.2.20 198.18.0.{1,2}'            2   # brace list
C 'nmap -sV 192.0.2.20 198.18.0.{1..2}'           2   # brace sequence
C "nmap -sV 192.0.2.20 \$'\\x31\\x39\\x38.18.0.5'" 2  # ANSI-C quoting
C "nmap -sV 192.0.2.20 'unterminated"             2   # unparseable quoting
C 'ssh jumpbox '"'"'nmap -sV $T 192.0.2.20'"'"     2   # remote shell expands it
C 'ssh jumpbox "nmap -sV \$T 192.0.2.20"'          2   # escaped locally, live remotely
C 'sudo ssh -p 22 jumpbox '"'"'nmap -sV $T 192.0.2.20'"'" 2  # wrapper + ssh opts
C 'eval '"'"'nmap -sV $T 192.0.2.20'"'"            2   # eval-family indirection
C 'bash -c '"'"'nmap -sV $(cat h) 192.0.2.20'"'"   2   # shell-in-shell
C 'ssh jumpbox '"'"'bash -c "nmap -sV \$T 192.0.2.20"'"'" 2  # two levels deep
C 'gowitness scan file -f $F'                      2   # gowitness file form, unread path

echo; echo "## PASS controls for the expansion arms (same shapes, nothing left to expand)"
C 'nmap -sV 192.0.2.21 192.0.2.20'                0   # literal in place of $T
C 'nmap -sV 192.0.2.20 | grep '"'"'$1'"'"'  scan.out' 0   # single-quoted $ is literal locally (LOCAL verb)
C 'nmap -sV 192.0.2.20 | grep a\$b'               0   # escaped \$ (LOCAL verb)
C 'nmap -sV 192.0.2.20 | grep "a\$b"'             0   # escaped \$ in double quotes (LOCAL verb)
C 'nmap -sV 192.0.2.20 -p 22,80 | grep '"'"'{1,2}'"'"  0   # quoted braces, bare commas (LOCAL verb)
C 'nmap -sV 192.0.2.20 | tee scan.out'            0   # plain pipe, no substitution
C 'nmap -sV 192.0.2.20 2>&1 | tee scan.out'       0   # redirection is not substitution
C 'nmap -sV 192.0.2.20 # $T'                      0   # $ inside a comment
C 'ssh jumpbox '"'"'nmap -sV 192.0.2.20 | grep "\$1"'"'" 0  # escaped for the remote shell, LOCAL verb there
C 'ssh jumpbox '"'"'nmap -sV 192.0.2.20'"'"' | grep '"'"'$1'"'" 0  # local quoted $, outside ssh, LOCAL verb
C 'eval '"'"'nmap -sV 192.0.2.20'"'"               0   # eval judged on literals (R-1)
C 'bash -c '"'"'nmap -sV 192.0.2.20'"'"            0   # shell-in-shell judged on literals (R-1)
C 'gowitness scan file -f urls.txt'                0   # gowitness file form, literal path

echo; echo "## default-deny rescan of every non-LOCAL word -- over-flags owned"
# These PASSed before round 4. The rescan cannot prove a non-LOCAL verb leaves
# `$`, a brace list or program text alone, so each is FAIL now. Each has its
# LOCAL-verb (grep) PASS control in the block above.
C 'nmap -sV 192.0.2.20 | awk '"'"'{print $1}'"'"   2   # awk program text: OPAQUE, rescanned
C 'nmap -sV 192.0.2.20 --script-args pass=a\$b'   2   # \$ handed to a non-LOCAL verb
C 'nmap -sV "--script-args=pass=a\$b" 192.0.2.20' 2   # ... inside double quotes
C 'nmap -sV 192.0.2.20 -p 22,80 '"'"'{1,2}'"'"     2   # quoted brace list handed to a non-LOCAL verb
C 'ssh jumpbox '"'"'nmap -sV 192.0.2.20 | awk "{print \$1}"'"'" 2  # awk on the remote side
C 'ssh jumpbox '"'"'nmap -sV 192.0.2.20'"'"' | awk '"'"'{print $1}'"'" 2  # awk on the local side
C 'nmap -sV 192.0.2.20 | sudo grep '"'"'$1'"'"' scan.out' 2  # LOCAL exemption is first word only
C 'nmap -sV 192.0.2.20 | /usr/bin/grep '"'"'$1'"'"' scan.out' 2  # ... and bare name only

echo; echo "## zsh forms, continuation, unlisted re-evaluators (each with control)"
# Every FAIL arm here PASSed at 684b01a (security review probe shapes,
# rebuilt with documentation addresses). Controls: the same shape with
# nothing left to expand, linted, PASS.
NL=$'\n'
C 'nmap -sV $=T 192.0.2.20'                        2   # zsh word-split flag
C 'nmap -sV $~T 192.0.2.20'                        2   # zsh glob-subst flag
C 'nmap -sV $^T 192.0.2.20'                        2   # zsh rc-expand flag
C 'nmap -sV "$=T" 192.0.2.20'                      2   # ... inside double quotes
C 'nmap -sV $+T 192.0.2.20'                        2   # unrecognised $ form: FAIL, not literal
C 'nmap -sV 192.0.2.20 --script-args '"'"'a=$ b'"'"  0   # control: $ before whitespace
C 'nmap -sV 192.0.2.20 x$'                         0   # control: $ ends its word
C 'nmap -sV 192.0.2.20 "x$"'                       0   # control: $ ends a double-quoted word
C "nmap -sV \$\\${NL}T 192.0.2.20"                 2   # backslash-newline splits \$ from the name
C "nmap -sV \\${NL}192.0.2.20"                     0   # control: continuation, nothing to expand
C "nmap -sV 192.0.2.20 # note \\${NL}nmap -sV \$T 192.0.2.20" 2  # a comment does not swallow the next line
C "nmap -sV 192.0.2.20 # note \\${NL}nmap -sV 192.0.2.21" 0     # control
C "nmap -sV 192.0.2.20 x\\\\${NL}\$T"             2   # escaped backslash is not a continuation
C "nmap -sV 192.0.2.20 <\\${NL}(cat h)"            2   # continuation inside <( (bash: process substitution)
C "nmap -sV 192.0.2.20 <\\${NL}hosts.txt"          0   # control: continuation before a plain redirect
C "env -S 'nmap -sV \${T} 192.0.2.20'"             2   # env split-string re-evaluates
C "env -S 'nmap -sV 192.0.2.20'"                   0   # control
C "netexec smb 192.0.2.20 -u a -p b -x 'nmap \$T'" 2   # network tool's remote-execute option
C "netexec smb 192.0.2.20 -u a -p b -x 'whoami'"   0   # control
C "find . -name x -exec ssh jumpbox 'nmap -sV \$T 192.0.2.20' \;" 2  # ssh via the search verb's exec action
C "find . -name x -exec ssh jumpbox 'nmap -sV 192.0.2.20' \;"     0  # REACH LIMIT: rc 0 is not a clearance; find runs the hop once per match and can append its own words (the network allowlist owns this)
C "printf x | xargs ssh jumpbox 'nmap -sV \$T 192.0.2.20'" 2  # ssh via the argument-builder verb
C "printf x | xargs ssh jumpbox 'nmap -sV 192.0.2.20'"     0  # REACH LIMIT: rc 0 is not a clearance; xargs appends stdin to the remote command (the network allowlist owns this)
C "tmux new-session -d 'nmap -sV \$T 192.0.2.20'"  2   # multiplexer new-session command
C "tmux new-session -d 'nmap -sV 192.0.2.20'"      0   # control
C "script -c 'nmap -sV \$T 192.0.2.20' /dev/null"  2   # session recorder -c
C "script -c 'nmap -sV 192.0.2.20' /dev/null"      0   # control
C 'nmap -sV 192.0.2.20 =(cat hosts)'               2   # zsh =(...) process substitution
C 'nmap -sV 192.0.2.20 --script-args=a=b'          0   # control: = with no (
C '(nmap -sV 192.0.2.20)'                          0   # control: subshell paren at word start
C "nmap -sV 192.0.2.20 scan(e:'reply=(h)':)"       2   # parenthesised suffix (glob qualifier)
C 'nmap -sV 192.0.2.20 scan(N)'                    2   # qualifier with no `=(` inside: its own arm
C "nmap -sV 192.0.2.20 scan(e:'true':)"            2   # code-running qualifier with no `=(` inside
C 'nmap -sV 192.0.2.20 -oN scan.out'               0   # control: same word, no suffix

echo; echo "## address literals are read from quote-removed words"
# Every split arm PASSed at 684b01a: the raw-text prefix read as an in-scope
# address while the shell ran the off-limits one. Controls: the unsplit
# literal DENYs, and the same quoting around a whole address PASSes.
C 'nmap -sV 198.51.100.50'                         1   # control: unsplit off-limits literal
C "nmap -sV 198.51.100.5''0"                       2   # empty-quote split
C 'nmap -sV 198.51.100.5""0'                       2   # empty double-quote split
C 'nmap -sV 198.51.100.5\0'                        2   # escape split
C "nmap -sV 198.51.100.'50'"                       2   # quote boundary inside the last octet's word
C "ssh jumpbox 'nmap -sV 198.51.100.5\"\"0'"       2   # split meant for the remote shell
C "ssh jumpbox 'nmap -sV 198.51.100.50'"           1   # control: unsplit, remote
C "nmap -sV 192.0.2.2''0"                          2   # split in-scope literal: still unreadable
C "nmap -sV '192.0.2.20'"                          0   # control: whole address quoted
C 'nmap -sV "192.0.2.20"'                          0   # control: whole address double-quoted
C "nmap -sV 198.51.100.5\\${NL}0"                  1   # continuation inside an address: read as joined
C "nmap -sV 192.0.2.2\\${NL}0"                     0   # control: same, in scope
C 'nmap -sV 192.0.2.20 # was 198.51.100.50'        2   # address in a comment differs from the words
C 'nmap -sV 192.0.2.20 # rescan'                   0   # control: comment without an address
C "nmap -sV 198.51.100.0/24 --exclude '198.51.100.0,198.51.100.1,198.51.100.50,198.51.100.255'" 0  # quoted exclusions are read
C "nmap -sV 198.51.100.0/24 --exclude '198.51.100.0,198.51.100.1,198.51.100.255'" 1  # control: off-limits not excluded

echo; echo "## address words: one whole canonical dotted quad, or FAIL"
# Each FAIL arm sits beside an in-scope literal and PASSed before: the tool,
# resolver or glob reads the word by its own grammar, and the text showed an
# in-scope address. Controls: the canonical form, or the same addresses as
# separate words (which are then read, and DENY where they should).
C 'nmap -sV 192.0.2.20 3325256754'                 2   # one integer (the off-limits fixture address)
C 'nmap -sV 192.0.2.20 0xc6336432'                 2   # one hex integer
C 'nmap -sV 192.0.2.20 0xc6.0x33.0x64.0x32'        2   # hex octets
C 'nmap -sV 192.0.2.20 198.51.100.062'             2   # leading-zero (octal) octet
C 'nmap -sV 192.0.2.20 198.51.25650'               2   # three-part form
C 'nmap -sV 192.0.2.20 ::ffff:198.51.100.50'       2   # IPv4-mapped IPv6
C 'nmap -sV 192.0.2.20 2001:db8::50'               2   # IPv6 (documentation range)
C 'curl -s http://192.0.2.37/ http://[2001:db8::50]:8080/' 2   # bracketed IPv6 URL host
C 'nmap -sV -p 4242 192.0.2.20'                    0   # control: a short integer, canonical literal
C 'nmap -sV 192.0.2.20 198.51.100.50'              1   # control: the canonical off-limits literal is read
C 'nmap -sV 192.0.2.20 198.51.100.50/33'           2   # address-shaped run the parser rejects
C 'nmap -sV 192.0.2.20 198.51.100.50/32'           1   # control: a valid prefix is read and DENYs
C 'nmap -sV 192.0.2.20 | grep 198.51.100.050 scan.out' 2  # rejected run in a LOCAL segment too
C 'nmap -sV 192.0.2.20 | grep 198.51.100.5 scan.out' 0    # control: a valid in-scope run there
C 'nmap -sV 192.0.2.20 -X198.51.100.50'            2   # glued to a single-letter option
C 'nmap -sV 192.0.2.20 -X 192.0.2.21'              0   # control: the same address as its own word
C 'nmap -sV 192.0.2.20-255'                        2   # range suffix reaching broadcast
C 'nmap -sV 192.0.2.20/32'                         0   # control: canonical /32
C 'nmap -sV 192.0.2.20,1'                          2   # list suffix reaching the gateway
C 'nmap -sV 192.0.2.20 1,192.0.2.21'               2   # list prefix: the comma's other side is not an address
C 'nmap -sV 192.0.2.20 192.0.2.1'                  1   # control: separate words, gateway read
C 'nmap -sV 192.0.2.20 198.51.99-100.50'           2   # ranged third octet
C 'nmap -sV 192.0.2.20'                            0   # control: in-scope literal alone
C 'nmap -sV 192.0.2.20,192.0.2.21'                 0   # comma list of whole addresses: each read
C 'nmap -sV 192.0.2.20,192.0.2.1'                  1   # control: a whole listed gateway DENYs
C 'nmap -sV 192.0.2.20 scan-192.0.2.21.txt'        2   # address glued inside a file name
C 'nmap -sV 192.0.2.2*'                            2   # glob after a near-complete address
C 'nmap -sV 192.0.2.20 198.51.100.5[0]'            2   # bracket glob completing an address
C 'nmap -sV 192.0.2.20 198.51.100.5[0-9]'         2   # bracket range glob after an address
C "nmap -sV '192.0.2.20'"                          0   # control: the quoted literal
C "sqlmap -u 'http://192.0.2.37/?id=1'"            0   # control: a glob character in another path component

echo; echo "## names after @ or / are names: unverifiable, FAIL"
C 'ssh jumpbox nmap -sV 192.0.2.20 && ssh user@host1.example id' 2   # dotted name after user@
C 'ssh jumpbox nmap -sV 192.0.2.20 && ssh user@192.0.2.21 id'    0   # control: user@ an in-scope literal
C 'curl -s http://192.0.2.37/ http://www.example.org/'           2   # dotted name as a URL authority
C 'curl -s http://192.0.2.37/ http://192.0.2.38/'                0   # control: literal URL authority

echo; echo "## a jumpbox-local address never outranks off-limits or the floor"
R "--self off-limits address beside an in-scope literal" 1 \
   --profile-path "$PROF" --self 198.51.100.50 --command "nmap -sV 192.0.2.20 198.51.100.50"
R "control: --self an address on neither floor nor off-limits" 0 \
   --profile-path "$PROF" --self 203.0.113.77 --command "nmap -sV 192.0.2.20 203.0.113.77"
R "--self derived gateway beside an in-scope literal" 1 \
   --profile-path "$PROF" --self 192.0.2.1 --command "nmap -sV 192.0.2.20 192.0.2.1"

echo; echo "## file-driven screenshot delegation: the whole command, exactly one form"
C 'gowitness scan file -f urls.txt'                       0   # control: the bare form delegates (NOTE)
C 'gowitness scan file --file urls.txt'                   0   # control: the long option
C 'masscan -iLx hosts.txt # gowitness scan file -f u.txt' 2   # the phrase only in a comment grants nothing
C 'weirdtool hosts.txt; gowitness scan file -f urls.txt'  2   # another command beside it
C 'gowitness scan file -f urls.txt --threads 4'           2   # an option beyond the file option
C 'gowitness scan file -f urls.txt >log.txt'              2   # a redirection on it
C 'gowitness scan file -f urls.txt; weirdtool hosts.txt'  2   # the form first, another command after
C 'gowitness scan file -f urls.txt # note'               2   # the form with a comment

echo; echo "## an exclusion subtracts inside its own command; it never hides a target"
printf '192.0.2.0\n192.0.2.1\n192.0.2.255\n' >"$TMPD/excl.txt"
C 'nmap -sV 198.51.100.20; weirdtool 198.51.100.50 --exclude 198.51.100.50' 1  # value excluded in one command, targeted in another
C 'nmap -sV 198.51.100.20; weirdtool 198.51.100.20 --exclude 198.51.100.50' 0  # control: only the exclusion value names it
C 'nmap -sV 192.0.2.1 --exclude 192.0.2.1'                1   # same command: targeted AND excluded is a target
C 'nmap -sV 192.0.2.0/24 --exclude 192.0.2.0,192.0.2.1,192.0.2.255' 0  # control: CIDR minus the floor, same command
C 'nmap -sV 192.0.2.0/24; nmap -sV 192.0.2.20 --exclude 192.0.2.0,192.0.2.1,192.0.2.255' 1  # exclusion in another command does not cover the CIDR
C "ssh jumpbox 'nmap -sV 192.0.2.0/24 --exclude 192.0.2.0,192.0.2.1,192.0.2.255'" 0  # control: exclusion inside the remote command
R "excludefile behind a remote hop (not credited; FAIL+DENY)" 1 --profile-path "$PROF" \
   --command "ssh jumpbox nmap -sV 192.0.2.0/24 --excludefile $TMPD/excl.txt"
R "excludefile inside a remote command (not credited)" 1 --profile-path "$PROF" \
   --command "ssh jumpbox 'nmap -sV 192.0.2.0/24 --excludefile $TMPD/excl.txt'"
R "control: excludefile on a command this host runs" 0 --profile-path "$PROF" \
   --command "nmap -sV 192.0.2.0/24 --excludefile $TMPD/excl.txt"

echo; echo "## recon-only range: every command is judged by its own verb"
C 'nmap -sV 203.0.113.12; weirdtool 203.0.113.12'          1   # recon verb, then an unlisted verb
C 'nmap -sV 203.0.113.12'                                  0   # control: the recon verb alone
C 'weirdtool nmap 203.0.113.12'                            1   # recon name only as an argument
C 'weirdtool 203.0.113.12 -oN nmap.txt'                    1   # recon name only in a file name
C 'nmap -sV 203.0.113.12 | tee coordination/scans/r.txt'   0   # control: plumbing after the recon verb
C "ssh jumpbox 'nmap -sV 203.0.113.12' | tee scans/r.txt"  0   # control: the prescribed remote form
C 'sudo nmap -sS 203.0.113.12'                             0   # control: an option-free wrapper
C 'sudo -u x weirdtool 203.0.113.12 nmap'                  1   # wrapper option: the command it runs is unread
C 'ssh -l nmap jumpbox weirdtool 203.0.113.12'             1   # an ssh option shifts which word is the verb
C 'ssh 203.0.113.12 cat /etc/hostname'                     1   # ssh to a recon-only host is access
C "ssh jumpbox 'cat /etc/hostname; nmap -sV 203.0.113.12'" 0   # control: ssh to the hop, plumbing there
C '>nmap weirdtool 203.0.113.12'                           1   # a redirection target named like a recon verb

echo; echo "## LOCAL exemption: a leading redirection never names the verb"
# The shell skips a redirection (and its target word) to find the command
# word, so a redirection target named like a LOCAL verb must not claim the
# exemption. Each arm PASSed before; each control is a LOCAL verb with the
# same redirection AFTER it, which keeps the exemption.
C ">grep ssh jumpbox 'nmap -sV \$T 192.0.2.20'"      2   # output redirection first
C "nmap -sV 192.0.2.20 | grep '\$1' scan.out >grep"   0   # control: redirection after the verb
C "&>cat ssh jumpbox 'nmap -sV \$T 192.0.2.20'"      2   # stdout+stderr redirection first
C "nmap -sV 192.0.2.20 | grep '\$1' scan.out &>cat"   0   # control
C "<<<grep ssh jumpbox 'nmap -sV \$T 192.0.2.20'"     2   # here-string first
C "nmap -sV 192.0.2.20 | grep '\$1' <<<grep"          0   # control
C ">grep bash -c 'nmap -sV \$T 192.0.2.20'"           2   # redirection first, shell -c string
C "nmap -sV 192.0.2.20 | grep '\$1' scan.out 2>grep"  0   # control: fd redirection after the verb
C "nmap -sV 192.0.2.20 | >out.txt grep '\$1' scan.out" 2   # a LOCAL verb behind a leading redirection is rescanned
C "nmap -sV 192.0.2.20 | grep '\$1' scan.out >out.txt" 0   # control: the same redirection after the verb

echo; echo "## out_of_scope: a declared address is read and enforced"
sed 's/^scope:$/scope:\n  out_of_scope:\n    - "Scoring engine at 192.0.2.30."\n    - "Organizer systems"/' "$PROF" >"$TMPD/oos.yaml"
sed 's/^scope:$/scope:\n  out_of_scope:\n    - "Scoring engine at 192.0.2.030"/' "$PROF" >"$TMPD/oosbad.yaml"
sed 's/^scope:$/scope:\n  out_of_scope:\n    - 42/' "$PROF" >"$TMPD/oosint.yaml"
NARMS=$((NARMS+1)); printf '%-66s ' "precondition: out_of_scope fixtures differ from the fixture"
if cmp -s "$PROF" "$TMPD/oos.yaml" || cmp -s "$PROF" "$TMPD/oosbad.yaml" || cmp -s "$PROF" "$TMPD/oosint.yaml"; then echo "***FIXTURE NOT CHANGED***"; FAIL=$((FAIL+1)); else echo "PASS"; fi
printf '192.0.2.30\n' >"$TMPD/oosset"
R "--command, an address declared out_of_scope"         1 --profile-path "$TMPD/oos.yaml" --command "nmap -sV 192.0.2.30"
R "control: the same command, no out_of_scope declared" 0 --profile-path "$PROF" --command "nmap -sV 192.0.2.30"
R "--addr-set, an address declared out_of_scope"        1 --profile-path "$TMPD/oos.yaml" --addr-set "$TMPD/oosset"
R "control: the same set, no out_of_scope declared"     0 --profile-path "$PROF" --addr-set "$TMPD/oosset"
R "--command, CIDR spans the out_of_scope address"      1 --profile-path "$TMPD/oos.yaml" \
   --command "nmap -sV 192.0.2.0/24 --exclude 192.0.2.0,192.0.2.1,192.0.2.255"
R "control: the same CIDR excluding it as well"         0 --profile-path "$TMPD/oos.yaml" \
   --command "nmap -sV 192.0.2.0/24 --exclude 192.0.2.0,192.0.2.1,192.0.2.30,192.0.2.255"
R "control: another in-scope address under that profile" 0 --profile-path "$TMPD/oos.yaml" --command "nmap -sV 192.0.2.20"
R "control: --profile with a readable out_of_scope"     0 --profile-path "$TMPD/oos.yaml" --profile
R "--profile, out_of_scope holds a non-canonical spelling" 2 --profile-path "$TMPD/oosbad.yaml" --profile
R "--command under that profile (nothing is evaluated)" 2 --profile-path "$TMPD/oosbad.yaml" --command "nmap -sV 192.0.2.20"
R "--profile, an out_of_scope entry that is not text"   2 --profile-path "$TMPD/oosint.yaml" --profile
python3 "$GATE" --profile-path "$TMPD/oos.yaml" --command "nmap -sV 192.0.2.30" </dev/null >"$TMPD/o" 2>/dev/null
NARMS=$((NARMS+1)); n=$(grep -c 'DENY  192.0.2.30/32 is in scope.out_of_scope' "$TMPD/o")
printf '%-66s ' "the DENY line names the list the operator used"
if [ "$n" = 1 ]; then echo "lines=$n  PASS"; else echo "lines=$n  ***NOT NAMED***"; FAIL=$((FAIL+1)); fi

echo; echo "## a spelling glued to an option is still read as an address"
C 'nmap -sV 192.0.2.20 -I3325256754'               2   # integer glued to a one-letter option
C 'nmap -sV 192.0.2.20 -I0xc6336432'               2   # hex integer glued to an option
C 'nmap -sV 192.0.2.20 -I198.3367986'              2   # two-part form glued to an option
C 'nmap -sV 192.0.2.20 -b3325256754'               2   # glued after an option letter that is a hex digit
C 'nmap -sV 192.0.2.20 -p4242'                     0   # control: a short integer glued to an option
C 'nmap -sV 192.0.2.20 -T4'                        0   # control: a one-digit option value

echo; echo "## a run of dots alone is a path, not an address"
C "curl -s 'http://192.0.2.37/page.php?file=../../../etc/passwd'" 0   # control: ../ segments pass
C 'nmap -sV 192.0.2.20 ../198.51.100'              2   # a partial address after ../ is still read
C 'nmap -sV 192.0.2.20 2001:db8:0:0:0:0:0:50'      2   # uncompressed IPv6 (documentation range)

echo; echo "## the file-driven screenshot form inside another command is FAIL"
C 'ssh 192.0.2.5 gowitness scan file -f urls.txt'  2   # behind an ssh hop with an in-scope address
C 'sudo gowitness scan file -f urls.txt'           2   # behind a wrapper
C 'nice gowitness scan file -f urls.txt 192.0.2.20' 2  # behind an unmodelled wrapper, beside a literal
C 'ssh 192.0.2.5 nmap -sV 192.0.2.20'              0   # control: the same hop running a scan

echo; echo "## --excludefile: only a regular file is read, and never by a blocking open"
mkfifo "$TMPD/fifo" 2>/dev/null
timeout 20 python3 "$GATE" --profile-path "$PROF" --command "nmap -sV 192.0.2.20 --excludefile $TMPD/fifo" </dev/null >"$TMPD/o" 2>/dev/null
record "excludefile is a FIFO (FAIL, no hang)" 2 $? "$TMPD/o"
R "excludefile is a directory"                       2 --profile-path "$PROF" --command "nmap -sV 192.0.2.20 --excludefile $TMPD"
R "control: excludefile is a regular file"           0 --profile-path "$PROF" --command "nmap -sV 192.0.2.20 --excludefile $TMPD/excl.txt"

echo; echo "## recon-only range: the verb is a bare name, never a path"
C '/tmp/x/nmap -sV 203.0.113.12'                   1   # a path whose last part is a recon name
C './nmap -sV 203.0.113.12'                        1   # a relative path
C '/usr/bin/sudo nmap -sV 203.0.113.12'            1   # a path-qualified wrapper
C 'nmap -sV 203.0.113.12'                          0   # control: the bare recon verb

echo; echo "## documented forms (agent docs, with fixture addresses)"
C 'nikto -h http://192.0.2.20 -o coordination/scans/192.0.2.20/nikto.txt' 0   # address as a directory
C 'nikto -h http://192.0.2.20 -o coordination/scans/nikto-192.0.2.20.txt' 2    # control: glued into the file name
C 'snmpwalk -v2c -c public 192.0.2.20 HOST-RESOURCES-MIB::hrSWRunName > coordination/scans/192.0.2.20/snmp-processes.txt' 0
C 'snmpwalk -v2c -c public 192.0.2.20 .1.3.6.1.2.1.25.4.2.1.2'          2   # control: the numeric OID
C "netexec smb 192.0.2.20 -u 'DC01\$' -p '' -d CORP --ntds"              0   # NetBIOS domain
C "netexec smb 192.0.2.20 -u 'DC01\$' -p '' -d corp.example --ntds"      2   # control: a dotted domain

echo; echo "## out_of_scope: every address and network of an entry is read; --self never outranks it"
oos_fx() { sed "s|^scope:\$|scope:\n  out_of_scope:\n    - \"$2\"|" "$PROF" >"$TMPD/$1.yaml"; }
oos_fx oosnet "Scoring network 192.0.2.32/28"
oos_fx oostwo "Scoring hosts 192.0.2.30 and 192.0.2.31"
oos_fx oosmask "Scoring network 192.0.2.32/255.255.255.240"
NARMS=$((NARMS+1)); printf '%-66s ' "precondition: entry fixtures differ from the fixture"
if cmp -s "$PROF" "$TMPD/oosnet.yaml" || cmp -s "$PROF" "$TMPD/oostwo.yaml" || cmp -s "$PROF" "$TMPD/oosmask.yaml"; then echo "***FIXTURE NOT CHANGED***"; FAIL=$((FAIL+1)); else echo "PASS"; fi
printf '192.0.2.40\n' >"$TMPD/oosnetset"
R "--self an out_of_scope address beside an in-scope literal" 1 --profile-path "$TMPD/oos.yaml" \
   --self 192.0.2.30 --command "nmap -sV 192.0.2.20 192.0.2.30"
R "control: --self an unlisted address, same profile"          0 --profile-path "$TMPD/oos.yaml" \
   --self 203.0.113.77 --command "nmap -sV 192.0.2.20 203.0.113.77"
R "a host inside an out_of_scope network (not its first address)" 1 --profile-path "$TMPD/oosnet.yaml" --command "nmap -sV 192.0.2.40"
R "--addr-set, a host inside an out_of_scope network"           1 --profile-path "$TMPD/oosnet.yaml" --addr-set "$TMPD/oosnetset"
R "control: a host outside that network, same profile"          0 --profile-path "$TMPD/oosnet.yaml" --command "nmap -sV 192.0.2.20"
R "control: --profile, the network written as /len"             0 --profile-path "$TMPD/oosnet.yaml" --profile
# One address per entry (default-deny): an entry holding two addresses is a
# profile problem, so every mode FAILs; two one-address entries are both read.
R "--profile, one entry holding two addresses"                  2 --profile-path "$TMPD/oostwo.yaml" --profile
R "--command, the second address of a two-address entry"        2 --profile-path "$TMPD/oostwo.yaml" --command "nmap -sV 192.0.2.31"
R "--command, an address that entry does not name (unfit profile)" 2 --profile-path "$TMPD/oostwo.yaml" --command "nmap -sV 192.0.2.32"
sed 's|^scope:$|scope:\n  out_of_scope:\n    - "Scoring host 192.0.2.30"\n    - "Scoring host 192.0.2.31"|' "$PROF" >"$TMPD/oostwoent.yaml"
R "control: --profile, two entries with one address each"     0 --profile-path "$TMPD/oostwoent.yaml" --profile
R "control: a host in the second entry DENYs"                 1 --profile-path "$TMPD/oostwoent.yaml" --command "nmap -sV 192.0.2.31"
R "control: an address neither entry names PASSes"            0 --profile-path "$TMPD/oostwoent.yaml" --command "nmap -sV 192.0.2.32"

echo; echo "## out_of_scope: a network in netmask notation is a problem, never two hosts"
R "--profile, entry in quad/dotted-mask notation"               2 --profile-path "$TMPD/oosmask.yaml" --profile
R "--command under that profile, a host inside the network"     2 --profile-path "$TMPD/oosmask.yaml" --command "nmap -sV 192.0.2.40"

echo; echo "## --excludefile: a symlink, a device, bad UTF-8 or an over-cap file is FAIL, never a credit"
# Beside one in-scope host, so a credited (or ignored) excludefile would PASS.
printf '192.0.2.0\n' >"$TMPD/exgood"; ln -s "$TMPD/exgood" "$TMPD/exlink"
printf '192.0.2.0\n\377\376\n' >"$TMPD/exbad8"; printf '192.0.2.0\n# n\303\266te\n' >"$TMPD/exutf8"
python3 -c 'import sys; sys.stdout.write("#" * int(sys.argv[1]))' 65536 >"$TMPD/excap"
python3 -c 'import sys; sys.stdout.write("#" * int(sys.argv[1]))' 65537 >"$TMPD/exover"
R "excludefile is a symlink to a regular file"        2 --profile-path "$PROF" --command "nmap -sV 192.0.2.20 --excludefile $TMPD/exlink"
R "control: the regular file it points at"            0 --profile-path "$PROF" --command "nmap -sV 192.0.2.20 --excludefile $TMPD/exgood"
R "excludefile is a character device"                 2 --profile-path "$PROF" --command "nmap -sV 192.0.2.20 --excludefile /dev/null"
R "excludefile holds bytes that are not UTF-8"        2 --profile-path "$PROF" --command "nmap -sV 192.0.2.20 --excludefile $TMPD/exbad8"
R "control: the same file in valid UTF-8"             0 --profile-path "$PROF" --command "nmap -sV 192.0.2.20 --excludefile $TMPD/exutf8"
R "excludefile one byte over the read cap"            2 --profile-path "$PROF" --command "nmap -sV 192.0.2.20 --excludefile $TMPD/exover"
R "control: excludefile exactly at the read cap"      0 --profile-path "$PROF" --command "nmap -sV 192.0.2.20 --excludefile $TMPD/excap"

echo; echo "## the file-driven screenshot form as the first command of a compound"
C 'gowitness scan file -f urls.txt; nmap -sV 192.0.2.20'      2   # first leaf, an in-scope literal after it
C 'gowitness scan file -f urls.txt && nmap -sV 192.0.2.20'    2   # ... joined by &&
C 'nmap -sV 192.0.2.21; nmap -sV 192.0.2.20'                  0   # control: a scan in that position

echo; echo "## integer spelling: the resolver threshold is exactly 2^24"
C 'nmap -sV 192.0.2.20 16777216'                   2   # 2^24: read by the resolver as an address
C 'nmap -sV 192.0.2.20 16777215'                   0   # control: one below the threshold

echo; echo "## the screenshot tool with an option before or inside the file form is FAIL"
C 'gowitness -q scan file -f urls.txt; nmap -sV 192.0.2.20'   2   # option between the verb and scan
C 'gowitness scan -q file -f urls.txt; nmap -sV 192.0.2.20'   2   # option between scan and file
C 'ssh 192.0.2.5 gowitness -q scan file -f urls.txt'          2   # behind a hop with an in-scope address
C 'gowitness scan single --url http://192.0.2.20/'            0   # control: a form whose target is a literal
python3 "$GATE" --profile-path "$PROF" --command 'gowitness scan file -f urls.txt' </dev/null >"$TMPD/o" 2>/dev/null
record "control: the bare whole file form delegates" 0 $? "$TMPD/o"
NARMS=$((NARMS+1)); n=$(grep -c '^ *NOTE  gowitness targets are in' "$TMPD/o")
printf '%-66s ' "control: ... and prints the delegation NOTE"
if [ "$n" = 1 ]; then echo "lines=$n  PASS"; else echo "lines=$n  ***NO NOTE***"; FAIL=$((FAIL+1)); fi

echo; echo "## REACH LIMIT: targets that are not in the command text are outside this gate"
# The gate reads target literals in the command text only. Targets piped in,
# read from a file or computed are outside its reach; the network allowlist
# owns them. These arms PIN that documented limit (rc 0 here is NOT a
# clearance of those targets): a future claim of coverage must change them on
# purpose.
C 'cat hosts.txt | xargs nmap -sV; nmap -sV 192.0.2.20'       0   # outside the gate's reach: targets piped in (the network allowlist owns this)
C 'xargs -a hosts.txt nmap -sV; nmap -sV 192.0.2.20'          0   # outside the gate's reach: targets read from a file (the network allowlist owns this)
C 'masscan -p80 --includefile hosts.txt; nmap -sV 192.0.2.20' 0   # outside the gate's reach: targets read from a file (the network allowlist owns this)
C 'gowitness scan nmap -f scan.xml; nmap -sV 192.0.2.20'      2   # the screenshot tool outside its allowed forms is still FAIL
C 'nmap -sV 192.0.2.20; nmap -sV 198.51.100.20'               0   # two commands with in-scope literals
C 'nmap -sV 192.0.2.20 && curl -s http://192.0.2.37/'         0   # two verbs with in-scope literals

echo; echo "## --addr-set and --profile-path never block on a FIFO"
mkfifo "$TMPD/setfifo" "$TMPD/proffifo" 2>/dev/null
timeout 10 python3 "$GATE" --profile-path "$PROF" --addr-set "$TMPD/setfifo" </dev/null >"$TMPD/o" 2>/dev/null
record "--addr-set is a FIFO (FAIL, no hang)" 2 $? "$TMPD/o"
R "--addr-set is a character device"                  2 --profile-path "$PROF" --addr-set /dev/zero
timeout 10 python3 "$GATE" --profile-path "$TMPD/proffifo" --profile </dev/null >"$TMPD/o" 2>/dev/null
record "--profile-path is a FIFO, --profile (FAIL, no hang)" 2 $? "$TMPD/o"
timeout 10 python3 "$GATE" --profile-path "$TMPD/proffifo" --command "nmap -sV 192.0.2.20" </dev/null >"$TMPD/o" 2>/dev/null
record "--profile-path is a FIFO, --command (FAIL, no hang)" 2 $? "$TMPD/o"
R "control: --profile on the regular fixture file"    0 --profile-path "$PROF" --profile
for mode in profile command; do
  python3 - "$GATE" "$PROF" "$mode" >"$TMPD/o" 2>"$TMPD/opens" <<'PY'
import builtins, io, os, runpy, sys
gate, prof, mode = sys.argv[1:4]
want, n = os.path.realpath(prof), [0]
def counted(real):
    def f(p, *a, **k):
        if isinstance(p, (str, bytes, os.PathLike)) and os.path.realpath(os.fsdecode(p)) == want:
            n[0] += 1
        return real(p, *a, **k)
    return f
builtins.open, io.open, os.open = counted(builtins.open), counted(io.open), counted(os.open)
sys.argv = [gate, "--profile-path", prof] + (["--profile"] if mode == "profile" else ["--command", "nmap -sV 192.0.2.20"])
try:
    runpy.run_path(gate, run_name="__main__")
finally:
    sys.stderr.write("opens=%d\n" % n[0])
PY
  rc=$?; opens=$(sed -n 's/^opens=//p' "$TMPD/opens")
  NARMS=$((NARMS+1)); printf '%-66s ' "the profile path is opened exactly once ($mode mode, rc=$rc)"
  if [ "$opens" = 1 ] && [ "$rc" = 0 ]; then echo "opens=$opens  PASS"; else echo "opens=${opens:-none}  ***MISMATCH, want 1***"; FAIL=$((FAIL+1)); fi
done

echo; echo "## out_of_scope: one address with a port is not one dotted quad"
oos_fx oosport "Scoring engine at 192.0.2.30:443"
R "--profile, entry holds quad:port"                           2 --profile-path "$TMPD/oosport.yaml" --profile
R "control: --profile, the same address without the port"      0 --profile-path "$TMPD/oos.yaml" --profile

echo; echo "## out_of_scope: a network spelled across words is a problem, never a narrower set"
# Each spelling names 192.0.2.32/28; reading it as one or two /32 hosts would
# clear 192.0.2.40. Unfit profile => every mode FAILs (2). Control: /len.
n=0
for e in "192.0.2.32 /28" "192.0.2.32 255.255.255.240" "192.0.2.32 - 192.0.2.47" \
         "192.0.2.32 to 192.0.2.47" "192.0.2.32 mask /28"; do
  n=$((n+1)); oos_fx "oosw$n" "Scoring network $e"
  R "--profile, entry '$e'"                                   2 --profile-path "$TMPD/oosw$n.yaml" --profile
  R "--command, a host inside '$e'"                           2 --profile-path "$TMPD/oosw$n.yaml" --command "nmap -sV 192.0.2.40"
done
R "control: --profile, the network as quad/len"               0 --profile-path "$TMPD/oosnet.yaml" --profile
R "control: a host inside quad/len DENYs"                     1 --profile-path "$TMPD/oosnet.yaml" --command "nmap -sV 192.0.2.40"
# Whitespace other than one space between the quad and /len (YAML escapes:
# tab, vertical tab, form feed, CR, no-break space, em space, two spaces).
n=0
for esc in '\t' '\v' '\f' '\r' '\_' '\u2003' '  '; do
  n=$((n+1))
  python3 - "$PROF" "$TMPD/ooss$n.yaml" "$esc" <<'PY'
import sys
src, dst, esc = sys.argv[1:4]
b = open(src).read()
open(dst, "w").write(b.replace("scope:\n", 'scope:\n  out_of_scope:\n    - "Scoring network 192.0.2.32%s/28"\n' % esc, 1))
PY
  R "--profile, entry with '$esc' before /len"                2 --profile-path "$TMPD/ooss$n.yaml" --profile
done

echo; echo "## the profile read: exactly at the size cap is read, one byte over is FAIL"
python3 - "$PROF" "$TMPD" <<'PY'
import sys
prof, d = sys.argv[1:3]
base, cap = open(prof, "rb").read(), 1 << 20
for name, size in (("profcap", cap), ("profover", cap + 1)):
    open("%s/%s.yaml" % (d, name), "wb").write(base + b"#" + b"x" * (size - len(base) - 2) + b"\n")
PY
NARMS=$((NARMS+1)); printf '%-66s ' "precondition: padded profiles are cap and cap+1 bytes"
if [ "$(wc -c <"$TMPD/profcap.yaml")" = 1048576 ] && [ "$(wc -c <"$TMPD/profover.yaml")" = 1048577 ]; then echo "PASS"; else echo "***SIZES WRONG***"; FAIL=$((FAIL+1)); fi
R "--profile, a profile exactly at the size cap"              0 --profile-path "$TMPD/profcap.yaml" --profile
R "--profile, a profile one byte over the size cap"           2 --profile-path "$TMPD/profover.yaml" --profile
R "--command, a profile one byte over the size cap"           2 --profile-path "$TMPD/profover.yaml" --command "nmap -sV 192.0.2.20"

echo; echo "## FILL_IN is caught from the one read of the profile, in every mode that validates"
sed 's/authorizing_party: "synthetic test fixture"/authorizing_party: "FILL_IN"/' "$PROF" >"$TMPD/fillin.yaml"
NARMS=$((NARMS+1)); printf '%-66s ' "precondition: FILL_IN fixture holds the placeholder once"
if [ "$(grep -c FILL_IN "$TMPD/fillin.yaml")" = 1 ]; then echo "PASS"; else echo "***FIXTURE NOT CHANGED***"; FAIL=$((FAIL+1)); fi
R "--profile, a FILL_IN placeholder"                          2 --profile-path "$TMPD/fillin.yaml" --profile
R "--addr-set, a FILL_IN placeholder in the profile"          2 --profile-path "$TMPD/fillin.yaml" --addr-set "$TMPD/good"
R "control: --addr-set, the same set, clean profile"          0 --profile-path "$PROF" --addr-set "$TMPD/good"

echo; echo "## screenshot-tool rule where the screenshot command holds its own address"
C 'gowitness scan file -f urls.txt 192.0.2.20'              2   # file form plus a literal: not the whole form, not an allowed one
C 'gowitness scan nmap -f scan.xml 192.0.2.20'              2   # a subcommand outside the allowed forms
C '/usr/bin/gowitness scan nmap -f scan.xml 192.0.2.20'     2   # path-qualified tool name
C 'gowitness -q scan single --url http://192.0.2.20/'       2   # an option before the allowed subcommand
C 'gowitness scan single --url http://192.0.2.20/ -q'       0   # control: the allowed form, option after it

echo; echo "## a target beside an exclusion"
C 'weirdtool 192.0.2.22 --exclude 192.0.2.21; nmap -sV 192.0.2.20' 0   # in-scope target, exclusion value, in-scope second command

echo; echo "## USAGE arms (exit 3, with a verdict line)"
R "--addr-set - with --command"                3 --profile-path "$PROF" --addr-set - --command "nmap 192.0.2.20"
R "--addr-set with --profile"                  3 --profile-path "$PROF" --addr-set - --profile
R "--addr-set with no value"                   3 --profile-path "$PROF" --addr-set
R "unknown flag"                               3 --profile-path "$PROF" --bogus-flag
R "--help is USAGE, never exit 0"              3 --help
R "--help --quiet still ends on the verdict"   3 --quiet --help

echo; echo "## internal error -> FAIL (2), never DENY's 1"
for mode in raise control; do
  python3 - "$GATE" "$PROF" "$TMPD/good" "$mode" >"$TMPD/o" 2>/dev/null <<'PY'
import importlib.util, sys
gate, prof, setf, mode = sys.argv[1:5]
spec = importlib.util.spec_from_file_location("roe_lint", gate)
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
if mode == "raise":
    def boom(*a, **k): raise RuntimeError("injected")
    m.evaluate_host = boom
sys.argv = ["roe-lint.py", "--profile-path", prof, "--addr-set", setf]
m._run()
PY
  rc=$?
  if [ "$mode" = raise ]; then record "in-process _run(): injected exception in evaluate_host" 2 $rc "$TMPD/o"
  else record "control: same harness, no injection" 0 $rc "$TMPD/o"; fi
done
# The same, through the script's real __main__ entry (runpy), so a regression
# in the entry-point wiring is caught too, not only in _run().
for mode in raise control; do
  python3 - "$GATE" "$PROF" "$TMPD/good" "$mode" >"$TMPD/o" 2>/dev/null <<'PY'
import os, runpy, sys
gate, prof, setf, mode = sys.argv[1:5]
if mode == "raise":
    def boom(*a, **k): raise RuntimeError("injected")
    os.read = boom   # reached only when the set is read, never at import
sys.argv = [gate, "--profile-path", prof, "--addr-set", setf]
runpy.run_path(gate, run_name="__main__")
PY
  rc=$?
  if [ "$mode" = raise ]; then record "__main__ entry: injected exception at run time" 2 $rc "$TMPD/o"
  else record "control: __main__ entry, no injection" 0 $rc "$TMPD/o"; fi
done

echo; echo "## label/exit parity table"
NARMS=$((NARMS+1)); printf '%-66s ' "LABELS == {0:PASS,1:DENY,2:FAIL,3:USAGE}"
python3 - "$GATE" <<'PY' >/dev/null 2>&1
import importlib.util, sys
spec = importlib.util.spec_from_file_location("roe_lint", sys.argv[1])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
want = {0: "PASS", 1: "DENY", 2: "FAIL", 3: "USAGE"}
ok = m.LABELS == want and (m.VERDICT_PASS, m.VERDICT_DENY, m.VERDICT_FAIL, m.VERDICT_USAGE) == (0, 1, 2, 3)
sys.exit(0 if ok else 1)
PY
if [ $? = 0 ]; then echo "PASS"; else echo "***MISMATCH***"; FAIL=$((FAIL+1)); fi

echo
echo "ADDRSET SMOKE: arms=$NARMS mismatches=$FAIL"
exit $FAIL

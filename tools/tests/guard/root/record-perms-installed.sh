#!/usr/bin/env bash
# Operator-run AFTER `sudo tools/guard/install.sh --manifest ...`, on a test
# machine, never on event morning. Arms the ownership limb of sw-verify's
# `record_perms` row (GEIGER GF-2, widened r7) against the REAL installed
# accounts, which no rootless fixture can reach: the harness suite covers the
# same limb with MAPPED subordinate uids (tools/tests/guard/verify/run.sh,
# control RECPERM), and that is where the directory-limb mutant is killed.
# What only this script can show is that the limb fires for the accounts the
# install actually creates, and that the installed record tree reads clean.
#
#   usage: sudo tools/tests/guard/root/record-perms-installed.sh
#          tools/tests/guard/root/record-perms-installed.sh --check-arithmetic
#
# SUCCESS SIGNAL (last line, on a correct guard):
#   SW-ROOT-RECPERM verdict=PASS arms=5 fail=0
#
# WHAT A MUTANT PRINTS. With the directory-ownership limb dropped from
# check_record_perms (`if not is_dir and _in_ranges(...)`), the installed tree
# still reads ok and the file-limb arm still fires, so exactly one arm fails:
#   FAIL dirs_agent_owned want=agent_owned got=ok
#   SW-ROOT-RECPERM verdict=FAIL arms=5 fail=1
# That mutant passes `sw-verify.py --selftest` with every coverage count
# intact (measured: selftest=ok rows/fail_rows/fail_variants/degraded_rows/
# value_arms all matching), which is why the limb needs an arm at all.
#
# NOTHING INSTALLED IS MODIFIED. Arm 1 reads the installed tree. The ownership
# arms run on a throwaway fixture under a fresh temporary directory, built by
# the product's own `--selftest-emit`, and that directory is removed on every
# exit path. No live file is chowned, chmod'ed or written.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
G=$(cd "$HERE/../../../guard" && pwd)
n=0; f=0
a() {  # a <name> <want> <got>
  n=$((n+1))
  if [ "$2" = "$3" ]; then echo "  ok   $1 ($3)"; else echo "  FAIL $1 want=$2 got=$3"; f=$((f+1)); fi
}
fin() { local v=PASS; [ "$f" -gt 0 ] && v=FAIL; echo "SW-ROOT-RECPERM verdict=$v arms=$n fail=$f"; [ "$f" = 0 ]; }

# tok <line> <key>: value of key=value, or __absent__ (the suite's own reader).
tok() {
  local v; v=$(printf '%s\n' "$1" | tr ' ' '\n' | sed -n "s/^$2=//p" | head -n 1)
  if printf '%s\n' "$1" | tr ' ' '\n' | grep -q "^$2="; then printf '%s' "$v"
  else printf '__absent__'; fi
}

# --check-arithmetic: run WITHOUT root, to prove this script's own accounting
# is right before anyone runs it as root. It replicates the accounting above
# against captured arm text rather than inspecting it: the install lane found
# two real miscounts that way, one of which would have printed a false
# mismatch on a correct guard.
if [ "${1:-}" = --check-arithmetic ]; then
  echo "== accounting replicated against captured arm text (no root, nothing installed read)"
  bad=0
  # `a` and `fin` must be called DIRECTLY, never in a command substitution:
  # a subshell would swallow every counter increment and the line would read
  # arms=0 fail=0 while arms printed. That is this harness's first finding and
  # it is why the printed text is captured through a file, not through $( ).
  TXT=$(mktemp); trap 'rm -f "$TXT"' EXIT
  for spec in "0:ok ok|ok ok|ok ok" "1:ok ok|agent_owned ok" "2:x y|p q" "0:"; do
    want_f=${spec%%:*}; rows=${spec#*:}
    n=0; f=0; : >"$TXT"
    if [ -n "$rows" ]; then
      IFS='|' read -r -a rr <<<"$rows"
      for r in "${rr[@]}"; do a arm "${r% *}" "${r#* }" >>"$TXT"; done
    fi
    line=$(fin 2>/dev/null | tail -n 1)
    pr_ok=$(grep -c '^  ok   ' "$TXT"); pr_fail=$(grep -c '^  FAIL ' "$TXT")
    got_n=$(tok "$line" arms); got_f=$(tok "$line" fail)
    got_v=$(tok "$line" verdict)
    exp_n=$(( pr_ok + pr_fail ))
    exp_v=PASS; [ "$want_f" != 0 ] && exp_v=FAIL
    if [ "$got_f" != "$want_f" ] || [ "$got_n" != "$exp_n" ] || [ "$got_f" != "$pr_fail" ] \
       || [ "$got_v" != "$exp_v" ]; then
      echo "  MISCOUNT rows=[$rows] line=[$line] printed_ok=$pr_ok printed_fail=$pr_fail expect_fail=$want_f expect_verdict=$exp_v"
      bad=$((bad+1))
    else
      echo "  ok   rows=[$rows] -> $line (printed ok=$pr_ok fail=$pr_fail)"
    fi
  done
  echo "ARITHMETIC miscounts=$bad"
  [ "$bad" = 0 ]; exit $?
fi

[ "$(id -u)" = 0 ] || { echo "SW-ROOT-RECPERM verdict=FAIL reason=not-root (sudo $0)"; exit 1; }

# The installed accounts, read from the guard's own table rather than spelled
# here, so a renamed account does not silently skip the arm.
AG=$(python3 -I -c '
import importlib.util, sys
spec = importlib.util.spec_from_file_location("swh", sys.argv[1] + "/swhost.py")
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
print(m.AGENT_CLIENT, "swsink" if "swsink" in m.ACCOUNTS else sorted(m.ACCOUNTS)[0])' "$G" 2>/dev/null)
AGENT=${AG%% *}; SINK=${AG##* }
AUID=$(id -u "$AGENT" 2>/dev/null); SUID=$(id -u "$SINK" 2>/dev/null)
if [ -z "$AUID" ] || [ -z "$SUID" ]; then
  echo "SW-ROOT-RECPERM verdict=FAIL reason=accounts_absent agent=$AGENT sink=$SINK (run install.sh first)"
  exit 1
fi
echo "== accounts: agent=$AGENT($AUID) sink=$SINK($SUID)"

# ---- arm 1: the installed record tree, READ ONLY -------------------------
L=$(/usr/local/sbin/sw-guard verify 2>&1 | grep -a '^SW-VERIFY ' | tail -n 1)
a installed_tree_clean ok "$(tok "$L" record_perms)"

# ---- arms 2-5: the ownership limb, on the real accounts, off to one side --
T=$(mktemp -d /var/tmp/sw-recperm-XXXXXXXX) || { echo "SW-ROOT-RECPERM verdict=FAIL reason=no_tmpdir"; exit 1; }
chmod 755 "$T"
trap 'rm -rf "$T"' EXIT INT TERM
python3 -I "$G/sw-verify.py" --selftest-emit "$T/fx" >"$T/emit.out" 2>&1
C=$T/fx/clean
if [ ! -s "$C/log/chain.jsonl" ]; then
  echo "  FAIL fixture_emit $(tail -n 1 "$T/emit.out" | head -c 80)"; f=$((f+1)); n=$((n+1)); fin; exit $?
fi
python3 -I - "$C/facts.json" "$AUID" <<'PY'
import json, sys
fj, u = sys.argv[1], int(sys.argv[2])
d = json.load(open(fj))
d.setdefault("walk", {})["agent_uid"] = u          # the owner limb reads this
d["walk"]["agent_gids"] = [u]
if "invariant" in d:
    d["invariant"]["agent_uids"] = [[u, u]]
json.dump(d, open(fj, "w"))
PY
DIRS="$C/log $C/state $C/spool"
g() { python3 -I "$G/sw-verify.py" --log-dir "$C/log" --state-dir "$C/state" --spool "$C/spool" \
        --ev-dir "$C/ev" --facts "$C/facts.json" 2>&1 | grep -a '^SW-VERIFY ' | tail -n 1; }
aof() { local d x c=0; for d in $DIRS; do for x in "$d"/*; do [ -f "$x" ] || continue
          [ "$(stat -c %u "$x")" = "$AUID" ] && c=$((c+1)); done; done; printf '%s' "$c"; }

# control: every record path owned by the sink account
chown -R "$SINK":"$SINK" $DIRS
a control_sink_owned ok "$(tok "$(g)" record_perms)"
# the isolating arm: DIRECTORIES owned by the agent account, every FILE still
# owned by the sink account, modes untouched. No file is agent-owned, so only
# the directory limb can account for the verdict.
chown "$AGENT":"$AGENT" $DIRS
a dirs_agent_owned agent_owned "$(tok "$(g)" record_perms)"
a dirs_arm_witness "0 $AUID $SUID" "$(aof) $(stat -c %u "$C/log") $(stat -c %u "$C/log/chain.jsonl")"
# the other limb: FILES owned by the agent account, directories not
chown "$SINK":"$SINK" $DIRS
for d in $DIRS; do chown "$AGENT":"$AGENT" "$d"/* 2>/dev/null; done
a files_agent_owned agent_owned "$(tok "$(g)" record_perms)"
fin

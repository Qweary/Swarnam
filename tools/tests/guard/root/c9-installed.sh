#!/usr/bin/env bash
# Operator-run AFTER `sudo tools/guard/install.sh --manifest ...` on a test
# machine (never on event morning). Read-mostly: it plants one short-lived
# process for the watchdog arm and kills it. Arms: T9-INSTALLED, T9-LAUNCH,
# SFIB8 (agent sees no operator process), S4-WATCHDOG (both verdicts),
# VIEW (declared paths visible in their views; an undeclared host /run path
# and the agent home seen from exec are hidden: both verdicts).
#   usage: sudo tools/tests/guard/root/c9-installed.sh <manifest-file>
#   success signal (last line): SW-ROOT-C9 verdict=PASS arms=<n> fail=0
[ "$(id -u)" = 0 ] || { echo "SW-ROOT-C9 verdict=FAIL reason=not-root"; exit 1; }
M=${1:?manifest file}
G=$(cd "$(dirname "$0")/../../../guard" && pwd)
n=0; f=0
a() { n=$((n+1)); if [ "$2" = 1 ]; then echo "  ok   $1"; else echo "  FAIL $1 ${3:-}"; f=$((f+1)); fi; }
# T9-INSTALLED: the install dir hashes to the manifest; an edited copy does not.
out=$(bash "$G/install.sh" --check-only --manifest "$M" 2>&1 | tail -n 1)
a "install set matches manifest" "$(printf '%s' "$out" | grep -q 'verdict=PASS' && echo 1 || echo 0)" "$out"
# T9-LAUNCH: sw-launch succeeds on the installed machine.
out=$(timeout 20 sw-launch --dry-run 2>&1 | tail -n 1)
a "sw-launch --dry-run on the installed machine" "$(printf '%s' "$out" | grep -q 'SW-LAUNCH' && ! printf '%s' "$out" | grep -q 'verdict=FAIL' && echo 1 || echo 0)" "$out"
# SFIB8: from the agent's launch view, no operator process is visible.
sleep 60 & OP=$!
seen=$(timeout 20 sw-launch -- sh -c "test -d /proc/$OP && echo 1 || echo 0" 2>/dev/null | tail -n 1)
a "agent view: operator process invisible" "$([ "$seen" = 0 ] && echo 1 || echo 0)" "seen=$seen"
a "operator view: the same process visible (check bites)" "$([ -d /proc/$OP ] && echo 1 || echo 0)"
kill $OP
# VIEW: each declared path is the SAME inode inside its view as on the host
# (sw-guard view-check measures it). Installed paths (swhost.py layout):
# exec workspace /var/lib/swarnam/swexec/work, agent home /var/lib/swarnam/agent,
# runner directory /run/swarnam/rn. The opposite arms name a path that is NOT
# declared for that view, so the same instrument must report it hidden.
vc() { sw-guard view-check "$@" 2>&1 | tail -n 1; }
vtok() { printf '%s\n' "$2" | tr ' ' '\n' | sed -n "s/^$1=//p" | head -n 1; }
out=$(vc)
a "view-check default set (workspace, agent home, runner dir): PASS hidden=0" "$([ "$(vtok verdict "$out")" = PASS ] && [ "$(vtok hidden "$out")" = 0 ] && [ "$(vtok agent_paths "$out")" = 2 ] && [ "$(vtok exec_paths "$out")" = 1 ] && echo 1 || echo 0)" "$out"
for spec in "agent:/var/lib/swarnam/agent" "agent:/run/swarnam/rn" "exec:/var/lib/swarnam/swexec/work"; do
  out=$(vc --"${spec%%:*}"-path "${spec#*:}" $([ "${spec%%:*}" = agent ] && echo --exec-path /var/lib/swarnam/swexec/work || echo --agent-path /var/lib/swarnam/agent))
  a "view-check: ${spec#*:} visible in the ${spec%%:*} view" "$([ "$(vtok verdict "$out")" = PASS ] && [ "$(vtok hidden "$out")" = 0 ] && echo 1 || echo 0)" "$out"
done
out=$(vc --agent-path /run/swarnam/sink --exec-path /var/lib/swarnam/swexec/work)
a "view-check: undeclared host /run path in the agent view: FAIL, named" "$([ "$(vtok verdict "$out")" = FAIL ] && [ "$(vtok first "$out")" = agent:/run/swarnam/sink ] && echo 1 || echo 0)" "$out"
out=$(vc --agent-path /var/lib/swarnam/agent --exec-path /var/lib/swarnam/agent)
a "view-check: agent home seen from exec: FAIL, named" "$([ "$(vtok verdict "$out")" = FAIL ] && [ "$(vtok first "$out")" = exec:/var/lib/swarnam/agent ] && echo 1 || echo 0)" "$out"
# TODO(launch working directory): no launch-stage working-directory arm here
# yet. The cure for the sw-launch --wd ordering (Shielding round-4 R4-1: the
# agent's cwd must be resolved inside the agent mount namespace, so a climb
# from cwd cannot reach a host /run socket) is pending an operator decision.
# When it is ruled, add the pair: climb from the launch cwd to a planted
# host /run socket gives ENOENT with the cure, OK with the old --wd form.
# S4-WATCHDOG: violations 0, then a planted outer-netns swexec process is counted.
out=$(sw-guard watchdog --once 2>&1 | tail -n 1)
a "watchdog --once on a clean host" "$(printf '%s' "$out" | grep -qE 'verdict=PASS' && echo 1 || echo 0)" "$out"
setpriv --reuid swexec --regid swexec --clear-groups sleep 30 & PL=$!
out=$(sw-guard watchdog --once 2>&1 | tail -n 1)
a "watchdog --once with a planted swexec process in the root netns: FAIL" "$(printf '%s' "$out" | grep -q 'verdict=FAIL' && echo 1 || echo 0)" "$out"
kill $PL 2>/dev/null
v=PASS; [ $f -gt 0 ] && v=FAIL
echo "SW-ROOT-C9 verdict=$v arms=$n fail=$f"
[ $f = 0 ]

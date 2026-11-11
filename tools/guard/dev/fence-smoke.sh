#!/usr/bin/env bash
# fence-smoke: author's rootless smoke of the runner's credential fence
# (sw-runner-fence.py, PROTOCOL 4b, cure of R-TR-1). The root arms of the
# INSTALLED runner are in tools/tests/guard/root/t6-tracer.sh (NOT EXECUTED
# by the author).
#
# Harness: a delegated systemd user scope, then an unprivileged user + mount
# namespace with the subordinate range mapped. ns uid 0 holds CAP_SETUID in
# that namespace, so a uid change the KERNEL allows can be put through the
# filter and every EPERM is shown to be the filter's by an opposite arm with
# no filter (or with the bound widened). The whole fence then runs as ns uid
# 1 with ambient SETUID/SETGID, the grant the unit gives the runner.
# Arms are in dev/fence-smoke.py; one line each:  ARM <name> want=<v> got=<v>
# This script compares want and got exactly and pins the arm total.
#   FENCE_SMOKE_PERTURB=<arm> / FENCE_SMOKE_SKIP=<arm>: watch the comparator
#   and the pin fail. FENCE_SMOKE_FENCE=<mutated copy of sw-runner-fence.py>
#   runs every arm against it (outsider mutants).
# Last line: FENCE-SMOKE verdict=PASS|FAIL arms=<n> mismatches=<n>
# Exit: 0 PASS, 1 FAIL, 3 harness could not start.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
PINNED_ARMS=51        # s4e3 detection-review F4 F8: +4; s4e4 D-MUT-A F09 +4, F11 +3, F15 +1, F16 +1

if [ "${FENCE_SMOKE_INNER:-}" != 1 ]; then
  me=$(id -un)
  su=$(awk -F: -v u="$me" '$1==u{print $2":"$3; exit}' /etc/subuid)
  sg=$(awk -F: -v u="$me" '$1==u{print $2":"$3; exit}' /etc/subgid)
  if [ -z "$su" ] || [ -z "$sg" ]; then echo "FENCE-SMOKE verdict=FAIL reason=no_subordinate_ids"; exit 3; fi
  wrap=()
  if command -v systemd-run >/dev/null && systemd-run --user --scope -q true 2>/dev/null; then
    wrap=(systemd-run --user --scope -q -p Delegate=yes --)
  fi
  out=$(FENCE_SMOKE_INNER=1 "${wrap[@]}" unshare --user \
    --map-users="0:$(id -u):1" --map-users="1:${su%%:*}:${su##*:}" \
    --map-groups="0:$(id -g):1" --map-groups="1:${sg%%:*}:${sg##*:}" \
    --mount -- "$0" "$@" 2>&1)
  prc=$?
  ARMS=0; BAD=0
  while IFS= read -r line; do
    case "$line" in
      "ARM "*)
        ARMS=$((ARMS + 1))
        want=${line#* want=}; want=${want%% got=*}
        got=${line##* got=}
        if [ "$want" = "$got" ]; then echo "$line ok"; else echo "$line MISMATCH"; BAD=$((BAD + 1)); fi ;;
      *) [ -n "$line" ] && echo "# $line" ;;
    esac
  done <<< "$out"
  if [ "$prc" -ne 0 ]; then
    echo "FENCE-SMOKE verdict=FAIL arms=$ARMS mismatches=$BAD reason=inner_exit:$prc"; exit 3
  fi
  if [ "$ARMS" -ne "$PINNED_ARMS" ]; then
    echo "FENCE-SMOKE verdict=FAIL arms=$ARMS mismatches=$BAD reason=arm_total:$ARMS!=$PINNED_ARMS"; exit 1
  fi
  V=PASS; [ "$BAD" -ne 0 ] && V=FAIL
  echo "FENCE-SMOKE verdict=$V arms=$ARMS mismatches=$BAD"
  [ "$V" = PASS ]; exit $?
fi

# ---------------------------------------------------------------- inner ---
mount --make-rprivate / 2>/dev/null
mount -t tmpfs fencesmoke /mnt || { echo "inner: no tmpfs"; exit 3; }
CG=/sys/fs/cgroup$(sed -n 's/^0:://p' /proc/self/cgroup)
FENCE_SMOKE_T=/mnt FENCE_SMOKE_CG="$CG" python3 -I "$HERE/fence-smoke.py" --inner

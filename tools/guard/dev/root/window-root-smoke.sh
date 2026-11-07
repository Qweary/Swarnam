#!/usr/bin/env bash
# window-root-smoke: the s4e3 engagement-window arms that need root. Operator-
# run (sudo); value-free; touches no Swarnam unit and no live table.
#
#   1. PID 1 timer mechanism: a TEST timer/service pair with the shipped
#      sw-window.timer's [Timer] settings (Persistent, WakeSystem, AccuracySec)
#      and the end supplied the way apply supplies it (a runtime drop-in with an
#      absolute OnCalendar), armed 5 s ahead: it must fire once, on time.
#      The shipped units must pass `systemd-analyze verify`.
#   2. Tier B with CAP_WAKE_ALARM (root): the ALARM clocks arm, and the label
#      says so (the units run without the capability and fall back; measured
#      rootless in dev/window-smoke.sh).
#   3. TFD_TIMER_CANCEL_ON_SET for real: clock_settime(CLOCK_REALTIME, now)
#      (a step of microseconds, the clock is not moved) makes the armed wall
#      timer read ECANCELED, which Timers.ready() reports as `cancelled`,
#      the event the runner and sink count in window_clock_disagree.
#      Failing arm: the same with CANCEL_ON_SET off reads nothing.
#
# One line per arm, then: SW-WINDOW-ROOT verdict=PASS|FAIL arms=<n> mismatches=<n>
set -u
[ "$(id -u)" = 0 ] || { echo "SW-WINDOW-ROOT verdict=FAIL reason=not_root (sudo $0)"; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
SRC=$(cd "$HERE/../.." && pwd)
ARMS=0; BAD=0
arm() { ARMS=$((ARMS+1))
  if [ "$2" = "$3" ]; then echo "ARM $1 want=$2 got=$3 ok"; else echo "ARM $1 want=$2 got=$3 MISMATCH"; BAD=$((BAD+1)); fi; }
W=$(mktemp -d /run/sw-window-rootsmoke.XXXXXX)
U=sw-window-rootsmoke-$$
cleanup() { systemctl stop "$U.timer" "$U.service" >/dev/null 2>&1
  rm -rf "/run/systemd/system/$U.timer" "/run/systemd/system/$U.service" "/run/systemd/system/$U.timer.d" "$W"
  systemctl daemon-reload; }
trap cleanup EXIT

echo "== 1 PID 1 timer"
for u in sw-window.service sw-window.timer; do sed "s#@GUARD@#$SRC#g" "$SRC/units/$u" > "$W/$u"; done
r=$(systemd-analyze verify "$W/sw-window.service" "$W/sw-window.timer" 2>&1 | grep -v 'Unit has no trigger\|lacks value setting' | grep -c .)
arm timer.shipped_units_verify 0 "$r"
printf '[Unit]\nDescription=window rootsmoke\n[Service]\nType=oneshot\nExecStart=/bin/sh -c "date +%%s >> %s/fired"\n' "$W" > "/run/systemd/system/$U.service"
grep -v '^Unit=' "$SRC/units/sw-window.timer" > "/run/systemd/system/$U.timer"
echo "Unit=$U.service" >> "/run/systemd/system/$U.timer"
mkdir -p "/run/systemd/system/$U.timer.d"
END=$(( $(date +%s) + 5 ))
printf '[Timer]\nOnCalendar=\nOnCalendar=%s UTC\n' "$(date -u -d "@$END" '+%Y-%m-%d %H:%M:%S')" > "/run/systemd/system/$U.timer.d/50-window.conf"
systemctl daemon-reload
systemctl start "$U.timer"; arm timer.armed active "$(systemctl is-active "$U.timer")"
for i in $(seq 40); do [ -s "$W/fired" ] && break; sleep 0.5; done
F=$(head -1 "$W/fired" 2>/dev/null || echo 0)
arm timer.fired_once 1 "$(grep -c . "$W/fired" 2>/dev/null || echo 0)"
arm timer.fired_on_time_within_2s 1 "$([ $((F - END)) -ge 0 ] && [ $((F - END)) -le 2 ] && echo 1 || echo 0)"

echo "== 2 and 3 Tier B with privilege"
out=$(python3 -I - "$SRC" <<'PY'
import sys, time, os, ctypes, select
sys.path.insert(0, sys.argv[1]); import swwindow as W
now = int(time.time())
tok = {"state": "OPEN", "end_wall": W.fmt_utc(now + 3600), "boot_id": W.boot_id(),
       "end_boot_ns": W.boottime_ns() + 3600 * 10 ** 9}
t = W.Timers(); fds = t.arm(tok)
print("LABEL", t.label())
class TS(ctypes.Structure):
    _fields_ = [("s", ctypes.c_long), ("ns", ctypes.c_long)]
libc = ctypes.CDLL(None, use_errno=True)
def step():
    x = time.time(); libc.clock_settime(0, ctypes.byref(TS(int(x), int((x % 1) * 1e9))))
step()
r, _, _ = select.select([t.wall_fd], [], [], 2)
print("CANCEL", t.ready(t.wall_fd) if r else "none", t.cancelled)
t2 = W.Timers(cancel_on_set=False); t2.arm(tok); step()
r, _, _ = select.select([t2.wall_fd], [], [], 1)
print("NOCANCEL", t2.ready(t2.wall_fd) if r else "none")
PY
)
echo "$out" | sed 's/^/  /'
arm tierb.alarm_clocks_with_cap boottime_alarm+realtime_alarm "$(sed -n 's/^LABEL //p' <<<"$out")"
arm tierb.clock_step_reads_ecanceled "cancelled 1" "$(sed -n 's/^CANCEL //p' <<<"$out")"
arm tierb.without_cancel_on_set_step_unseen none "$(sed -n 's/^NOCANCEL //p' <<<"$out")"

V=PASS; [ $BAD -eq 0 ] || V=FAIL
echo "SW-WINDOW-ROOT verdict=$V arms=$ARMS mismatches=$BAD"
[ $BAD -eq 0 ]

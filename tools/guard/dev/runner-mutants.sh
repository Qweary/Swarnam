#!/usr/bin/env bash
# runner-mutants: proves the runner-smoke arms bite. Each mutant is a copy of
# sw-runner.py with ONE control removed; the smoke is run against it and the
# named arm must come out MISMATCH. One line per mutant:
#   MUTANT <name> arm=<arm> got=MISMATCH|ok  bites|DOES-NOT-BITE
# Last line: RUNNER-MUTANTS verdict=PASS|FAIL mutants=<n> bite=<n>
# SW_COMMON (optional) is passed through to the smoke (a schema registry under
# test); ONLY=<name,...> runs a subset.
# A sw-ns.py mutant (mkn) or swcommon.py mutant (mkc) must also be shown to have LANDED: the smoke prints
# the sha256 of the copy the runner used, and it must be the mutant's and not
# the shipped file's, or the mutant reads got=NOT-LANDED and does not bite.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
mk() { # name old new [old new ...]   (each old must occur exactly once)
  local n=$1; shift
  _mk "$HERE/../sw-runner.py" "$W/$n.py" "$@"
}
# mkc: the same, applied to swcommon.py (WSOP, the workspace-op program the
# runner's children run, lives there since PROTOCOL 4b F1: one definition the
# runner, its spawner and verify share); passed to the smoke as SW_COMMON
mkc() {
  local n=$1; shift
  _mk "$HERE/../swcommon.py" "$W/$n.common.py" "$@"
}
# mkn: the same, applied to sw-ns.py (the exec-join wrapper); SW_NS
mkn() {
  local n=$1; shift
  _mk "$HERE/../sw-ns.py" "$W/$n.ns.py" "$@"
}
_mk() {
  python3 - "$@" <<'PY'
import sys
s = open(sys.argv[1]).read()
pairs = sys.argv[3:]
for old, new in zip(pairs[0::2], pairs[1::2]):
    assert s.count(old) == 1, "mutation anchor count %d: %s" % (s.count(old), old[:60])
    s = s.replace(old, new)
open(sys.argv[2], "w").write(s)
PY
  [ $? -eq 0 ] || { echo "RUNNER-MUTANTS verdict=FAIL reason=anchor_not_found:$(basename "$2")"; exit 1; }
}
# --- slice-1 controls (round 1)
mk no_refusal $'        if where is None:\n            return self._refuse_unwritable(c, verb, rid)' $'        if False:\n            pass'
mkc no_beneath 'RES = 0x01 | 0x02 | 0x04 | 0x08' 'RES = 0'
mk no_hold '            if self._hold(name, frame, reserve):' '            if False:'
mk no_spool '        if self.bytes + len(frame) > self.max:' $'        return False\n        if self.bytes + len(frame) > self.max:'
mk no_send_mark '        r.out.flush()                                   # a mark at each send (A6.1)' '        pass'
# --- round 2 controls
mk no_inline '"input_inline": C.b64(data) if n <= cap else None' '"input_inline": None'
mk no_input_class '        inp = cls == "in"' '        inp = False'
mk counter_rename '        line = C.canon({self.key: self.value})
        buf =' '        try:
            return write_durable(self.path, C.canon({self.key: self.value}) + b"\n")
        except OSError:
            self.failed += 1
            return
        line = C.canon({self.key: self.value})
        buf ='
mk no_held_refused_record '            self.record("refused", {"verb": verb[:16], "why": why}, req_id=rid, client=c.client)' '            pass'
mk sink_waited_per_record $'        sch = C.schema_for("runner", kind)\n        bad = C.validate_fields("runner", kind, fields)' $'        if self.queued():\n            self.drain(budget=60, timeout=self.cfg["sink_timeout_s"])\n        sch = C.schema_for("runner", kind)\n        bad = C.validate_fields("runner", kind, fields)'
mk unstored_kept_in_memory $'            if sg.data is not None:\n                self.cached -= sg.len' $'            if sg.data is not None and sg.stored:\n                self.cached -= sg.len' \
   '                    if sg.data is not None:        # F2: stored or not' '                    if sg.data is not None and sg.stored:'
mk no_read_owner $'        r = self._own(c, fr.get("req_id"))\n        if r is None:\n            return\n        stream = fr.get("stream", "out")' $'        r = self.reqs.get(fr.get("req_id"))\n        if r is None:\n            return self.send(c, {"t": "err/1", "why": "unknown_req"})\n        stream = fr.get("stream", "out")'
mk no_principal_clients '        if p not in self.cfg["principals"] or c.client not in self.cfg["_principal_clients"][p]:' '        if p not in self.cfg["principals"]:'
mk spawn_error_escapes $'        except Exception as e:\n            log("spawn failed %s: %s: %s"' $'        except ZeroDivisionError as e:\n            log("spawn failed %s: %s: %s"'
mk limits_silent $'                except OSError:\n                    failed += 1' $'                except OSError:\n                    pass'
mk ws_synchronous $'        else:\n            self._ws_start(op)' $'        else:\n            self._ws_start(op)\n            while op in self.ws_live:\n                time.sleep(0.01)\n                self._ws_event(op, "poll")'
mk no_controller_enable '        self.limits_ctl = self._enable_controllers() if self.limits else "unset"' '        self.limits_ctl = "ok"'
mkc call_window_until_end '        os.write(2, b"SWOP-EOF\n")      # the response is complete: the call window closes (N-R3-1)' '        pass'
# --- s4e6: exec-join must never write its own failure into the request's stream
# or exit with it. Two changes, because the forward only fails after the reap
# and the shipped order never forwards then: the old order (reap, THEN let the
# held signals in; the sleep keeps the wrapper alive for the runner's close
# sweep) and a forward failure that is raised instead of dropped. The session
# close then records a traceback and rc 1 on every run, not on a lost race.
mkn ns_fwd_traceback \
  $'        except OSError:              # exec-join forward: never raised into the stream\n            pass' \
  $'        except OSError:              # exec-join forward: never raised into the stream\n            raise' \
  $'    signal.pthread_sigmask(signal.SIG_UNBLOCK, EXEC_JOIN_FWD)\n    os.waitid(os.P_PID, child, os.WEXITED | os.WNOWAIT)\n    signal.pthread_sigmask(signal.SIG_BLOCK, EXEC_JOIN_FWD)\n    _, status = os.waitpid(child, 0)' \
  $'    _, status = os.waitpid(child, 0)\n    signal.pthread_sigmask(signal.SIG_UNBLOCK, EXEC_JOIN_FWD)\n    time.sleep(0.5)'
# the command must not inherit the interpreter's ignored SIGPIPE / SIGXFSZ
mkn ns_sigpipe_ignored \
  '            signal.signal(signal.SIGPIPE, signal.SIG_DFL)             # exec-join child: SIGPIPE default' '            pass' \
  '            signal.signal(signal.SIGXFSZ, signal.SIG_DFL)             # exec-join child: SIGXFSZ default' '            pass'
# a START with a cwd must not run a second interpreter between exec-join and
# the command: the old constructor line (the WSOP `cd` hop) put back
mkc cwd_hop_restored \
  '    return [CWD_TAIL, os.fsdecode(cwd), "--"] + sh          # START cwd: resolved inside exec-join' \
  '    return ["python3", "-I", "-c", WSOP, "cd", _cfg(cfg, "workspace"), os.fsdecode(cwd), "--"] + sh'
COMMON_SHIPPED=$(sha256sum < "$HERE/../swcommon.py" | cut -c1-64)
NS_SHIPPED=$(sha256sum < "$HERE/../sw-ns.py" | cut -c1-64)
N=0; B=0
for pair in no_refusal:refused.run_exit no_beneath:k5.put_symlink_escape_refused \
            no_hold:held.end_landed no_spool:sinkdown.command_ran no_send_mark:session.marks_at_send \
            no_inline:b1.send_inline_after_quota no_input_class:b1.over_cap_stdin_stored \
            counter_rename:d1.gap_file_matches_on_full_store no_held_refused_record:d8.refused_record_carries_req_id \
            sink_waited_per_record:f1.next_requests_under_1s unstored_kept_in_memory:f2.rss_growth_bounded \
            no_read_owner:own.other_client_read_refused no_principal_clients:sf7.relay_run_refused \
            spawn_error_escapes:sf4.spawn_failed_end limits_silent:sf6.unapplied_counted \
            ws_synchronous:n4.status_while_put_frozen_under_1s no_controller_enable:p45.runner_enables_controllers \
            call_window_until_end:nr31.sequential_calls_not_ambiguous \
            ns_fwd_traceback:session.segments_bytes ns_sigpipe_ignored:exec.sigpipe_sigxfsz_default \
            cwd_hop_restored:exec.sigpipe_sigxfsz_default_cwd; do
  m=${pair%%:*}; a=${pair#*:}
  if [ -n "${ONLY:-}" ] && ! tr , '\n' <<<"$ONLY" | grep -qx "$m"; then continue; fi
  N=$((N+1))
  landed=
  if [ -f "$W/$m.common.py" ]; then
    out=$(SW_COMMON="$W/$m.common.py" timeout 900 "$HERE/runner-smoke.sh" 2>&1)
    want=$(sha256sum < "$W/$m.common.py" | cut -c1-64)
    have=$(sed -n 's/^SW-COMMON-OVERRIDE landed_sha256=//p' <<<"$out" | head -1)
    if [ "$have" = "$want" ] && [ "$want" != "$COMMON_SHIPPED" ]; then landed=" landed_sha256=${have:0:16} shipped_sha256=${COMMON_SHIPPED:0:16}"
    else landed=NOT-LANDED; fi
  elif [ -f "$W/$m.ns.py" ]; then
    out=$(SW_NS="$W/$m.ns.py" timeout 900 "$HERE/runner-smoke.sh" 2>&1)
    want=$(sha256sum < "$W/$m.ns.py" | cut -c1-64)
    have=$(sed -n 's/^SW-NS-OVERRIDE landed_sha256=//p' <<<"$out" | head -1)
    if [ "$have" = "$want" ] && [ "$want" != "$NS_SHIPPED" ]; then landed=" landed_sha256=${have:0:16} shipped_sha256=${NS_SHIPPED:0:16}"
    else landed=NOT-LANDED; fi
  else
    out=$(SW_RUNNER="$W/$m.py" timeout 900 "$HERE/runner-smoke.sh" 2>&1)
  fi
  got=$(grep "^ARM $a " <<<"$out" | head -1 | awk '{print $NF}')
  if [ "$landed" = NOT-LANDED ]; then got=NOT-LANDED; landed=; fi
  if [ "$got" = MISMATCH ]; then B=$((B+1)); r=bites; else r=DOES-NOT-BITE; fi
  echo "MUTANT $m arm=$a got=${got:-absent} $r$landed ($(tail -1 <<<"$out"))"
done
V=PASS; [ $B -eq $N ] || V=FAIL
echo "RUNNER-MUTANTS verdict=$V mutants=$N bite=$B"

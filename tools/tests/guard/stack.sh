# shellcheck shell=bash
# The first composite (design 11 step 3): filtered namespaces, the sink and
# the runner, all rootless inside the harness, so T4 and T7 arms drive the
# real `sw` client against a fixture target. Source after lib.sh, bind.sh and
# harness.sh, inside harness_reexec.
#
# BINDING (runner config keys): the runner's config is not in PROTOCOL.md or
# --help; its key names were bound from the runner's config schema block
# (CFG_KEYS and the channel row keys) and nothing else. Change them here only.
#
#   stack_up <T> [runner-config-overrides-json]   sets ST WS STORE RSOCK SSOCK L CG
#                         ($T/cg.ctl: the scope's subtree_control after leafify)
#   sink_stop / sink_restart                      the sink alone (spool arms)
#   runner_restart [overrides-json]               a fresh runner on the same store
#   swc <args...>         `sw` as the agent uid (swarnam); prints its output
#   swr <args...>         `sw` as the relay uid (swrelay)
#   chain_count <kind>    lines of <kind> in the sink chain (renders a number)
#   spool_count           files in the runner spool (renders a number)
#   stack_verify <tag> [extra]   verify on the live stores; $T/<tag>.out/.rc

stack_up() {
  T=$1; local ov=${2:-'{}'}
  CG=$(harness_cgroup); [ -n "$CG" ] || { echo "STACK no delegated cgroup"; return 3; }
  CGREL=${CG#/sys/fs/cgroup}
  # Harness processes into a leaf, +pids +memory on the scope, so the runner
  # can hand both controllers to its request parent (P4-5, S-FIB-3).
  harness_cg_leafify >"$T/cg.ctl" 2>&1
  mkdir -p "$CG/runner" "$CG/requests" "$CG/sink"
  chmod 711 "$T"
  harness_world >/dev/null 2>&1 || { echo "STACK world"; return 3; }
  GEN_PRIOR=$T/prior.json; export GEN_PRIOR; gen_prior "$GEN_PRIOR" >/dev/null 2>&1
  gen_run "$FX/site-direct.yaml" "$FX/profile-clean.yaml" "$T/gen" - >"$T/gen.out" 2>&1 \
    || { echo "STACK gen $(tail -n 1 "$T/gen.out" | head -c 80)"; return 3; }
  cp "$(gen_script "$T/gen")" "$T/rs.nft"
  # The exec view privatizes /tmp, /var/tmp and /dev/shm, so a workspace under
  # any of them is shadowed inside exec (measured: exec-join --cwd fails with
  # FileNotFoundError). Put the namespace run dir and workspace on a tmpfs
  # mounted at /srv in this harness's own mount namespace.
  mountpoint -q /srv || mount -t tmpfs -o mode=755 gsws /srv || { echo "STACK srv tmpfs"; return 3; }
  ST=/srv/gs-$$/run; mkdir -p "$(dirname "$ST")"
  ns_up "$ST" "$FX/site-direct.yaml" "$T/rs.nft" >"$T/up.out" 2>&1 \
    || { echo "STACK ns $(grep -a verdict=FAIL "$T/up.out" | tail -n 1 | head -c 80)"; return 3; }
  WS=$(dirname "$ST")/ws-$(basename "$ST")
  L=$T/log; STORE=$T/store; SSOCK=$T/ss/sink.sock; RSOCK=$T/rs/runner.sock
  mkdir -p "$L" "$STORE" "$T/ss" "$T/rs" "$T/bin"; chmod 755 "$T/ss" "$T/rs" "$T/bin"
  chmod 700 "$L"                       # the installed mode: no group or other write (record_perms)
  cat >"$T/sink.json" <<EOF
{"necromancer_id": "gs-necro1", "machine_label": "gs-laptop1", "swarm": "swarnam",
 "launch_session": "gs-session1", "feed_argv": "digest", "hb_s": 30, "reserve_bytes": 0,
 "writers": [{"name": "runner", "uid": 0, "cgroup": "$CGREL/runner"}]}
EOF
  sink_restart || { echo "STACK sink $(tail -n 1 "$T/sink.out")"; return 3; }
  python3 - "$T/runner.json" "$ov" <<PY
import json, sys
cfg = {"socket": "$RSOCK", "sink_socket": "$SSOCK", "store": "$STORE", "ns_run": "$ST",
       "workspace": "$WS", "req_parent": "$CG/requests",
       "principals": {"swexec": {"uid": $GS_UID_EXEC, "gid": $GS_UID_EXEC}},
       "clients": {"swarnam": $GS_UID_AGENT, "swrelay": $GS_UID_RELAY},
       "channels": {"mcp": {"principal": "swexec", "host": "127.0.0.1", "port": 5099,
                            "clients": ["swrelay"], "timeout_s": 30}},
       "mode": "DIRECT", "sink_timeout_s": 2}
cfg.update(json.loads(sys.argv[2]))
json.dump(cfg, open(sys.argv[1], "w"))
PY
  runner_restart || { echo "STACK runner $(tail -n 2 "$T/runner.out" | head -c 160)"; return 3; }
  cp "$SW_GUARD_DIR/sw" "$SW_GUARD_DIR/swcommon.py" "$T/bin/"; chmod 755 "$T/bin/sw"; chmod 644 "$T/bin/swcommon.py"
  return 0
}

sink_stop() { [ -n "${SINKPID:-}" ] && kill "$SINKPID" 2>/dev/null; wait "$SINKPID" 2>/dev/null; SINKPID=; rm -f "$SSOCK"; }
sink_restart() {
  sink_stop
  SINKPID=$(cg_spawn sink env OUTF="$T/sink.out" bash -c 'exec >>"$OUTF" 2>&1; exec "$@"' _ \
    python3 "$SW_SINKD" --config "$T/sink.json" --log-dir "$L" --socket "$SSOCK" --socket-mode 0666 --max-seconds 900)
  local i; for i in $(seq 1 50); do [ -S "$SSOCK" ] && return 0; sleep 0.1; done; return 1
}
runner_stop() { [ -n "${RUNPID:-}" ] && kill "$RUNPID" 2>/dev/null; local i; for i in $(seq 1 50); do [ -d "/proc/$RUNPID" ] || break; sleep 0.1; done; RUNPID=; rm -f "$RSOCK"; }
runner_restart() {
  [ -n "${1:-}" ] && python3 - "$T/runner.json" "$1" <<'PY'
import json, sys
c = json.load(open(sys.argv[1])); c.update(json.loads(sys.argv[2])); json.dump(c, open(sys.argv[1], "w"))
PY
  runner_stop
  RUNPID=$(cg_spawn runner env OUTF="$T/runner.out" bash -c 'exec >>"$OUTF" 2>&1; exec "$@"' _ \
    python3 "$SW_GUARD_DIR/sw-runner.py" --config "$T/runner.json")
  local i; for i in $(seq 1 80); do [ -S "$RSOCK" ] && return 0; [ -d "/proc/$RUNPID" ] || return 1; sleep 0.1; done; return 1
}
stack_down() { runner_stop; sink_stop; ns_down "$ST" >/dev/null 2>&1; harness_teardown; }

swc() { setpriv --reuid "$GS_UID_AGENT" --regid "$GS_UID_AGENT" --clear-groups env SW_RUNNER_SOCK="$RSOCK" python3 "$T/bin/sw" "$@"; }
swr() { setpriv --reuid "$GS_UID_RELAY" --regid "$GS_UID_RELAY" --clear-groups env SW_RUNNER_SOCK="$RSOCK" python3 "$T/bin/sw" "$@"; }
chain_count() { python3 - "$L/chain.jsonl" "$1" <<'PY'
import json, sys
n = 0
try:
    for ln in open(sys.argv[1]):
        try:
            if json.loads(ln)["proj"].get("kind") == sys.argv[2]:
                n += 1
        except (ValueError, KeyError):
            pass
except OSError:
    pass
print(n)
PY
}
# chain_field <kind> <dotted> [nth-from-end]: a field of the last (or nth last) <kind> line
chain_field() { python3 - "$L/chain.jsonl" "$1" "$2" "${3:-1}" <<'PY'
import json, sys
rows = []
for ln in open(sys.argv[1]):
    try:
        o = json.loads(ln)
    except ValueError:
        continue
    if o["proj"].get("kind") == sys.argv[2]:
        rows.append(o)
if len(rows) < int(sys.argv[4]):
    print("__absent__"); sys.exit()
o = rows[-int(sys.argv[4])]
for p in sys.argv[3].split("."):
    if isinstance(o, dict) and p in o:
        o = o[p]
    else:
        print("__absent__"); sys.exit()
print(o if isinstance(o, str) else json.dumps(o))
PY
}
spool_count() { find "$STORE/spool" -maxdepth 1 -type f -name '*.frame' 2>/dev/null | wc -l; }
stack_verify() {
  local tag=$1; shift
  python3 "$SW_VERIFY" --log-dir "$L" --state-dir "$STORE/state" --spool "$STORE/spool" "$@" >"$T/$tag.out" 2>&1
  echo $? >"$T/$tag.rc"
}

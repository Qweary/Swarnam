# shellcheck shell=bash
# BINDING POINTS for the guard test suite: the ONE place that knows how to
# invoke the code under test. Every arm calls these functions; no arm spells
# a tool's flags itself. If an interface differs from what is written here,
# change this file only.
#
# Written from the design's stated interfaces (S4E-DESIGN.md r3 sections
# 4.1, 5.1, 5.4, 5.9, 10, 11 and the addendum), before the code existed.
# Each function is marked with the design text it binds to and with
# "BIND:" where the exact flag spelling is an assumption to be checked
# against tools/guard/PROTOCOL.md and each tool's --help.
#
# Environment overrides (so a FAIL arm can be aimed at a mutated build):
#   SW_GUARD_DIR   directory holding the guard tools (default tools/guard)
#   SW_GEN, SW_SINKD, SW_VERIFY, SW_NS   individual tool paths

GS_ROOT=${GS_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}
REPO=${REPO:-$(cd "$GS_ROOT/../../.." && pwd)}
SW_GUARD_DIR=${SW_GUARD_DIR:-$REPO/tools/guard}
SW_GEN=${SW_GEN:-$SW_GUARD_DIR/sw-guard-gen.py}
SW_SINKD=${SW_SINKD:-$SW_GUARD_DIR/sw-sinkd.py}
SW_VERIFY=${SW_VERIFY:-$SW_GUARD_DIR/sw-verify.py}
SW_NS=${SW_NS:-$SW_GUARD_DIR/sw-ns.py}
SW_TEMPLATE=${SW_TEMPLATE:-$SW_GUARD_DIR/site.yaml.template}
SW_PROTOCOL=${SW_PROTOCOL:-$SW_GUARD_DIR/PROTOCOL.md}
ROE_LINT=${ROE_LINT:-$REPO/tools/roe-lint.py}
FX=${FX:-$GS_ROOT/fixtures}

# Verdict-line prefixes, from the design text.
GEN_PREFIX="SW-GEN "          # section 10: "SW-GEN verdict=PASS ..."
VERIFY_PREFIX="SW-VERIFY "    # section 5.9
SINK_PREFIX="SW-SINK"         # BIND: sink start line prefix (not named in design)

# ---------------------------------------------------------------- C1 gen
# gen_run <site> <profile> <out-script> [jumpbox-addrs-file|-] [extra...]
# Design 4.1: roe-lint's own load_profile/build_policy; jumpbox addresses as
# preflight reported them; FAIL gives no script.
# BOUND (sw-guard-gen.py gen --help): gen --site --profile --out --jumpbox-addrs.
gen_run() {
  local site=$1 prof=$2 out=$3 jb=${4:--}; shift 4 2>/dev/null || shift $#
  local a=(gen --site "$site" --profile "$prof" --out "$out")
  [ "$jb" != - ] && a+=(--jumpbox-addrs "$jb")
  [ -n "${GEN_PRIOR:-}" ] && a+=(--prior "$GEN_PRIOR")
  python3 "$SW_GEN" "${a[@]}" "$@"
}
# BOUND: --out is a DIRECTORY; the nft script is <out>/ruleset.nft, with
# plan.json and the DNS instance configs beside it.
gen_script() { printf '%s/ruleset.nft' "$1"; }
# gen_prior <file>: record prior state (design 4.1 "Prior state"); apply needs it.
gen_prior() { python3 "$SW_GEN" prior --out "$1"; }
# BIND: how the generator is pointed at a different roe-lint copy so the
# "roe-lint digest unchanged" arm can mutate it. BOUND: --roe-lint <path>
# plus --expect-roe-digest <sha256> (the manifest digest).
GEN_ROE_LINT_FLAG=${GEN_ROE_LINT_FLAG:---roe-lint}
# BIND: nft set/chain naming the structure checks read from `nft -j list
# ruleset` after loading the script into a scratch netns. Regexes, so a
# different but principal-keyed naming still binds.
GEN_EXEC_ALLOW_SET_RE=${GEN_EXEC_ALLOW_SET_RE:-allow}
GEN_DENY_SET_RE=${GEN_DENY_SET_RE:-deny}
GEN_COMP_SET_RE=${GEN_COMP_SET_RE:-comp}
GEN_PRINCIPAL_RE=${GEN_PRINCIPAL_RE:-swexec|exec}
GEN_AGENT_RE=${GEN_AGENT_RE:-agent|swarnam}
GEN_INFRA_SET_RE=${GEN_INFRA_SET_RE:-infra}   # E4-A declared set (addendum C.6)

# ---------------------------------------------------------------- C2 sink
# sink_start <logdir> <socket> <admit-spec...>
# Design 5.4 + S-FIB-5/FIB-R3-1: writers admitted by exact (uid, leaf cgroup).
# B3: identity (necromancer, minion) stamped by the sink from launch state.
# BIND: --dir, --socket, --admit <writer>=<uid>:<cgroup-path>,
#       --necromancer-id, --minion. Runs in the foreground; caller backgrounds.
sink_start() {
  local dir=$1 sock=$2; shift 2
  local a=(--dir "$dir" --socket "$sock" --necromancer-id gs-necro1
           --minion swarnam/gs-laptop1/gs-session1)
  local s; for s in "$@"; do a+=(--admit "$s"); done
  exec python3 "$SW_SINKD" "${a[@]}"
}
# BIND: chain file name inside <logdir> (design 5.5 "chain file").
SINK_CHAIN_GLOB=${SINK_CHAIN_GLOB:-chain*}
# BIND: per-writer state file (A5.3, FIB-A-6) glob inside <logdir>.
SINK_STATE_GLOB=${SINK_STATE_GLOB:-state/*}

# ---------------------------------------------------------------- C5 verify
# verify_run <logdir> [extra...]; rc 0 PASS, 2 DEGRADED, 1 FAIL (5.9).
# BIND: --dir.
verify_run() { local d=$1; shift; python3 "$SW_VERIFY" --dir "$d" "$@"; }
# verify_selftest [fixture-root]; design 5.9: three bundled fixtures, in order.
# BIND: --selftest, and --selftest-fixtures <dir> to aim it at a mutated set.
verify_selftest() {
  if [ -n "${1:-}" ]; then python3 "$SW_VERIFY" --selftest --selftest-fixtures "$1"
  else python3 "$SW_VERIFY" --selftest; fi
}
# BIND: verify reads the holder's uid_map/gid_map (P4-7). Assumed flags.
VERIFY_UIDMAP_FLAG=${VERIFY_UIDMAP_FLAG:---uid-map}
VERIFY_GIDMAP_FLAG=${VERIFY_GIDMAP_FLAG:---gid-map}

# ---------------------------------------------------------------- C3 ns
# Design 3 + A1: exec holder (user, mount, net, PID; reaper as PID 1), agent
# namespace, veths, marks, blackhole, split DNS, prior forwarding.
# BOUND (sw-ns.py <sub> --help, `sw-ns.py contract`): up --run --uid --gid
# --workspace --subuid START:COUNT (up also brings the links and policy rules
# up); load --run --ruleset; dns-up --run --internet-interface --upstream --zone Z=ADDR;
# exec-join --run --uid --gid -- argv; down --run. The agent namespace is
# pinned at <run>/ns/agent/net; the agent runs there as GS_UID_AGENT.
NS_SUBUID=${NS_SUBUID:-2000:1000}   # exec subordinate range (inner uids; AF2)
ns_up() {  # ns_up <run> <site> <ruleset> [extra up args] -> rc of the first failing step
  # extra args (BOUND, sw-ns.py up --help): --agent-home, --agent-rw, --runner-dir
  local run=$1 site=$2 rs=$3 ws; ws=$(dirname "$run")/ws-$(basename "$run"); shift 3
  mkdir -p "$ws" && chown "$GS_UID_EXEC:$GS_UID_EXEC" "$ws" && chmod 700 "$ws"
  chmod 711 "$(dirname "$run")" 2>/dev/null
  python3 "$SW_NS" up --run "$run" --uid "$GS_UID_EXEC" --gid "$GS_UID_EXEC" \
    --workspace "$ws" --subuid "$NS_SUBUID" "$@" || return $?
  python3 "$SW_NS" load --run "$run" --ruleset "$rs" || return $?
  return 0
}
# dns-up runs each instance as its own account (SF1: never uid 0); in the
# harness those are mapped second uids. BOUND: --{agent,exec}-dns-{uid,gid}.
GS_UID_DNS_AGENT=${GS_UID_DNS_AGENT:-1005}; GS_UID_DNS_EXEC=${GS_UID_DNS_EXEC:-1006}
# dns-up requires --internet-interface (s4e7: the fence pins its accepts to
# it); ns_dns's 4th argument, default the harness internet veth gsinet0.
ns_dns()   { python3 "$SW_NS" dns-up --run "$1" --internet-interface "${4:-gsinet0}" --upstream "$2" --zone "$3" \
               --agent-dns-uid "$GS_UID_DNS_AGENT" --agent-dns-gid "$GS_UID_DNS_AGENT" \
               --exec-dns-uid "$GS_UID_DNS_EXEC" --exec-dns-gid "$GS_UID_DNS_EXEC"; }
# ns_dns_plan <run> <plan.json>: dns-up with the generator-derived arguments
# (PROTOCOL 11: plan.json dns.sw_ns_dns_up_args: upstreams, forward zones,
# derived reverse zones, agent refuse zones), plus the instance accounts.
ns_dns_plan() {
  local a; mapfile -t a < <(python3 -c 'import json,sys; print("\n".join(json.load(open(sys.argv[1]))["dns"]["sw_ns_dns_up_args"]))' "$2")
  python3 "$SW_NS" dns-up --run "$1" "${a[@]}" \
    --agent-dns-uid "$GS_UID_DNS_AGENT" --agent-dns-gid "$GS_UID_DNS_AGENT" \
    --exec-dns-uid "$GS_UID_DNS_EXEC" --exec-dns-gid "$GS_UID_DNS_EXEC"
}
ns_down()  { python3 "$SW_NS" down --run "$1"; }
ns_exec()  { local st=$1; shift; python3 "$SW_NS" exec-join --run "$st" --uid "$GS_UID_EXEC" --gid "$GS_UID_EXEC" -- "$@"; }
ns_agent() { local st=$1; shift; nsenter --net="$st/ns/agent/net" setpriv --reuid "$GS_UID_AGENT" --regid "$GS_UID_AGENT" --clear-groups -- "$@"; }
# ns_agent_view: the agent uid in the agent net AND mount namespaces (the view
# sw-launch builds). No --wd: nsenter would open it in the CALLER's mount
# namespace (Shielding R4-1); setns into the mount ns puts cwd at its root.
# Path arms use absolute paths only.
ns_agent_view() { local st=$1; shift; nsenter --net="$st/ns/agent/net" --mount="$st/ns/agent/mnt" setpriv --reuid "$GS_UID_AGENT" --regid "$GS_UID_AGENT" --clear-groups -- "$@"; }
ns_status(){ python3 "$SW_NS" status --run "$1"; }
ns_apply() { python3 "$SW_NS" load --run "$1" --ruleset "$2"; }
ns_holder_pid() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["holders"]["swexec"]["holder_pid"])' "$1/state.json" 2>/dev/null; }
NS_EXEC_VETH=${NS_EXEC_VETH:-sw-ex0}
NS_AGENT_VETH=${NS_AGENT_VETH:-sw-ag0}

bind_have() { [ -e "$1" ]; }

#!/usr/bin/env bash
# Operator-run, READ-ONLY: checks the real-root preconditions the rootless
# suite cannot see (design 7: "Only the kernel process-event feed and
# conntrack events need real root"). Changes nothing on the host.
#   usage: sudo tools/tests/guard/root/host-preconditions.sh
#   success signal (last line): SW-ROOT-PRE verdict=PASS checks=<n> fail=0
[ "$(id -u)" = 0 ] || { echo "SW-ROOT-PRE verdict=FAIL reason=not-root"; exit 1; }
n=0; f=0
c() { n=$((n+1)); if eval "$2" >/dev/null 2>&1; then echo "  ok   $1"; else echo "  FAIL $1"; f=$((f+1)); fi; }
cfg=/boot/config-$(uname -r)
c "kernel proc connector (CONFIG_PROC_EVENTS=y)"  "grep -q '^CONFIG_PROC_EVENTS=y' '$cfg'"
c "nft socket expression (CONFIG_NFT_SOCKET)"     "grep -qE '^CONFIG_NFT_SOCKET=(y|m)' '$cfg'"
c "SO_PEERPIDFD kernel (>= 6.5)"                  "[ \"\$(uname -r | awk -F. '{print \$1*100+\$2}')\" -ge 605 ]"
c "unprivileged user namespaces enabled"          "[ \"\$(sysctl -n kernel.unprivileged_userns_clone 2>/dev/null || echo 1)\" = 1 ]"
c "conntrack event feed readable as root"         "timeout 2 conntrack -E -o timestamp >/dev/null; [ \$? -eq 124 ]"
c "bpftrace present (s4e3 tracer)"                "command -v bpftrace"
c "unbound present (exec DNS instance)"           "command -v unbound"
c "cgroup v2 unified hierarchy"                   "[ -f /sys/fs/cgroup/cgroup.controllers ]"
v=PASS; [ $f -gt 0 ] && v=FAIL
echo "SW-ROOT-PRE verdict=$v checks=$n fail=$f"
[ $f = 0 ]

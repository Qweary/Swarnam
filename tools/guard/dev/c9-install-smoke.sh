#!/usr/bin/env bash
# c9-install-smoke: author's rootless smoke of C9's install refusals (F24),
# the manifest (clean-tree, hidden-change flags), staging with copy-verify,
# and sw-launch's refusals and unit properties (S-FIB-8, SF1, no login shell).
# Not the T9 suite (the test author owns tools/tests/guard/).
#
# Builds a SCRATCH git repo from explicitly named paths only (the guard files
# and roe-lint; nothing else of the checkout is copied, no .git is copied). It
# lives directly under $HOME, because the refusal under test rejects any
# ancestor writable by another uid and /tmp is world-writable (one arm shows
# exactly that). Removed at exit.
#
# Every control shows both verdicts. One line per arm:
#   ARM <name> want=<v> got=<v> ok|MISMATCH
# Last line: C9-INSTALL-SMOKE verdict=PASS|FAIL arms=<n> mismatches=<n>
set -u
umask 022
HERE=$(cd "$(dirname "$0")" && pwd)
SRC=$(cd "$HERE/.." && pwd)
TOOLS=$(cd "$SRC/.." && pwd)
ARMS=0; BAD=0
arm() { ARMS=$((ARMS+1))
  if [ "$2" = "$3" ]; then echo "ARM $1 want=$2 got=$3 ok"; else echo "ARM $1 want=$2 got=$3 MISMATCH"; BAD=$((BAD+1)); fi; }
v() { grep -o 'verdict=[A-Z]*' <<<"$1" | tail -1 | cut -d= -f2; }
reason() { grep -o 'reason=[a-z_]*' <<<"$1" | head -1 | cut -d= -f2; }
tok_acc() { grep -o 'accounts=[0-9]*' <<<"$1" | tail -1 | cut -d= -f2; }
tokv() { grep -o "$2=[^ ]*" <<<"$1" | tail -1 | cut -d= -f2; }
# cnt0 OUT DONE_RE GREP_ARGS...: a count for an arm that wants 0. A producer
# that crashed prints nothing to match, so a bare `grep -c` of its output reads
# 0 and the arm would say ok on a crash. Here the count is given only when OUT
# also carries DONE_RE, the producer's own completion line; otherwise the arm
# reads `incomplete` and goes MISMATCH. Every other helper above already reads
# empty on a crash, and an empty got= is a MISMATCH against every want here.
cnt0() { local o="$1" d="$2"; shift 2
  if [ "$(grep -c -- "$d" <<<"$o")" -ge 1 ]; then grep -c "$@" <<<"$o"; else echo incomplete; fi; }

W=$(mktemp -d "$HOME/.sw-c9-smoke.XXXXXX"); chmod 700 "$W"
# the escape block's background processes (agent-holder, socat) as "pid
# starttime" lines, written by esc-inner.sh. Killed by pid at exit, and only
# while /proc still shows that start time (a reused pid is never killed).
reap_bg() { local p s x; [ -f "$W/esc.pids" ] || return 0
  while read -r p s; do x=$(cat "/proc/$p/stat" 2>/dev/null) || continue; x=${x##*) }; set -- $x
    [ "${20}" = "$s" ] && kill "$p" 2>/dev/null; done < "$W/esc.pids"; return 0; }
trap 'reap_bg; chmod -R u+w "$W" 2>/dev/null; rm -rf "$W"' EXIT
build_repo() { # DIR: a fresh git repo holding only the named install-set files
  local R="$1" f
  mkdir -p "$R/tools/guard/units"
  for f in "$SRC"/*.py "$SRC"/sw "$SRC"/sw-guard "$SRC"/sw-preflight "$SRC"/sw-manifest "$SRC"/sw-launch \
           "$SRC"/install.sh "$SRC"/jumpbox-l3.sh "$SRC"/site.yaml.template "$SRC"/PROTOCOL.md; do
    cp -p "$f" "$R/tools/guard/"
  done
  cp -p "$SRC"/units/* "$R/tools/guard/units/"
  cp -p "$TOOLS/roe-lint.py" "$R/tools/roe-lint.py"
  git -C "$R" init -q && git -C "$R" add tools && git -C "$R" -c user.name=smoke -c user.email=smoke@example.invalid commit -qm smoke
  chmod -R go-w "$R"      # after git: a group-writable .git is itself refused (see the arms)
}
R="$W/repo"; build_repo "$R"
M="$R/tools/guard/sw-manifest"; I="$R/tools/guard/install.sh"

echo "== manifest (F24 clean tree)"
"$M" --repo "$R" > "$W/m1.txt"; rc=$?
arm manifest.clean "clean=1 rc=0" "$(tail -1 "$W/m1.txt" | grep -o 'clean=[01]') rc=$rc"
echo x >> "$R/tools/guard/PROTOCOL.md"
"$M" --repo "$R" > /dev/null; rc=$?
arm manifest.modified "rc=1" "rc=$rc"
git -C "$R" checkout -q -- tools/guard/PROTOCOL.md
touch "$R/tools/guard/untracked.py"
"$M" --repo "$R" > /dev/null; rc=$?
arm manifest.untracked "rc=1" "rc=$rc"
rm "$R/tools/guard/untracked.py"
git -C "$R" update-index --skip-worktree tools/guard/PROTOCOL.md
"$M" --repo "$R" > /dev/null; rc=$?
arm manifest.skip_worktree_hides_nothing "rc=1" "rc=$rc"
git -C "$R" update-index --no-skip-worktree tools/guard/PROTOCOL.md
git -C "$R" update-index --assume-unchanged tools/guard/PROTOCOL.md
"$M" --repo "$R" > /dev/null; rc=$?
arm manifest.assume_unchanged_hides_nothing "rc=1" "rc=$rc"
git -C "$R" update-index --no-assume-unchanged tools/guard/PROTOCOL.md
out=$("$M" verify "$W/m1.txt" --repo "$R"); arm manifest.verify_match MATCH "$(sed -n 's/.*verify=\([A-Z]*\).*/\1/p' <<<"$out")"

echo "== install refusals (F24), --check-only, rootless"
out=$("$I" --manifest "$W/m1.txt" --check-only); echo "  $out"
arm install.check_clean PASS "$(v "$out")"
# dirty tree
echo x >> "$R/tools/guard/PROTOCOL.md"
out=$("$I" --manifest "$W/m1.txt" --check-only); echo "  $out"
arm install.dirty_tree dirty_tree "$(reason "$out")"
git -C "$R" checkout -q -- tools/guard/PROTOCOL.md
# manifest mismatch: a new commit after the manifest was made
echo "# later" >> "$R/tools/guard/PROTOCOL.md"
git -C "$R" -c user.name=smoke -c user.email=smoke@example.invalid commit -qam later
out=$("$I" --manifest "$W/m1.txt" --check-only); echo "  $out"
arm install.manifest_mismatch manifest_mismatch "$(reason "$out")"
"$M" --repo "$R" > "$W/m2.txt"
out=$("$I" --manifest "$W/m2.txt" --check-only); arm install.check_fresh_manifest PASS "$(v "$out")"
# a manifest whose own last line says clean=0 is refused even if a tree matches it
sed '$ s/clean=1/clean=0/' "$W/m2.txt" > "$W/m2dirty.txt"
out=$("$I" --manifest "$W/m2dirty.txt" --check-only); arm install.manifest_says_dirty dirty_tree "$(reason "$out")"
# writable ancestor: group-writable directory above the repo
chmod g+w "$W"
out=$("$I" --manifest "$W/m2.txt" --check-only); echo "  $out"
arm install.writable_ancestor_dir writable_ancestor "$(reason "$out")"
chmod g-w "$W"
# other-writable install file
chmod o+w "$R/tools/guard/sw-ns.py"
out=$("$I" --manifest "$W/m2.txt" --check-only); echo "  $out"
arm install.writable_install_file writable_ancestor "$(reason "$out")"
chmod o-w "$R/tools/guard/sw-ns.py"
# ACL: an access ACL granting write raises the mode's group bits (caught as
# above); a DEFAULT ACL leaves the mode unchanged and grants write on every
# file created later, so it is refused by name.
if command -v setfacl >/dev/null && setfacl -d -m u:nobody:rwx "$R/tools" 2>/dev/null; then
  out=$("$I" --manifest "$W/m2.txt" --check-only); echo "  $out"
  arm install.default_acl_ancestor "writable_ancestor posix_acl" "$(reason "$out") $(grep -o 'posix_acl' <<<"$out" | head -1)"
  setfacl -b "$R/tools"
else
  echo "  (setfacl unavailable on this filesystem: acl arm not run)"
fi
out=$("$I" --manifest "$W/m2.txt" --check-only); arm install.check_after_restore PASS "$(v "$out")"
# SF1 before anything changes: an account the guard needs that already exists
# must be dedicated. The account set is the five roles plus one swdns-<kind>
# per DNS instance the contract declares (7 with the C3 round-3 contract).
arm install.account_set_from_contract 7 "$(tok_acc "$out")"
pw() { echo "[[\"swarnam\",2100,2100],[\"swexec\",$1,$2],[\"swrun\",2300,2300],[\"swrelay\",2200,2200],[\"swsink\",2400,2400],[\"swdns-agent\",2500,$3],[\"swdns-exec\",$4,2501],[\"other\",3000,3000]]"; }
pw 2000 2000 2500 2501 > "$W/pw-ok.json"; out=$("$I" --manifest "$W/m2.txt" --check-only --passwd "$W/pw-ok.json")
arm install.accounts_dedicated_pass PASS "$(v "$out")"
pw 0 2000 2500 2501 > "$W/pw-u0.json"; out=$("$I" --manifest "$W/m2.txt" --check-only --passwd "$W/pw-u0.json"); echo "  $out"
arm install.exec_uid0_refused "account_not_dedicated account_uid_zero:swexec" "$(reason "$out") $(grep -o 'account_uid_zero:[a-z-]*' <<<"$out")"
pw 2000 2000 0 2501 > "$W/pw-g0.json"; out=$("$I" --manifest "$W/m2.txt" --check-only --passwd "$W/pw-g0.json")
arm install.dns_gid0_refused "account_not_dedicated account_gid_zero:swdns-agent" "$(reason "$out") $(grep -o 'account_gid_zero:[a-z-]*' <<<"$out")"
pw 2000 2000 2500 3000 > "$W/pw-sh.json"; out=$("$I" --manifest "$W/m2.txt" --check-only --passwd "$W/pw-sh.json")
arm install.dns_shared_uid_refused "account_not_dedicated account_uid_shared:swdns-exec" "$(reason "$out") $(grep -o 'account_uid_shared:[a-z-]*' <<<"$out")"
echo '[["other",3000,3000]]' > "$W/pw-none.json"; out=$("$I" --manifest "$W/m2.txt" --check-only --passwd "$W/pw-none.json")
arm install.missing_accounts_are_created_not_refused PASS "$(v "$out")"
# the DNS account set follows the contract (a mutated contract, not a list)
CK='import sys; sys.path.insert(0, sys.argv[1]); import swhost as H
c = H.contract(); c3 = dict(c, dns=dict(c["dns"], extra_listen="169.254.73.9"))
try:
    H.dns_kinds(dict(c, dns={"port": 53})); nodns = "accepted"
except H.HostFail as e:
    nodns = str(e)
print(len(H.account_names(c)), len(H.account_names(c3)), "swdns-extra" in H.account_names(c3), nodns)'
# static placement: ONLY what the contract says a view hides (mutated contracts)
PK='import copy, sys; sys.path.insert(0, sys.argv[1]); import swhost as H
c = H.contract(); P = H.Paths("/tmp/pk")       # whole tree under /tmp
def r(cc):
    try:
        b = H.placement_refusals(P, H.view_layout(cc)); return (b[0].split(":")[0].split(" ")[0] if b else "none")
    except H.HostFail as e:
        return str(e).split(" ")[0]
m1 = copy.deepcopy(c); m1["view_binds_hidden_under_private"]["exec"] = ["/tmp"]
m2 = copy.deepcopy(c); m2["view_pseudo_roots"] = ["/tmp"]
m3 = copy.deepcopy(c); m3["view_binds_on_top"]["agent"] = ["agent_home", "agent_rw"]
m4 = copy.deepcopy(c); del m4["view_binds_on_top"]
print(r(c), r(m1), r(m2), r(m3), r(m4))'
arm placement.contract_predicate_both_ways "none workspace_hidden_by_view agent_home_on_pseudo_fs runner_dir_not_bound_by_any_view contract_lacks_view_binds_on_top" "$(python3 -I -B -c "$PK" "$SRC")"
arm placement.no_fallback_list 0 "$(grep -c 'VIEW_PRIVATE_FALLBACK' "$SRC/swhost.py" "$SRC/sw-guard" "$SRC/sw-preflight" | awk -F: '{s+=$2} END{print s}')"
arm install.dns_accounts_follow_contract "7 8 True contract_declares_no_dns_instance" "$(python3 -I -B -c "$CK" "$SRC")"
# the same repo under /tmp (world-writable sticky ancestor) is refused
T=$(mktemp -d /tmp/sw-c9-tmp.XXXXXX); build_repo "$T/repo"
"$T/repo/tools/guard/sw-manifest" --repo "$T/repo" > "$T/m.txt"
out=$("$T/repo/tools/guard/install.sh" --manifest "$T/m.txt" --check-only); echo "  $out"
arm install.under_tmp_refused writable_ancestor "$(reason "$out")"
rm -rf "$T"
# not root without a dev mode
out=$("$I" --manifest "$W/m2.txt"); arm install.not_root not_root "$(reason "$out")"

echo "== stage: copy then verify the copies"
out=$("$I" --manifest "$W/m2.txt" --stage "$W/stage"); echo "  $out"
arm stage.copy_verify PASS "$(v "$out")"
out=$("$M" check-dest "$W/m2.txt" "$W/stage"); arm stage.check_dest_clean MATCH "$(sed -n 's/.*check-dest=\([A-Z]*\).*/\1/p' <<<"$out")"
echo "# tampered" >> "$W/stage/guard/sw-runner.py"
out=$("$M" check-dest "$W/m2.txt" "$W/stage"); arm stage.check_dest_tampered "MISMATCH bad=1" "$(sed -n 's/.*check-dest=\([A-Z]*\).* bad=\([0-9]*\).*/\1 bad=\2/p' <<<"$out")"
ln -sf /etc/hostname "$W/stage/guard/sw-sinkd.py"
out=$("$M" check-dest "$W/m2.txt" "$W/stage"); arm stage.check_dest_symlink_refused "bad=2" "$(grep -o 'bad=[0-9]*' <<<"$out")"

echo "== sw-launch (dry run: argv and refusals)"
L="$SRC/sw-launch"
PX="$W/px"; mkdir -p "$PX/run/swarnam/ns/agent" "$PX/var/lib/swarnam/agent"; touch "$PX/run/swarnam/ns/agent/net" "$PX/run/swarnam/ns/agent/mnt"
echo '{"ok": true, "view": "explicit", "proc": "fresh"}' > "$PX/run/swarnam/agent-holder.json"
ACC="$W/acc.json"; echo '[["swarnam",2100,2100],["swexec",2000,2000],["other",3000,3000]]' > "$ACC"
out=$("$L" --dry-run --prefix "$PX" --accounts "$ACC"); echo "  $(tail -1 <<<"$out")"
arm launch.line "ns=agent user=swarnam" "$(tail -1 <<<"$out" | grep -o 'ns=agent user=swarnam')"
arm launch.protectproc_invisible 1 "$(grep -c -- '-p ProtectProc=invisible' <<<"$out")"
arm launch.agent_netns 1 "$(grep -c -- "-p NetworkNamespacePath=$PX/run/swarnam/ns/agent/net" <<<"$out")"
arm launch.unit_bounding_is_join_set 1 "$(grep -c -- '-p CapabilityBoundingSet=CAP_SYS_ADMIN CAP_SYS_CHROOT CAP_SETUID CAP_SETGID CAP_SETPCAP -p' <<<"$out")"
arm launch.unit_nnp 1 "$(grep -c -- '-p NoNewPrivileges=yes' <<<"$out")"
arm launch.mount_ns_entered 1 "$(grep -c -- "nsenter --mount=$PX/run/swarnam/ns/agent/mnt -- " <<<"$out")"
# Shielding R4-1: NOTHING may name the home before the agent holds it. Both
# nsenter forms (--wd, --wdns) and systemd's own --working-directory chdir as
# root: at the installed home mode 0700 the launch fails, and --wd also leaves
# the cwd in the host tree. The cure is env --chdir after the drop.
arm launch.no_nsenter_working_dir 0 "$(cnt0 "$out" 'ns=agent user=swarnam' -oE -- '--wd(ns)?[= ]')"
arm launch.no_unit_working_directory 0 "$(cnt0 "$out" 'ns=agent user=swarnam' -- '--working-directory')"
arm launch.drop_to_agent_empty_bounding 1 "$(grep -c -- 'setpriv --reuid=2100 --regid=2100 --clear-groups --inh-caps=-all --ambient-caps=-all --bounding-set=-all --no-new-privs -- ' <<<"$out")"
arm launch.chdir_is_last_and_after_drop 1 "$(grep -c -- "--no-new-privs -- /[^ ]*env --chdir=$PX/var/lib/swarnam/agent claude\$" <<<"$out")"
arm launch.no_unit_level_uid 0 "$(cnt0 "$out" 'ns=agent user=swarnam' -- ' --uid ')"
arm launch.view_ok_no_warn 0 "$(cnt0 "$out" 'ns=agent user=swarnam' 'SW-LAUNCH WARN')"
echo '{"ok": true, "view": "explicit", "proc": "bind"}' > "$PX/run/swarnam/agent-holder.json"
out=$("$L" --dry-run --prefix "$PX" --accounts "$ACC")
arm launch.proc_bind_warned_not_refused "1 0" "$(grep -c 'SW-LAUNCH WARN agent_proc=bind' <<<"$out") $(grep -c 'verdict=FAIL' <<<"$out")"
echo '{"ok": true, "view": "explicit", "proc": "fresh"}' > "$PX/run/swarnam/agent-holder.json"
rm "$PX/run/swarnam/ns/agent/net"
out=$("$L" --dry-run --prefix "$PX" --accounts "$ACC"); arm launch.no_agent_ns agent_ns_absent "$(reason "$out")"
touch "$PX/run/swarnam/ns/agent/net"; rm "$PX/run/swarnam/ns/agent/mnt"
out=$("$L" --dry-run --prefix "$PX" --accounts "$ACC"); arm launch.no_agent_mnt_ns agent_ns_absent "$(reason "$out")"
touch "$PX/run/swarnam/ns/agent/mnt"
out=$("$L" --dry-run --prefix "$PX" --accounts "$ACC" -- bash); arm launch.shell_refused a "$(sed -n 's/.*reason=\(a\) shell.*/\1/p' <<<"$out")"
echo '[["swarnam",0,2100],["swexec",2000,2000]]' > "$W/acc0.json"
out=$("$L" --dry-run --prefix "$PX" --accounts "$W/acc0.json"); arm launch.uid_zero_refused account_uid_zero "$(reason "$out")"
echo '[["swarnam",2100,2100],["other",2100,2100]]' > "$W/accs.json"
out=$("$L" --dry-run --prefix "$PX" --accounts "$W/accs.json"); arm launch.shared_uid_refused account_uid_shared "$(reason "$out")"
out=$("$L" --prefix "$PX" --accounts "$ACC"); arm launch.not_root not_root "$(reason "$out")"

echo "== GEIGER G16/G17: the record's own directory and file"
# The central claim of this system is that the agent cannot ALTER the record,
# and Geiger's G16/G17 mutants (log directory world writable, chain.jsonl
# created 0666) passed every arm in this file. Two instruments, because the
# claim has two halves:
#   declaration: what install.sh WRITES into the installed tree, read from its
#                source, so Geiger's mutant of install.sh fails the arm;
#   predicate:   the shipped sw-verify check_record_perms run over real trees,
#                with its protected set DERIVED by the shipped reader
#                (read_chain into a swcommon.Reads, PROTOCOL 9a) exactly as a
#                verify run derives it, so what GRADES a running stack is
#                exercised, not a transcription and not a hand-listed set.
# Capability first: group- and world-READ of the record are not graded by the
# predicate (an operator must be able to read, copy and archive their own log),
# so 0600, 0640, 0700, 0750 and 0755 all read ok and nothing here tightens
# past that. Only write access by someone other than the record's owner, and
# ownership by an agent uid, defeat the claim.
LOGDECL='import re, sys
sys.path.insert(0, sys.argv[2]); import swhost as H
P = H.Paths("/"); src = open(sys.argv[1]).read()
out = {"dir_mode": "none", "dir_owner": "none", "chain_mode": "none", "chain_owner": "none"}
m = re.search(r"^\s*d\s+([0-7]{3,4})\s+(\S+)\s+(\S+)\s+" + re.escape(P.log.rstrip("/")) + r"\s*(;|$)",
              src, re.M)
if m:
    out["dir_mode"], out["dir_owner"] = m.group(1), m.group(2)
m = re.search(r"install\s+-m\s+([0-7]{3,4})\s+-o\s+(\S+)\s+-g\s+(\S+)\s+\S+\s+" + re.escape(P.chain), src)
if m:
    out["chain_mode"], out["chain_owner"] = m.group(1), m.group(2)
print(" ".join("%s=%s" % kv for kv in sorted(out.items())))'
decl() { python3 -I -B -c "$LOGDECL" "$1" "$SRC"; }
# writebits MODE MASK: the octal AND, or "bad" when the mode did not parse
writebits() { case "$1" in ''|*[!0-7]*) echo bad ;; *) echo $(( 8#$1 & 8#$2 )) ;; esac; }
D=$(decl "$SRC/install.sh"); echo "  shipped: $D"
dm=$(tokv "$D" dir_mode); cm=$(tokv "$D" chain_mode)
arm g16.shipped_log_dir_no_group_or_other_bits 0 "$(writebits "$dm" 077)"
arm g16.shipped_log_dir_sink_owned swsink "$(tokv "$D" dir_owner)"
arm g17.shipped_chain_no_group_write_no_other_access 0 "$(writebits "$cm" 027)"
arm g17.shipped_chain_sink_owned swsink "$(tokv "$D" chain_owner)"
# Geiger's exact condition, reproduced on a COPY of install.sh
GM=$W/install-geiger.sh; cp -p "$SRC/install.sh" "$GM"
sed -i -e 's#^d 700 swsink swlog /var/log/swarnam$#d 777 swsink swlog /var/log/swarnam#' \
       -e 's#install -m 640 -o swsink -g swlog /dev/null /var/log/swarnam/chain.jsonl#install -m 666 -o swsink -g swlog /dev/null /var/log/swarnam/chain.jsonl#' "$GM"
GD=$(decl "$GM"); echo "  G16/G17 mutant: $GD"
arm g16.mutant_world_writable_dir_caught 63 "$(writebits "$(tokv "$GD" dir_mode)" 077)"
arm g17.mutant_0666_chain_caught 22 "$(writebits "$(tokv "$GD" chain_mode)" 027)"
arm g16.mutant_differs_from_shipped 1 "$([ "$GD" != "$D" ] && echo 1 || echo 0)"
# the shipped predicate itself, over real trees (sw-verify check_record_perms).
# r7 replaced check_log_perms(dir, uids) with check_record_perms(reads, uids):
# the set it grades is no longer a directory argument but every path a reader
# actually READ a writer's record from (PROTOCOL 9a). So each tree here is
# first READ by the shipped read_chain into a swcommon.Reads, and only that
# derived set is graded; nothing in this harness names the paths. If the
# reader stopped collecting the chain file, the 0700/0666 tree would read ok
# and predicate_catches_geigers_modes would go MISMATCH.
# Fail closed: any exception prints predicate=EXC:<type> and no tokens, so
# every arm below reads an empty got= and goes MISMATCH (never ok).
PRED='import importlib.machinery, os, stat, sys
try:
    m = importlib.machinery.SourceFileLoader("swv", sys.argv[1]).load_module()
    root = sys.argv[2]; me = os.getuid()
    def tree(dmode, cmode):
        d = os.path.join(root, "log-%04o-%04o" % (dmode, cmode))
        os.makedirs(d, exist_ok=True)
        c = os.path.join(d, "chain.jsonl")
        open(c, "a").close()
        os.chmod(c, cmode); os.chmod(d, dmode)
        return d
    def grade(d, uids):
        reads = m.C.Reads()
        m.read_chain(d, reads)          # the reader derives the protected set
        return m.check_record_perms(reads, uids)
    other = [(me + 1000, me + 1000)]
    # capability first: every mode an operator may legitimately keep reads ok
    oks = [grade(tree(dm, cm), other)
           for dm, cm in ((0o700, 0o600), (0o700, 0o640), (0o750, 0o640), (0o755, 0o644), (0o755, 0o600))]
    bad = [grade(tree(dm, cm), other)
           for dm, cm in ((0o777, 0o640), (0o700, 0o666), (0o770, 0o640))]
    # r7 sticky limb: in a sticky world-writable directory only a file owner may
    # unlink or rename it, so this is not a defeat (opposite: 0777 in bad above)
    sticky = grade(tree(0o1777, 0o640), other)
    own = grade(tree(0o700, 0o640), [(me, me)])
    gone = grade(os.path.join(root, "no-such-log"), [(me, me)])
    print("oks=%s bad=%s sticky=%s owned=%s missing=%s"
          % (",".join(sorted(set(oks))), ",".join(bad), sticky, own, gone))
except BaseException as e:
    print("predicate=EXC:%s %s" % (type(e).__name__, str(e).replace(" ", "_").replace("=", ":")[:120]))'
PR=$(python3 -I -B -c "$PRED" "$SRC/sw-verify.py" "$W" 2>&1 | tail -1); echo "  predicate: $PR"
arm g17.predicate_ok_for_every_operator_mode ok "$(tokv "$PR" oks)"
arm g17.predicate_catches_geigers_modes "world_writable,world_writable,group_writable" "$(tokv "$PR" bad)"
arm g17.predicate_sticky_world_writable_dir_is_not_a_defeat ok "$(tokv "$PR" sticky)"
arm g17.predicate_catches_agent_owned_record agent_owned "$(tokv "$PR" owned)"
arm g17.predicate_unreadable_log_is_not_ok unreadable "$(tokv "$PR" missing)"

echo "== GF-2 item 3: install.sh is honest about append-only (shipped snippet, stubbed tools)"
# install.sh's root steps need real root, so the decision block is EXTRACTED
# from the shipped source and run against stub chattr/lsattr. All three
# outcomes are reachable that way: the attribute set (enabled), a filesystem
# that refuses it (unsupported), and a chattr that succeeded without setting
# it (off). An operator on a filesystem without the feature must still get a
# working install, so the block warns and records; it never refuses.
AOSNIP=$(sed -n '/^AO=unsupported$/,/^step$/p' "$SRC/install.sh" | sed '/^step$/d')
arm install.append_only_block_extracted 1 "$(grep -c 'chattr +a /var/log/swarnam/chain.jsonl' <<<"$AOSNIP")"
stub() { # DIR chattr_rc lsattr_field
  mkdir -p "$1"; printf '#!/bin/sh\nexit %s\n' "$2" > "$1/chattr"
  printf '#!/bin/sh\nprintf "%%s /x\\n" "%s"\n' "$3" > "$1/lsattr"; chmod 755 "$1/chattr" "$1/lsattr"; }
ao() { PATH="$1:$PATH" bash -c "$AOSNIP"$'\n''echo "AO=$AO"' 2>&1; }
stub "$W/ao-en" 0 "-----a--------e-------"
stub "$W/ao-off" 0 "--------------e-------"
stub "$W/ao-unsup" 1 "--------------e-------"
o=$(ao "$W/ao-en");    arm install.append_only_enabled "enabled 0" "$(tokv "$o" AO) $(grep -c 'SW-INSTALL WARN' <<<"$o")"
o=$(ao "$W/ao-off");   arm install.append_only_off_is_warned "off 5" "$(tokv "$o" AO) $(grep -c 'SW-INSTALL WARN' <<<"$o")"
o=$(ao "$W/ao-unsup"); echo "  unsupported: $(grep -c 'SW-INSTALL WARN' <<<"$o") warn lines"
arm install.append_only_unsupported_is_warned "unsupported 5" "$(tokv "$o" AO) $(grep -c 'SW-INSTALL WARN' <<<"$o")"
arm install.warn_names_the_remaining_control 1 "$(grep -c 'only control' <<<"$o")"
arm install.warn_names_the_grade 1 "$(grep -c 'DEGRADED' <<<"$o")"
arm install.unsupported_is_not_a_refusal 0 "$(grep -c 'verdict=FAIL' <<<"$o")"
# the recorded token uses the vocabulary sw-verify grades (no "1"/"0" left)
arm install.records_token_vocabulary 1 "$(grep -c '"append_only":"%s"' "$SRC/install.sh")"
arm install.no_legacy_truthy_token 0 "$(grep -c 'AO=1' "$SRC/install.sh")"

echo "== launch escape (Shielding R4-1): the agent's cwd, live, in a real agent view"
# Rootless and nested: the install arms above need the real uids, so this block
# runs in its own user namespace where harness root plays host root. The argv
# under test is the one sw-launch itself emits (taken from --dry-run), never a
# retyped copy. Every arm is shown both ways: cured argv, and the --wd form.
cat > "$W/esc-payload.py" <<'C9PAY'
import os, socket, sys
home, rsock, planted, marker = sys.argv[1:5]
try:
    cwd = os.getcwd()
except OSError as e:
    cwd = "ERR:%s" % e.__class__.__name__
up = "../" * 12
try:
    names = sorted(os.listdir(up))
    climb = "HOST" if ("boot" in names or "initrd.img" in names or "home" in names) else "view"
except OSError as e:
    climb = "ERR:%s" % e.__class__.__name__
def conn(path):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(2)
    try:
        s.connect(path); return "OK"
    except OSError as e:
        return e.__class__.__name__
    finally:
        s.close()
print("cwd_is_home=%d climb=%s planted_abs=%s planted_climbed=%s runner=%s marker_climbed=%d"
      % (int(cwd == home), climb, conn(planted), conn(up + planted.lstrip("/")), conn(rsock),
         int(os.path.exists(up + marker.lstrip("/")))))
C9PAY
cat > "$W/esc-inner.sh" <<'C9ESC'
#!/usr/bin/env bash
# harness root inside unshare --user --mount --net. $1 sw-launch, $2 sw-ns.py, $3 payload,
# $4 the file the outer script reaps from
set -u
L=$1; G=$2; PAY=$3; PIDF=$4; AGU=2100
# every background process started here is recorded (pid + /proc start time),
# here and in $PIDF, and killed by pid when this script or the outer one exits.
# An entry whose start time was not readable at track time (the process had
# already gone) is skipped: its pid cannot be identified, so it is never killed
BGP=()
st() { local s; s=$(cat "/proc/$1/stat" 2>/dev/null) || return 0; s=${s##*) }; set -- $s; echo "${20}"; }
track() { local s; s=$(st "$1"); BGP+=("$1:$s"); echo "$1 $s" >> "$PIDF"; }
trap 'for x in "${BGP[@]}"; do [ -n "${x#*:}" ] && [ "$(st "${x%%:*}")" = "${x#*:}" ] && kill "${x%%:*}" 2>/dev/null; done' EXIT
mount -t tmpfs c9run /run || { echo "ESC verdict=FAIL reason=no_tmpfs"; exit 3; }
touch /run/HOSTMARKER
socat UNIX-LISTEN:/run/planted.sock,mode=666,fork SYSTEM:"echo hit" >/dev/null 2>&1 &
track $!
# the prefix tree IS the paths sw-launch names, so the view binds exactly them
PX=/run/c9px; HOME_D=$PX/var/lib/swarnam/agent; RN=$PX/run/swarnam/rn
mkdir -p "$HOME_D" "$RN" "$PX/run/swarnam/ns/agent" "$PX/etc/swarnam"
socat UNIX-LISTEN:"$RN/runner.sock",mode=666,fork SYSTEM:"echo hit" >/dev/null 2>&1 &
track $!
chown $AGU:$AGU "$HOME_D"
cp "$PAY" "$HOME_D/payload.py"; chmod 644 "$HOME_D/payload.py"
python3 -I "$G" agent-holder --state "$PX/run/swarnam/agent-holder.json" --home "$HOME_D" \
  --runner-dir "$RN" >/dev/null 2>&1 &
track $!
for i in $(seq 50); do [ -s "$PX/run/swarnam/agent-holder.json" ] && break; sleep 0.1; done
AP=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["agent_pid"])' \
     "$PX/run/swarnam/agent-holder.json" 2>/dev/null) || { echo "ESC verdict=FAIL reason=no_holder"; exit 3; }
NSD=$PX/run/swarnam/ns/agent
mount -t tmpfs c9ns "$NSD"; mount --make-private "$NSD"; touch "$NSD/net" "$NSD/mnt"
mount --bind /proc/$AP/ns/net "$NSD/net"; mount --bind /proc/$AP/ns/mnt "$NSD/mnt"
echo "[[\"swarnam\",$AGU,$AGU],[\"swexec\",2000,2000]]" > /run/acc.json
ARGS=("$HOME_D" "$RN/runner.sock" /run/planted.sock /run/HOSTMARKER)
# the real argv: everything after systemd-run's own "--"
dry=$(python3 -I "$L" --dry-run --prefix "$PX" --accounts /run/acc.json \
        -- python3 -I "$HOME_D/payload.py" 2>&1 | grep '^DRY ')
stage=$(sed 's/^DRY .* -- \(\/[^ ]*nsenter .*\)$/\1/' <<<"$dry")
[ -n "$stage" ] || { echo "ESC verdict=FAIL reason=no_stage"; exit 3; }
# the --wd form this cure replaced, same payload, rebuilt from the same stage
wdform=$(sed -e "s#--mount=$NSD/mnt --#--mount=$NSD/mnt --wd=$HOME_D --#" \
             -e "s# /[^ ]*env --chdir=$HOME_D##" <<<"$stage")
B5="-all,+sys_admin,+sys_chroot,+setuid,+setgid,+setpcap"
go() { (cd / && nsenter --net="$NSD/net" -- setpriv --no-new-privs --bounding-set="$B5" -- \
        $1 "${ARGS[@]}" 2>&1 | tr '\n' ' '); }
for mode in 0700 0755; do
  chmod $mode "$HOME_D"
  echo "ESC cure mode=$mode :: $(go "$stage")"
  echo "ESC wdform mode=$mode :: $(go "$wdform")"
done
echo "ESC verdict=DONE"
C9ESC
chmod +x "$W/esc-inner.sh"
su_r=$(awk -F: -v u="$(id -un)" '$1==u{print $2":"$3; exit}' /etc/subuid)
sg_r=$(awk -F: -v u="$(id -un)" '$1==u{print $2":"$3; exit}' /etc/subgid)
if [ -z "$su_r" ] || [ -z "$sg_r" ]; then
  echo "  (no subordinate ids: live escape arms not run)"; arm launch.escape_arms_available 1 0
else
  E=$(unshare --user --map-users="0:$(id -u):1" --map-users="1:${su_r%%:*}:${su_r##*:}" \
        --map-groups="0:$(id -g):1" --map-groups="1:${sg_r%%:*}:${sg_r##*:}" --mount --net --fork \
        "$W/esc-inner.sh" "$SRC/sw-launch" "$SRC/sw-ns.py" "$W/esc-payload.py" "$W/esc.pids" 2>&1)
  echo "$E" | sed 's/^/  /'
  esc() { grep "^ESC $1 mode=$2 " <<<"$E" | sed 's/.*:: //'; }
  f() { grep -o "$2=[^ ]*" <<<"$1" | head -1 | cut -d= -f2; }
  # CURED: the agent starts at BOTH home modes, its cwd is its home inside the
  # view, climbing from it sees the view only, the planted host /run socket is
  # absent by every path, and the runner socket still connects
  for mode in 0700 0755; do
    o=$(esc cure $mode)
    arm "launch.cure_cwd_is_home_$mode" 1 "$(f "$o" cwd_is_home)"
    arm "launch.cure_climb_sees_view_only_$mode" view "$(f "$o" climb)"
    arm "launch.cure_planted_host_socket_unreachable_$mode" "FileNotFoundError FileNotFoundError" \
        "$(f "$o" planted_abs) $(f "$o" planted_climbed)"
    arm "launch.cure_runner_socket_connects_$mode" OK "$(f "$o" runner)"
    arm "launch.cure_host_marker_unreachable_$mode" 0 "$(f "$o" marker_climbed)"
  done
  # OPPOSITE ARMS, same payload and same stage with --wd restored: at 0700 the
  # launch cannot start at all (capability removed), and at 0755 it starts but
  # the cwd is a HOST mount, so the climb reaches host root and the planted
  # host socket connects by the climbed path (F1(b) voided)
  o=$(esc wdform 0700)
  arm launch.opposite_wd_form_cannot_start 1 "$(grep -c 'cannot open' <<<"$o")"
  o=$(esc wdform 0755); echo "  (wd form at 0755: $o)"
  arm launch.opposite_wd_form_climbs_to_host HOST "$(f "$o" climb)"
  arm launch.opposite_wd_form_reaches_planted_socket OK "$(f "$o" planted_climbed)"
  arm launch.opposite_wd_form_cwd_not_home 0 "$(f "$o" cwd_is_home)"
fi

echo "== sw-guard and sw-preflight refuse plainly when they cannot run"
out=$("$SRC/sw-guard" status); arm guard.not_root not_root "$(reason "$out")"
v=FAIL; [ "$BAD" = 0 ] && v=PASS
echo "C9-INSTALL-SMOKE verdict=$v arms=$ARMS mismatches=$BAD"
exit $(( BAD > 100 ? 100 : BAD ))

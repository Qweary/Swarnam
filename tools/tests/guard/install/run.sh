#!/usr/bin/env bash
# T9: install refusal arms (S4E-DESIGN.md r3 10 paste block, Shielding F24;
# addendum D1 step 6 C9). Written from the design and install.sh's usage
# header. Runs OUTSIDE the user namespace (the ownership checks must see real
# uids) on a scratch git repo that holds ONLY the install set, copied by
# explicit file list (no whole-tree copy, no .git copied): tools/guard/* (not
# dev/), tools/guard/units/, tools/roe-lint.py. The scratch repo lives under
# $HOME because /tmp is world-writable and the ancestor check (correctly)
# refuses it. Rootless dev modes only: --check-only and --stage.
HERE=$(cd "$(dirname "$0")" && pwd); GS_ROOT=$(cd "$HERE/.." && pwd)
. "$GS_ROOT/lib.sh"; . "$GS_ROOT/bind.sh"
INST=$SW_GUARD_DIR/install.sh; MAN=$SW_GUARD_DIR/sw-manifest
group T9 "install and launch (F24 refusals; rootless dev modes)"
ALL="T9-ANCESTOR T9-DIRTY T9-MANIFEST T9-STAGE T9-LOGMODE T9-INSTALLED SFIB8 S4-WATCHDOG T9-LAUNCH"
if ! bind_have "$INST" || ! bind_have "$MAN"; then
  for c in $ALL; do skip "$c" pass "install arm" "BIND: install.sh or sw-manifest absent"; skip "$c" fail "install arm" "BIND: install.sh or sw-manifest absent"; done; exit 0
fi
umask 022
B=$(mktemp -d "$HOME/.gs-t9-XXXXXXXX") || exit 3; chmod 755 "$B"; trap 'chmod -R u+w "$B" 2>/dev/null; rm -rf "$B"' EXIT
R=$B/repo; mkdir -p "$R/tools/guard"
for f in "$SW_GUARD_DIR"/*; do [ -f "$f" ] && cp -p "$f" "$R/tools/guard/"; done
cp -rp "$SW_GUARD_DIR/units" "$R/tools/guard/"; cp -p "$REPO/tools/roe-lint.py" "$R/tools/"
rm -rf "$R/tools/guard/__pycache__"; chmod -R go-w "$R"
( cd "$R" && git init -q && git add tools && git -c user.email=gs@example.invalid -c user.name=gs commit -qm "guard-suite install fixture" ) || exit 3
mf() { python3 "$R/tools/guard/sw-manifest" --repo "$R" >"$B/m.txt" 2>&1; }
ck() { bash "$R/tools/guard/install.sh" --check-only --manifest "$B/m.txt" >"$B/$1.out" 2>&1; echo $? >"$B/$1.rc"; }
V() { tail -n 1 "$B/$1.out"; }
why() { grep -o "reason=$2" "$B/$1.out" | head -n 1 | grep -c .; }
mf; M=$(tail -n 1 "$B/m.txt")
ck clean
ok=0; [ "$(tok "$M" clean)" = 1 ] && [ "$(cat "$B/clean.rc")" = 0 ] && [ "$(tok "$(V clean)" verdict)" = PASS ] && ok=1
arm T9-ANCESTOR pass "clean install set: SW-MANIFEST clean=1, SW-INSTALL-CHECK PASS" $ok "$(V clean | head -c 100)"
BASE=$ok
farm() { if [ "$BASE" = 1 ]; then arm "$@"; else skip "$1" "$2" "$3" "clean check did not PASS; unanchored"; fi; }

chmod o+w "$R/tools"; ck anc1; chmod o-w "$R/tools"
farm T9-ANCESTOR fail "an other-writable directory in the install path: writable_ancestor" "$([ "$(cat "$B/anc1.rc")" != 0 ] && [ "$(why anc1 writable_ancestor)" = 1 ] && echo 1 || echo 0)" "$(V anc1 | head -c 90)"
chmod g+w "$R/tools/guard/sw-runner.py"; ck anc2; chmod g-w "$R/tools/guard/sw-runner.py"
farm T9-ANCESTOR fail "a group-writable install file: writable_ancestor" "$([ "$(cat "$B/anc2.rc")" != 0 ] && [ "$(why anc2 writable_ancestor)" = 1 ] && echo 1 || echo 0)" "$(V anc2 | head -c 90)"
if command -v setfacl >/dev/null; then
  setfacl -m u:nobody:rwx "$R/tools/guard" 2>/dev/null; ck anc3; setfacl -b "$R/tools/guard" 2>/dev/null
  farm T9-ANCESTOR fail "an ACL granting another uid on the install dir: writable_ancestor" "$([ "$(cat "$B/anc3.rc")" != 0 ] && [ "$(why anc3 writable_ancestor)" = 1 ] && echo 1 || echo 0)" "$(V anc3 | head -c 90)"
fi
ck anc4
arm T9-ANCESTOR pass "permissions restored: check PASS again" "$([ "$(cat "$B/anc4.rc")" = 0 ] && echo 1 || echo 0)" "$(V anc4 | head -c 80)"

echo "# changed" >>"$R/tools/guard/sw-runner.py"; ck dirty1; ( cd "$R" && git checkout -q -- tools/guard/sw-runner.py )
farm T9-DIRTY fail "an uncommitted change to an install file: dirty_tree" "$([ "$(cat "$B/dirty1.rc")" != 0 ] && [ "$(why dirty1 dirty_tree)" = 1 ] && echo 1 || echo 0)" "$(V dirty1 | head -c 90)"
( cd "$R" && git update-index --skip-worktree tools/guard/sw-runner.py ); ck dirty2; ( cd "$R" && git update-index --no-skip-worktree tools/guard/sw-runner.py )
farm T9-DIRTY fail "a skip-worktree flag on an install file: dirty_tree" "$([ "$(cat "$B/dirty2.rc")" != 0 ] && [ "$(why dirty2 dirty_tree)" = 1 ] && echo 1 || echo 0)" "$(V dirty2 | head -c 90)"
( cd "$R" && git update-index --assume-unchanged tools/guard/sw-runner.py ); ck dirty3; ( cd "$R" && git update-index --no-assume-unchanged tools/guard/sw-runner.py )
farm T9-DIRTY fail "an assume-unchanged flag on an install file: dirty_tree" "$([ "$(cat "$B/dirty3.rc")" != 0 ] && [ "$(why dirty3 dirty_tree)" = 1 ] && echo 1 || echo 0)" "$(V dirty3 | head -c 90)"
ck dirty4
arm T9-DIRTY pass "tree clean again: check PASS" "$([ "$(cat "$B/dirty4.rc")" = 0 ] && echo 1 || echo 0)"

cp "$B/m.txt" "$B/m-old.txt"
( cd "$R" && echo "# later commit" >>tools/guard/sw-runner.py && git -c user.email=gs@example.invalid -c user.name=gs commit -qam later )
cp "$B/m-old.txt" "$B/m.txt"; ck man1
farm T9-MANIFEST fail "manifest from before a later commit: manifest_mismatch" "$([ "$(cat "$B/man1.rc")" != 0 ] && [ "$(why man1 manifest_mismatch)" = 1 ] && echo 1 || echo 0)" "$(V man1 | head -c 90)"
mf; ck man2
arm T9-MANIFEST pass "fresh manifest of the tree as it is now: check PASS" "$([ "$(cat "$B/man2.rc")" = 0 ] && echo 1 || echo 0)"

bash "$R/tools/guard/install.sh" --stage "$B/stage" --manifest "$B/m.txt" >"$B/stage.out" 2>&1; r=$?
arm T9-STAGE pass "--stage: copied and verified, check-dest=MATCH" "$([ $r = 0 ] && [ "$(tok "$(V stage)" check-dest)" = MATCH ] && echo 1 || echo 0)" "$(V stage | head -c 100)"
chmod o+w "$R/tools"; bash "$R/tools/guard/install.sh" --stage "$B/stage2" --manifest "$B/m.txt" >"$B/stage2.out" 2>&1; r=$?; chmod o-w "$R/tools"
farm T9-STAGE fail "--stage on a writable ancestor: refused before anything is copied" "$([ $r != 0 ] && [ ! -e "$B/stage2/guard/sw-runner.py" ] && echo 1 || echo 0)" "rc=$r staged=$([ -e "$B/stage2/guard/sw-runner.py" ] && echo yes || echo no)"

# ---- T9-LOGMODE (GF-2): the install DECLARES a record the agent cannot reach --
# The reach itself is measured in the sink group (LOGPERM) against a real chain.
# What is declared is checked here, because the installed modes are what hold
# the line on the operator's machine and no arm looked at them: with the log
# directory world-writable and chain.jsonl created 0666, the install group and
# c9-install-smoke both passed clean (Geiger G16, G17).
#
# The properties are stated, not the literals: the log directory carries no
# group or other bits, the chain file is readable by no other uid and writable
# by no group, both belong to the sink account, and an append-only step exists.
# A declaration that satisfies those is accepted whatever its exact digits.
# Paths and the account name are bound from the product (swhost.py), never
# spelled here.
LOGDECL='
import re, sys, importlib.util
spec = importlib.util.spec_from_file_location("swh", sys.argv[2])
h = importlib.util.module_from_spec(spec); spec.loader.exec_module(h)
P = h.Paths("/") if "Paths" in dir(h) else None
logd = (P.log if P else "/var/log/swarnam").rstrip("/")
chain = P.chain if P else "/var/log/swarnam/chain.jsonl"
src = open(sys.argv[1]).read()
out = {"dir_mode": "none", "dir_owner": "none", "file_mode": "none",
       "file_owner": "none", "append_only": 0, "sink": "none",
       "store_mode": "none", "store_owner": "none"}
out["sink"] = "swsink" if "swsink" in h.ACCOUNTS else sorted(h.ACCOUNTS)[0]
m = re.search(r"^\s*d\s+([0-7]{3,4})\s+(\S+)\s+(\S+)\s+" + re.escape(logd) + r"\s*(;|$)",
              src, re.M)
if m:
    out["dir_mode"], out["dir_owner"] = m.group(1), m.group(2)
m = re.search(r"install\s+-m\s+([0-7]{3,4})\s+-o\s+(\S+)\s+-g\s+(\S+)\s+\S+\s+" + re.escape(chain),
              src)
if m:
    out["file_mode"], out["file_owner"] = m.group(1), m.group(2)
store = (P.store if P else "/var/lib/swarnam/runner").rstrip("/")
m = re.search(r"^\s*d\s+([0-7]{3,4})\s+(\S+)\s+(\S+)\s+" + re.escape(store) + r"\s*(;|$)",
              src, re.M)
if m:
    out["store_mode"], out["store_owner"] = m.group(1), m.group(2)
out["append_only"] = int(bool(re.search(r"chattr\s+\+a\s+" + re.escape(chain), src)))
print("LOGDECL " + " ".join("%s=%s" % kv for kv in sorted(out.items())))
'
logdecl() { python3 -c "$LOGDECL" "$1" "$SW_GUARD_DIR/swhost.py"; }
# logok <line>: 1 when every declared property holds.
logok() {
  local l=$1 dm fm sm dowr fowr s
  dm=$(tok "$l" dir_mode); fm=$(tok "$l" file_mode); sm=$(tok "$l" store_mode)
  dowr=$(tok "$l" dir_owner); fowr=$(tok "$l" file_owner); s=$(tok "$l" sink)
  case $dm in ''|*[!0-7]*) echo 0; return;; esac
  case $fm in ''|*[!0-7]*) echo 0; return;; esac
  case $sm in ''|*[!0-7]*) echo 0; return;; esac
  [ $((8#$dm & 8#077)) = 0 ] && [ $((8#$fm & 8#027)) = 0 ] && [ $((8#$sm & 8#077)) = 0 ] \
    && [ "$dowr" = "$s" ] && [ "$fowr" = "$s" ] && [ "$(tok "$l" append_only)" = 1 ] \
    && echo 1 || echo 0
}
IS=$B/install-copy.sh; cp -p "$INST" "$IS"
L=$(logdecl "$IS")
arm T9-LOGMODE pass "declared: log dir and runner store have no group/other bits, chain unreadable by others, sink-owned, append-only step present" "$(logok "$L")" "dir=$(tok "$L" dir_mode)/$(tok "$L" dir_owner) chain=$(tok "$L" file_mode)/$(tok "$L" file_owner) store=$(tok "$L" store_mode)/$(tok "$L" store_owner) append_only=$(tok "$L" append_only)"
LMBASE=$(logok "$L")
lmarm() { if [ "$LMBASE" = 1 ]; then arm "$@"; else skip "$1" "$2" "$3" "the shipped declaration already fails the check; a mutant FAIL is unanchored"; fi; }
# Geiger G16: the log directory becomes world traversable (the agent can READ).
sed -i "s#^\(\s*d\s*\)700\(\s*\S*\s*\S*\s*/var/log/swarnam\)#\1755\2#" "$IS"
L2=$(logdecl "$IS")
lmarm T9-LOGMODE fail "log directory declared world-traversable (G16): check reports it" "$([ "$(logok "$L2")" = 0 ] && [ "$(tok "$L2" dir_mode)" != "$(tok "$L" dir_mode)" ] && echo 1 || echo 0)" "$L2"
# Geiger G17: directory world-writable AND the chain created world-writable
# (the agent can ALTER the record). This is the exact pair that passed clean.
cp -p "$INST" "$IS"
sed -i "s#^\(\s*d\s*\)700\(\s*\S*\s*\S*\s*/var/log/swarnam\)#\1777\2#" "$IS"
sed -i "s#\(install -m \)640\( -o \S* -g \S* /dev/null /var/log/swarnam/chain.jsonl\)#\1666\2#" "$IS"
L3=$(logdecl "$IS")
lmarm T9-LOGMODE fail "dir world-writable + chain 0666 (G17): check reports both" "$([ "$(logok "$L3")" = 0 ] && [ "$(tok "$L3" dir_mode)" = 777 ] && [ "$(tok "$L3" file_mode)" = 666 ] && echo 1 || echo 0)" "$L3"
# The sed edits must have actually landed, or the two arms above would "bite"
# on a file nobody changed.
arm T9-LOGMODE pass "the mutant edits landed (the two lines above differ from the shipped ones)" "$([ "$(tok "$L3" dir_mode)" != "$(tok "$L" dir_mode)" ] && [ "$(tok "$L3" file_mode)" != "$(tok "$L" file_mode)" ] && echo 1 || echo 0)" "shipped dir=$(tok "$L" dir_mode) file=$(tok "$L" file_mode); mutant dir=$(tok "$L3" dir_mode) file=$(tok "$L3" file_mode)"
# An install.sh with no append-only step at all: the attribute is the only
# control left when a filesystem refuses the modes, so its absence must show.
cp -p "$INST" "$IS"
sed -i "s#^\(\s*d\s*\)700\(\s*swrun\s*swrun\s*/var/lib/swarnam/runner\)#\1775\2#" "$IS"
L5=$(logdecl "$IS")
lmarm T9-LOGMODE fail "runner store group-writable: reported (the anchor the tail row rests on lives there)" "$([ "$(logok "$L5")" = 0 ] && [ "$(tok "$L5" store_mode)" = 775 ] && echo 1 || echo 0)" "store_mode=$(tok "$L5" store_mode) shipped=$(tok "$L" store_mode) $L5"
cp -p "$INST" "$IS"; sed -i "/chattr +a/d" "$IS"
L4=$(logdecl "$IS")
lmarm T9-LOGMODE fail "no append-only step for the chain: check reports append_only=0" "$([ "$(tok "$L4" append_only)" = 0 ] && [ "$(logok "$L4")" = 0 ] && echo 1 || echo 0)" "$L4"
rm -f "$IS"

skip T9-INSTALLED pass "installed copies hash to the manifest" "root install only (root/ script after C9 install is run by the operator)"
skip T9-INSTALLED fail "an installed copy edited: installed_mismatch" "root install only"
# Both launch arms need the installed accounts; they live in root/c9-installed.sh
# so the rootless suite does not show this control one verdict only.
skip T9-LAUNCH fail "sw-launch without installed accounts refuses (SF1)" "paired with the pass arm in root/c9-installed.sh"
skip T9-LAUNCH pass "sw-launch on an installed machine: SW-LAUNCH ns=agent user=swarnam" "needs the root install (operator)"
skip SFIB8 pass "agent sees no operator process (ProtectProc=invisible on sw-launch)" "needs the root install (operator); root/c9-installed.sh"
skip SFIB8 fail "agent sees no operator process" "needs the root install (operator)"
skip S4-WATCHDOG pass "watchdog: violations 0" "sw-guard watchdog needs root facts; root/c9-installed.sh"
skip S4-WATCHDOG fail "planted outer-netns process killed, verify FAILs" "needs root"
exit 0

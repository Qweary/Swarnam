#!/usr/bin/env bash
# install.sh: install the Swarnam guard on this machine (unit C9). OPERATOR-RUN
# ROOT SCRIPT, days before an event, never on event morning:
#
#   <repo>/tools/guard/sw-manifest > ~/sw-manifest.txt; tail -1 ~/sw-manifest.txt
#     success: SW-MANIFEST files=<n> commit=<hash> clean=1
#   sudo <repo>/tools/guard/install.sh --manifest ~/sw-manifest.txt
#     success: SW-INSTALL verdict=PASS steps=<n>
#
# <repo> must be the operator's OWN checkout, never the agent's clone.
# Refusals, each checked before anything is changed (Shielding F24):
#   writable_ancestor   an ancestor of <repo>, <repo>, its .git, or an install
#                       file is owned by another uid, group/other-writable, or
#                       carries an ACL (another uid could have edited what runs as root)
#   dirty_tree          the install set has a change git status shows, or a
#                       skip-worktree / assume-unchanged flag that would hide one
#   manifest_mismatch   the manifest given is not the manifest of this tree now
#   installed_mismatch  a copy in the install dir does not hash to the manifest
#   account_not_dedicated  an account the guard needs ALREADY exists with uid
#                       or gid 0, or shares its uid (SF1: exec root would be
#                       host root for file capabilities); install never
#                       repurposes it. The account set is read from the guard
#                       (swhost.account_names: fixed roles plus one DNS
#                       account per instance `sw-ns.py contract` declares).
#
# Dev modes (rootless, change nothing on the host):
#   --check-only        run the three refusal checks; SW-INSTALL-CHECK verdict=...
#   --stage DIR         checks, then copy + verify into DIR; SW-INSTALL-STAGE verdict=...
#   --passwd FILE       dev only, with --check-only or --stage: a JSON list of
#                       [name, uid, gid] standing in for the passwd database
#
# Root steps: dedicated accounts with non-zero uid and gid (SF1: the five
# roles and one swdns-<kind> per DNS instance in the contract, each instance
# running as its own uid behind sw-ns's uid-keyed egress fence) and a
# subordinate range for swexec (AF2); directories; the log directory with an
# append-only chain (chattr +a where the filesystem supports it); systemd units
# (one code path: holders and DNS through `sw-ns.py up` inside sw-ns.service);
# command wrappers; user@ masked, linger off, cron.deny and at.deny for every
# guard account (B4, PROTOCOL 4b R-TR-2); polkit deny for every guard account
# (B6, FBA-8); site.yaml from the template if absent.
#
# The append-only step is verified, not assumed, and its outcome is recorded in
# /etc/swarnam/install.json as append_only=enabled|off|unsupported. Anything but
# enabled prints a WARN here and makes `sw-guard verify` grade the stack
# DEGRADED (GEIGER GF-2); it is never a refusal.
# Never touches ssh, sudoers, passwords or any jumpbox. Value-free.
#
# Event-host checklist (operator, days before; nothing here does these):
#   [ ] confirm unbound AppArmor profile on the event host. Debian/Kali ship a
#       profile `unbound` attached by path to /usr/sbin/unbound that lets it
#       read only its own trees; enforced, sw-ns's two DNS instances (config
#       under /run/swarnam) die at start, and `sw-guard ns-up` then FAILs with
#       `sw-ns dns-up verdict=FAIL reason=dns_instance_dead instance=<kind>
#       log=...Permission_denied` (s4e5 D2-A; before it this misreported
#       DEGRADED with pids). Check, want 0:
#         sudo grep -c '^unbound (enforce)' /sys/kernel/security/apparmor/profiles
#       (counts only the profile in enforce mode; `aa-status | grep -c unbound`
#       also counts complain mode and processes). Not 0: put the profile in
#       complain mode, `sudo aa-complain /etc/apparmor.d/usr.sbin.unbound`
#       (both ship in apparmor-utils: `sudo apt install
#       apparmor-utils`), or disable it, `sudo aa-disable` on the same path.
#       Then `sudo sw-guard ns-up` must print dns-up verdict=PASS (or
#       DEGRADED with dns_qtype_allowlist=ABSENT and its probe= reason, the
#       allowlist alone missing). An unbound package upgrade can reinstall
#       the profile in enforce mode: re-run the check on event day, after any
#       upgrade. No local profile override is offered: the shipped profile
#       grants nothing under /run/swarnam, no python libraries, no pid or log
#       writes, and the allowlist probe runs from TMPDIR, so an override
#       short of all of that still FAILs or DEGRADEs (Shielding S4E5 D-1).
#   [ ] the query-type allowlist: unbound built with its python module
#       (`unbound -V` lists python under Linked modules) and python3-unbound
#       installed; dns-up reads dns_qtype_allowlist=LIVE only when its probe
#       saw the module refuse a non-allowlisted type (s4e5 D3-B).
set -u
umask 022
HERE=$(cd "$(dirname "$0")" && pwd -P)
REPO=$(cd "$HERE/../.." && pwd -P)
DEST=/opt/swarnam
MANIFEST=""; MODE=install; STAGE=""; PASSWD=""
STEPS=0

die() { echo "SW-INSTALL verdict=FAIL reason=$*"; exit 1; }
step() { STEPS=$((STEPS+1)); }
while [ $# -gt 0 ]; do
  case "$1" in
    --manifest) MANIFEST="${2:-}"; shift 2 ;;
    --check-only) MODE=check; shift ;;
    --stage) MODE=stage; STAGE="${2:-}"; shift 2 ;;
    --passwd) PASSWD="${2:-}"; shift 2 ;;
    *) echo "SW-INSTALL verdict=USAGE"; exit 3 ;;
  esac
done
[ -n "$MANIFEST" ] || { echo "SW-INSTALL verdict=USAGE need --manifest FILE"; exit 3; }
[ -f "$MANIFEST" ] && [ ! -L "$MANIFEST" ] || die manifest_unreadable

OPU=${SUDO_UID:-$(id -u)}; OPG=${SUDO_GID:-$(id -g)}
[ "$MODE" = install ] && [ "$(id -u)" != 0 ] && die "not_root (run with sudo; --check-only and --stage run rootless)"
[ -n "$PASSWD" ] && [ "$MODE" = install ] && die "passwd_override_is_dev_only (--check-only or --stage)"
asop() { # run as the operator: git refuses root in a user repo, and should
  if [ "$(id -u)" = 0 ] && [ "$OPU" != 0 ]; then
    setpriv --reuid="$OPU" --regid="$OPG" --clear-groups env HOME=/nonexistent "$@"
  else "$@"; fi
}
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
chmod 755 "$W"

# ---- refusal 1: writable ancestor (F24) ------------------------------------
cp "$MANIFEST" "$W/given.txt" && chmod 644 "$W/given.txt"
out=$(python3 -I "$HERE/sw-manifest" ancestors --path "$REPO" --allow-uid "$OPU" --files-from "$W/given.txt" 2>&1)
case "$out" in *"verdict=PASS"*) ;; *) die "writable_ancestor ${out#SW-ANCESTORS verdict=FAIL }" ;; esac

# ---- refusal 2 and 3: dirty tree, manifest mismatch ------------------------
asop python3 -I "$HERE/sw-manifest" --repo "$REPO" > "$W/now.txt" 2>/dev/null
now_tail=$(tail -1 "$W/now.txt")
given_tail=$(tail -1 "$W/given.txt")
case "$now_tail" in *" clean=1") ;; *) die "dirty_tree ${now_tail#SW-MANIFEST }" ;; esac
case "$given_tail" in *" clean=1") ;; *) die "dirty_tree manifest_given_says_${given_tail##* }" ;; esac
cmp -s "$W/now.txt" "$W/given.txt" || die "manifest_mismatch (the tree changed since the manifest was made, or it is another tree)"

# ---- refusal 4: an existing account that is not dedicated (SF1) ----------
acct_py='import json, sys
sys.path.insert(0, sys.argv[1]); import swhost as H
pw = None
if sys.argv[2]:
    with open(sys.argv[2]) as f:
        pw = [tuple(x) for x in json.load(f)]
try:
    bad = H.preexisting_refusals(pw)
    names = H.account_names()
except H.HostFail as e:
    print("ERR %s" % e); sys.exit(0)
print(("BAD " + bad[0]) if bad else ("OK " + " ".join(names)))'
acct=$(python3 -I -B -c "$acct_py" "$HERE" "$PASSWD" 2>&1 | tail -1)
case "$acct" in
  "OK "*) ACCOUNTS=${acct#OK } ;;
  "BAD "*) die "account_not_dedicated ${acct#BAD } (an existing account has uid/gid 0 or a shared uid; SF1: give it a dedicated non-zero uid and gid, or remove it, then re-run)" ;;
  *) die "account_set_unreadable ${acct#ERR }" ;;
esac
NACC=$(wc -w <<<"$ACCOUNTS")
NFILES=$(sed -n 's/^SW-MANIFEST files=\([0-9]*\) .*/\1/p' <<<"$now_tail")
COMMIT=$(sed -n 's/.* commit=\([0-9a-f]*\) .*/\1/p' <<<"$now_tail")
if [ "$MODE" = check ]; then
  echo "SW-INSTALL-CHECK verdict=PASS files=$NFILES commit=${COMMIT:0:12} ancestors=ok clean=1 manifest=match accounts=$NACC"
  exit 0
fi

# ---- copy, then verify the copies (closes the check-to-copy window) -------
copy_set() { # dest
  local d="$1" line path rel
  while IFS= read -r line; do
    case "$line" in "#"*|SW-MANIFEST*) continue ;; esac
    path=${line#*  }; rel=${path#tools/}
    install -D -m "$( [ -x "$REPO/$path" ] && echo 755 || echo 644 )" "$REPO/$path" "$d/$rel" || return 1
  done < "$W/given.txt"
}
if [ "$MODE" = stage ]; then
  [ -n "$STAGE" ] || { echo "SW-INSTALL verdict=USAGE --stage DIR"; exit 3; }
  mkdir -p "$STAGE" && copy_set "$STAGE" || die stage_copy_failed
  out=$(python3 -I "$HERE/sw-manifest" check-dest "$W/given.txt" "$STAGE")
  case "$out" in *"check-dest=MATCH"*) ;; *) die "installed_mismatch ${out#SW-MANIFEST }" ;; esac
  echo "SW-INSTALL-STAGE verdict=PASS files=$NFILES commit=${COMMIT:0:12} accounts=$NACC $out"
  exit 0
fi

# ============================ root steps ====================================
G="$DEST/guard"
rm -rf "$DEST.new" && mkdir -p "$DEST.new" && copy_set "$DEST.new" || die copy_failed
out=$(python3 -I "$HERE/sw-manifest" check-dest "$W/given.txt" "$DEST.new")
case "$out" in *"check-dest=MATCH"*) ;; *) die "installed_mismatch ${out#SW-MANIFEST }" ;; esac
chown -R root:root "$DEST.new" && chmod -R go-w "$DEST.new"
rm -rf "$DEST.old"; [ -d "$DEST" ] && mv "$DEST" "$DEST.old"
mv "$DEST.new" "$DEST" || die install_move_failed
rm -rf "$DEST.old"; step

# accounts (SF1): system accounts, own group, no login shell, no password
NOLOGIN=$(command -v nologin || echo /usr/sbin/nologin)
getent group swlog >/dev/null || groupadd --system swlog || die group_swlog
for a in $ACCOUNTS; do
  case "$a" in
    swarnam) home=/var/lib/swarnam/agent ;; swexec) home=/var/lib/swarnam/swexec/work ;;
    swrun) home=/var/lib/swarnam/runner ;; *) home=/nonexistent ;;
  esac
  if ! getent passwd "$a" >/dev/null; then
    useradd --system --user-group --no-create-home --home-dir "$home" --shell "$NOLOGIN" "$a" || die "useradd_$a"
  fi
  passwd -l "$a" >/dev/null 2>&1 || true
done
usermod -aG swlog swrun || die usermod_swlog
python3 -I -B -c 'import sys; sys.path.insert(0, sys.argv[1]); import swhost as H; H.accounts(); print("ok")' "$G" \
  >/dev/null 2>&1 || die "account_not_dedicated (after creation: an account has uid/gid 0 or shares a uid; SF1)"
step
# subordinate range for swexec (AF2): a fresh 65536 block past every range in use
if ! grep -q '^swexec:' /etc/subuid 2>/dev/null || ! grep -q '^swexec:' /etc/subgid 2>/dev/null; then
  top=$(cat /etc/subuid /etc/subgid 2>/dev/null | awk -F: '{e=$2+$3; if (e>m) m=e} END{print m+0}')
  start=$(( (top < 100000 ? 100000 : top) ))
  start=$(( (start + 65535) / 65536 * 65536 ))
  usermod --add-subuids "$start-$((start+65535))" --add-subgids "$start-$((start+65535))" swexec || die subuid
fi
step

# directories
d() { install -d -m "$1" -o "$2" -g "$3" "$4" || die "dir_$4"; }
d 755 root root /etc/swarnam; d 700 root root /etc/swarnam/l3
d 755 root root /var/lib/swarnam
d 700 swrun swrun /var/lib/swarnam/runner
d 755 root root /var/lib/swarnam/swexec; d 700 swexec swexec /var/lib/swarnam/swexec/work
d 700 swarnam swarnam /var/lib/swarnam/agent
d 700 swsink swlog /var/log/swarnam
[ -e /var/log/swarnam/chain.jsonl ] || install -m 640 -o swsink -g swlog /dev/null /var/log/swarnam/chain.jsonl
# sw-necro-fwd read grant (Shielding F1), only when a dedicated swfwd account
# already exists. It must come BEFORE the chattr +a below: the kernel refuses
# an ACL write on an append-only inode (EPERM, root included). It adds no
# write bit (record_perms is unchanged) and swfwd is never added to swlog,
# the sink-socket group. The directory grant is re-made on every run because
# the `install -d -m 700` above resets the ACL mask. On a re-run the chain may
# already carry +a: a grant already present is left as it is, a missing one
# is a WARN with the manual sequence (sw-necro-fwd, "Read access"), never a
# refusal.
# PT F5 (s4e11): the account is checked FIRST, by the forwarder's own
# predicate (`sw-necro-fwd grant-check`: what the forwarder refuses to run
# as, plus a system uid from the local /etc/passwd that the account database
# agrees with), so the grant and the forwarder cannot drift. A failed check
# is a WARN and NO grant, and this step returns non-zero (fwd_grant=refused on
# the verdict line); the other steps go on. The ACL names the uid the check
# read, so the name is not resolved a second time.
swfwd_grant() { # -> 0 made or no swfwd, 1 refused, 2 setfacl trouble; sets FWD_GRANT
  local gc fuid
  FWD_GRANT=none
  getent passwd swfwd >/dev/null 2>&1 || return 0
  gc=$(python3 -I -B "$G/sw-necro-fwd" grant-check --account swfwd 2>&1 | tail -1)
  case "$gc" in
    "SW-NECRO-FWD grant-check verdict=PASS uid="*) fuid=${gc##*uid=} ;;
    *) fuid="" ;;
  esac
  case "$fuid" in ""|*[!0-9]*)
    FWD_GRANT=refused
    echo "SW-INSTALL WARN swfwd is not a dedicated nologin system account (${gc#SW-NECRO-FWD }): no read grant made; fix it (sw-necro-fwd, WHO RUNS IT) and re-run"
    return 1 ;;
  esac
  if ! command -v setfacl >/dev/null 2>&1; then
    FWD_GRANT=warn
    echo "SW-INSTALL WARN swfwd exists but setfacl is missing (package acl): no read grant made"
    return 2
  fi
  FWD_GRANT=made
  setfacl -m "u:$fuid:x" /var/log/swarnam \
    || { FWD_GRANT=warn; echo "SW-INSTALL WARN swfwd read grant on /var/log/swarnam failed"; }
  if ! getfacl -cpn /var/log/swarnam/chain.jsonl 2>/dev/null | grep -qx "user:$fuid:r--"; then
    setfacl -m "u:$fuid:r" /var/log/swarnam/chain.jsonl \
      || { FWD_GRANT=warn; echo "SW-INSTALL WARN swfwd read grant on chain.jsonl failed (already append-only?): run the sw-necro-fwd Read access sequence"; }
  fi
  [ "$FWD_GRANT" = made ] || return 2
}
swfwd_grant || true
# Append-only chain (GEIGER GF-2). The attempt stays exactly as it was, and is
# then VERIFIED with lsattr: a chattr that exits 0 without setting the
# attribute must not be recorded as enabled. Measured: on tmpfs lsattr
# succeeds and prints an empty attribute field, so chattr's own status is what
# distinguishes a filesystem that REFUSES the attribute (`unsupported`) from a
# file that simply does not carry it (`off`); this is the only step that can
# tell them apart, which is why the reason is recorded here for `sw-guard`
# facts and the verify verdict to read. NEVER a refusal: an operator on a
# filesystem without the feature still gets a working install, graded
# DEGRADED, with the directory mode and owner as the remaining control.
AO=unsupported
if chattr +a /var/log/swarnam/chain.jsonl 2>/dev/null; then
  case "$(lsattr -d /var/log/swarnam/chain.jsonl 2>/dev/null | awk 'NR==1{print $1}')" in
    *a*) AO=enabled ;;
    *)   AO=off ;;
  esac
fi
if [ "$AO" != enabled ]; then
  echo "SW-INSTALL WARN append_only=$AO /var/log/swarnam/chain.jsonl: this filesystem will not"
  echo "SW-INSTALL WARN   carry the append-only attribute, so the record can be rewritten by any"
  echo "SW-INSTALL WARN   uid that can write the file. The directory mode and owner (0700 swsink)"
  echo "SW-INSTALL WARN   are then the only control. sw-guard carries this into verify, which"
  echo "SW-INSTALL WARN   grades the stack DEGRADED until it reads append_only=enabled."
fi
step

# systemd units: one code path (sw-ns.service runs `sw-guard ns-up`, which runs
# `sw-ns.py up` and `dns-up`); the sw-ns-holder@/sw-ns-agent/sw-dns@ templates
# are NOT installed, so there is never a second way to start a holder.
# sw-window.service/.timer (s4e3 W2): the engagement window dead-man; never
# enabled, armed by apply with a runtime drop-in carrying the absolute end.
# sw-tracer.service (s4e3, PROTOCOL 4b): the exec witness, root, its own leaf.
# It needs bpftrace; without it the unit fails, the operator is not blocked,
# and verify grades tracer=ABSENT (DEGRADED), which is the honest outcome.
command -v bpftrace >/dev/null 2>&1 || echo "SW-INSTALL WARN bpftrace not found: sw-tracer will not start; verify grades tracer_absent"
for u in sw-ns.service sw-sinkd.service sw-runner.service sw-relay.service sw-watchdog.service \
         sw-window.service sw-window.timer sw-tracer.service; do
  sed "s#@GUARD@#$G#g" "$G/units/$u" > "/etc/systemd/system/$u" || die "unit_$u"
  chmod 644 "/etc/systemd/system/$u"
done
systemctl daemon-reload || die daemon_reload
step

# command wrappers
wrap() { printf '#!/bin/sh\nexec /usr/bin/python3 -I %s "$@"\n' "$G/$2" > "$1/$2"; chmod 755 "$1/$2"; }
wrap /usr/local/sbin sw-guard; wrap /usr/local/sbin sw-launch; wrap /usr/local/bin sw-preflight
step

# B4: no user manager, no linger; B6: polkit says no. PROTOCOL 4b R-TR-2:
# no execution service outside the runner's cgroup subtree may run commands
# for a guard account (the tracer would not see them), so EVERY account the
# registry derives ($ACCOUNTS, from swhost.account_names: the five plus the
# per-instance DNS accounts) gets: user manager masked, linger off, and an
# entry in cron.deny and at.deny. None of them is a login account and none
# has a legitimate crontab or at job. The deny files are written even where
# cron or at is not installed, so a later install of either starts closed.
# Where /etc/cron.allow or /etc/at.allow exists it overrides the deny file:
# an account listed there is reported, never silently left open (the
# operator's allow file is not edited).
deny_exec() {  # deny_exec SERVICE: append each account to /etc/SERVICE.deny once
  f=/etc/$1.deny; allow=/etc/$1.allow
  [ -e "$f" ] || { install -m 640 -o root -g root /dev/null "$f" || die "${1}_deny_create"; }
  for a in $ACCOUNTS; do
    grep -qx -- "$a" "$f" || printf '%s\n' "$a" >> "$f" || die "${1}_deny_$a"
    if [ -e "$allow" ] && grep -qx -- "$a" "$allow"; then
      echo "SW-INSTALL WARN $a is listed in $allow, which overrides $f: remove it there (R-TR-2)"
    fi
  done
}
for a in $ACCOUNTS; do
  uid=$(id -u "$a")
  systemctl mask "user@$uid.service" >/dev/null 2>&1 || die "mask_user_$a"
  loginctl disable-linger "$a" >/dev/null 2>&1 || true
done
deny_exec cron
deny_exec at
if [ -d /etc/polkit-1/rules.d ]; then
  # B6, widened by PROTOCOL 4b FBA-8: EVERY guard account the registry derives
  # ($ACCOUNTS) is refused every polkit action, the runner's swrun included,
  # so the system bus cannot stop or start a unit for any of them. The list is
  # rendered from $ACCOUNTS, never typed here.
  plist=$(printf '"%s", ' $ACCOUNTS); plist=${plist%, }
  cat > /etc/polkit-1/rules.d/50-swarnam-deny.rules <<EOF
// Swarnam guard (B6, FBA-8): every guard account is refused every polkit action.
polkit.addRule(function(action, subject) {
    if ([$plist].indexOf(subject.user) >= 0) { return polkit.Result.NO; }
});
EOF
  chmod 644 /etc/polkit-1/rules.d/50-swarnam-deny.rules
fi
step

[ -e /etc/swarnam/site.yaml ] || install -m 644 "$G/site.yaml.template" /etc/swarnam/site.yaml
MSHA=$(sha256sum "$W/given.txt" | cut -d' ' -f1)
ROE=$(awk '$2=="tools/roe-lint.py"{print $1}' "$W/given.txt")
printf '{"commit":"%s","files":%s,"manifest_sha256":"%s","roe_lint_sha256":"%s","guard":"%s","append_only":"%s"}\n' \
  "$COMMIT" "$NFILES" "$MSHA" "$ROE" "$G" "$AO" > /etc/swarnam/install.json
chmod 644 /etc/swarnam/install.json
step
echo "SW-INSTALL verdict=PASS steps=$STEPS files=$NFILES commit=${COMMIT:0:12} accounts=$NACC append_only=$AO fwd_grant=$FWD_GRANT"

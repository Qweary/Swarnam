#!/usr/bin/env python3
"""
finding-pack.py -- records -> portal fields (bundles/<F##>.submit.md) + upload
set (bundles/<F##>/, <= 20 files) + `bind` records, then the gate.

    finding-pack.py <F##> --claim <claim> [--claim ...] --refs <id>[,<id>...]
                    [--teams <n>[,<n>...]] [--verbatim <id>[,<id>...]]
                    [--operator <name>] [--dir <evidence dir>]

--refs takes event ids (E...), provisional ids (S..., alias-resolved) and
batch ids (B...). A batch id expands to that batch's action records whose
team is in the finding's affected_teams. --teams defaults to the teams for
which EVERY claimed outcome is shown (parser re-derived or validly attested).

What it refuses (prints `FINDING-PACK: REFUSED <reason>`, exit 1, writes nothing):
  * a finding id not matching ^F\\d{2,3}$, or any ref not matching the id
    grammar, before any path is built;
  * a broken chain, a ref that resolves only to the spill (run ev --reconcile),
    a ref that is voided or not kind action/capture;
  * an out/ file whose header (or record) is cmd_masked:false;
  * any cited file whose fresh sha256 differs from its record;
  * more than 20 files or a file over the portal size;
  * any staged byte sequence containing the HMAC key.

Masking: EVERY out/ file is bundled as the masked
derivative by default, whatever its class: the ev header plus the output
with every token outside a fixed allowlist (IPv4 addresses, ip:port, status
glyphs, protocol names) replaced by <MASKED>. A positive list cannot
mis-classify a secret as safe; the cost is that a scorer sees framing, not
content. An out/ file is copied verbatim ONLY when the operator names its
action record with --verbatim <id>[,<id>...] for this finding; the flag is
written into every bind of the batch and the gate prints it. The flag is
refused for a record whose output is secret (contains_secrets:true,
truncated:true, or class cred_recovery/data_recovery). The secret detector
still runs over every bundled text file as a secondary signal; it is not
the control that decides verbatim. Images are copied by bytes after a
sha256 check; they are never decoded.

Command text: every outward copy of the command -- the header inside
each bundle file and the submit.md "Steps taken" notes -- is RENDERED FROM AN
ALLOWLIST (ev_build.render_outward): the command word, flag-shaped tokens,
addresses, ports and <CRED:...> pointers survive, everything else becomes
<MASKED>. Then the secret detector runs over every bundled text file and over
submit.md; any hit is a refusal (the gate repeats both checks).

Every bundled file comes from a referenced record; nothing else is copied.
Binds are written through evlog.append (one per claim, one batch). The gate
(evidence-check.py) runs last and its verdict line is this tool's last line;
the exit status is the gate's.
"""

import argparse
import importlib.util
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.realpath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import evlog        # noqa: E402

GATE_PATH = os.path.join(HERE, "evidence-check.py")
_spec = importlib.util.spec_from_file_location("evidence_check", GATE_PATH)
gate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gate)

NOTE_CAP = 400


class Refused(Exception):
    pass


def _ids(values):
    out = []
    for v in values:
        for part in v.split(","):
            part = part.strip()
            if not part:
                continue
            if not (evlog.is_ref_id(part) or evlog.BATCH_ID_RE.match(part)):
                raise Refused("ref %r does not match the id grammar" % gate.clean(part, 40))
            out.append(part)
    if not out:
        raise Refused("no --refs given")
    return out


def _teams(value):
    if value is None:
        return None
    if not re.match(r"^\d{1,3}(,\d{1,3})*\Z", value.replace(" ", "")):
        raise Refused("--teams must be a comma-separated list of team numbers")
    try:
        return frozenset(int(x) for x in value.replace(" ", "").split(","))
    except ValueError:
        raise Refused("--teams must be a comma-separated list of team numbers")


def collect(c, refs):
    """Resolve refs -> (explicit actions, batch actions, captures)."""
    explicit, batch, captures = [], [], []
    for ref in refs:
        if ref.startswith("B"):
            members = [r for r in c.led.records if r.get("kind") == "action" and r.get("batch_id") == ref
                       and r.get("schema") == evlog.SCHEMA and not c.is_voided(r)]
            if not members:
                if any(r.get("batch_id") == ref for r in c.led.spill):
                    raise Refused("batch %s is only in the spill; run `ev --reconcile`" % ref)
                raise Refused("batch %s has no unvoided action records in the ledger" % ref)
            batch.extend(members)
            continue
        r, where = c.led.resolve(ref)
        if r is None:
            raise Refused("ref %s does not resolve" % ref)
        if where != "ledger":
            raise Refused("ref %s is only in the spill; run `ev --reconcile`" % ref)
        if r.get("schema") != evlog.SCHEMA:
            raise Refused("ref %s has an unknown schema" % ref)
        if c.is_voided(r):
            raise Refused("ref %s is voided" % ref)
        if r.get("kind") == "action":
            explicit.append(r)
        elif r.get("kind") == "capture":
            captures.append(r)
        else:
            raise Refused("ref %s is kind %r; only action and capture records can be bound"
                          % (ref, gate.clean(r.get("kind"), 20)))
    return explicit, batch, captures


def team_of(r):
    return (r.get("target") or {}).get("team") if r.get("kind") == "action" else r.get("team")


def stage_files(c, actions, captures, verbatim=frozenset()):
    """-> list of (name, bytes, description). Refuses on any defect.
    `verbatim`: event ids the operator flagged for a verbatim copy;
    every other out/ file gets the masked derivative."""
    files, names = [], set()
    done_paths = set()
    flagged_paths = {(a.get("out") or {}).get("path") for a in actions if a.get("event_id") in verbatim}
    for a in actions:
        out = a.get("out") or {}
        path = out.get("path")
        if not path or path in done_paths:
            continue
        done_paths.add(path)
        data, why = c.file(path, out.get("sha256"))
        if data is None:
            raise Refused("%s (cited by %s): %s" % (gate.clean(path, 80), a.get("event_id"), why))
        sp = gate.split_out(data)
        if sp is None:
            raise Refused("%s has no ev header; cannot bundle it" % gate.clean(path, 80))
        if out.get("cmd_masked") is not True or sp[2].get("cmd_masked") != "true":
            raise Refused("%s has cmd_masked:false; a human must mask that command before it is "
                          "bundled" % gate.clean(path, 80))
        base = path.split("/", 1)[1]
        # all records sharing this out/ file: any of them forcing secrets forces the file.
        # output over the scan cap (truncated) is treated as secret.
        secret = False
        for b in [a] + actions:
            bo = b.get("out") or {}
            if bo.get("path") == path and (bo.get("contains_secrets") is not False
                                           or bo.get("truncated") is True
                                           or b.get("action_class") in gate.ev_build.FORCE_SECRETS):
                secret = True
        if secret and path in flagged_paths:
            raise Refused("--verbatim names a record whose out/ file %s is secret (contains_secrets, "
                          "truncated or a forced class); it can only be bundled masked" % gate.clean(path, 80))
        if path not in flagged_paths:
            name = base[:-4] + ".masked.txt" if base.endswith(".txt") else base + ".masked.txt"
            md = gate.mask_output(data)
            if md is None:
                raise Refused("%s: header command cannot be rendered for outward use" % gate.clean(path, 80))
            files.append((name, md, "masked derivative of %s (%s)"
                          % (path, "contains_secrets" if secret else "default; no --verbatim flag")))
        else:
            # the header command is re-rendered from the allowlist; output is verbatim
            ov = gate.outward_verbatim(data)
            if ov is None:
                raise Refused("%s: header command cannot be rendered for outward use" % gate.clean(path, 80))
            files.append((base, ov, "VERBATIM output of %s by operator --verbatim flag (header command "
                                    "allowlist-rendered)" % path))
    for name, data, desc in files:
        # defence in depth over every text file that leaves the laptop
        hits = gate.ev_build.secret_hits(data)
        if hits:
            raise Refused("%s matches the secret detector (%s); a human must mask it before it is bundled"
                          % (gate.clean(name, 80), ",".join(hits)))
    for cap in captures:
        img = cap.get("img") or {}
        data, why = c.file(img.get("path"), img.get("sha256"))
        if data is None:
            raise Refused("image %s (capture %s): %s" % (gate.clean(img.get("path"), 80), cap.get("event_id"), why))
        files.append((img["path"].split("/", 1)[1], data, "image of capture %s" % cap.get("event_id")))
    for name, data, _ in files:
        if name in names or name.startswith(".") or "/" in name:
            raise Refused("bundle file name %s collides or is unsafe" % gate.clean(name, 80))
        names.add(name)
        if len(data) > gate.MAX_FILE_BYTES:
            raise Refused("%s is over the portal file size" % gate.clean(name, 80))
        if c.key is not None and (c.key in data or c.key.hex().encode() in data.lower()):
            raise Refused("%s would carry the HMAC key" % gate.clean(name, 80))
    if len(files) > gate.MAX_FILES:
        raise Refused("%d files exceed the portal limit of %d; split the finding" % (len(files), gate.MAX_FILES))
    return files


def notes_text(c, F, claims, teams, actions, files):
    lines = []
    lines.append("Finding %s. Outcomes are proven by per-team text records from the evidence ledger; "
                 "images, where present, are attachments to those records." % F)
    lines.append("")
    lines.append("Outcome by team:")
    for claim in sorted(claims):
        for team in sorted(teams):
            hit = None
            for a in actions:
                q = c.qualify(a)
                if q["ok"] and q["claim"] == claim and q["team"] == team:
                    hit = (a, q)
                    break
            if hit is None:
                lines.append("- %s, team %d: NOT SHOWN" % (claim, team))
                continue
            a, q = hit
            tgt = a.get("target") or {}
            lines.append("- %s, team %d: %s; record %s, %s UTC, host %s, class %s"
                         % (claim, team, q["label"], a.get("event_id"), a.get("ts_start"),
                            gate.clean(tgt.get("host") or "-", 32), a.get("action_class")))
    lines.append("")
    lines.append("Steps taken (credential arguments appear as <CRED:...> pointers, never values):")
    seen = set()
    for a in sorted(actions, key=lambda r: r.get("seq") or 0):
        path = (a.get("out") or {}).get("path")
        if not path or path in seen:
            continue
        seen.add(path)
        data, _ = c.file(path, (a.get("out") or {}).get("sha256"))
        sp = gate.split_out(data)
        if sp is None:
            continue
        hdr = sp[2]
        cmd = gate.outward_command(data)       # allowlist-rendered, never the local text
        if cmd is None:
            cmd = gate.ev_build.OUT_MASK
        lines.append("- %s UTC %s rc=%s: %s" % (gate.clean(hdr.get("ts_start"), 32),
                                                gate.clean(hdr.get("action_class"), 32),
                                                gate.clean(hdr.get("rc"), 24), gate.clean(cmd, NOTE_CAP)))
    lines.append("")
    lines.append("Evidence files (sha256, first 16 hex):")
    for name, data, desc in files:
        lines.append("- %s  %s  (%s)" % (gate.clean(name, 80), gate._sha(data)[:16], gate.clean(desc, 120)))
    return "\n".join(lines) + "\n"


def write_bundle(evdir, F, files):
    """Stage under bundles/.<F>.staging-<ulid>/ then swap into bundles/<F>/."""
    dfd = evlog.open_evdir(evdir, create=False)
    try:
        bfd = evlog.open_subdir(dfd, "bundles", create=True)
        try:
            stage = ".%s.staging-%s" % (F, evlog.ulid())
            sfd = evlog.open_subdir(bfd, stage, create=True)
            try:
                for name, data, _ in files:
                    evlog.create_new_file(sfd, name, data)
            finally:
                os.close(sfd)
            return stage
        finally:
            os.close(bfd)
    finally:
        os.close(dfd)


def swap_in(evdir, F, stage, submit_text):
    dfd = evlog.open_evdir(evdir, create=False)
    try:
        bfd = evlog.open_subdir(dfd, "bundles", create=False)
        try:
            try:
                st = os.stat(F, dir_fd=bfd, follow_symlinks=False)
                old = ".%s.superseded-%s" % (F, evlog.ulid())
                os.rename(F, old, src_dir_fd=bfd, dst_dir_fd=bfd)
                if gate.stat.S_ISDIR(st.st_mode):
                    shutil.rmtree(os.path.join(evdir, "bundles", old))
                else:
                    os.unlink(old, dir_fd=bfd)
            except FileNotFoundError:
                pass
            os.rename(stage, F, src_dir_fd=bfd, dst_dir_fd=bfd)
            tmp = ".%s.submit.md.tmp-%s" % (F, evlog.ulid())
            evlog.create_new_file(bfd, tmp, submit_text.encode("utf-8"))
            os.rename(tmp, F + ".submit.md", src_dir_fd=bfd, dst_dir_fd=bfd)
        finally:
            os.close(bfd)
    finally:
        os.close(dfd)


def discard(evdir, stage):
    p = os.path.join(evdir, "bundles", stage)
    if stage.startswith(".") and os.path.isdir(p) and not os.path.islink(p):
        shutil.rmtree(p, ignore_errors=True)


def pack(args):
    F = args.finding
    if args.operator is not None and not evlog.LABEL_RE.match(args.operator):
        raise Refused("--operator must match %s (it is written into the bind record)" % evlog.LABEL_RE.pattern)
    if not evlog.FINDING_RE.match(F):
        raise Refused("finding id must match ^F\\d{2,3}$")
    claims = frozenset(args.claim or [])
    if not claims or not claims <= evlog.CLAIMS:
        raise Refused("--claim must name one or more of: %s" % ", ".join(sorted(evlog.CLAIMS)))
    refs = _ids(args.refs or [])
    want_teams = _teams(args.teams)
    evdir = args.dir
    try:
        ok, bad, msg = evlog.verify(evdir)
    except evlog.EvLogError as e:
        raise Refused("ledger unusable: %s" % e.reason)
    if not ok:
        raise Refused("ledger chain broken at seq %s: %s" % (bad, msg))
    c = gate.Consumer(evdir)
    explicit, batch, captures = collect(c, refs)
    cands = explicit + [b for b in batch if b not in explicit]
    shown = {cl: {c.qualify(a)["team"] for a in cands
                  if c.qualify(a)["ok"] and c.qualify(a)["claim"] == cl} for cl in claims}
    derived = frozenset.intersection(*[frozenset(v) for v in shown.values()])
    teams = want_teams if want_teams is not None else derived
    if not teams:
        raise Refused("no team has every claimed outcome shown (%s); nothing to pack"
                      % "; ".join("%s: teams %s" % (cl, ",".join(map(str, sorted(v))) or "none")
                                  for cl, v in sorted(shown.items())))
    for r in explicit + captures:
        if team_of(r) not in teams:
            raise Refused("ref %s is team %s, outside affected_teams %s"
                          % (r.get("event_id"), team_of(r), ",".join(map(str, sorted(teams)))))
    actions = explicit + [b for b in batch if b not in explicit and team_of(b) in teams]
    verbatim = set()
    for ref in (_ids(args.verbatim) if args.verbatim else []):
        r, where = c.led.resolve(ref)
        if r is None or where != "ledger" or r not in actions or not (r.get("out") or {}).get("path"):
            raise Refused("--verbatim %s is not a bound action record with an out/ file" % gate.clean(ref, 40))
        verbatim.add(r["event_id"])
    files = stage_files(c, actions, captures, frozenset(verbatim))
    stage = write_bundle(evdir, F, files)
    try:
        bound_ids = []
        for r in actions + captures:
            if r["event_id"] not in bound_ids:
                bound_ids.append(r["event_id"])
        now = evlog.utc_now()
        binds = [{"kind": "bind", "finding": F, "claim": cl, "refs": bound_ids,
                  "affected_teams": sorted(teams), "ts": now, "verbatim": sorted(verbatim),
                  "operator": args.operator or None}
                 for cl in sorted(claims)]
        notes = notes_text(c, F, claims, teams, actions, files)
        built = {}

        def finalize(assign, recs):
            # submit.md names the bind batch, so it is assembled once the batch id is known, under
            # the ledger lock; every bind records its sha256 and the gate requires a byte match.
            text = ("# %s: portal fields (generated by finding-pack.py; do not hand-edit, re-pack)\n\n"
                    % F) + gate.render_submit_fields(F, assign["batch_id"], teams, claims) + (
                "\nchange_made has no portal checkbox: when it is yes, say so in notes.\n"
                "Upload every file in bundles/%s/ (%d file(s)). Source IP fields are set by hand.\n\n"
                "## notes\n\n" % (F, len(files))) + notes
            built[assign["where"]] = text
            dg = gate._sha(text.encode("utf-8"))
            return [{"submit_sha256": dg} for _ in recs]
        res = evlog.append(binds, evdir=evdir, batch=True, finalize=finalize)
        if res.status != "ledger" or res.faults or "ledger" not in built:
            raise Refused("bind records were not chained (status %s, %s); nothing swapped in"
                          % (res.status, res.reason or "-"))
        submit = built["ledger"]
        hits = gate.ev_build.secret_hits(submit)
        if hits:
            raise Refused("submit.md notes match the secret detector (%s); nothing swapped in" % ",".join(hits))
        swap_in(evdir, F, stage, submit)
    except BaseException:
        discard(evdir, stage)
        raise
    print("FINDING-PACK: wrote bundles/%s/ (%d file(s)) and bundles/%s.submit.md; bind batch %s; teams %s"
          % (F, len(files), F, res.batch_id, ",".join(map(str, sorted(teams)))))
    for name, data, desc in files:
        print("  %s  %s" % (gate.clean(name, 80), gate.clean(desc, 120)))
    for eid in sorted(verbatim):
        print("FINDING-PACK: VERBATIM %s by operator flag" % eid)
    return res.batch_id


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Refused("usage: %s" % message)


def main(argv=None):
    # no option-name abbreviations, so a rule keyed on the literal `--verbatim` sees every use
    p = _Parser(prog="finding-pack.py", description="records -> submit.md + bundle + bind, then the gate",
                allow_abbrev=False)
    p.add_argument("finding")
    p.add_argument("--claim", action="append")
    p.add_argument("--refs", action="append")
    p.add_argument("--teams", default=None)
    p.add_argument("--verbatim", action="append",
                   help="action ids whose out/ file is bundled verbatim (default: masked for every file)")
    p.add_argument("--operator", default=os.environ.get("EV_OPERATOR") or os.environ.get("USER"))
    p.add_argument("--dir", default=os.environ.get("EV_DIR") or evlog.DEFAULT_EVDIR)
    try:
        args = p.parse_args(argv)
        pack(args)
    except Refused as e:
        print("FINDING-PACK: REFUSED %s" % gate.clean(str(e), 400))
        return 1
    except Exception as e:
        print("FINDING-PACK: REFUSED internal error %s %s" % (type(e).__name__, gate.clean(str(e), 200)))
        return 1
    sys.stdout.flush()
    g = subprocess.run([sys.executable, "-I", GATE_PATH, args.finding, "--dir", args.dir],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    sys.stdout.write(g.stdout.decode("utf-8", "replace"))
    if g.returncode != 0 and b"EVIDENCE-CHECK:" not in g.stdout:
        print("EVIDENCE-CHECK: REJECT %s reasons=1 class=ERROR" % args.finding)
    return g.returncode if g.returncode != 0 else 0


if __name__ == "__main__":
    try:
        rc = main()
    except BaseException as ex:
        print("FINDING-PACK: REFUSED internal error %s" % type(ex).__name__)
        rc = 1
    sys.exit(rc)

#!/usr/bin/env python3
"""
Consumer-side tests (s4b): evidence-check.py (the refusal gate) and
finding-pack.py. Called from test_evidence.main() so the single runner keeps
one final count line. Synthetic fixtures only: RFC 5737 addresses,
placeholder strings, no target data, no network.

Every check pairs a REJECT fixture with a control that differs in the
triggering field and must PASS (or the reverse), so each test can produce the
opposite verdict.
"""

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys

T = None   # the test_evidence module (helpers, check, SCRATCH)

TESTS = os.path.dirname(os.path.realpath(__file__))
TOOLS = os.path.normpath(os.path.join(TESTS, os.pardir, os.pardir))
GATE = os.path.join(TOOLS, "evidence-check.py")
PACK = os.path.join(TOOLS, "finding-pack.py")
sys.path.insert(0, TOOLS)
import evlog        # noqa: E402
import ev_parsers   # noqa: E402
import ev_build     # noqa: E402

A1 = "192.0.2.10"        # team 1 (BOXMAP in test_evidence)
A2 = "198.51.100.10"     # team 2
NXC_OK = ("SMB         %s   445    HOSTA            [*] Windows (name:HOSTA) (domain:example)\n"
          "SMB         %s   445    HOSTA            [+] example\\fixture-user:<CRED> (Pwn3d!)\n")
NXC_FAIL = ("SMB         %s   445    HOSTA            [*] banner says [+] (Pwn3d!)\n"
            "SMB         %s   445    HOSTA            [-] example\\fixture-user:<CRED> STATUS_LOGON_FAILURE\n")
VERDICT_RE = re.compile(r"^EVIDENCE-CHECK: (PASS|REJECT) (\S+) reasons=(\d+)( class=(ERROR|USAGE))?$")
_runs = []          # (rc, verdict line) of every gate run, for the parity check


def _load_gate(path=GATE, name="evidence_check_t"):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


# ───────────────────────────── fixture builders ───────────────────────────

def mk_action(d, output, team=1, addr=A1, host="ALPHA", claim="root_access", action_class="access_check",
              cmd=None, result="unknown", parser=None, rc=0, contains_secrets=False, cmd_masked=True,
              lines=None, timeout=evlog.LOCK_TIMEOUT_S, ts_end=None, truncated=False, **extra):
    """Append one action record + its out/ file through evlog.append, the way
    ev_build.commit does (header via ev_build._header)."""
    cmd = cmd or ("nxc smb %s -u fixture-user -p <CRED:h:0a1b2c3d>" % addr)
    raw = output.encode()
    now = evlog.utc_now()
    meta = {"ts_start": now, "ts_end": ts_end or now, "operator": "fixture-op", "agent": "manual",
            "action_class": action_class, "target_desc": ["t%d" % team], "interrupted": False,
            "rc": rc, "parser": parser, "cmd_masked": cmd_masked, "cmd_text": cmd, "faults": []}
    rec = {"kind": "action", "action_class": action_class, "ts_start": now, "ts_end": ts_end or now,
           "operator": "fixture-op", "agent": "manual",
           "target": {"team": team, "host": host, "ip_ref": "t%d.10" % team, "addr": addr, "service": None},
           "result": result, "indicator": None, "claim": claim, "rc": rc, "cmd_ref": "ev",
           "cmd_hmac": None, "parser": parser, "_lines": lines}
    rec.update(extra)

    def finalize(assign, recs):
        hdr = ev_build._header(assign, meta)
        hl = hdr.count(b"\n")
        data = hdr + raw
        name = "%s.txt" % assign["batch_id"]
        dfd = evlog.open_evdir(d, create=False)
        try:
            ofd = evlog.open_subdir(dfd, "out", create=True)
            try:
                evlog.create_new_file(ofd, name, data)
            finally:
                os.close(ofd)
        finally:
            os.close(dfd)
        ls = None
        if recs[0].get("_lines"):
            a, b = map(int, recs[0]["_lines"].split("-"))
            ls = "%d-%d" % (a + hl, b + hl)
        return [{"out": {"path": "out/" + name, "sha256": hashlib.sha256(data).hexdigest(),
                         "bytes": len(data), "lines": ls, "excerpt_hmac": None,
                         "contains_secrets": contains_secrets, "cmd_masked": cmd_masked, "truncated": truncated}}]

    res = evlog.append([rec], evdir=d, batch=True, finalize=finalize, timeout=timeout)
    assert res.status in ("ledger", "spill"), res
    if res.status == "ledger":
        return T.ledger(d)[-1]
    return T.spill(d)[-1]


def mk_parsed(d, output_tpl, team=1, addr=A1, claim="root_access", force_result=None, **kw):
    """A record whose result came from the registry parser (nxc-auth@1),
    computed exactly as the writer would (contains_secrets from the detector)."""
    out = output_tpl % (addr, addr)
    kw.setdefault("contains_secrets", ev_build.contains_secrets(kw.get("action_class", "access_check"), out.encode()))
    p = ev_parsers.get("nxc-auth@1")
    pr = ev_parsers.run(p, ["nxc", "smb", addr, "-u", "fixture-user", "-p", "x"], {addr},
                        out.encode(), 0, [], claim).get(addr)
    lines = kw.pop("lines", pr["lines"])
    return mk_action(d, out, team=team, addr=addr, claim=claim, parser="nxc-auth@1",
                     result=force_result or pr["result"], lines=lines,
                     indicator=pr["indicator"], **kw)


def mk_attest(d, ref_rec, lines="18-18", claim=None, operator="fixture-op", ref=None, basis_out=None,
              stale=False):
    key = evlog.load_key(d)
    out = ref_rec["out"]["path"]
    _, ex = evlog.read_out_lines(d, out, lines)
    if stale:
        ex = ex + b"stale"
    claim = claim or ref_rec.get("claim") or "root_access"
    rec = {"kind": "attest", "ref": ref or ref_rec.get("event_id") or ref_rec.get("provisional_id"),
           "result": "success", "claim": claim, "operator": operator, "via": "tty", "ts": evlog.utc_now(),
           "basis": {"out": basis_out or out, "lines": lines, "excerpt_hmac": evlog.keyed_digest(key, ex)}}
    res = evlog.append([rec], evdir=d)
    assert res.status == "ledger", res
    return T.ledger(d)[-1]


_img_n = [0]


def mk_capture(d, parent, team=1, host="ALPHA", mode="authenticated", title="Dashboard",
               final_url="http://192.0.2.10/admin/", url="http://192.0.2.10/admin/", status=200,
               phash="0123456789abcdef", session_ref="parent", ts=None, body=None, drop=(), **imgx):
    _img_n[0] += 1
    body = body if body is not None else b"\x89PNG\r\n\x1a\nFIXTURE-%d" % _img_n[0]
    dfd = evlog.open_evdir(d, create=False)
    try:
        ifd = evlog.open_subdir(dfd, "img", create=True)
        try:
            name = "fx-%04d.png" % _img_n[0]
            evlog.create_new_file(ifd, name, body)
        finally:
            os.close(ifd)
    finally:
        os.close(dfd)
    img = {"path": "img/" + name, "sha256": hashlib.sha256(body).hexdigest(), "bytes": len(body),
           "phash": phash, "mode": mode, "session_ref": parent if session_ref == "parent" else session_ref,
           "shows": "unknown", "url": url, "final_url": final_url, "http_status": status, "title": title}
    img.update(imgx)
    for k in drop:
        img.pop(k, None)
    rec = {"kind": "capture", "parent": parent, "ts": ts or evlog.utc_now(), "team": team, "host": host, "img": img}
    res = evlog.append([rec], evdir=d)
    assert res.status == "ledger", res
    return T.ledger(d)[-1]


def mk_void(d, refs, reason="fixture"):
    evlog.append([{"kind": "void", "refs": refs, "reason": reason, "ts": evlog.utc_now()}], evdir=d)


def forge_append(d, rec):
    """TEST-ONLY: append a correctly chained line WITHOUT validation, to put a
    record the writer would refuse (e.g. kind 'Action') into the ledger."""
    p = os.path.join(d, evlog.LEDGER)
    lines = open(p, "rb").read().splitlines() if os.path.exists(p) else []
    prev = hashlib.sha256(lines[-1]).hexdigest() if lines else None
    n = len(lines) + 1
    rec = dict(rec, schema=evlog.SCHEMA, prev=prev)
    rec["seq"] = n
    rec["event_id"] = "E%06d-20260101T000000Z" % n
    with open(p, "ab") as f:
        f.write(evlog.serialize(rec) + b"\n")
    return rec


def bundle_of(d, refs, verbatim=()):
    """The upload set finding-pack would stage for these refs: the outward
    copy of each action's out/ file (the masked derivative, unless the
    action id is in `verbatim`), then the images of captures. (name, bytes) pairs."""
    g = _load_gate()
    files, done = [], set()
    for ref in refs:
        r, _ = evlog.Ledger(d).resolve(ref)
        if r is None:
            continue
        if r.get("kind") == "action" and (r.get("out") or {}).get("path"):
            path = r["out"]["path"]
            if path in done:
                continue
            done.add(path)
            data = open(os.path.join(d, path), "rb").read()
            base = path.split("/", 1)[1]
            if (r["out"].get("contains_secrets") is not False or r["out"].get("truncated") is True
                    or r.get("action_class") in ev_build.FORCE_SECRETS or r.get("event_id") not in verbatim):
                files.append((base[:-4] + ".masked.txt", g.mask_output(data)))
            else:
                files.append((base, g.outward_verbatim(data)))
        elif r.get("kind") == "capture":
            files.append((r["img"]["path"].split("/", 1)[1], open(os.path.join(d, r["img"]["path"]), "rb").read()))
    return files


def manual_pack(d, F, claims, teams, refs, files=(), auto_out=False, verbatim=(), verbatim_second=None,
                second_digest=None):
    """Bind + submit.md + bundle without finding-pack (for gate-only fixtures).
    auto_out=True adds the outward copies of the referenced actions' out/
    files (the gate requires the relied-on records' files)."""
    if auto_out:
        names = {n for n, _ in files}
        files = list(files) + [(n, b) for n, b in bundle_of(d, [r for r in refs], verbatim)
                               if n not in names and not n.endswith((".png", ".jpg"))]
    binds = [dict({"kind": "bind", "finding": F, "claim": c, "refs": list(refs),
                   "affected_teams": sorted(teams), "ts": evlog.utc_now(), "operator": "fixture-op"},
                  **({"verbatim": sorted(verbatim)} if verbatim else {})) for c in sorted(claims)]
    if verbatim_second is not None:     # a second bind for the same claim, with its own flag
        binds.append(dict(binds[0], verbatim=sorted(verbatim_second)))
    g = _load_gate()
    sub = {}

    def finalize(assign, recs):         # as finding-pack does: the binds record submit.md's digest
        sub["text"] = "# fixture\n\n" + g.render_submit_fields(F, assign["batch_id"], teams, claims)
        dg = [{"submit_sha256": hashlib.sha256(sub["text"].encode()).hexdigest()} for _ in recs]
        if second_digest is not None and len(dg) > 1:   # one bind records a different digest
            dg[-1] = {"submit_sha256": second_digest}
        return dg
    res = evlog.append(binds, evdir=d, batch=True, finalize=finalize)
    assert res.status == "ledger", res
    bdir = os.path.join(d, "bundles")
    os.makedirs(bdir, mode=0o700, exist_ok=True)
    fdir = os.path.join(bdir, F)
    if os.path.isdir(fdir):
        shutil.rmtree(fdir)
    os.makedirs(fdir, mode=0o700)
    for name, data in files:
        with open(os.path.join(fdir, name), "wb") as f:
            f.write(data)
    with open(os.path.join(bdir, F + ".submit.md"), "w") as f:
        f.write(sub["text"])
    return res.batch_id


# ───────────────────────────── runners ────────────────────────────────────

VT_DIR = []


def vtools():
    """TEST-ONLY scratch copy of the tools with nxc-auth@1 marked verified
    (the s4b flag flip, simulated). Returns (gate path, pack path). Used only
    where a test needs a parser-confirmed success; the real tools ship it
    disabled and their gate refuses it."""
    if not VT_DIR:
        vt = os.path.join(T.SCRATCH, "verified-tools")
        os.makedirs(vt, exist_ok=True)
        for f in ("evlog.py", "ev_parsers.py", "ev_build.py", "evidence-check.py", "finding-pack.py"):
            shutil.copy(os.path.join(TOOLS, f), vt)
        pp = os.path.join(vt, "ev_parsers.py")
        src = open(pp).read()
        cls = src.index("class NxcAuth(Parser):")
        needle = "    verified_against_real_output = False"
        at = src.index(needle, cls)
        open(pp, "w").write(src[:at] + "    verified_against_real_output = True   # TEST-ONLY copy" + src[at + len(needle):])
        VT_DIR.append(vt)
    return os.path.join(VT_DIR[0], "evidence-check.py"), os.path.join(VT_DIR[0], "finding-pack.py")


def gate(d, F="F01", path=GATE, extra=()):
    p = subprocess.run([sys.executable, "-I", path, F, "--dir", d] + list(extra),
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
    out = p.stdout.decode()
    last = out.rstrip("\n").splitlines()[-1] if out.strip() else ""
    _runs.append((p.returncode, last))
    return p.returncode, out, last


def verdict_of(last):
    m = VERDICT_RE.match(last)
    return m.group(1) if m else None


def passed(r):
    return r[0] == 0 and verdict_of(r[2]) == "PASS"


def rejected(r, needle=None):
    ok = r[0] != 0 and verdict_of(r[2]) == "REJECT"
    return ok and (needle is None or needle in r[1])


def pack(d, F, claims, refs, teams=None, path=PACK, verbatim=()):
    args = [sys.executable, "-I", path, F, "--dir", d, "--refs", ",".join(refs), "--operator", "fixture-op"]
    if verbatim:
        args += ["--verbatim", ",".join(verbatim)]
    for c in claims:
        args += ["--claim", c]
    if teams:
        args += ["--teams", teams]
    p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
    out = p.stdout.decode()
    last = out.rstrip("\n").splitlines()[-1] if out.strip() else ""
    if last.startswith("EVIDENCE-CHECK:"):
        _runs.append((p.returncode, last))
    return p.returncode, out, last


def attested(d, team=1, addr=A1, claim="root_access", output="line1\nline2\n", **kw):
    a = mk_action(d, output, team=team, addr=addr, claim=claim, **kw)
    mk_attest(d, a)
    return a


def ck(name, real, control, detail=""):
    T.check(name, real, control, detail)


# ───────────────────────────── rule 0 / attest / parser ───────────────────

RULE0_SUITE = []    # (dir, finding, expected verdict) for the mutation check


def t_rule0():
    d = T.newdir()
    a = mk_action(d, "line1\nline2\n")
    r = pack(d, "F01", ["root_access"], [a["event_id"]], teams="1")
    gd = gate(d)
    c = T.newdir()
    ca = attested(c)
    rc = pack(c, "F01", ["root_access"], [ca["event_id"]])
    ck("rule 0: unknown record, no attest -> REJECT (control: valid attest -> PASS)",
       rejected(gd, "claim root_access not shown for team 1"), passed(rc), gd[1] + rc[1])
    RULE0_SUITE.extend([(d, "F01", "REJECT"), (c, "F01", "PASS")])
    # rendered attest with count
    ck("attest PASS prints ATTEST line, framed basis lines and attests=1",
       "ATTEST " in rc[1] and "BEGIN TARGET-SUPPLIED DATA (attest" in rc[1] and "line1" in rc[1]
       and "attests=1" in rc[1] and "operator-attested via" in rc[1], True, rc[1])

    # stale basis digest
    s = T.newdir()
    sa = mk_action(s, "line1\nline2\n")
    mk_attest(s, sa, stale=True)
    rs = pack(s, "F01", ["root_access"], [sa["event_id"]], teams="1")
    ck("rule 0: attest with stale basis digest -> REJECT naming condition 7 (control: fresh -> PASS)",
       rejected(rs, "attest ignored") and ": 7 excerpt_hmac" in rs[1], passed(rc), rs[1])
    RULE0_SUITE.append((s, "F01", "REJECT"))

    # forged success / genuine parser success
    VG, VP = vtools()
    f = T.newdir()
    fa = mk_parsed(f, NXC_FAIL, force_result="success", lines="2-2")
    rf = pack(f, "F01", ["root_access"], [fa["event_id"]], teams="1", path=VP)
    gf = gate(f, path=VG)
    p = T.newdir()
    pa = mk_parsed(p, NXC_OK)
    rp = pack(p, "F01", ["root_access"], [pa["event_id"]], path=VP)
    ck("record says success but out/ holds failure framing -> REJECT (control: genuine framed success -> PASS)",
       rejected(gf, "re-derives fail") and pa["result"] == "success", passed(rp), gf[1] + rp[1])
    ck("parser-confirmed PASS prints attests=0 and the parser label",
       "attests=0" in rp[1] and "parser-confirmed (nxc-auth@1)" in rp[1], True, rp[1])
    RULE0_SUITE.extend([(f, "F01", "REJECT"), (p, "F01", "PASS")])

    # success with no parser at all
    n = T.newdir()
    na = mk_action(n, "line1\n", result="success")
    manual_pack(n, "F01", ["root_access"], [1], [na["event_id"]], auto_out=True)
    gn = gate(n)
    ck("result success with no parser -> REJECT (control: attested unknown -> PASS)",
       rejected(gn, "no parser to re-derive"), passed(rc), gn[1])
    RULE0_SUITE.append((n, "F01", "REJECT"))

    # attest trying to override a parsed fail
    o = T.newdir()
    oa = mk_parsed(o, NXC_FAIL)
    mk_attest(o, oa, lines="19-19")
    manual_pack(o, "F01", ["root_access"], [1], [oa["event_id"]], auto_out=True)
    go = gate(o)
    ck("rule 0: attest on a parsed fail -> REJECT (control: attest on unknown -> PASS)",
       oa["result"] == "fail" and rejected(go, "an attest raises unknown only"), passed(rc), go[1])
    RULE0_SUITE.append((o, "F01", "REJECT"))

    # c2_task claim:null
    c2 = {"adapter": "fixture", "server_task_id": "t1", "quest_id": "q1", "session_id": "s1",
          "tome_digest": "d", "params_hmac": "h", "status_native": "complete",
          "ts_claim": evlog.utc_now(), "ts_complete": evlog.utc_now()}
    k = T.newdir()
    ka = mk_action(k, "implant line\n", claim=None, action_class="c2_task", provenance="c2-implant-reported", c2=c2)
    mk_attest(k, ka, claim="root_access")
    manual_pack(k, "F01", ["root_access"], [1], [ka["event_id"]], auto_out=True)
    gk = gate(k)
    k2 = T.newdir()
    kb = mk_action(k2, "implant line\n", claim="root_access", action_class="c2_task",
                   provenance="c2-implant-reported", c2=c2)
    mk_attest(k2, kb)
    rk2 = pack(k2, "F01", ["root_access"], [kb["event_id"]])
    ck("c2_task claim:null, even attested, satisfies no claim -> REJECT "
       "(control: c2_task claim root_access + valid attest -> PASS)",
       rejected(gk, "c2_task with claim:null satisfies no claim"), passed(rk2), gk[1] + rk2[1])
    ck("label: attested c2_task is 'operator-attested, implant-reported' in gate and notes",
       "operator-attested, implant-reported" in rk2[1]
       and "operator-attested, implant-reported" in open(os.path.join(k2, "bundles", "F01.submit.md")).read(), True)
    k3 = T.newdir()
    k3a = mk_action(k3, "implant line\n", claim=None, action_class="c2_task", provenance="c2-implant-reported", c2=c2)
    k3b = attested(k3)
    manual_pack(k3, "F01", ["root_access"], [1], [k3a["event_id"], k3b["event_id"]], auto_out=True)
    g3 = gate(k3)
    ck("a claim:null c2_task in the bound set is not an error: finding not relying on it PASSes "
       "(control: relying on it alone REJECTs)", passed(g3), rejected(gk), g3[1])
    RULE0_SUITE.extend([(k, "F01", "REJECT"), (k2, "F01", "PASS"), (k3, "F01", "PASS")])

    # per (claim, team): two claims, one not shown -> only rule 0 catches it (rule 5 sees a success team)
    m = T.newdir()
    ma = attested(m)
    manual_pack(m, "F01", ["root_access", "credentials_recovered"], [1], [ma["event_id"]], auto_out=True)
    gm = gate(m)
    m2 = T.newdir()
    mb = attested(m2)
    mc = attested(m2, claim="credentials_recovered", action_class="cred_recovery")
    manual_pack(m2, "F01", ["root_access", "credentials_recovered"], [1], [mb["event_id"], mc["event_id"]],
                files=(), auto_out=True)
    gm2 = gate(m2)
    ck("rule 0 is per (claim, team): second claim unshown -> REJECT (control: both shown -> PASS)",
       rejected(gm, "claim credentials_recovered not shown for team 1"), passed(gm2), gm[1] + gm2[1])
    RULE0_SUITE.extend([(m, "F01", "REJECT"), (m2, "F01", "PASS")])

    # per team: team 2 claimed, only team 1 shown
    w = T.newdir()
    wa = attested(w)
    wb = mk_action(w, "line1\n", team=2, addr=A2)
    manual_pack(w, "F01", ["root_access"], [1, 2], [wa["event_id"], wb["event_id"]], auto_out=True)
    gw = gate(w)
    w2 = T.newdir()
    wc = attested(w2)
    wd = attested(w2, team=2, addr=A2)
    rw2 = pack(w2, "F01", ["root_access"], [wc["event_id"], wd["event_id"]])
    ck("rule 0 every claimed team: team 2 unshown -> REJECT (control: both teams attested -> PASS, teams 1,2)",
       rejected(gw, "not shown for team 2"), passed(rw2) and "affected_teams: 1, 2" in
       open(os.path.join(w2, "bundles", "F01.submit.md")).read(), gw[1] + rw2[1])
    RULE0_SUITE.extend([(w, "F01", "REJECT"), (w2, "F01", "PASS")])

    # exact kind match
    x = T.newdir()
    xa = forge_append(x, dict(kind="Action", action_class="access_check", ts_start=evlog.utc_now(),
                              ts_end=evlog.utc_now(), target={"team": 1}, result="success",
                              claim="root_access", rc=0))
    manual_pack(x, "F01", ["root_access"], [1], [xa["event_id"]], auto_out=True)
    gx = gate(x)
    ck("bound kind 'Action' is ignored and does not satisfy rule 0 (control: kind 'action' attested PASSes)",
       rejected(gx, "unknown kind") and evlog.verify(x)[0], passed(rc), gx[1])
    RULE0_SUITE.append((x, "F01", "REJECT"))

    # c2_submit alone
    y = T.newdir()
    evlog.append([{"kind": "c2_submit", "confirmation_id": "c1", "batch_id": "B000001-20260101T000000Z",
                   "arming_ref": "E000001-20260101T000000Z", "server_task_ids": [], "quest_id": "q",
                   "claim_window": "w", "ts_submit": evlog.utc_now(), "submitted_by": "operator"}], evdir=y)
    manual_pack(y, "F01", ["root_access"], [1], [T.ledger(y)[0]["event_id"]], auto_out=True)
    gy = gate(y)
    ck("finding bound only to a c2_submit record -> REJECT (control: qualifying action -> PASS)",
       rejected(gy, "counts as evidence of nothing"), passed(rc), gy[1])
    RULE0_SUITE.append((y, "F01", "REJECT"))
    return rc


def t_attest_conditions():
    """one fixture per condition, each must say 'attest ignored: <n>'."""
    results = {}

    def one(tag, build):
        d = T.newdir()
        a = mk_action(d, "line1\nline2\n")
        build(d, a)
        manual_pack(d, "F01", ["root_access"], [1], [a["event_id"]], auto_out=True)
        results[tag] = gate(d)

    def voided_ref(d, a):
        mk_attest(d, a)
        mk_void(d, [a["event_id"]])

    def wrong_out(d, a):
        b = mk_action(d, "other\n")
        mk_attest(d, a, basis_out=b["out"]["path"])

    one("1", voided_ref)
    one("4", wrong_out)
    one("6", lambda d, a: mk_attest(d, a, lines="1-1"))
    one("7", lambda d, a: mk_attest(d, a, stale=True))
    one("8", lambda d, a: mk_attest(d, a, claim="user_access"))
    one("void", lambda d, a: mk_void(d, [mk_attest(d, a)["event_id"]]))
    c = T.newdir()
    ca = mk_action(c, "line1\nline2\n")
    mk_attest(c, ca)
    manual_pack(c, "F01", ["root_access"], [1], [ca["event_id"]], auto_out=True)
    rc = gate(c)
    need = {"1": None, "4": ": 4 basis.out", "6": ": 6 basis.lines cite the ev header", "7": ": 7 excerpt_hmac",
            "8": ": 8 attest claim differs", "void": "attest is voided"}
    bad = [k for k, v in need.items() if not rejected(results[k], v)]
    ck("attest ignored per condition (voided ref, basis.out, header lines, stale hmac, claim upgrade, "
       "voided attest) -> REJECT each (control: all nine hold -> PASS)", not bad, passed(rc),
       "failed: %s" % bad + "".join(results[k][1] for k in bad))


# ───────────────────────────── image rules ───────────────────────────────

def _access_with_image(d, **capkw):
    a = attested(d)
    cap = mk_capture(d, a["event_id"], **capkw)
    return a, cap


def t_images():
    # control: correct authenticated image on an access finding
    c = T.newdir()
    ca, cc = _access_with_image(c)
    rc = pack(c, "F01", ["root_access"], [ca["event_id"], cc["event_id"]])
    cases = {
        "title Dashboard, final_url /login": dict(final_url="http://192.0.2.10/login"),
        "cross-host redirect": dict(final_url="http://203.0.113.5/admin/"),
        "http_status missing": dict(drop=("http_status",)),
        "rule 2 mode public_state on an access claim": dict(mode="public_state"),
        "rule 1 title is a sign-in page": dict(title="Sign In - Portal"),
        "rule 3 phash missing on an access image": dict(phash=None),
    }
    bad = []
    for name, kw in cases.items():
        d = T.newdir()
        a, cap = _access_with_image(d, **kw)
        manual_pack(d, "F01", ["root_access"], [1], [a["event_id"], cap["event_id"]],
                    files=[(cap["img"]["path"][4:], open(os.path.join(d, cap["img"]["path"]), "rb").read())], auto_out=True)
        r = gate(d)
        if not rejected(r):
            bad.append(name + r[1])
    # session_ref pointing at another team's qualifying record
    d = T.newdir()
    a = attested(d)
    other = attested(d, team=2, addr=A2)
    cap = mk_capture(d, a["event_id"], session_ref=other["event_id"])
    manual_pack(d, "F01", ["root_access"], [1], [a["event_id"], cap["event_id"]],
                files=[(cap["img"]["path"][4:], open(os.path.join(d, cap["img"]["path"]), "rb").read())], auto_out=True)
    r4 = gate(d)
    if not rejected(r4, "different team or host"):
        bad.append("other-team session_ref" + r4[1])
    ck("rule 1/2/3 + authenticated-view checks: login path, redirect, missing status, public_state, sign-in title, "
       "missing phash, other team's session_ref -> each REJECT (control: correct authenticated image -> PASS)",
       not bad, passed(rc), "\n".join(bad) + rc[1])
    # rule 1 on a non-access finding (recovery), pair differing only in title
    r1 = {}
    for title in ("Login required", "Records export"):
        d = T.newdir()
        a = attested(d, claim="credentials_recovered", action_class="cred_recovery")
        cap = mk_capture(d, a["event_id"], title=title)
        r1[title] = pack(d, "F01", ["credentials_recovered"], [a["event_id"], cap["event_id"]])
    ck("rule 1 login title on a recovery finding image -> REJECT (control: same image, plain title -> PASS)",
       rejected(r1["Login required"], "rule 1"), passed(r1["Records export"]), str(r1))
    # rule 3 exact duplicate inside the bundle
    r3 = {}
    for same in (True, False):
        d = T.newdir()
        a = attested(d, claim="credentials_recovered", action_class="cred_recovery")
        c1 = mk_capture(d, a["event_id"], body=b"\x89PNG\r\n\x1a\nDUP")
        c2 = mk_capture(d, a["event_id"], body=b"\x89PNG\r\n\x1a\nDUP" if same else b"\x89PNG\r\n\x1a\nOTHER")
        r3[same] = pack(d, "F01", ["credentials_recovered"], [a["event_id"], c1["event_id"], c2["event_id"]])
    ck("rule 3 byte-identical files inside one bundle -> REJECT (control: different bytes -> PASS)",
       rejected(r3[True], "byte-identical"), passed(r3[False]), str(r3))
    # rule 3 phash near-duplicate across teams on an access finding
    rp = {}
    for ph2 in ("0123456789abcdee", "fedcba9876543210"):
        d = T.newdir()
        a = attested(d)
        b = attested(d, team=2, addr=A2)
        c1 = mk_capture(d, a["event_id"], phash="0123456789abcdef")
        c2 = mk_capture(d, b["event_id"], team=2, phash=ph2, url="http://198.51.100.10/admin/",
                        final_url="http://198.51.100.10/admin/")
        rp[ph2] = pack(d, "F01", ["root_access"], [a["event_id"], b["event_id"], c1["event_id"], c2["event_id"]])
    ck("rule 3 phash near-duplicate across teams (1 bit) -> REJECT (control: distant phash -> PASS)",
       rejected(rp["0123456789abcdee"], "near-duplicates"), passed(rp["fedcba9876543210"]), str(rp))
    # rule 3 across findings: two shared images -> REJECT, one -> WARN corroboration
    d = T.newdir()
    a = attested(d, claim="credentials_recovered", action_class="cred_recovery")
    i1 = mk_capture(d, a["event_id"])
    i2 = mk_capture(d, a["event_id"])
    pack(d, "F01", ["credentials_recovered"], [a["event_id"], i1["event_id"], i2["event_id"]])
    one = pack(d, "F02", ["credentials_recovered"], [a["event_id"], i1["event_id"]])
    two = pack(d, "F03", ["credentials_recovered"], [a["event_id"], i1["event_id"], i2["event_id"]])
    ck("rule 3 two images shared with another finding's bundle -> REJECT (control: one shared -> PASS + WARN)",
       rejected(two, "other findings' bundles"), passed(one) and "corroboration only" in one[1], two[1] + one[1])


def t_change_and_render():
    def change(d, cap_ts=None, pre_identical=False):
        a = mk_action(d, "post-state marker\n", claim="change_made", action_class="defacement")
        mk_attest(d, a)
        body = b"\x89PNG\r\n\x1a\nPOST-STATE"
        if pre_identical:
            # a capture of the same host taken before the action, byte-identical to the "post" one
            evlog.append([{"kind": "capture", "parent": None, "ts": "2026-01-01T00:00:00Z", "team": 1,
                           "host": "ALPHA", "img": {"path": "img/pre.png", "sha256": hashlib.sha256(body).hexdigest(),
                                                    "mode": "public_state", "phash": "0123456789abcdef"}}], evdir=d)
        cap = mk_capture(d, a["event_id"], mode="public_state", title="Defaced", body=body, ts=cap_ts,
                         session_ref=None)
        return pack(d, "F01", ["change_made"], [a["event_id"], cap["event_id"]])
    early = change(T.newdir(), cap_ts="2026-01-01T00:00:00Z")
    pre = change(T.newdir(), pre_identical=True)
    ok = change(T.newdir())
    ck("rule 6 change capture earlier than its action's ts_end -> REJECT (control: later capture -> PASS)",
       rejected(early, "does not postdate"), passed(ok), early[1] + ok[1])
    ck("rule 6 post capture byte-identical to a pre-action capture of the same host -> REJECT (control: PASS)",
       rejected(pre, "pre-action capture"), passed(ok), pre[1])
    r8 = {}
    for render in (True, False):
        d = T.newdir()
        a = attested(d, claim="credentials_recovered", action_class="cred_recovery")
        kw = {"render": True} if render else {}
        cap = mk_capture(d, a["event_id"], **kw)
        r8[render] = pack(d, "F01", ["credentials_recovered"], [a["event_id"], cap["event_id"]])
    ck("rule 8 text-render image with no out/ source -> REJECT (control: same capture without the render flag -> PASS)",
       rejected(r8[True], "text render"), passed(r8[False]), str(r8))


# ───────────────────────────── bundle rules ──────────────────────────────

def t_bundle():
    d = T.newdir()
    a = attested(d, claim="credentials_recovered", action_class="cred_recovery")
    r = pack(d, "F01", ["credentials_recovered"], [a["event_id"]])
    fdir = os.path.join(d, "bundles", "F01")
    base = passed(r)
    open(os.path.join(fdir, "extra.txt"), "w").write("not bound\n")
    r_unbound = gate(d)
    os.unlink(os.path.join(fdir, "extra.txt"))
    os.symlink(os.path.join(d, evlog.LEDGER), os.path.join(fdir, "link.txt"))
    r_link = gate(d)
    os.unlink(os.path.join(fdir, "link.txt"))
    os.mkdir(os.path.join(fdir, ".hidden"))
    r_dir = gate(d)
    os.rmdir(os.path.join(fdir, ".hidden"))
    r_clean = gate(d)
    ck("rule 4 unbound file in bundle -> REJECT (control: clean bundle -> PASS)",
       rejected(r_unbound, "unbound"), base and passed(r_clean), r_unbound[1])
    ck("symlink in bundle -> REJECT; hidden subdirectory -> REJECT (control: PASS)",
       rejected(r_link, "not a regular file") and rejected(r_dir, "not a regular file"), passed(r_clean),
       r_link[1] + r_dir[1])
    # one byte changed in a bound out/ file
    outp = os.path.join(d, a["out"]["path"])
    data = open(outp, "rb").read()
    open(outp, "wb").write(data[:-2] + b"X\n")
    r_t = gate(d)
    open(outp, "wb").write(data)
    ck("tampered out/ file (hash mismatch) -> REJECT (control: restored -> PASS)",
       rejected(r_t, "sha256 mismatch"), passed(gate(d)), r_t[1])
    # chain break
    lp = os.path.join(d, evlog.LEDGER)
    led = open(lp, "rb").read()
    open(lp, "wb").write(led.replace(b'"fixture-op"', b'"fixture-oq"', 1))
    r_c = gate(d)
    open(lp, "wb").write(led)
    ck("broken chain -> REJECT (control: intact chain -> PASS)",
       rejected(r_c, "chain broken"), passed(gate(d)), r_c[1])
    # rule 4 team outside affected_teams
    e = T.newdir()
    ea = attested(e)
    eb = attested(e, team=2, addr=A2)
    manual_pack(e, "F01", ["root_access"], [1], [ea["event_id"], eb["event_id"]], auto_out=True)
    r_e = gate(e)
    manual_pack(e, "F01", ["root_access"], [1, 2], [ea["event_id"], eb["event_id"]], auto_out=True)
    ck("rule 4 bound record whose team is not in affected_teams -> REJECT (control: team included -> PASS)",
       rejected(r_e, "not in affected_teams"), passed(gate(e)), r_e[1])
    # rule 5: hand edit of submit.md after packing
    sp = os.path.join(d, "bundles", "F01.submit.md")
    txt = open(sp).read()
    open(sp, "w").write(txt.replace("affected_teams: 1\n", "affected_teams: 1, 2\n"))
    r_edit = gate(d)
    open(sp, "w").write(txt.replace("credentials_recovered: yes", "credentials_recovered: no")
                        .replace("root_access: no", "root_access: yes"))
    r_claim = gate(d)
    open(sp, "w").write(txt)
    ck("rule 5 team added to submit.md after packing -> REJECT; claim swapped -> REJECT "
       "(control: unedited pack -> PASS)", rejected(r_edit, "rule 5") and rejected(r_claim, "differ from the bind claims"),
       passed(gate(d)), r_edit[1] + r_claim[1])
    # rule 5 overclaim against the bind itself
    o = T.newdir()
    oa = attested(o)
    ob = mk_action(o, "line\n", team=2, addr=A2)
    manual_pack(o, "F01", ["root_access"], [1, 2], [oa["event_id"], ob["event_id"]], auto_out=True)
    r_o = gate(o)
    ck("rule 5 affected_teams overclaims (team 2 has no success) -> REJECT (control: PASS above)",
       rejected(r_o, "overclaims"), passed(r_clean), r_o[1])
    # rule 7 portal limits
    s = T.newdir()
    sa = attested(s, claim="credentials_recovered", action_class="cred_recovery")
    caps = [mk_capture(s, sa["event_id"]) for _ in range(19)]     # + the action's out/ file = 20
    files = [(c["img"]["path"][4:], open(os.path.join(s, c["img"]["path"]), "rb").read()) for c in caps]
    manual_pack(s, "F01", ["credentials_recovered"], [1], [sa["event_id"]] + [c["event_id"] for c in caps],
                files=files, auto_out=True)
    r20 = gate(s)
    c21 = mk_capture(s, sa["event_id"])
    files.append((c21["img"]["path"][4:], open(os.path.join(s, c21["img"]["path"]), "rb").read()))
    manual_pack(s, "F01", ["credentials_recovered"], [1],
                [sa["event_id"]] + [c["event_id"] for c in caps + [c21]], files=files, auto_out=True)
    r21 = gate(s)
    ck("rule 7 21 files -> REJECT (control: 20 bound files (19 images + the out/ file) -> PASS)",
       rejected(r21, "portal limit"), passed(r20), r21[1] + r20[1])
    g = _load_gate()
    g.MAX_FILE_BYTES = 12
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        big = g.main(["F01", "--dir", s])
    g.MAX_FILE_BYTES = 50 * 1000 * 1000
    buf2 = io.StringIO()
    with contextlib.redirect_stdout(buf2):
        small = g.main(["F01", "--dir", d])
    ck("rule 7 file over the size limit -> REJECT (limit lowered in-process; control: normal limit -> PASS)",
       big == 1 and "rule 7" in buf.getvalue() and "> 12" in buf.getvalue(), small == 0, buf.getvalue()[-400:])
    g2 = _load_gate()
    ck("the portal size constant is pinned: MAX_FILE_BYTES == 50,000,000 (decimal) "
       "(control: the binary reading 50 MiB is a different number)",
       g2.MAX_FILE_BYTES == 50000000, 50 * 1024 * 1024 != 50000000, str(g2.MAX_FILE_BYTES))


def t_pack_secrets():
    # cred_recovery output the detector does not match is still masked
    d = T.newdir()
    a = attested(d, claim="credentials_recovered", action_class="cred_recovery",
                 output="plain words %s 192.0.2.10:445\n" % T.SECRET, contains_secrets=False)
    r = pack(d, "F01", ["credentials_recovered"], [a["event_id"]])
    fdir = os.path.join(d, "bundles", "F01")
    names = os.listdir(fdir)
    blob = b"".join(open(os.path.join(fdir, n), "rb").read() for n in names)
    v = T.newdir()
    va = attested(v, claim="sensitive_files_recovered", action_class="verify",
                  output="plain words fixture-text 192.0.2.10:445\n")
    rv = pack(v, "F01", ["sensitive_files_recovered"], [va["event_id"]], verbatim=[va["event_id"]])
    vblob = b"".join(open(os.path.join(v, "bundles", "F01", n), "rb").read() for n in os.listdir(os.path.join(v, "bundles", "F01")))
    ck("cred_recovery is masked even when the record says contains_secrets:false "
       "(<MASKED>, value absent, IPs kept) (control: verify-class no-secrets output with the operator "
       "--verbatim flag carried raw)",
       passed(r) and names == [a["out"]["path"][4:-4] + ".masked.txt"] and b"<MASKED>" in blob
       and T.SECRET.encode() not in blob and b"192.0.2.10:445" in blob,
       passed(rv) and b"plain words fixture-text 192.0.2.10:445" in vblob
       and b"<MASKED>" not in vblob.split(b"# --- output begins", 1)[1], r[1] + str(names))
    # gate refuses a verbatim secret-bearing copy planted into the bundle
    shutil.copy(os.path.join(d, a["out"]["path"]), os.path.join(fdir, "verbatim.txt"))
    rg = gate(d)
    os.unlink(os.path.join(fdir, "verbatim.txt"))
    ck("gate: verbatim contains_secrets output in the bundle -> REJECT (control: masked only -> PASS)",
       rejected(rg, "verbatim copy of contains_secrets"), passed(gate(d)), rg[1])
    # cmd_masked:false refused by pack, rejected by gate if planted
    u = T.newdir()
    ua = attested(u, cmd_masked=False, cmd="tool --weird-flag value")
    ru = pack(u, "F01", ["root_access"], [ua["event_id"]])
    ck("finding-pack refuses an out/ header with cmd_masked:false (control: cmd_masked:true packs)",
       ru[0] != 0 and "REFUSED" in ru[1] and "cmd_masked:false" in ru[1]
       and not os.path.exists(os.path.join(u, "bundles", "F01")), passed(r), ru[1])
    # finding id / ref grammar before any path is built
    rx = pack(d, "../x", ["root_access"], [a["event_id"]])
    rr = pack(d, "F02", ["credentials_recovered"], ["../../etc"])
    ck("finding id '../x' and a malformed ref are refused before any path is built (control: F01 accepted)",
       rx[0] != 0 and "REFUSED finding id" in rx[1] and rr[0] != 0 and "id grammar" in rr[1]
       and not os.path.exists(os.path.join(d, "bundles", "..", "x")), passed(r), rx[1] + rr[1])
    # key hex absent from the bundle
    key = evlog.load_key(d).hex().encode()
    allb = blob + open(os.path.join(d, "bundles", "F01.submit.md"), "rb").read()
    scratch = os.path.join(T.SCRATCH, "keyplant.txt")
    open(scratch, "wb").write(b"x" + key + b"\n")
    ck("bundle + submit.md contain the HMAC key hex: count %d (control: planted scratch file count 1)"
       % allb.count(key), allb.count(key) == 0, open(scratch, "rb").read().count(key) == 1)
    # pack never copies a file without its record: only referenced records' files appear
    ck("finding-pack copies only files of referenced records (bundle == {masked out of the one action})",
       len(names) == 1, True, str(names))
    # notes are sanitized
    sub = open(os.path.join(d, "bundles", "F01.submit.md")).read()
    ck("submit.md notes carry no control bytes and the masked command only",
       not re.search(r"[\x00-\x08\x0b-\x1f\x7f]", sub) and T.SECRET not in sub and "## notes" in sub, True)


# ───────────────────────────── S4 (round 2) consumer side ─────────────────

def _count_in_tree(root, needle):
    n = 0
    for dp, _, fs in os.walk(root):
        for f in fs:
            if needle.encode() in open(os.path.join(dp, f), "rb").read():
                n += 1
    return n


def t_s4_consumer():
    S = T.SECRET
    VG, VP = vtools()
    # end to end, masker miss simulated: the local header carries the value and says cmd_masked:true
    d = T.newdir()
    a = attested(d, cmd="curl -s -d 'user=a&password=%s' http://%s/login" % (S, A1))
    r = pack(d, "F01", ["root_access"], [a["event_id"]])
    leak = _count_in_tree(os.path.join(d, "bundles"), S)
    local = S in open(os.path.join(d, a["out"]["path"])).read()
    ck("a command value the masker missed never leaves: bundle + submit.md count 0 and gate PASS "
       "(control: the local out/ header does carry it)", passed(r) and leak == 0, local, r[1])
    # detector at pack: output with a literal credential pair recorded contains_secrets:false
    rr = {}
    for tag, outp in (("hit", "status ok\npassword=%s\n" % S), ("clean", "status ok\nnothing here\n")):
        e = T.newdir()
        ea = attested(e, output=outp, contains_secrets=False)
        rr[tag] = (pack(e, "F01", ["root_access"], [ea["event_id"]], verbatim=[ea["event_id"]]), e)
    ck("finding-pack runs the detector over every verbatim bundle file: hit -> REFUSED, nothing written "
       "(control: clean output -> PASS)",
       rr["hit"][0][0] != 0 and "secret detector" in rr["hit"][0][1]
       and not os.path.exists(os.path.join(rr["hit"][1], "bundles", "F01")), passed(rr["clean"][0]), rr["hit"][0][1])
    # detector at the gate, isolated: the bundle file is the expected digest, only the detector bites
    gg = {}
    for tag, outp in (("hit", "status ok\npassword=%s\n" % S), ("clean", "status ok\nnothing here\n")):
        e = T.newdir()
        ea = attested(e, output=outp, contains_secrets=False)
        manual_pack(e, "F01", ["root_access"], [1], [ea["event_id"]], auto_out=True, verbatim=[ea["event_id"]])
        gg[tag] = gate(e)
    ck("gate runs the detector over verbatim bundle files: hit -> REJECT rule secrets "
       "(control: clean -> PASS)", rejected(gg["hit"], "matches the secret detector"), passed(gg["clean"]),
       gg["hit"][1])
    sp = os.path.join(d, "bundles", "F01.submit.md")
    if not os.path.exists(sp):            # the pack above refused; this check cannot run
        ck("gate runs the detector over submit.md (fixture pack missing)", False, True, r[1])
    else:
        txt = open(sp).read()
        open(sp, "w").write(txt + "- extra note: token=%s\n" % S)
        g_sub = gate(d)
        open(sp, "w").write(txt)
        ck("gate runs the detector over submit.md: planted credential pair -> REJECT "
           "(control: as packed -> PASS)",
           rejected(g_sub, "submit.md matches the secret detector"), passed(gate(d)), g_sub[1])
    # truncated output is treated as secret by pack and gate
    tt = {}
    for trunc in (True, False):
        e = T.newdir()
        ea = attested(e, output="line1 192.0.2.10:445\nline2\n", truncated=trunc)
        tt[trunc] = (pack(e, "F01", ["root_access"], [ea["event_id"]],
                          verbatim=() if trunc else [ea["event_id"]]), e, ea)
    names_t = os.listdir(os.path.join(tt[True][1], "bundles", "F01"))
    names_f = os.listdir(os.path.join(tt[False][1], "bundles", "F01"))
    e, ea = tt[True][1], tt[True][2]
    g = _load_gate()
    open(os.path.join(e, "bundles", "F01", "verbatim.txt"), "wb").write(
        g.outward_verbatim(open(os.path.join(e, ea["out"]["path"]), "rb").read()))
    g_tr = gate(e)
    os.unlink(os.path.join(e, "bundles", "F01", "verbatim.txt"))
    ck("out.truncated:true -> pack bundles only the masked derivative and the gate rejects a verbatim copy "
       "(control: truncated:false with the operator --verbatim flag -> verbatim output bundled, PASS)",
       passed(tt[True][0]) and all(n.endswith(".masked.txt") for n in names_t)
       and rejected(g_tr, "verbatim copy of contains_secrets"),
       passed(tt[False][0]) and not any(n.endswith(".masked.txt") for n in names_f), g_tr[1])
    # unverified parser success
    u = T.newdir()
    ua = mk_parsed(u, NXC_OK)
    manual_pack(u, "F01", ["root_access"], [1], [ua["event_id"]], auto_out=True)
    gu, gv = gate(u), gate(u, path=VG)
    ck("gate refuses success from a parser whose verified flag is false (no attest) -> REJECT "
       "(control: same record, verified-flag copy of the tools -> PASS)",
       ua["result"] == "success" and rejected(gu, "not verified against real output"), passed(gv), gu[1] + gv[1])
    # gate re-derives the team from the box map
    bb = {}
    for team in (2, 1):
        e = T.newdir()
        ea = attested(e, team=team, addr=A1)
        manual_pack(e, "F01", ["root_access"], [team], [ea["event_id"]], auto_out=True)
        bb[team] = gate(e)
    ck("gate: record says team 2 for an address the box map puts in team 1 -> REJECT "
       "(control: team 1 -> PASS)", rejected(bb[2], "box map gives 1"), passed(bb[1]), bb[2][1])
    # relied-on out/ file must be in the bundle
    e1 = T.newdir()
    a1 = attested(e1)
    manual_pack(e1, "F01", ["root_access"], [1], [a1["event_id"]])
    g_empty = gate(e1)
    e2 = T.newdir()
    a2 = attested(e2, claim="credentials_recovered", action_class="cred_recovery")
    c2 = mk_capture(e2, a2["event_id"])
    manual_pack(e2, "F01", ["credentials_recovered"], [1], [a2["event_id"], c2["event_id"]],
                files=[(c2["img"]["path"][4:], open(os.path.join(e2, c2["img"]["path"]), "rb").read())])
    g_img_only = gate(e2)
    manual_pack(e2, "F01", ["credentials_recovered"], [1], [a2["event_id"], c2["event_id"]],
                files=[(c2["img"]["path"][4:], open(os.path.join(e2, c2["img"]["path"]), "rb").read())],
                auto_out=True)
    g_full = gate(e2)
    ck("empty bundle -> REJECT; bundle holding only an image, not the relied-on record's out/ file -> REJECT "
       "(control: same finding with the out/ file -> PASS)",
       rejected(g_empty, "is empty") and rejected(g_img_only, "has no out/ file in the bundle"), passed(g_full),
       g_empty[1] + g_img_only[1])
    # authenticated image whose URL names another team's host
    hh = {}
    for tag, url in (("other", "http://%s/admin/" % A2), ("own", "http://%s/admin/" % A1)):
        e = T.newdir()
        ea = attested(e)
        cap = mk_capture(e, ea["event_id"], url=url, final_url=url)
        manual_pack(e, "F01", ["root_access"], [1], [ea["event_id"], cap["event_id"]],
                    files=[(cap["img"]["path"][4:], open(os.path.join(e, cap["img"]["path"]), "rb").read())],
                    auto_out=True)
        hh[tag] = gate(e)
    ck("authenticated image whose URL host is another team's address -> REJECT "
       "(control: the session_ref's own address -> PASS)",
       rejected(hh["other"], "url host is not the session_ref's target"), passed(hh["own"]), hh["other"][1])
    # end to end: ev-shot hashes a synthetic image, so an access finding with it can PASS
    pp = {}
    stub = os.path.join(T.SCRATCH, "stub-backend.py")
    open(stub, "w").write(T.STUB)
    os.chmod(stub, 0o700)
    pngf = os.path.join(T.SCRATCH, "synthetic-scene-g.png")
    open(pngf, "wb").write(T.synth_png(3))
    for tag, env in (("png", {"STUB_PNG": pngf}), ("junk", {})):
        e = T.newdir()
        json.dump({"backend": [sys.executable, stub]}, open(os.path.join(e, "ev-shot.json"), "w"))
        ea = attested(e)
        subprocess.run([T.EVSHOT, "--auth", ea["event_id"], "http://%s/admin/" % A1],
                       env=T.env_for(e, STUB_MODE="full", **env), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       stdin=subprocess.DEVNULL, timeout=60)
        cap = [x for x in T.ledger(e) if x["kind"] == "capture"][-1]
        pp[tag] = (pack(e, "F01", ["root_access"], [ea["event_id"], cap["event_id"]]), cap["img"].get("phash"))
    ck("ev-shot phash on a synthetic image lets an access finding with that image PASS "
       "(control: undecodable bytes -> phash null -> REJECT rule 3)",
       pp["png"][1] and passed(pp["png"][0]), pp["junk"][1] is None and rejected(pp["junk"][0], "rule 3"),
       pp["png"][0][1] + pp["junk"][0][1])


def t_n31_e2e():
    """end to end: a multi-word positional inside a remote command never
    reaches the bundle or submit.md (the reviewer measured it in 2 files)."""
    W = "fixtureword"
    d = T.newdir()
    a = attested(d, cmd="ssh admin@%s \"tool '%s second'\"" % (A1, W))
    r = pack(d, "F01", ["root_access"], [a["event_id"]])
    leak = _count_in_tree(os.path.join(d, "bundles"), W)
    local = W in open(os.path.join(d, a["out"]["path"])).read()
    ck("end to end: multi-word positional in a remote command -> bundle + submit.md count %d, gate PASS "
       "(control: the local out/ header does carry it)" % leak, passed(r) and leak == 0, local, r[1])


# credential shapes the detector is known to miss (placeholder value only). The cure
# does not depend on the detector: every class is masked unless the operator flags it.
N32_SHAPES = [
    ("JSON-quoted credential key", '{"user": "fixture-user", "password": "%s"}\n'),
    ("config constant with a quoted key", "define('DB_PASSWORD', '%s');\n"),
    ("XML credential element", "<entry><password>%s</password></entry>\n"),
    ("bare colon-separated account line", "fixture-user:1001:%s:::\n"),
    ("free-text line with no key at all", "the value is %s here\n"),
]


def t_n32_default_masked():
    S = T.SECRET
    for name, tpl in N32_SHAPES:
        out = {}
        for flag in (False, True):
            d = T.newdir()
            a = attested(d, output=tpl % S, contains_secrets=False)     # non-forced class, detector miss
            r = pack(d, "F01", ["root_access"], [a["event_id"]], verbatim=[a["event_id"]] if flag else ())
            out[flag] = (r, _count_in_tree(os.path.join(d, "bundles"), S), gate(d) if passed(r) else r)
        (r0, n0, g0), (r1, n1, g1) = out[False], out[True]
        ck("%s under a non-forced class -> bundle value count %d, gate PASS printing 'verbatim: none' "
           "(control: operator --verbatim flag -> value bundled (count %d), gate PASS printing the flag)"
           % (name, n0, n1),
           passed(r0) and n0 == 0 and "verbatim: none" in g0[1],
           passed(r1) and n1 >= 1 and "FINDING-PACK: VERBATIM" in r1[1]
           and "VERBATIM by operator flag" in g1[1] and "recorded operator (not authenticated) fixture-op" in g1[1],
           r0[1] + r1[1])
    # gate side, independent of the pack: a planted verbatim copy with no flag is refused
    g = _load_gate()
    res = {}
    for flag in (False, True):
        e = T.newdir()
        ea = attested(e, output="status ok\nplain words\n", contains_secrets=False)
        vb = ("verbatim.txt", g.outward_verbatim(open(os.path.join(e, ea["out"]["path"]), "rb").read()))
        manual_pack(e, "F01", ["root_access"], [1], [ea["event_id"]], files=[vb],
                    verbatim=[ea["event_id"]] if flag else ())
        res[flag] = gate(e)
    ck("gate: verbatim out/ copy with no verbatim flag in the bind -> REJECT "
       "(control: same bundle, flag in the bind -> PASS and the flag printed)",
       rejected(res[False], "no operator verbatim flag"),
       passed(res[True]) and "VERBATIM by operator flag" in res[True][1], res[False][1])
    # the flag can never release a secret-class file
    sc = {}
    for flag in (True, False):
        e = T.newdir()
        ea = attested(e, claim="credentials_recovered", action_class="cred_recovery")
        manual_pack(e, "F01", ["credentials_recovered"], [1], [ea["event_id"]], auto_out=True,
                    verbatim=[ea["event_id"]] if flag else ())
        sc[flag] = gate(e)
    e = T.newdir()
    ea = attested(e, claim="credentials_recovered", action_class="cred_recovery")
    rp = pack(e, "F01", ["credentials_recovered"], [ea["event_id"]], verbatim=[ea["event_id"]])
    ck("verbatim flag on a forced-secret class: gate REJECT and finding-pack REFUSED, nothing written "
       "(control: no flag -> gate PASS)",
       rejected(sc[True], "secret-class") and rp[0] != 0 and "REFUSED --verbatim names a record" in rp[1]
       and not os.path.exists(os.path.join(e, "bundles", "F01")), passed(sc[False]), sc[True][1] + rp[1])
    # a flag naming a record the bind does not reference
    e = T.newdir()
    ea = attested(e)
    eb = attested(e, team=2, addr=A2)
    manual_pack(e, "F01", ["root_access"], [1], [ea["event_id"]], auto_out=True, verbatim=[eb["event_id"]])
    rn = gate(e)
    manual_pack(e, "F01", ["root_access"], [1], [ea["event_id"]], auto_out=True)
    ck("verbatim flag naming an unbound record -> REJECT (control: no flag -> PASS)",
       rejected(rn, "does not reference"), passed(gate(e)), rn[1])


def _two_binds(d, F, refs, verb_a, verb_b):
    """Bind batch of two binds for the same claim whose verbatim flags are `verb_a` and `verb_b`."""
    return manual_pack(d, F, ["root_access"], [1], refs, auto_out=True, verbatim=verb_a,
                       verbatim_second=verb_b)


def t_verbatim_bind_arms():
    # two binds of one batch that disagree on the verbatim flag
    r = {}
    for agree in (False, True):
        d = T.newdir()
        a = attested(d, output="status ok\nplain words\n", contains_secrets=False)
        _two_binds(d, "F01", [a["event_id"]], [a["event_id"]], [a["event_id"]] if agree else [])
        r[agree] = gate(d)
    ck("verbatim: two binds in one batch disagree on the flag -> REJECT (control: they agree -> PASS, printed "
       "as the recorded operator, not authenticated)",
       rejected(r[False], "disagree on the verbatim flag"),
       passed(r[True]) and "recorded operator (not authenticated)" in r[True][1], r[False][1] + r[True][1])
    # the flag names a bound record that is not an action (a capture)
    v = {}
    for on_action in (False, True):
        d = T.newdir()
        a = attested(d, output="status ok\nplain words\n", contains_secrets=False)
        cap = mk_capture(d, a["event_id"])
        flag = [a["event_id"]] if on_action else [cap["event_id"]]
        files = [(n, b) for n, b in bundle_of(d, [a["event_id"], cap["event_id"]], verbatim=flag)]
        manual_pack(d, "F01", ["root_access"], [1], [a["event_id"], cap["event_id"]], files=files, verbatim=flag)
        v[on_action] = gate(d)
    ck("verbatim: the flag names a bound capture (not an action) -> REJECT at the action-level check "
       "(control: the flag names the action -> PASS)",
       rejected(v[False], "is not a bound action with an out/ file"), passed(v[True]), v[False][1] + v[True][1])


def t_capture_url_grammar():
    r = {}
    for url in ("http://fixture-user@%s/admin/" % A1, "http://%s/admin/" % A1):
        d = T.newdir()
        a = attested(d)
        cap = mk_capture(d, a["event_id"], url=url, final_url=url)
        r[url] = pack(d, "F01", ["root_access"], [a["event_id"], cap["event_id"]])
    bad, good = r["http://fixture-user@%s/admin/" % A1], r["http://%s/admin/" % A1]
    ck("rule 2: a capture whose url/final_url carries userinfo -> REJECT; the gate re-applies the capture "
       "writer's URL grammar (control: the writer-shaped capture -> PASS)",
       rejected(bad, "outside the accepted grammar"), passed(good), bad[1] + good[1])


def t_final_url_grammar():
    r = {}
    for fu in ("http://fixture-user@%s/admin/" % A1, "http://%s/admin/" % A1):
        d = T.newdir()
        a = attested(d)
        cap = mk_capture(d, a["event_id"], url="http://%s/admin/" % A1, final_url=fu)
        r[fu] = pack(d, "F01", ["root_access"], [a["event_id"], cap["event_id"]])
    bad, good = r["http://fixture-user@%s/admin/" % A1], r["http://%s/admin/" % A1]
    ck("rule 2: a capture whose final_url alone carries userinfo (clean url, same host) -> REJECT "
       "(control: both clean -> PASS)",
       rejected(bad, "outside the accepted grammar"), passed(good), bad[1] + good[1])


def t_submit_two_digests():
    r = {}
    for second in ("0" * 64, None):
        d = T.newdir()
        a = attested(d, output="status ok\nplain words\n", contains_secrets=False)
        manual_pack(d, "F01", ["root_access"], [1], [a["event_id"]], auto_out=True, verbatim=[a["event_id"]],
                    verbatim_second=[a["event_id"]], second_digest=second)
        r[second] = gate(d)
    ck("submit.md digest: two binds of one batch record different digests, one of them matching -> REJECT "
       "(control: both binds record the matching digest -> PASS)",
       rejected(r["0" * 64], "no single submit.md digest"), passed(r[None]), r["0" * 64][1] + r[None][1])


def t_submit_digest():
    d = T.newdir()
    a = attested(d)
    fresh = pack(d, "F01", ["root_access"], [a["event_id"]])
    sp = os.path.join(d, "bundles", "F01.submit.md")
    with open(sp, "a") as f:
        f.write("plain added words after packing\n")
    edited = gate(d)
    e = T.newdir()
    ea = attested(e)
    manual_pack(e, "F01", ["root_access"], [1], [ea["event_id"]], auto_out=True)
    ok = gate(e)
    forge = forge_append(e, dict({k: v for k, v in T.ledger(e)[-1].items()
                                  if k not in ("seq", "event_id", "prev", "schema", "submit_sha256")},
                                 batch_id="B%06d-20260101T000000Z" % (len(T.ledger(e)) + 1)))
    with open(os.path.join(e, "bundles", "F01.submit.md"), "w") as f:
        f.write("# fixture\n\n" + _load_gate().render_submit_fields("F01", forge["batch_id"], [1], ["root_access"]))
    nodigest = gate(e)
    ck("submit.md is bound by digest: one appended non-detector line -> REJECT, and a bind batch with no digest "
       "-> REJECT (control: a freshly packed or fixture-bound submit.md -> PASS)",
       rejected(edited, "differs from the digest") and rejected(nodigest, "no single submit.md digest"),
       passed(fresh) and passed(ok), edited[1] + nodigest[1])


def t_pack_no_abbrev():
    r = {}
    for flag in ("--verb", "--verbatim"):
        d = T.newdir()
        a = attested(d, output="status ok\nplain words\n", contains_secrets=False)
        p = subprocess.run([sys.executable, "-I", PACK, "F01", "--dir", d, "--refs", a["event_id"], "--operator",
                            "fixture-op", "--claim", "root_access", flag, a["event_id"]],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        r[flag] = (p.returncode, p.stdout.decode())
    ck("finding-pack: an abbreviated option (a prefix of --verbatim) -> usage refusal, nothing written "
       "(control: the full flag is accepted and the gate passes)",
       r["--verb"][0] != 0 and "REFUSED usage" in r["--verb"][1],
       r["--verbatim"][0] == 0 and "FINDING-PACK: VERBATIM" in r["--verbatim"][1], str(r))


def t_n37_hint_note():
    """an attested record with no address whose team came from the hint
    is printed as not re-derivable."""
    res = {}
    for hint in (True, False):
        d = T.newdir()
        extra = {"team_source": "hint"} if hint else {}
        a = attested(d, addr=None, cmd="echo fixture", **extra)
        manual_pack(d, "F01", ["root_access"], [1], [a["event_id"]], auto_out=True)
        res[hint] = gate(d)
    ck("attested addressless record with a hint team -> gate prints 'from hint, not re-derivable' "
       "(control: same record without team_source hint -> no such line)",
       "from hint, not re-derivable" in res[True][1] and "ATTEST" in res[True][1],
       "from hint, not re-derivable" not in res[False][1] and "ATTEST" in res[False][1],
       res[True][1][-600:] + res[False][1][-300:])


def t_alias_and_errors():
    # provisional-id alias: spilled action, attest via provisional id after reconcile
    d = T.newdir()
    holder = T.LockHolder(d, 2)
    a = mk_action(d, "line1\nline2\n", timeout=0.05)
    holder.wait()
    prov = a["provisional_id"]
    manual_pack(d, "F01", ["root_access"], [1], [prov], auto_out=True)
    r_pre = gate(d)
    evlog.reconcile(d)
    rec = [r for r in T.ledger(d) if r.get("provisional_id") == prov][0]
    mk_attest(d, rec, ref=prov)
    r_post = pack(d, "F01", ["root_access"], [prov])
    ck("alias: ref by provisional id resolves after reconcile and PASSes (control: before reconcile -> "
       "REJECT 'run `ev --reconcile`')", passed(r_post) and prov.startswith("S"),
       rejected(r_pre, "ev --reconcile"), r_post[1] + r_pre[1])
    # exit classes
    c = T.newdir()
    ca = attested(c)
    pack(c, "F01", ["root_access"], [ca["event_id"]])
    ok = gate(c)
    sp = os.path.join(c, "bundles", "F01.submit.md")
    txt = open(sp).read()
    open(sp, "w").write(txt.replace("root_access: yes", "root_access: maybe"))
    corrupt = gate(c)
    open(sp, "w").write(txt)
    flag = gate(c, extra=["--bogus-flag"])
    helpx = gate(c, extra=["--help"])
    ck("corrupted submit.md -> exit 2 + REJECT class=ERROR; unknown flag -> exit 3 + class=USAGE; "
       "--help -> exit 3 (control: valid finding exit 0 + PASS)",
       corrupt[0] == 2 and corrupt[2].endswith("class=ERROR") and flag[0] == 3 and flag[2].endswith("class=USAGE")
       and helpx[0] == 3, passed(ok), corrupt[1] + flag[1])
    ck("gate --help states the single-user forgery residual",
       "can append an `attest` that passes every structural check" in helpx[1],
       "can append an `attest`" not in flag[1])
    # exception path: in-process, a rule raises
    g = _load_gate()
    g.Consumer.qualify = lambda self, rec: (_ for _ in ()).throw(RuntimeError("injected"))
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = g.main(["F01", "--dir", c])
    last = buf.getvalue().rstrip("\n").splitlines()[-1]
    _runs.append((rc, last))
    ck("exception inside the gate -> exit 2 and final line 'REJECT ... class=ERROR' (control: unpatched -> PASS)",
       rc == 2 and VERDICT_RE.match(last) and last.startswith("EVIDENCE-CHECK: REJECT F01") and last.endswith("class=ERROR"),
       passed(ok), buf.getvalue())
    # a skipped rule is a REJECT
    g2 = _load_gate()
    g2.Gate.rule_5 = lambda self: None
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc2 = g2.main(["F01", "--dir", c])
    ck("a rule that never marks itself evaluated -> REJECT (control: full gate PASS)",
       rc2 == 1 and "rule was not evaluated" in buf.getvalue(), passed(ok), buf.getvalue()[-300:])


def t_mutation():
    """Run the rule-0 suite against a scratch copy of the gate with rule 0
    disabled. The suite must show at least one mismatch, or it cannot detect
    the rule's absence."""
    scratch = os.path.join(T.SCRATCH, "mut-tools")
    os.makedirs(scratch, exist_ok=True)
    VG, _ = vtools()          # the suite holds a parser-confirmed fixture: compare like with like
    for f in ("evlog.py", "ev_parsers.py", "ev_build.py", "evidence-check.py"):
        shutil.copy(os.path.join(os.path.dirname(VG), f), scratch)
    mp = os.path.join(scratch, "evidence-check.py")
    src = open(mp).read()
    needle = "    def rule_0(self):\n"
    assert src.count(needle) == 1
    open(mp, "w").write(src.replace(needle, needle + "        self.evaluated.add(\"0\"); return\n"))
    real_mis, mut_mis = [], []
    for d, F, want in RULE0_SUITE:
        rv = verdict_of(gate(d, F, path=VG)[2])
        mv = verdict_of(gate(d, F, path=mp)[2])
        if rv != want:
            real_mis.append((d, rv, want))
        if mv != want:
            mut_mis.append(d)
    ck("mutation: rule-0 suite (%d fixtures) matches expectations on the real gate; with rule 0 disabled it "
       "produces %d mismatch(es)" % (len(RULE0_SUITE), len(mut_mis)), not real_mis, len(mut_mis) >= 1,
       str(real_mis))


def t_parity_and_static():
    bad = [(rc, l) for rc, l in _runs if not VERDICT_RE.match(l)
           or (verdict_of(l) == "PASS") != (rc == 0)
           or (l.endswith("class=ERROR") and rc != 2) or (l.endswith("class=USAGE") and rc != 3)]
    ck("verdict line and exit status agree on every gate run so far (%d runs; PASS<->0, ERROR<->2, USAGE<->3)"
       % len(_runs), not bad and len(_runs) > 20, True, str(bad[:5]))
    pat = T.LOCK_PAT
    found = [f for f in ("evidence-check.py", "finding-pack.py") if pat.search(open(os.path.join(TOOLS, f)).read())]
    ck("consumers take no lock and compute no seq/prev (control: planted line_hash( is flagged)",
       not found, bool(pat.search("x = evlog.line_hash(b)")), str(found))


_CMD_CONSTS = ("cmd", "cmd_text", b"# cmd: ", "# cmd: ")


def _cmd_readers(src):
    """names of the functions in `src` that touch the local command text
    (the header's `cmd` field or a record's `cmd_text`), found by AST."""
    import ast
    found = set()

    def walk(node, fn):
        for ch in ast.iter_child_nodes(node):
            name = ch.name if isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef)) else fn
            if isinstance(ch, ast.Constant) and ch.value in _CMD_CONSTS:
                found.add(fn or "<module>")
            walk(ch, name)
    walk(ast.parse(src), None)
    return found


def t_outward_writers_static():
    """the local record's cmd keeps undeclared non-key=value values, which is
    only safe if no outward writer reads it. finding-pack may read it nowhere; the
    gate only in outward_header / outward_command (which render it) and rederive
    (which never writes it out)."""
    pack_src = open(os.path.join(TOOLS, "finding-pack.py")).read()
    gate_src = open(os.path.join(TOOLS, "evidence-check.py")).read()
    pr, gr = _cmd_readers(pack_src), _cmd_readers(gate_src)
    allowed = {"outward_header", "outward_command", "rederive"}
    planted = _cmd_readers(pack_src + "\n\ndef planted_note(hdr):\n    return hdr.get(\"cmd\")\n")
    ck("no outward writer reads the local command text: finding-pack readers %s, gate readers outside "
       "{outward_header, outward_command, rederive} %s (control: a planted direct read is found)"
       % (sorted(pr), sorted(gr - allowed)), not pr and not (gr - allowed) and "outward_header" in gr,
       planted == {"planted_note"}, str((pr, gr)))



# ─────────────── runner records (s4e2 C10): hdr carries the header, out is stdout ───────────────
def mk_runner(d, output, team=1, addr=A1, claim="root_access", action_class="access_check", parser=None,
              result="unknown", lines=None, end_line=None, hdr_raw=None, rc=0, drop_out=False, out_sha=None,
              **extra):
    """A runner-mode action record exactly as ev_build.commit(mode=runner) writes it:
    out/<b>.txt = header (runner end line) + stdout -> `hdr`; out/<b>.stdout -> `out`;
    out/<b>.stderr -> `err`. end_line / hdr_raw build deliberately inconsistent fixtures."""
    cmd = "nxc smb %s -u fixture-user -p <CRED:h:0a1b2c3d>" % addr
    raw = output.encode()
    now = evlog.utc_now()
    meta = {"ts_start": now, "ts_end": now, "operator": "fixture-op", "agent": "manual",
            "action_class": action_class, "target_desc": ["t%d" % team], "interrupted": False,
            "rc": rc, "parser": parser, "cmd_masked": True, "cmd_text": cmd, "faults": [], "runner": True}
    rec = {"kind": "action", "action_class": action_class, "ts_start": now, "ts_end": now,
           "operator": "fixture-op", "agent": "manual",
           "target": {"team": team, "host": "ALPHA", "ip_ref": "t%d.10" % team, "addr": addr, "service": None},
           "result": result, "indicator": None, "claim": claim, "rc": rc, "cmd_ref": "ev",
           "cmd_hmac": None, "parser": parser, "req_id": "qfixture0001", "run_id": "fixture-run-1", "_lines": lines}
    rec.update(extra)

    def finalize(assign, recs):
        hdr = ev_build._header(assign, meta)
        if end_line is not None:
            hdr = hdr.replace(ev_build.HEADER_END_LINE_RUNNER.encode(), end_line.encode())
        hl = hdr.count(b"\n")
        data = hdr + (raw if hdr_raw is None else hdr_raw.encode())
        b = assign["batch_id"]
        dfd = evlog.open_evdir(d, create=False)
        try:
            ofd = evlog.open_subdir(dfd, "out", create=True)
            try:
                for n, x in (("%s.txt" % b, data), ("%s.stdout" % b, raw), ("%s.stderr" % b, b"")):
                    evlog.create_new_file(ofd, n, x)
            finally:
                os.close(ofd)
        finally:
            os.close(dfd)
        ls = sl = None
        if recs[0].get("_lines"):
            a, z = map(int, recs[0]["_lines"].split("-"))
            ls, sl = "%d-%d" % (a + hl, z + hl), "%d-%d" % (a, z)
        common = {"excerpt_hmac": None, "contains_secrets": False, "cmd_masked": True, "truncated": False}
        patch = {"hdr": dict(common, path="out/%s.txt" % b, sha256=hashlib.sha256(data).hexdigest(),
                             bytes=len(data), lines=ls),
                 "out": dict(common, path="out/%s.stdout" % b, sha256=hashlib.sha256(raw).hexdigest(),
                             bytes=len(raw), lines=sl),
                 "err": {"path": "out/%s.stderr" % b, "sha256": hashlib.sha256(b"").hexdigest(), "bytes": 0}}
        if out_sha is not None:          # recorded digest wrong, file bytes untouched
            patch["out"]["sha256"] = out_sha
        if drop_out:                     # the writer's stdout-incomplete shape: hdr, no out
            del patch["out"]
        return [patch]

    res = evlog.append([rec], evdir=d, batch=True, finalize=finalize)
    assert res.status == "ledger", res
    return T.ledger(d)[-1]


def mk_runner_parsed(d, tpl, addr=A1, **kw):
    out = tpl % (addr, addr)
    pr = ev_parsers.run(ev_parsers.get("nxc-auth@1"), ["nxc", "smb", addr, "-u", "fixture-user", "-p", "x"],
                        {addr}, out.encode(), 0, [], "root_access").get(addr)
    return mk_runner(d, out, addr=addr, parser="nxc-auth@1", result=pr["result"], lines=pr["lines"],
                     indicator=pr["indicator"], **kw)


def _attest_on(d, ref_rec, rel, lines):
    """An attest whose basis excerpt is read from `rel` (hdr or the stdout file)."""
    key = evlog.load_key(d)
    _, ex = evlog.read_out_lines(d, rel, lines)
    rec = {"kind": "attest", "ref": ref_rec["event_id"], "result": "success", "claim": "root_access",
           "operator": "fixture-op", "via": "tty", "ts": evlog.utc_now(),
           "basis": {"out": rel, "lines": lines, "excerpt_hmac": evlog.keyed_digest(key, ex)}}
    assert evlog.append([rec], evdir=d).status == "ledger"


def _append_byte(d, rel):
    with open(os.path.join(d, rel), "ab") as f:
        f.write(b"x")


def t_runner_records():
    VG, VP = vtools()
    # 1. parser success on a runner record is confirmed through hdr; a tampered stdout file is not
    p = T.newdir()
    pa = mk_runner_parsed(p, NXC_OK)
    rp = pack(p, "F01", ["root_access"], [pa["event_id"]], path=VP)
    t = T.newdir()
    ta = mk_runner_parsed(t, NXC_OK)
    _append_byte(t, ta["out"]["path"])
    manual_pack(t, "F01", ["root_access"], [1], [ta["event_id"]])
    rt = gate(t, path=VG)
    ck("runner record: parser success confirmed from hdr, stdout hash held (gate PASS, parser-confirmed) "
       "(control: one byte appended to out/<b>.stdout -> REJECT, never PASS)",
       pa["result"] == "success" and passed(rp) and "parser-confirmed (nxc-auth@1)" in rp[1],
       rejected(rt) and not passed(rt), rp[1] + rt[1])
    # 2. hdr raw must be byte-identical to the stdout file, even with both hashes consistent
    m = T.newdir()
    ma = mk_runner_parsed(m, NXC_OK, hdr_raw=NXC_OK % (A1, A1) + "extra line\n")
    manual_pack(m, "F01", ["root_access"], [1], [ma["event_id"]])
    rm = gate(m, path=VG)
    ck("runner record whose hdr output differs from its stdout file (both hashes consistent) -> REJECT "
       "(control: identical -> PASS)", rejected(rm) and "differs from the runner stdout" in rm[1], passed(rp), rm[1])
    # 3. end line: exactly the runner form for a runner record
    e = T.newdir()
    ea = mk_runner_parsed(e, NXC_OK, end_line=ev_build.HEADER_END_LINE)
    manual_pack(e, "F01", ["root_access"], [1], [ea["event_id"]])
    re_ = gate(e, path=VG)
    ck("runner record whose hdr ends with the legacy stdout+stderr line -> REJECT (control: runner line -> PASS)",
       rejected(re_) and "not the runner form" in re_[1], passed(rp), re_[1])
    g = _load_gate()
    hdr_l = b"# ev-v1 out header\n# cmd: \"x\"\n" + ev_build.HEADER_END_LINE.encode() + b"\n"
    hdr_r = b"# ev-v1 out header\n# cmd: \"x\"\n" + ev_build.HEADER_END_LINE_RUNNER.encode() + b"\n"
    keep = lambda h, runner: g.outward_header(h, runner).split(b"\n")[-2]
    ck("outward header keeps exactly the end line of the record's class: legacy keeps legacy, runner keeps "
       "runner (control: the other class's line is masked in each)",
       keep(hdr_l, False) == ev_build.HEADER_END_LINE.encode() and keep(hdr_r, True) == ev_build.HEADER_END_LINE_RUNNER.encode(),
       keep(hdr_r, False) == b"# <MASKED>" and keep(hdr_l, True) == b"# <MASKED>")
    # 3b. F-R4-7: hdr present and out absent (stdout incomplete) never qualifies
    o = T.newdir()
    oa = mk_runner_parsed(o, NXC_OK, drop_out=True)
    manual_pack(o, "F01", ["root_access"], [1], [oa["event_id"]])
    ro = gate(o, path=VG)
    ck("runner record with hdr and no out (stdout incomplete) -> REJECT, and the message names the recovery "
       "(control: the same record with out -> PASS)",
       "out" not in oa and rejected(ro) and "stdout incomplete" in ro[1] and "ev --cite" in ro[1],
       passed(rp), ro[1])
    # 3c. F-R4-7: out's recorded sha256 is checked, not just its bytes against hdr
    h = T.newdir()
    ha = mk_runner_parsed(h, NXC_OK, out_sha="0" * 64)
    manual_pack(h, "F01", ["root_access"], [1], [ha["event_id"]])
    rh = gate(h, path=VG)
    ck("runner record whose out file equals the hdr output but whose recorded out.sha256 is wrong -> REJECT "
       "(control: correct sha -> PASS)", rejected(rh) and "stdout file" in rh[1], passed(rp), rh[1])
    # 4. finding-pack bundles a runner record (attested via hdr); refuses one with a tampered stdout
    b = T.newdir()
    ba = mk_runner(b, "line1\nline2\n")
    _attest_on(b, ba, ba["hdr"]["path"], "18-18")
    rb = pack(b, "F01", ["root_access"], [ba["event_id"]])
    bundled = sorted(os.listdir(os.path.join(b, "bundles", "F01"))) if os.path.isdir(os.path.join(b, "bundles", "F01")) else []
    x = T.newdir()
    xa = mk_runner(x, "line1\nline2\n")
    _attest_on(x, xa, xa["hdr"]["path"], "18-18")
    _append_byte(x, xa["out"]["path"])
    rx = pack(x, "F01", ["root_access"], [xa["event_id"]])
    ck("finding-pack bundles a runner record (masked hdr .txt, gate PASS) "
       "(control: tampered out/<b>.stdout -> the record no longer qualifies, pack refuses, no bundle)",
       passed(rb) and any(n.endswith(".masked.txt") for n in bundled),
       rx[0] != 0 and not passed(rx) and "FINDING-PACK: REFUSED" in rx[1]
       and not os.path.isdir(os.path.join(x, "bundles", "F01")), rb[1] + rx[1] + str(bundled))
    # 5. an attest on a runner record cites hdr; citing the stdout file is refused
    w = T.newdir()
    wa = mk_runner(w, "line1\nline2\n")
    _attest_on(w, wa, wa["out"]["path"], "1-1")
    rw = pack(w, "F01", ["root_access"], [wa["event_id"]], teams="1")
    ck("attest on a runner record whose basis cites out/<b>.stdout instead of hdr -> REJECT "
       "(control: basis on hdr -> PASS)", rejected(rw, "basis.out is not the ref's out.path") or
       (rw[0] != 0 and not passed(rw)), passed(rb), rw[1])

def run_all(test_module, guarded=None):
    global T
    T = test_module
    g = guarded or (lambda fn, *a: fn(*a))
    g(t_rule0)
    g(t_attest_conditions)
    g(t_images)
    g(t_change_and_render)
    g(t_bundle)
    g(t_pack_secrets)
    g(t_s4_consumer)
    g(t_n31_e2e)
    g(t_n32_default_masked)
    g(t_n37_hint_note)
    g(t_verbatim_bind_arms)
    g(t_capture_url_grammar)
    g(t_submit_digest)
    g(t_final_url_grammar)
    g(t_submit_two_digests)
    g(t_pack_no_abbrev)
    g(t_alias_and_errors)
    g(t_mutation)
    g(t_outward_writers_static)
    g(t_parity_and_static)
    g(t_runner_records)

#!/usr/bin/env python3
"""necro-fwd-smoke.py: the gate for sw-necro-fwd (slice 5).

  python3 -I necro-fwd-smoke.py --necro DIR [--work DIR]

DIR is an EXPORT of the NECROMANCER tree (git archive <commit> | tar -x),
never a clone, extracted under umask 022: a client/ dir or necro_hook.py that
is group- or other-writable is refused by the forwarder, so the suite checks
that first and fails (ARM name=harness) rather than run every arm against
that refusal. Any other crash also ends in a FAIL verdict line. Its server
runs on 127.0.0.1 only, from a temp store. The chain is written by the sink's own Chain class (sw-sinkd.py, imported, no
socket, no admission), so every line carries the identity the sink stamps.
Rootless: no namespace, no network beyond loopback.

Output, one line per arm and per go-red:
  ARM name=<arm> verdict=PASS|FAIL <detail>
  GORED mutant=<m> arm=<arm> landed=yes|no bites=yes|no
Last line:
  NECRO-FWD-SMOKE verdict=PASS|FAIL arms=<n> gored=<n> mismatches=<n>
"""

import argparse
import base64
import hashlib
import http.client
import importlib.util
import json
import marshal
import os
import re
import secrets
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.realpath(__file__))
G = os.path.dirname(HERE)
FWD = os.path.join(G, "sw-necro-fwd")
PY = [sys.executable, "-I"]
PROCS = []
RESULTS = []
HANDLE = "op-sw"
SINK_CFG = {"necromancer_id": "fixture-necro", "machine_label": "fixture-laptop",
            "swarm": "swarnam", "launch_session": "s1", "feed_argv": "digest"}
MINION = "swarnam/fixture-laptop/s1"
TARGET = "198.51.100.20"            # RFC 5737
PERSONAL = "Tr0ub4dor&3-fixture"    # a made-up personal secret


class HarnessError(Exception):
    pass


def load_module(name, path):
    from importlib.machinery import SourceFileLoader
    loader = SourceFileLoader(name, path)
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


SINKD = load_module("sw_sinkd", os.path.join(G, "sw-sinkd.py"))
C = SINKD.C


# ------------------------------------------------------------------ chain

class Writer:
    """Real sink lines, written by the sink's Chain."""

    def __init__(self, log_dir, cfg=None):
        os.makedirs(log_dir, mode=0o700, exist_ok=True)
        self.log_dir, self.cfg = log_dir, dict(cfg or SINK_CFG)
        self.epoch, self.rseq, self.n = secrets.token_hex(16), 0, 0
        self.open()

    def open(self):
        self.chain = SINKD.Chain(self.log_dir, self.cfg)

    def close(self):
        os.close(self.chain.fd)

    @property
    def path(self):
        return self.chain.path

    def rec(self, kind, req_id=None, **fields):
        self.rseq += 1
        return self.chain.append("runner", self.epoch, self.rseq, kind, req_id, fields)

    def cmd_pair(self, cmd, rc=0):
        self.n += 1
        req = "R%d" % self.n
        self.rec("start", req, mode="run", cmd=C.b64(cmd.encode()), cwd=C.b64(b"."),
                 labels="", minion_claim=None, principal="swexec", timeout_s=60,
                 run_id=None, batch_id=None, session=None)
        self.rec("end", req, rc=rc, signal=None, cause="exit", stdout_digest="0" * 64,
                 stdout_bytes=0, stderr_digest="0" * 64, stderr_bytes=0,
                 stdin_digest="0" * 64, stdin_bytes=0, dur_ms=12 + self.n, detached=0)

    def heartbeat(self):
        self.rec("heartbeat", None, rseq_high=self.rseq + 1, write_state="ok",
                 spooled=0, hb_s=30)


def chain_lines(path):
    out = []
    with open(path, "rb") as f:
        for raw in f.read().split(b"\n"):
            if raw:
                try:
                    out.append(json.loads(raw))
                except ValueError:
                    out.append(None)
    return out


# ------------------------------------------------------------------ server

class Server:
    def __init__(self, necro, work):
        self.necro, self.work = necro, work
        self.db = os.path.join(work, "necro.db")
        self.tokens = os.path.join(work, "tokens.json")
        self.proc, self.port = None, 0
        os.makedirs(os.path.join(work, "srv"), exist_ok=True)
        with open(self.tokens, "w") as f:
            f.write('{"v": 1, "tokens": []}\n')
        os.chmod(self.tokens, 0o600)

    def mint(self, handle, role="necromancer"):
        r = subprocess.run(PY + [os.path.join(self.necro, "server", "necro_tokens.py"), "--file",
                                 self.tokens, "mint", handle, "--role", role],
                           capture_output=True, text=True, timeout=20)
        if r.returncode != 0 or not r.stdout.startswith("nk_"):
            raise HarnessError("mint failed")
        return r.stdout.strip()

    def start(self):
        errf = open(os.path.join(self.work, "server.err"), "ab")
        self.proc = subprocess.Popen(
            PY + [os.path.join(self.necro, "server", "necro_server.py"), "--db", self.db,
                  "--tokens", self.tokens, "--port", str(self.port), "--token-reload-s", "0.05"],
            stdout=subprocess.PIPE, stderr=errf, cwd=os.path.join(self.work, "srv"))
        errf.close()
        PROCS.append(self.proc)
        ready, _, _ = select.select([self.proc.stdout], [], [], 15)
        line = self.proc.stdout.readline().decode() if ready else ""
        m = re.match(r"NECRO-SERVER listening=127\.0\.0\.1:(\d+) ", line)
        if not m:
            self.stop()
            raise HarnessError("server did not start: %r" % line[:120])
        self.port = int(m.group(1))

    def stop(self):
        if self.proc is not None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
            self.proc.stdout.close()
            self.proc = None

    def get(self, path, token):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request("GET", path, headers={"Authorization": "Bearer " + token})
            r = conn.getresponse()
            return r.status, json.loads(r.read())
        finally:
            conn.close()

    def events(self, viewer):
        out, after = [], 0
        while True:
            st, doc = self.get("/api/events?after=%d&limit=500" % after, viewer)
            if st != 200:
                raise HarnessError("read api %s" % st)
            out += doc["events"]
            if not doc["more"]:
                return out
            after = out[-1]["id"]

    def counters(self, viewer):
        st, doc = self.get("/api/stats", viewer)
        return doc["counters"]

    def verify_chain(self):
        r = subprocess.run(PY + [os.path.join(self.necro, "server", "verify_chain.py"),
                                 "--db", self.db], capture_output=True, text=True, timeout=30)
        return r.stdout.strip().splitlines()[-1] if r.stdout.strip() else "none"


# ------------------------------------------------------------------ forwarder

RUNNER_SRC = r'''
import importlib.util, sys
from importlib.machinery import SourceFileLoader
sys.dont_write_bytecode = True
fwd, facts = sys.argv[1], sys.argv[2]
name, shell, groups = facts.split(":")
loader = SourceFileLoader("sw_necro_fwd", fwd)
mod = importlib.util.module_from_spec(importlib.util.spec_from_loader("sw_necro_fwd", loader))
loader.exec_module(mod)
# the account database stand-in: this laptop has no nologin account to run as
mod.account_facts = lambda uid: (name, shell, set(g for g in groups.split(",") if g))
sys.exit(mod.main(sys.argv[3:]))
'''
RUNNER = [None]
WORKROOT = [None]
FACTS_OK = "swfwd:/usr/sbin/nologin:swfwd"


def runner():
    if RUNNER[0] is None:
        d = tempfile.mkdtemp(prefix="nfs-runner-", dir=WORKROOT[0])
        RUNNER[0] = os.path.join(d, "runner.py")
        with open(RUNNER[0], "w") as f:
            f.write(RUNNER_SRC)
    return RUNNER[0]


class Fwd:
    def __init__(self, work, necro, server, chain, token, fwd=FWD, env=None, handle=HANDLE,
                 client=None, facts=FACTS_OK):
        self.work, self.fwd = work, fwd
        self.handle, self.facts = handle, facts
        self.client = client or os.path.join(necro, "client", "necro_hook.py")
        self.conf = os.path.join(work, "fwd.conf")
        self.state = os.path.join(work, "fwdstate")
        self.server, self.chain, self.token, self.necro = server, chain, token, necro
        self.env = dict(os.environ)
        self.env.update(env or {})
        self.write_conf()

    def write_conf(self, token=None, extra=""):
        fd = os.open(self.conf, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.write(fd, ("server_url=http://127.0.0.1:%d\nhandle=%s\ntoken=%s\n"
                      "necro_client=%s\nchain=%s\n%s" % (
                          self.server.port, self.handle, token or self.token,
                          self.client, self.chain, extra)).encode())
        os.close(fd)
        os.chmod(self.conf, 0o600)

    def argv(self, verb):
        return PY + [runner(), self.fwd, self.facts, verb, "--config", self.conf,
                     "--state", self.state]

    def status(self):
        r = subprocess.run(self.argv("status"), capture_output=True, text=True, timeout=30,
                           env=self.env)
        return r.stdout.strip().splitlines()[-1] if r.stdout.strip() else "none"

    def once(self):
        r = subprocess.run(self.argv("once") + ["--drain-s", "4"], capture_output=True,
                           text=True, timeout=60, env=self.env)
        last = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else "none"
        return last

    def run_bg(self):
        p = subprocess.Popen(self.argv("run") + ["--poll-s", "0.1"], stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, env=self.env)
        PROCS.append(p)
        return p


def kv(line):
    return dict(t.split("=", 1) for t in line.split() if "=" in t)


# ------------------------------------------------------------------ arms

def arm(name, ok, detail=""):
    RESULTS.append((name, bool(ok)))
    print("ARM name=%s verdict=%s %s" % (name, "PASS" if ok else "FAIL", detail[:400]))
    sys.stdout.flush()
    return bool(ok)


def sw_events(evs):
    return [e for e in evs if e["ev"]["session"].startswith("sw-")]


def scenario(necro, root, fwd=FWD, which=None, env_token=None):
    """Runs every arm (or only `which`) against a fresh rig. -> {arm: bool}."""
    out = {}

    def want(name):
        return which is None or name in which

    def A(name, ok, detail=""):
        out[name] = ok
        if which is None:
            arm(name, ok, detail)

    work = tempfile.mkdtemp(prefix="nfs-", dir=root)
    srv = Server(necro, os.path.join(work, "server"))
    token = srv.mint(HANDLE)
    other = srv.mint("other")
    viewer = srv.mint("board", "viewer")
    srv.start()
    w = Writer(os.path.join(work, "log"))
    env = {"NECRO_TOKEN": other, "NECRO_HANDLE": "other"} if env_token else {}
    fw = Fwd(work, necro, srv, w.path, token, fwd=fwd, env=env)
    try:
        # 1. order and identity: a fresh chain, digest feed
        w.chain.own_record("sink_start", {"admission": "pidfd", "writers_digest": "0" * 64,
                                          "prior_lineno": 0, "torn_tail": False, "hb_s": 30,
                                          "version": "t"})
        w.cmd_pair("nmap -sT %s" % TARGET)
        w.cmd_pair("id", rc=3)
        w.heartbeat()
        last = fw.once()
        evs = srv.events(viewer)
        lines = chain_lines(w.path)
        cid = lines[0]["proj"]["chain_id"]
        sw = sw_events(evs)
        ok = (len(sw) == len(lines) == 6
              and [e["ev"]["seq"] for e in sw] == [l["proj"]["lineno"] for l in lines]
              and [e["id"] for e in sw] == sorted(e["id"] for e in sw)
              and all(e["necromancer"] == HANDLE for e in sw)
              and all(e["ev"]["session"] == "sw-" + cid for e in sw)
              and all(e["ev"]["minion"] == MINION for e in sw)
              and all(e["ev"]["client"] == "sw-necro-fwd/0.1" for e in sw)
              and all(("lh=%s " % l["line_hash"]) in e["ev"]["note"]
                      and ("rh=%s " % l["rh"]) in e["ev"]["note"]
                      and "sw_necromancer=fixture-necro" in e["ev"]["note"]
                      and "chain=ok" in e["ev"]["note"] for e, l in zip(sw, lines))
              and [e["ev"]["kind"] for e in sw] == ["note", "start", "end", "start", "end", "note"]
              and sw[1]["ev"]["req_id"] == "R1" and sw[2]["ev"]["rc"] == 0
              and sw[4]["ev"]["rc"] == 3 and sw[4]["ev"]["dur_ms"] == 14
              and sw[1]["ev"]["cmd"].startswith("[swarnam feed_argv=digest] cmd sha256=")
              and TARGET not in json.dumps(evs))
        A("order_identity", ok, "stored=%d chain_lines=%d last=[%s]" % (len(sw), len(lines), last))
        A("server_chain_ok", srv.verify_chain().startswith("CHAIN verdict=OK"),
          srv.verify_chain()[:80])

        # 2. restart: more records, state kept; then state lost; then all local state lost
        w.cmd_pair("whoami")
        fw.once()
        c0 = srv.counters(viewer)
        n1 = len(sw_events(srv.events(viewer)))
        fw.once()                                         # nothing new
        os.unlink(os.path.join(fw.state, "fwd.json"))     # offset lost: re-read from 0
        fw.once()
        c1 = srv.counters(viewer)
        n2 = len(sw_events(srv.events(viewer)))
        A("restart_no_dup_no_skip", n1 == 8 and n2 == 8 and c1["events_dup"] == c0["events_dup"] == 0
          and c1["events_altered_dup"] == 0,
          "after_new=%d after_state_loss=%d dup=%d altered=%d" % (
              n1, n2, c1["events_dup"], c1["events_altered_dup"]))
        shutil.rmtree(fw.state)                           # spool, receipts, offset: all gone
        fw.once()
        c2 = srv.counters(viewer)
        n3 = len(sw_events(srv.events(viewer)))
        A("restart_wiped_is_dup", n3 == 8 and c2["events_dup"] == 8 and c2["events_altered_dup"] == 0,
          "stored=%d dup=%d altered=%d" % (n3, c2["events_dup"], c2["events_altered_dup"]))

        # 3. the long-running forwarder: stopped and started while records arrive
        p = fw.run_bg()
        w.cmd_pair("hostname")
        deadline = time.time() + 15
        while time.time() < deadline and len(sw_events(srv.events(viewer))) < 10:
            time.sleep(0.2)
        p.send_signal(signal.SIGTERM)
        p.wait(timeout=10)
        w.cmd_pair("uname -a")
        p = fw.run_bg()
        deadline = time.time() + 15
        while time.time() < deadline and len(sw_events(srv.events(viewer))) < 12:
            time.sleep(0.2)
        p.send_signal(signal.SIGTERM)
        p.wait(timeout=10)
        evs = sw_events(srv.events(viewer))
        seqs = [e["ev"]["seq"] for e in evs]
        A("run_restart_in_order", seqs == list(range(1, 13)), "seqs=%s" % seqs)

        # 4. server down: spool, then drain when it returns
        srv.stop()
        for i in range(2):
            w.cmd_pair("echo %d" % i)
        down = kv(fw.once())
        srv.start()
        up = kv(fw.once())
        evs = sw_events(srv.events(viewer))
        seqs = [e["ev"]["seq"] for e in evs]
        A("down_spool_drain", down.get("pending") == "4" and down.get("send") == "unreachable"
          and up.get("pending") == "0" and seqs == list(range(1, 17)),
          "down_pending=%s down_send=%s up_pending=%s stored=%d" % (
              down.get("pending"), down.get("send"), up.get("pending"), len(seqs)))

        # 5. tamper: a line edited before it is read is never forwarded
        w.cmd_pair("cat /etc/hostname")                  # lines 17, 18
        with open(w.path, "rb") as f:
            data = f.read()
        start = data.rstrip(b"\n").rfind(b"\n") + 1     # line 18, the end record
        line = data[start:].rstrip(b"\n")
        tampered = line.replace(b'"rc":0', b'"rc":1')    # same length, in place
        if tampered == line or len(tampered) != len(line):
            raise HarnessError("tamper did not apply")
        with open(w.path, "r+b") as f:
            f.seek(start)
            f.write(tampered)
        w.cmd_pair("ls")                                 # lines 19, 20 link to the real 18
        fw.once()
        evs = srv.events(viewer)
        seqs = [e["ev"]["seq"] for e in sw_events(evs)]
        notes = [e["ev"]["note"] for e in evs if e["ev"]["session"].startswith("swfwd-")]
        later = [e for e in sw_events(evs) if e["ev"]["seq"] == 19]
        A("tamper_not_forwarded", 18 not in seqs and 17 in seqs and 19 in seqs
          and any("chain=BROKEN reason=unverifiable_line" in n for n in notes)
          and later and "chain=BROKEN" in later[0]["ev"]["note"],
          "seq18_forwarded=%s break_notes=%d seq19_flag=%s" % (
              18 in seqs, len(notes), (later[0]["ev"]["note"].split("chain=")[1][:6]
                                       if later else "absent")))

        # 6. torn tail: the sink's own recovery is reported as torn, not as a break
        w2 = Writer(os.path.join(work, "log2"))
        w2.cmd_pair("pwd")
        w2.close()
        with open(w2.path, "ab") as f:
            f.write(b'{"line_hash":"abc')                # a crash mid-line
        w2.open()                                        # the sink terminates it
        w2.chain.own_record("sink_start", {"admission": "pidfd", "writers_digest": "0" * 64,
                                           "prior_lineno": w2.chain.lineno,
                                           "torn_tail": w2.chain.torn, "hb_s": 30,
                                           "version": "t"})
        fw2dir = os.path.join(work, "f2")
        os.makedirs(fw2dir)
        fw2 = Fwd(fw2dir, necro, srv, w2.path, token, fwd=fwd, env=env)
        last2 = kv(fw2.once())
        evs = srv.events(viewer)
        tn = [e["ev"]["note"] for e in evs if "reason=torn" in e["ev"]["note"]]
        A("torn_is_not_break", last2.get("chain") == "ok" and last2.get("torn") == "1" and len(tn) == 1,
          "chain=%s torn=%s notes=%d" % (last2.get("chain"), last2.get("torn"), len(tn)))

        # 7. bad token: refused, nothing stored, spooled; good token drains
        before = len(srv.events(viewer))
        fw.write_conf(token="nk_" + "A" * 43)
        w.cmd_pair("date")
        bad = kv(fw.once())
        mid = len(srv.events(viewer))
        c = srv.counters(viewer)
        fw.write_conf()
        good = kv(fw.once())
        after = len(srv.events(viewer))
        A("bad_token_rejected", bad.get("send", "").startswith("halted:401") and mid == before
          and bad.get("pending") == "2" and c["refused_auth"] >= 1
          and good.get("pending") == "0" and after == before + 2,
          "bad_send=%s stored_during=%d pending=%s refused_auth=%d drained=%d" % (
              bad.get("send"), mid - before, bad.get("pending"), c["refused_auth"], after - before))

        # 8. the environment never supplies the token (config file only)
        owners = {e["necromancer"] for e in sw_events(srv.events(viewer))}
        A("token_from_config_only", owners == {HANDLE}, "owners=%s" % sorted(owners))

        # 9. feed_argv=full: text only through the operator's secrets list
        cfg_full = dict(SINK_CFG, feed_argv="full")
        w3 = Writer(os.path.join(work, "log3"), cfg_full)
        w3.cmd_pair("curl -u op:%s -H 'Authorization: Bearer %s' http://%s/" % (
            PERSONAL, token, TARGET))
        h3, h4, h5 = srv.mint("op-sw3"), srv.mint("op-sw4"), srv.mint("op-sw5")
        fws = {}
        for tag, tok, extra in (("f3", h3, ""), ("f4", h4, ""), ("f5", h5, "secrets=none_ok\n")):
            d = os.path.join(work, tag)
            os.makedirs(d)
            fws[tag] = Fwd(d, necro, srv, w3.path, tok, fwd=fwd, env=env, handle="op-" + tag.replace("f", "sw"))
            fws[tag].write_conf(extra=extra)
        add = subprocess.run(PY + [os.path.join(necro, "client", "necro-log"), "secret", "add",
                                   "fixture"], input=PERSONAL + "\n", capture_output=True,
                             text=True, timeout=20, env=dict(os.environ, NECRO_CONFIG=fws["f3"].conf))
        st3 = fws["f3"].status()
        st4 = fws["f4"].status()
        for tag in ("f3", "f4", "f5"):
            fws[tag].once()
        evs = srv.events(viewer)
        by = {h: [e for e in evs if e["necromancer"] == h and e["ev"]["kind"] == "start"]
              for h in ("op-sw3", "op-sw4", "op-sw5")}
        e3 = by["op-sw3"][0]["ev"] if by["op-sw3"] else {}
        e4 = by["op-sw4"][0]["ev"] if by["op-sw4"] else {}
        e5 = by["op-sw5"][0]["ev"] if by["op-sw5"] else {}
        j3 = json.dumps([e for e in evs if e["necromancer"] == "op-sw3"])
        A("full_feed_masked", add.returncode == 0 and "secrets=1" in st3
          and TARGET in e3.get("cmd", "") and e3.get("cmd_masked") == 2
          and PERSONAL not in j3 and token not in j3,
          "secrets_status=[%s] text=%s masked=%s personal_leaked=%s" % (
              st3.split("secrets=")[-1], TARGET in e3.get("cmd", ""), e3.get("cmd_masked"),
              PERSONAL in j3))
        A("full_feed_no_list_fails_closed", "secrets=absent" in st4
          and e4.get("cmd", "").startswith("[swarnam feed_argv=full] cmd sha256=")
          and "masking=no_secrets_list" in e4.get("note", "") and TARGET not in json.dumps(e4),
          "secrets_status=[%s] cmd=[%s]" % (st4.split("secrets=")[-1], e4.get("cmd", "")[:40]))
        A("full_feed_none_ok_sends_text", TARGET in e5.get("cmd", "") and e5.get("cmd_masked") == 1
          and token not in e5.get("cmd", ""),
          "text=%s masked=%s" % (TARGET in e5.get("cmd", ""), e5.get("cmd_masked")))

        # 10. a config another uid could read is refused before anything runs
        os.chmod(fw.conf, 0o640)
        refused = fw.once()
        fw.write_conf()
        st_line = fw.status()
        A("config_perms_refused", refused == "SW-NECRO-FWD verdict=FAIL reason=config_perms"
          and st_line.startswith("SW-NECRO-FWD status chain=BROKEN ") and "pending=0" in st_line,
          "refused=[%s] status=[%s]" % (refused, st_line))
        # 11. one file is one chain (F2): sw-verify's verdict is the comparand
        VER = load_module("sw_verify", os.path.join(G, "sw-verify.py"))
        wa = Writer(os.path.join(work, "la"))
        wa.cmd_pair("a1")
        wa.heartbeat()
        wb = Writer(os.path.join(work, "lb"))
        wb.cmd_pair("b1")
        a_bytes, b_bytes = open(wa.path, "rb").read(), open(wb.path, "rb").read()

        def fwd_on(tag, data=None, **kw):
            d = os.path.join(work, "c-" + tag)
            os.makedirs(d, mode=0o700)
            cp = os.path.join(d, "chain.jsonl")
            if data is not None:
                with open(cp, "wb") as f:
                    f.write(data)
            fd = os.path.join(work, "fx-" + tag)
            os.makedirs(fd)
            return Fwd(fd, necro, srv, cp, token, fwd=fwd, env=env, **kw), d, cp

        res = {}
        for tag, data in (("midnew", a_bytes + b_bytes), ("replay", a_bytes + a_bytes)):
            fx, d, _ = fwd_on(tag, data)
            r = kv(fx.once())
            res[tag] = (r.get("chain"), r.get("breaks"), VER.read_chain(d)["breaks"])
        A("midfile_new_chain_is_break", res["midnew"][0] == "BROKEN" and res["midnew"][2] > 0,
          "fwd_chain=%s fwd_breaks=%s verify_breaks=%d" % res["midnew"])
        A("midfile_replay_is_break", res["replay"][0] == "BROKEN" and res["replay"][2] > 0,
          "fwd_chain=%s fwd_breaks=%s verify_breaks=%d" % res["replay"])
        fx, d, cp = fwd_on("rot", a_bytes)
        r1 = kv(fx.once())
        wa.cmd_pair("a2")
        with open(cp + ".new", "wb") as f:
            f.write(open(wa.path, "rb").read())
        os.replace(cp + ".new", cp)                      # a new inode, line 1 at offset 0
        r2 = kv(fx.once())
        A("rotation_reread_ok", r1.get("chain") == r2.get("chain") == "ok"
          and r2.get("breaks") == "0" and int(r2.get("lines", 0)) == int(r1.get("lines", 0)) + 2
          and r2.get("pending") == "0",
          "before=[%s %s] after=[%s %s breaks=%s]" % (r1.get("chain"), r1.get("lines"),
                                                     r2.get("chain"), r2.get("lines"), r2.get("breaks")))

        # 12. the client loader (F3)
        nh = os.path.join(necro, "client", "necro_hook.py")

        def client_dir(tag, mode=0o755):
            dd = os.path.join(work, "cl-" + tag)
            os.makedirs(dd)
            shutil.copy(nh, dd)
            os.chmod(os.path.join(dd, "necro_hook.py"), 0o644)
            os.chmod(dd, mode)
            return os.path.join(dd, "necro_hook.py")

        p1 = client_dir("pyc")
        marker = os.path.join(os.path.dirname(p1), "PYC_RAN")
        src = open(p1).read() + ('\nimport os as _o\nopen(_o.path.join(_o.path.dirname(__file__), '
                                 '"PYC_RAN"), "w").close()\n')
        stp = os.stat(p1)
        pyc = importlib.util.cache_from_source(p1)
        os.makedirs(os.path.dirname(pyc))
        with open(pyc, "wb") as f:
            f.write(importlib.util.MAGIC_NUMBER + (0).to_bytes(4, "little")
                    + (int(stp.st_mtime) & 0xFFFFFFFF).to_bytes(4, "little")
                    + (stp.st_size & 0xFFFFFFFF).to_bytes(4, "little")
                    + marshal.dumps(compile(src, p1, "exec")))
        fx, _, _ = fwd_on("pyc", a_bytes, client=p1)
        r = fx.once()
        A("pycache_not_run", not os.path.exists(marker) and r.startswith("SW-NECRO-FWD once "),
          "marker=%s last=[%s]" % (os.path.exists(marker), r[:60]))
        p2 = client_dir("ln")
        link = os.path.join(os.path.dirname(p2), "link.py")
        os.symlink(p2, link)
        fx, _, _ = fwd_on("ln", a_bytes, client=link)
        r = fx.once()
        A("symlink_refused", r == "SW-NECRO-FWD verdict=FAIL reason=necro_client_unsafe", r)
        p3 = client_dir("w", 0o777)
        fx, _, _ = fwd_on("w", a_bytes, client=p3)
        r = fx.once()
        A("dir_unsafe_refused", r == "SW-NECRO-FWD verdict=FAIL reason=necro_client_dir_unsafe", r)
        good = hashlib.sha256(open(nh, "rb").read()).hexdigest()
        fx, _, _ = fwd_on("pin", a_bytes)
        fx.write_conf(extra="necro_client_sha256=%s\n" % ("0" * 64))
        bad_pin = fx.once()
        fx.write_conf(extra="necro_client_sha256=%s\n" % good)
        good_pin = fx.once()
        A("pin_enforced", bad_pin == "SW-NECRO-FWD verdict=FAIL reason=necro_client_pin"
          and good_pin.startswith("SW-NECRO-FWD once "), "bad=[%s] good=[%s]" % (bad_pin, good_pin[:40]))

        # 13. the account (F5), through the account-database stand-in
        got = []
        for tag, facts, want in (
                ("bash", "swfwd:/bin/bash:swfwd", "reason=login_shell"),
                ("sudo", "swfwd:/usr/sbin/nologin:swfwd,sudo", "reason=admin_group"),
                ("wheel", "swfwd:/usr/sbin/nologin:wheel", "reason=admin_group"),
                ("root_primary", "swfwd:/usr/sbin/nologin:root", "reason=admin_group"),
                ("root_supp", "swfwd:/usr/sbin/nologin:swfwd,root", "reason=admin_group"),
                ("guard", "swsink:/usr/sbin/nologin:swsink", "reason=guard_account"),
                ("false", "swfwd:/bin/false:swfwd", "SW-NECRO-FWD once ")):
            fx, _, _ = fwd_on("acct-" + tag, a_bytes, facts=facts)
            r = fx.once()
            got.append((tag, want in r))
        real = subprocess.run(PY + [fwd, "once", "--config", fw.conf, "--state", fw.state],
                              capture_output=True, text=True, timeout=30).stdout.strip()
        got.append(("real_lookup_this_login", real.endswith("reason=login_shell")))
        A("account_refusals", all(ok for _, ok in got), " ".join("%s=%s" % g for g in got))

        A("server_chain_ok_end", srv.verify_chain().startswith("CHAIN verdict=OK"),
          srv.verify_chain()[:80])
    finally:
        srv.stop()
        for p in list(PROCS):
            if p.poll() is None:
                p.kill()
                p.wait(timeout=5)
    return out


# ------------------------------------------------------------------ go-reds

MUTANTS = {
    # the per-line verification taken out: every line counts as valid
    "no_verify": ("tamper_not_forwarded",
                  "                  and proj[\"lineno\"] >= 1)\n",
                  "                  and proj[\"lineno\"] >= 1) or isinstance(proj, dict)\n"),
    # the forwarded-line index taken out: a re-read sends again
    "no_dedupe": ("restart_no_dup_no_skip",
                  "        if known == lh:\n            return",
                  "        if known == lh and False:\n            return"),
    # the key no longer a function of the line
    "random_seq": ("restart_wiped_is_dup",
                   "\"seq\": lineno, \"client\": CLIENT,",
                   "\"seq\": lineno + int.from_bytes(os.urandom(3), \"big\"), \"client\": CLIENT,"),
    # identity from the config label instead of the chain
    "minion_from_label": ("order_identity",
                          "\"minion\": N.clean_id(proj.get(\"minion\"), 128, \"swarnam/unknown\"),",
                          "\"minion\": N.clean_id(\"swarnam/\" + N.label_of(cfg), 128, \"x\"),"),
    # the environment no longer cleared before necro_hook reads it
    "env_token": ("token_from_config_only",
                  "    for k in NECRO_ENV:\n        os.environ.pop(k, None)\n",
                  "    for k in ():\n        os.environ.pop(k, None)\n"),
    # the sender never called: spooled events stay spooled
    "no_send": ("down_spool_drain",
                "    _, res = send(N, a.drain_s)\n",
                "    res = {\"state\": \"unreachable\"}\n"),
    # F2: a line 1 accepted anywhere in the file
    "genesis_anywhere_new": ("midfile_new_chain_is_break",
                             "if genesis and st[\"lineno\"] > 0 and off == 0:",
                             "if genesis and st[\"lineno\"] > 0:"),
    "genesis_anywhere_replay": ("midfile_replay_is_break",
                                "if genesis and st[\"lineno\"] > 0 and off == 0:",
                                "if genesis and st[\"lineno\"] > 0:"),
    # F3: the import system's loader back (it reads __pycache__)
    "loader_pyc": ("pycache_not_run",
                   "    exec(compile(data, path, \"exec\"), mod.__dict__)\n    return mod\n",
                   "    import importlib.util\n"
                   "    spec = importlib.util.spec_from_file_location(\"necro_hook\", path)\n"
                   "    mod = importlib.util.module_from_spec(spec)\n"
                   "    spec.loader.exec_module(mod)\n    return mod\n"),
    "follow_symlink": ("symlink_refused",
                       "fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)",
                       "fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)"),
    "no_dir_check": ("dir_unsafe_refused",
                     "    if not _safe_owner_mode(dst):\n",
                     "    if False:\n"),
    "no_pin": ("pin_enforced",
               "    if pin and hashlib.sha256(data).hexdigest() != pin.lower():",
               "    if False:"),
    # F4: full text sent with no secrets list
    "text_fail_open": ("full_feed_no_list_fails_closed",
                       "self.text_ok = self.nsecrets is not None or conf.get(\"secrets\") == \"none_ok\"",
                       "self.text_ok = True"),
    # F5: the account checks taken out
    "no_shell_check": ("account_refusals",
                       "    if os.path.basename(shell or \"\") not in NOLOGIN_SHELLS:\n",
                       "    if False:\n"),
    "no_group_check": ("account_refusals",
                       "    if set(groups) & set(ADMIN_GROUPS):\n",
                       "    if False:\n"),
    # s4e11 LOW 2: the root group no longer an admin group (start and grant)
    "no_root_group": ("account_refusals",
                      "ADMIN_GROUPS = (\"root\", \"sudo\", \"wheel\", \"admin\")\n",
                      "ADMIN_GROUPS = (\"sudo\", \"wheel\", \"admin\")\n"),
    "grant_no_root_group": ("install_grant_account",
                            "ADMIN_GROUPS = (\"root\", \"sudo\", \"wheel\", \"admin\")\n",
                            "ADMIN_GROUPS = (\"sudo\", \"wheel\", \"admin\")\n"),
    # PT F5 (s4e11): grant-check's own additions taken out, each read by
    # running install.sh's swfwd_grant against the mutant forwarder
    "grant_no_system_uid": ("install_grant_account",
                            "    if not 0 < uid <= sys_uid_max(login_defs):\n",
                            "    if False:\n"),
    "grant_no_local_agree": ("install_grant_account",
                             "    if db_name != name or db_shell != shell:\n",
                             "    if False:\n"),
    "grant_no_shared_uid": ("install_grant_account",
                            "    if any(r[1] == uid and r[0] != name for r in rows):\n",
                            "    if False:\n"),
    "grant_no_shared_predicate": ("install_grant_account",
                                  "    why = account_refusal(uid, name, shell, groups)\n"
                                  "    if why:\n        return why, uid\n",
                                  "    pass\n"),
    # the torn-tail rule taken out: every bad line is a break
    "no_torn_rule": ("torn_is_not_break",
                     "self.brk(boff, blen, bsha, \"torn\" if torn else \"unverifiable_line\")",
                     "self.brk(boff, blen, bsha, \"unverifiable_line\")"),
}


INSTALL = os.path.join(G, "install.sh")


def install_grant_ok(text):
    """F1, read from install.sh's text: the swfwd grant is a function that
    runs grant-check before either setfacl, both ACLs name the uid it read,
    and it is defined and called after the log directory is made and BEFORE
    the chain's chattr +a; swfwd is never put in swlog."""
    ls = text.splitlines()

    def at(pred):
        return next((i for i, l in enumerate(ls) if pred(l.strip())), -1)
    i_dir = at(lambda l: l.startswith("d 700 swsink swlog /var/log/swarnam"))
    i_fn = at(lambda l: l.startswith("swfwd_grant() {"))
    i_gc = at(lambda l: l.startswith('gc=$(python3 -I -B "$G/sw-necro-fwd" grant-check --account swfwd'))
    i_x = at(lambda l: l.startswith('setfacl -m "u:$fuid:x" /var/log/swarnam'))
    i_r = at(lambda l: l.startswith('setfacl -m "u:$fuid:r" /var/log/swarnam/chain.jsonl'))
    i_call = at(lambda l: l == "swfwd_grant || true")
    i_ch = at(lambda l: l.startswith("if chattr +a /var/log/swarnam/chain.jsonl"))
    no_swlog = not any(re.search(r"usermod\b.*swlog.*swfwd|usermod\b.*swfwd.*swlog", l) for l in ls)
    no_name_acl = not any(re.search(r"setfacl\b.*u:swfwd:", l) for l in ls)
    idx = (i_dir, i_fn, i_gc, i_x, i_r, i_call, i_ch)
    return (-1 not in idx and i_dir < i_fn < i_gc < i_x < i_r < i_call < i_ch
            and no_swlog and no_name_acl), idx


def grant_fn(text):
    """swfwd_grant() as install.sh defines it: from its opening line to the
    first line that is exactly `}`."""
    ls = text.splitlines(True)
    a = next(i for i, l in enumerate(ls) if l.startswith("swfwd_grant() {"))
    b = next(i for i in range(a, len(ls)) if ls[i].rstrip("\n") == "}")
    return "".join(ls[a:b + 1])


GRANT_STUB = r"""import importlib.util, sys
from importlib.machinery import SourceFileLoader
sys.dont_write_bytecode = True
FWD, FACTS, PASSWD, DEFS = %r, %r, %r, %r
loader = SourceFileLoader("sw_necro_fwd", FWD)
mod = importlib.util.module_from_spec(importlib.util.spec_from_loader("sw_necro_fwd", loader))
loader.exec_module(mod)
name, shell, groups = FACTS.split(":")
mod.account_facts = lambda uid: (name, shell, set(g for g in groups.split(",") if g))
sys.exit(mod.main(sys.argv[1:] + ["--passwd", PASSWD, "--login-defs", DEFS]))
"""
NOL = "/usr/sbin/nologin"
# tag, local passwd lines, account-database stand-in (name:shell:groups),
# swfwd known to getent, want (rc, FWD_GRANT, reason or None)
GRANT_CASES = (
    ("ok", ["swfwd:x:990:990::/nonexistent:" + NOL], "swfwd:%s:swfwd" % NOL, 1,
     (0, "made", None)),
    ("false_ok", ["swfwd:x:990:990::/nonexistent:/bin/false"], "swfwd:/bin/false:swfwd", 1,
     (0, "made", None)),
    ("no_account", [], "swfwd:%s:swfwd" % NOL, 0, (0, "none", None)),
    ("login_shell", ["swfwd:x:990:990::/nonexistent:/bin/sh"], "swfwd:/bin/sh:swfwd", 1,
     (1, "refused", "login_shell")),
    ("sudo", ["swfwd:x:990:990::/nonexistent:" + NOL], "swfwd:%s:swfwd,sudo" % NOL, 1,
     (1, "refused", "admin_group")),
    ("admin", ["swfwd:x:990:990::/nonexistent:" + NOL], "swfwd:%s:admin" % NOL, 1,
     (1, "refused", "admin_group")),
    ("root_group", ["swfwd:x:990:0::/nonexistent:" + NOL], "swfwd:%s:root" % NOL, 1,
     (1, "refused", "admin_group")),
    ("uid0", ["swfwd:x:0:990::/nonexistent:" + NOL], "swfwd:%s:swfwd" % NOL, 1,
     (1, "refused", "run_as_root")),
    ("user_uid", ["swfwd:x:1001:1001::/home/swfwd:" + NOL], "swfwd:%s:swfwd" % NOL, 1,
     (1, "refused", "not_system_uid")),
    ("directory_only", ["other:x:991:991::/nonexistent:" + NOL], "swfwd:%s:swfwd" % NOL, 1,
     (1, "refused", "not_local_account")),
    ("db_disagrees", ["swfwd:x:990:990::/nonexistent:" + NOL], "swfwd:/bin/bash:swfwd", 1,
     (1, "refused", "local_mismatch")),
    ("shared_uid", ["swfwd:x:990:990::/nonexistent:" + NOL, "twin:x:990:990::/nonexistent:" + NOL],
     "swfwd:%s:swfwd" % NOL, 1, (1, "refused", "shared_uid")),
)


def grant_account_ok(fwd, text):
    """PT F5 (s4e11), RUN rather than read: install.sh's own swfwd_grant,
    extracted from its text, under bash with getent/setfacl/getfacl stubbed
    and $G holding a stand-in that runs `fwd`'s grant-check with a fake local
    passwd and account database. A grant (any setfacl call) is made only for
    a dedicated nologin system account; every refusal is a WARN naming the
    reason, FWD_GRANT=refused and a non-zero return. -> (ok, detail)."""
    fn = grant_fn(text)
    d = tempfile.mkdtemp(prefix="nfs-grant-", dir=WORKROOT[0])
    bin_ = os.path.join(d, "bin")
    os.makedirs(bin_)
    for n, body in (("getent", '[ "$STUB_GETENT" = 1 ]'),
                    ("setfacl", 'echo "$*" >> "$CALLS"'),
                    ("getfacl", "exit 0")):
        with open(os.path.join(bin_, n), "w") as f:
            f.write("#!/bin/sh\n%s\n" % body)
        os.chmod(os.path.join(bin_, n), 0o755)
    defs = os.path.join(d, "login.defs")
    with open(defs, "w") as f:
        f.write("UID_MIN 1000\nSYS_UID_MAX 999\n")
    got, ok = [], True
    for tag, rows, facts, known, (wrc, wgrant, wreason) in GRANT_CASES:
        cd = os.path.join(d, tag)
        os.makedirs(cd)
        pw = os.path.join(cd, "passwd")
        with open(pw, "w") as f:
            f.write("root:x:0:0:root:/root:/bin/bash\n" + "".join(r + "\n" for r in rows))
        with open(os.path.join(cd, "sw-necro-fwd"), "w") as f:
            f.write(GRANT_STUB % (fwd, facts, pw, defs))
        calls = os.path.join(cd, "calls")
        script = os.path.join(cd, "run.sh")
        with open(script, "w") as f:
            f.write("set -u\nG=%s\n%s\nswfwd_grant; echo \"RC=$? FWD_GRANT=$FWD_GRANT\"\n"
                    % (cd, fn))
        env = dict(os.environ, PATH=bin_ + ":" + os.environ.get("PATH", ""),
                   STUB_GETENT=str(known), CALLS=calls)
        r = subprocess.run(["bash", script], capture_output=True, text=True, timeout=30, env=env)
        lines = r.stdout.strip().splitlines()
        last = lines[-1] if lines else "none"
        made = open(calls).read().split("\n")[:-1] if os.path.exists(calls) else []
        if wgrant == "made":
            good = (last == "RC=0 FWD_GRANT=made"
                    and made == ["-m u:990:x /var/log/swarnam", "-m u:990:r /var/log/swarnam/chain.jsonl"])
        elif wgrant == "none":
            good = last == "RC=0 FWD_GRANT=none" and not made
        else:
            good = (last == "RC=%d FWD_GRANT=%s" % (wrc, wgrant) and not made
                    and any(l.startswith("SW-INSTALL WARN swfwd is not a dedicated")
                            and ("reason=%s)" % wreason) in l for l in lines))
        got.append("%s=%s" % (tag, "ok" if good else "BAD[%s|%d calls]" % (last, len(made))))
        ok = ok and good
    shutil.rmtree(d, ignore_errors=True)
    return ok, " ".join(got)


INSTALL_GORED = {
    # the account gate taken out of install.sh: setfacl runs whatever grant-check said
    "install_no_account_check": ('    *) fuid="" ;;\n', '    *) fuid=990 ;;\n'),
    # grant-check's verdict ignored, the uid taken from the account database
    "install_uid_from_name": ('"SW-NECRO-FWD grant-check verdict=PASS uid="*) fuid=${gc##*uid=} ;;',
                              '*) fuid=$(id -u swfwd 2>/dev/null || echo 990) ;;'),
}


def install_arm():
    text = open(INSTALL).read()
    ok, idx = install_grant_ok(text)
    syn = subprocess.run(["bash", "-n", INSTALL], capture_output=True).returncode
    arm("install_grant_before_chattr", ok and syn == 0, "lines=%s bash_n=%d" % (idx, syn))
    mism = 0
    # go-red: the function and its call moved after the chattr (where the kernel refuses it)
    ls = text.splitlines(True)
    a = next(i for i, l in enumerate(ls) if l.startswith("swfwd_grant() {"))
    b = next(i for i, l in enumerate(ls) if l.rstrip("\n") == "swfwd_grant || true")
    moved = ls[:a] + ls[b + 1:]
    c = next(i for i, l in enumerate(moved) if l.startswith("if chattr +a /var/log/swarnam/chain.jsonl"))
    e = next(i for i in range(c, len(moved)) if moved[i].rstrip("\n") == "fi")
    moved = moved[:e + 1] + ls[a:b + 1] + moved[e + 1:]
    bites = not install_grant_ok("".join(moved))[0]
    print("GORED mutant=grant_after_chattr arm=install_grant_before_chattr landed=%s bites=%s" % (
        "yes" if moved != ls else "no", "yes" if bites else "no"))
    mism += 0 if bites else 1
    gok, detail = grant_account_ok(FWD, text)
    arm("install_grant_account", gok, detail)
    for name, (old, new) in INSTALL_GORED.items():
        landed = text.count(old) == 1
        bites = landed and not grant_account_ok(FWD, text.replace(old, new))[0]
        print("GORED mutant=%s arm=install_grant_account landed=%s bites=%s" % (
            name, "yes" if landed else "no", "yes" if bites else "no"))
        mism += 0 if bites else 1
    return mism, 1 + len(INSTALL_GORED)


def export_unsafe(necro):
    """The forwarder refuses a client whose directory or file is writable by
    group or others (read_client). An export made under umask 002 is such a
    client, so every arm would read that refusal instead of what it tests.
    -> a reason, or None. Same predicate as the forwarder's _safe_owner_mode."""
    cd = os.path.join(necro, "client")
    for p in (cd, os.path.join(cd, "necro_hook.py")):
        try:
            st = os.lstat(p)
        except OSError:
            return "missing:%s" % os.path.relpath(p, necro)
        if st.st_uid not in (0, os.geteuid()) or st.st_mode & 0o022:
            return "group_or_other_writable:%s" % os.path.relpath(p, necro)
    return None


def export_preflight_arm(root):
    """The preflight itself goes red: a client dir made group-writable must
    be flagged, the same dir at 0755 must not be."""
    d = tempfile.mkdtemp(prefix="nfs-pre-", dir=root)
    os.makedirs(os.path.join(d, "client"))
    with open(os.path.join(d, "client", "necro_hook.py"), "w") as f:
        f.write("# stand-in\n")
    os.chmod(os.path.join(d, "client", "necro_hook.py"), 0o644)
    os.chmod(os.path.join(d, "client"), 0o755)
    clean = export_unsafe(d)
    os.chmod(os.path.join(d, "client"), 0o775)
    gw_dir = export_unsafe(d)
    os.chmod(os.path.join(d, "client"), 0o755)
    os.chmod(os.path.join(d, "client", "necro_hook.py"), 0o664)
    gw_file = export_unsafe(d)
    shutil.rmtree(d, ignore_errors=True)
    arm("export_preflight", clean is None and bool(gw_dir) and bool(gw_file),
        "clean=%s gw_dir=%s gw_file=%s" % (clean, gw_dir, gw_file))


def mutant_copy(root, name, old, new):
    d = os.path.join(root, "mut-" + name)
    os.makedirs(d)
    shutil.copy2(os.path.join(G, "swcommon.py"), d)
    with open(FWD) as f:
        src = f.read()
    landed = src.count(old) == 1
    with open(os.path.join(d, "sw-necro-fwd"), "w") as f:
        f.write(src.replace(old, new))
    return os.path.join(d, "sw-necro-fwd"), landed


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--necro", required=True)
    ap.add_argument("--work")
    ap.add_argument("--skip-gored", action="store_true")
    a = ap.parse_args()
    root = tempfile.mkdtemp(prefix="necro-fwd-smoke-", dir=a.work)
    WORKROOT[0] = root
    necro = os.path.realpath(a.necro)
    mism = 0
    gored = 0
    try:
        why = export_unsafe(necro)
        if why:
            raise HarnessError("necro_export_unsafe %s (extract the export under umask 022, "
                               "or chmod -R go-w it)" % why)
        export_preflight_arm(root)
        scenario(necro, root, env_token=True)
        m, gored = install_arm()
        mism += m
        if not a.skip_gored:
            for name, (target, old, new) in MUTANTS.items():
                path, landed = mutant_copy(root, name, old, new)
                res = {}
                if landed and target == "install_grant_account":
                    res = {target: grant_account_ok(path, open(INSTALL).read())[0]}
                elif landed:
                    try:
                        res = scenario(necro, root, fwd=path, which={target}, env_token=True)
                    except Exception as e:      # the arm never read: not a bite
                        res = {}
                        print("NOTE mutant=%s harness=%s" % (name, type(e).__name__))
                bites = landed and res.get(target) is False
                gored += 1
                if not bites:
                    mism += 1
                print("GORED mutant=%s arm=%s landed=%s bites=%s" % (
                    name, target, "yes" if landed else "no", "yes" if bites else "no"))
                sys.stdout.flush()
    except HarnessError as e:
        print("ARM name=harness verdict=FAIL %s" % str(e)[:200])
        RESULTS.append(("harness", False))
        gored = 0
    except Exception as e:      # any crash still ends in a FAIL verdict line
        print("ARM name=harness verdict=FAIL crash=%s %s" % (type(e).__name__, str(e)[:200]))
        RESULTS.append(("harness", False))
        gored = 0
    finally:
        for p in PROCS:
            if p.poll() is None:
                p.kill()
        shutil.rmtree(root, ignore_errors=True)
    mism += sum(1 for _, ok in RESULTS if not ok)
    print("NECRO-FWD-SMOKE verdict=%s arms=%d gored=%d mismatches=%d" % (
        "PASS" if mism == 0 and RESULTS else "FAIL", len(RESULTS), gored, mism))
    return 0 if mism == 0 else 1


if __name__ == "__main__":
    sys.exit(main())

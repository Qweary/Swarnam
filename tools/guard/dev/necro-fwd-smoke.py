#!/usr/bin/env python3
"""necro-fwd-smoke.py: the gate for sw-necro-fwd (slice 5).

  python3 -I necro-fwd-smoke.py --necro DIR [--work DIR]

DIR is an EXPORT of the NECROMANCER tree (git archive <commit> | tar -x),
never a clone. Its server runs on 127.0.0.1 only, from a temp store. The
chain is written by the sink's own Chain class (sw-sinkd.py, imported, no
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
import http.client
import importlib.util
import json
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

class Fwd:
    def __init__(self, work, necro, server, chain, token, fwd=FWD, env=None):
        self.work, self.fwd = work, fwd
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
                          self.server.port, HANDLE, token or self.token,
                          os.path.join(self.necro, "client", "necro_hook.py"),
                          self.chain, extra)).encode())
        os.close(fd)
        os.chmod(self.conf, 0o600)

    def argv(self, verb):
        return PY + [self.fwd, verb, "--config", self.conf, "--state", self.state]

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

        # 9. feed_argv=full: the text is sent, through necro_hook's masking
        cfg_full = dict(SINK_CFG, feed_argv="full")
        w3 = Writer(os.path.join(work, "log3"), cfg_full)
        w3.cmd_pair("curl -H 'Authorization: Bearer %s' http://%s/" % (token, TARGET))
        fw3dir = os.path.join(work, "f3")
        os.makedirs(fw3dir)
        fw3 = Fwd(fw3dir, necro, srv, w3.path, token, fwd=fwd, env=env)
        fw3.once()
        evs = srv.events(viewer)
        st = [e for e in evs if e["ev"]["kind"] == "start" and TARGET in e["ev"].get("cmd", "")]
        A("full_feed_masked", len(st) == 1 and st[0]["ev"].get("cmd_masked") == 1
          and token not in json.dumps(evs) and "«masked:1»" in st[0]["ev"]["cmd"],
          "starts_with_text=%d masked=%s token_leaked=%s" % (
              len(st), st[0]["ev"].get("cmd_masked") if st else None, token in json.dumps(evs)))
        # 10. a config another uid could read is refused before anything runs
        os.chmod(fw.conf, 0o640)
        refused = fw.once()
        fw.write_conf()
        st_line = subprocess.run(fw.argv("status"), capture_output=True, text=True, timeout=30,
                                 env=fw.env).stdout.strip().splitlines()[-1]
        A("config_perms_refused", refused == "SW-NECRO-FWD verdict=FAIL reason=config_perms"
          and st_line.startswith("SW-NECRO-FWD status chain=BROKEN ") and "pending=0" in st_line,
          "refused=[%s] status=[%s]" % (refused, st_line))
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
    # the torn-tail rule taken out: every bad line is a break
    "no_torn_rule": ("torn_is_not_break",
                     "self.brk(boff, blen, bsha, \"torn\" if torn else \"unverifiable_line\")",
                     "self.brk(boff, blen, bsha, \"unverifiable_line\")"),
}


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
    necro = os.path.realpath(a.necro)
    mism = 0
    try:
        scenario(necro, root, env_token=True)
        gored = 0
        if not a.skip_gored:
            for name, (target, old, new) in MUTANTS.items():
                path, landed = mutant_copy(root, name, old, new)
                res = {}
                if landed:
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

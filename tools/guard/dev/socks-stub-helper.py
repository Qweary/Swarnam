#!/usr/bin/env python3
"""socks-stub-helper.py -- a STUB jumpbox helper for socks-smoke. It listens
on a Unix socket, speaks SWC2/SWT2/SWR2 (frames version 2: challenge,
authenticated request, authenticated reply) exactly as sw-socks.py's
docstring specifies, with the session key and helper nonce it is given, and
COUNTS the frames it receives, so the smoke can tell whether the front sent
anything at all. It checks each request's MAC and counts the result
(auth_ok, auth_bad) but, being permissive, answers either way.

It is deliberately PERMISSIVE: in `connect` mode it admits every request (no
window, no scope, no local-address check), so each front control is measured
on its own, never masked by a helper that would have refused anyway. It is
not the helper and must never be used as one.

Modes (read from --mode at each frame; default connect):
  connect          resolve (atype 1: as is; atype 3: --names map, else
                   inet_aton) and connect; reply ok/refused/unreachable/
                   timeout/no_address truthfully; relay on ok
  status:<s>:<r>   reply status s, reason r, resolved 198.51.100.99 (a
                   non-zero address, so a front that leaks it is visible; F11)
  garbage          a reply with a bad magic
  badmac           an ok reply whose MAC is wrong (a listener without the key)
  oldreply         a version-1 SWR1 ok reply (14 bytes, no MAC), then close
  othernonce       a challenge carrying another helper nonce
  replay:<c>:<r>   send challenge <c> (hex) instead of a fresh one, read the
                   request, then send <r> (hex) as the reply, verbatim: a
                   listener replaying a recorded exchange
  badseq           an ok reply whose seq is off by one
  noreply          read until EOF, never reply
  ok_zero          ok with resolved 0.0.0.0
  ok_other         ok with resolved 198.51.100.98 (not what was asked)
  delay:<s>        wait s seconds after the frame, then behave as connect
                   (a request left waiting on the helper; Shielding FL4)
  leaky            models a helper WITH the Pentest F3 defect: any byte that
                   follows the frame within 0.5 s is sent on to the target
                   (connecting only if such a byte arrives), then the reply is
                   scope_denied. With it the smoke measures the FRONT's half
                   of A2.2 alone: early data reaches a target only if the
                   front forwarded it.
Stats (--stats, JSON, rewritten after every frame): frames, malformed,
auth_ok, auth_bad, extra_bytes, last {atype, addr, port}, last_chal and
last_reply (hex of the last challenge and reply sent; the smoke records an
exchange to replay it).
Test code: stdlib only, no Swarnam imports.
"""

import argparse
import hashlib
import hmac
import json
import os
import socket
import struct
import sys
import threading
import time

LOCK = threading.Lock()
STATS = {"frames": 0, "malformed": 0, "auth_ok": 0, "auth_bad": 0, "extra_bytes": 0, "last": None,
         "last_reply": None, "last_chal": None}
L_REQ, L_REP = b"swarnam-l1-req\0", b"swarnam-l1-rep\0"
ARGS = None


def save():
    tmp = ARGS.stats + ".tmp"
    with open(tmp, "w") as f:
        json.dump(STATS, f)
    os.replace(tmp, ARGS.stats)


def mode():
    try:
        with open(ARGS.mode) as f:
            return f.read().strip() or "connect"
    except OSError:
        return "connect"


def recv_exact(s, n):
    out = b""
    while len(out) < n:
        b = s.recv(n - len(out))
        if not b:
            break
        out += b
    return out


def mac16(*parts):
    return hmac.new(bytes.fromhex(ARGS.key), b"".join(parts), hashlib.sha256).digest()[:16]


def _reply(s, seq, st, rs, v4="0.0.0.0", magic=b"SWR2", ctx=None, badmac=False):
    body = magic + struct.pack(">IBB", seq & 0xFFFFFFFF, st, rs) + socket.inet_aton(v4)
    if magic == b"SWR1":
        out = body
    else:
        m = mac16(L_REP, ctx["chal"], ctx["fnonce"], body)
        out = body + (bytes(16) if badmac else m)
    with LOCK:
        STATS["last_reply"] = out.hex()
        save()
    s.sendall(out)


def pump(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d:
                break
            b.sendall(d)
    except OSError:
        pass
    try:
        b.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def resolve(atype, addr):
    if atype == 1:
        return socket.inet_ntoa(addr)
    name = addr.decode("ascii", "replace")
    names = json.loads(ARGS.names)
    if name in names:
        return names[name]
    try:
        return socket.inet_ntoa(socket.inet_aton(name))
    except OSError:
        return None


def handle(s):
    s.settimeout(5.0)
    try:
        m = mode()
        nonce = bytes.fromhex(ARGS.nonce)
        if m == "othernonce":
            nonce = bytes(16)
        chal = b"SWC2" + nonce + os.urandom(16)
        if m.startswith("replay:"):
            chal = bytes.fromhex(m.split(":")[1])
        else:
            with LOCK:
                STATS["last_chal"] = chal.hex()
                save()
        s.sendall(chal)
        h = recv_exact(s, 26)
        if len(h) < 26 or h[:4] != b"SWT2":
            with LOCK:
                STATS["malformed"] += 1
                save()
            return
        seq = struct.unpack(">I", h[4:8])[0]
        fnonce, atype, alen = h[8:24], h[24], h[25]
        addr = recv_exact(s, alen)
        pb = recv_exact(s, 2)
        mac = recv_exact(s, 16)
        port = struct.unpack(">H", pb)[0]
        ok = hmac.compare_digest(mac, mac16(L_REQ, chal, h + addr + pb))
        ctx = {"chal": chal, "fnonce": fnonce}
        with LOCK:
            STATS["frames"] += 1
            STATS["auth_ok" if ok else "auth_bad"] += 1
            STATS["last"] = {"atype": atype, "port": port,
                             "addr": socket.inet_ntoa(addr) if atype == 1 else addr.decode("ascii", "replace")}
            save()

        bad = m == "badmac"

        def reply(s_, seq_, st, rs, v4="0.0.0.0", magic=b"SWR2"):
            return _reply(s_, seq_, st, rs, v4, magic, ctx, bad)
        if m.startswith("replay:"):
            s.sendall(bytes.fromhex(m.split(":")[2]))
            s.settimeout(2.0)
            recv_exact(s, 1)
            return
        if m == "oldreply":
            return reply(s, seq, 0, 0, resolve(atype, addr) or "198.51.100.10", magic=b"SWR1")
        if m.startswith("delay:"):
            time.sleep(float(m.split(":", 1)[1]))
            m = "connect"
        if m.startswith("status:"):
            _, st, rs = m.split(":")
            reply(s, seq, int(st), int(rs), "198.51.100.99")
            s.settimeout(2.0)
            recv_exact(s, 1)
            return
        if m == "garbage":
            return reply(s, seq, 0, 0, "198.51.100.10", magic=b"XXXX")
        if m == "badmac":
            m = "connect"
        if m == "badseq":
            return reply(s, seq + 1, 0, 0, resolve(atype, addr) or "198.51.100.10")
        if m == "noreply":
            s.settimeout(30.0)
            recv_exact(s, 1 << 20)
            return
        if m == "ok_zero":
            return reply(s, seq, 0, 0, "0.0.0.0")
        if m == "ok_other":
            return reply(s, seq, 0, 0, "198.51.100.98")
        tgt = resolve(atype, addr)
        if m == "leaky":
            s.settimeout(0.5)
            extra = b""
            try:
                while True:
                    b = s.recv(65536)
                    if not b:
                        break
                    extra += b
            except socket.timeout:
                pass
            with LOCK:
                STATS["extra_bytes"] += len(extra)
                save()
            if extra and tgt:
                try:
                    t = socket.create_connection((tgt, port), timeout=2)
                    t.sendall(extra)
                    t.close()
                except OSError:
                    pass
            return reply(s, seq, 4, 2)
        if tgt is None:
            return reply(s, seq, 6, 0)
        try:
            t = socket.create_connection((tgt, port), timeout=2)
        except ConnectionRefusedError:
            return reply(s, seq, 1, 0)
        except socket.timeout:
            return reply(s, seq, 3, 0)
        except OSError:
            return reply(s, seq, 2, 0)
        reply(s, seq, 0, 0, tgt)
        s.settimeout(None)
        t.settimeout(None)
        th = threading.Thread(target=pump, args=(t, s), daemon=True)
        th.start()
        pump(s, t)
        th.join()
        t.close()
    except OSError:
        pass
    finally:
        try:
            s.close()
        except OSError:
            pass


def main():
    global ARGS
    ap = argparse.ArgumentParser()
    ap.add_argument("--sock", required=True)
    ap.add_argument("--stats", required=True)
    ap.add_argument("--mode", required=True)
    ap.add_argument("--names", default="{}")
    ap.add_argument("--key", required=True, help="the session key, hex (test code)")
    ap.add_argument("--nonce", required=True, help="the helper nonce, hex")
    ARGS = ap.parse_args()
    try:
        os.unlink(ARGS.sock)
    except FileNotFoundError:
        pass
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(ARGS.sock)
    os.chmod(ARGS.sock, 0o666)
    srv.listen(512)
    with LOCK:
        save()
    print("STUB ready pid=%d uid=%d" % (os.getpid(), os.getuid()))
    sys.stdout.flush()
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()

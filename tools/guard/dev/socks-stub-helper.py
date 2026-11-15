#!/usr/bin/env python3
"""socks-stub-helper.py -- a STUB jumpbox helper for socks-smoke. It listens
on a Unix socket, speaks SWT1/SWR1 exactly as sw-socks.py's docstring
specifies, and COUNTS the frames it receives, so the smoke can tell whether
the front sent anything at all.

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
  garbage          a 14-byte reply with a bad magic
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
extra_bytes, last {atype, addr, port}.
Test code: stdlib only, no Swarnam imports.
"""

import argparse
import json
import os
import socket
import struct
import sys
import threading
import time

LOCK = threading.Lock()
STATS = {"frames": 0, "malformed": 0, "extra_bytes": 0, "last": None}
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


def reply(s, seq, st, rs, v4="0.0.0.0", magic=b"SWR1"):
    s.sendall(magic + struct.pack(">IBB", seq & 0xFFFFFFFF, st, rs) + socket.inet_aton(v4))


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
        h = recv_exact(s, 10)
        if len(h) < 10 or h[:4] != b"SWT1":
            with LOCK:
                STATS["malformed"] += 1
                save()
            return
        seq, atype, alen = struct.unpack(">IBB", h[4:])
        addr = recv_exact(s, alen)
        port = struct.unpack(">H", recv_exact(s, 2))[0]
        with LOCK:
            STATS["frames"] += 1
            STATS["last"] = {"atype": atype, "port": port,
                             "addr": socket.inet_ntoa(addr) if atype == 1 else addr.decode("ascii", "replace")}
            save()
        m = mode()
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

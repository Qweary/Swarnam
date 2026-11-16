#!/usr/bin/env python3
"""socks-client.py -- a raw SOCKS5 client for socks-smoke (and for a human
poking a front by hand). It sends exactly the bytes it is told to, including
malformed ones, and reads the front's answer without interpreting it beyond
RFC 1928 framing. Test code: stdlib only, no Swarnam imports.

CLI:
  socks-client.py --front 127.0.0.1:1080 --to 198.51.100.10:8080 [--name] [--send TEXT]
prints one line: SOCKS-CLIENT rep=<hh|-> bnd=<a.b.c.d:port|-> fate=<closed|open> echo=<n>
"""

import argparse
import select
import socket
import struct
import time


def hp(s):
    h, _, p = s.rpartition(":")
    return h, int(p)


def recv_exact(s, n, timeout):
    """Up to n bytes before timeout or EOF; returns what arrived."""
    out = b""
    end = time.monotonic() + timeout
    while len(out) < n:
        left = end - time.monotonic()
        if left <= 0:
            break
        r, _, _ = select.select([s], [], [], left)
        if not r:
            break
        try:
            b = s.recv(n - len(out))
        except OSError:
            break
        if not b:
            break
        out += b
    return out


def fate(s, timeout):
    """'closed' if the peer closes (FIN or RST) within timeout, else 'open'.
    Any data that arrives meanwhile is discarded."""
    end = time.monotonic() + timeout
    while True:
        left = end - time.monotonic()
        if left <= 0:
            return "open"
        r, _, _ = select.select([s], [], [], left)
        if not r:
            return "open"
        try:
            if not s.recv(65536):
                return "closed"
        except OSError:
            return "closed"


def dial(front, timeout=5.0, source=None):
    s = socket.create_connection(hp(front) if isinstance(front, str) else front, timeout=timeout,
                                 source_address=(source, 0) if source else None)
    s.setblocking(True)
    return s


def req_bytes(host, port, name=False, cmd=1):
    if name:
        nb = host.encode("latin-1") if isinstance(host, str) else host
        return bytes((5, cmd, 0, 3, len(nb))) + nb + struct.pack(">H", port)
    return bytes((5, cmd, 0, 1)) + socket.inet_aton(host) + struct.pack(">H", port)


def read_reply(s, timeout=5.0):
    """(rep, bnd) from a SOCKS5 reply; rep is a 2-hex-digit string or '-' when
    nothing (or a short reply) arrived. bnd is 'a.b.c.d:port' or '-'."""
    h = recv_exact(s, 4, timeout)
    if len(h) < 4:
        return "-", "-"
    rep = "%02x" % h[1]
    if h[3] == 1:
        rest = recv_exact(s, 6, timeout)
        if len(rest) < 6:
            return rep, "-"
        return rep, "%s:%d" % (socket.inet_ntoa(rest[:4]), struct.unpack(">H", rest[4:])[0])
    return rep, "atype%d" % h[3]


def connect(front, host, port, name=False, early=b"", methods=b"\x00", cmd=1, timeout=5.0, source=None):
    """Greeting and request in one write (plus `early` bytes, sent before any
    reply). Returns (rep, bnd, sock); rep 'ff' when the method was refused.
    `source`: the local address to connect from (a peer other than exec)."""
    s = dial(front, timeout, source)
    s.sendall(bytes((5, len(methods))) + methods + req_bytes(host, port, name, cmd) + early)
    m = recv_exact(s, 2, timeout)
    if len(m) < 2:
        return "-", "-", s
    if m[1] == 0xFF:
        return "ff", "-", s
    rep, bnd = read_reply(s, timeout)
    return rep, bnd, s


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--front", required=True)
    ap.add_argument("--to", required=True)
    ap.add_argument("--name", action="store_true")
    ap.add_argument("--send", default="")
    a = ap.parse_args()
    h, p = hp(a.to)
    rep, bnd, s = connect(a.front, h, p, name=a.name)
    echo = 0
    if rep == "00" and a.send:
        s.sendall(a.send.encode())
        echo = len(recv_exact(s, len(a.send), 3.0))
    print("SOCKS-CLIENT rep=%s bnd=%s fate=%s echo=%d" % (rep, bnd, fate(s, 0.5) if rep != "00" else "open",
                                                       echo))
    s.close()


if __name__ == "__main__":
    main()

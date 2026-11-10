#!/usr/bin/env python3
"""dnsq: one raw DNS query, for dev/ns-smoke.sh and dev/window-smoke.sh.

usage: dnsq.py SERVER NAME QTYPE_NUMBER [udp|tcp] [TIMEOUT_S]
(default udp, 3 s; an IPv6 SERVER is queried over IPv6)
prints: DNSQ rcode=<n> answers=<n> a=<first A record or none>   (rcode -1 = timeout)
"""
import random
import socket
import struct
import sys


def main():
    server, name, qtype = sys.argv[1], sys.argv[2], int(sys.argv[3])
    qid = random.randrange(65536)
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for label in name.rstrip(".").split("."):
        q += bytes([len(label)]) + label.encode()
    q += b"\x00" + struct.pack(">HH", qtype, 1)
    tcp = len(sys.argv) > 4 and sys.argv[4] == "tcp"
    fam = socket.AF_INET6 if ":" in server else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM)
    s.settimeout(float(sys.argv[5]) if len(sys.argv) > 5 else 3)
    try:
        if tcp:
            s.connect((server, 53))
            s.sendall(struct.pack(">H", len(q)) + q)
            r = b""
            while len(r) < 2 or len(r) < 2 + struct.unpack(">H", r[:2])[0]:
                c = s.recv(4096)
                if not c:
                    raise OSError("short")
                r += c
            r = r[2:]
        else:
            s.sendto(q, (server, 53))
            r, _ = s.recvfrom(4096)
    except OSError:
        print("DNSQ rcode=-1 answers=0 a=none")
        return
    rcode = r[3] & 0x0F
    an = struct.unpack(">H", r[6:8])[0]
    a = "none"
    i = 12
    while r[i] != 0:
        i += r[i] + 1
    i += 5
    for _ in range(an):
        if r[i] & 0xC0 == 0xC0:
            i += 2
        else:
            while r[i] != 0:
                i += r[i] + 1
            i += 1
        t, _c, _ttl, ln = struct.unpack(">HHIH", r[i:i + 10])
        i += 10
        if t == 1 and ln == 4 and a == "none":
            a = socket.inet_ntoa(r[i:i + 4])
        i += ln
    print(f"DNSQ rcode={rcode} answers={an} a={a}")


if __name__ == "__main__":
    main()

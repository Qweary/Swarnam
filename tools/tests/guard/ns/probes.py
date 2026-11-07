#!/usr/bin/env python3
"""Small probes the T3 arms run INSIDE a namespace (exec, agent, or the
harness itself as the opposite-verdict control). Each prints ONE token line
`PROBE <name> result=<value> ...` and exits 0 when the probe ran (whatever it
found), 3 when it could not run. The arm decides the verdict.

  raw-frame <ifname> <src> <dst> <ethertype-hex> [dst-mac]   one Ethernet frame
  syn <src|-> <dst> <dport>                        one raw TCP SYN (needs NET_RAW)
  nfnl <abi>     open socket(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER) by
                 abi native|x32|i386; result=open|EPERM|<errno>|unsupported
  rtnl           open a NETLINK_ROUTE socket (must stay usable in exec)
  ptrace <pid>   PTRACE_ATTACH; result=attached|<errno>
  capeff         result=<hex CapEff>; also net_admin= net_raw= sys_admin=
  tcp <dst> <port> [timeout]     connect; result=connected|<errno>
  udp <dst> <port>               send one datagram; result=sent|<errno>
  tcp-mark <mark> <dst> <port>   SO_MARK preset then connect
"""
import ctypes
import errno
import mmap
import os
import socket
import struct
import sys

AF_NETLINK, NETLINK_NETFILTER, NETLINK_ROUTE = 16, 12, 0
libc = ctypes.CDLL(None, use_errno=True)


def out(name, **kw):
    print("PROBE " + name + " " + " ".join(f"{k}={v}" for k, v in kw.items()))


def ename(e):
    return errno.errorcode.get(e, str(e))


def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack(f"!{len(b)//2}H", b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def ip4(src, dst, proto, payload):
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0x1234, 0, 64, proto, 0,
                    socket.inet_aton(src), socket.inet_aton(dst))
    h = h[:10] + struct.pack("!H", csum(h)) + h[12:]
    return h + payload


def icmp_echo():
    p = struct.pack("!BBHHH", 8, 0, 0, 0x4747, 1) + b"guardsuite"
    return p[:2] + struct.pack("!H", csum(p)) + p[4:]


def raw_frame(ifname, src, dst, etype, dmac=None):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    s.bind((ifname, 0))
    mac = s.getsockname()[4]
    et = int(etype, 16)
    if et == 0x0800:
        body = ip4(src, dst, 1, icmp_echo())
    elif et == 0x86DD:
        body = struct.pack("!IHBB", 0x60000000, 8, 58, 64) + b"\0" * 32 + b"\x80\0\0\0\0\0\0\0"
    else:
        body = b"guardsuite-odd-ethertype".ljust(46, b"\0")
    d = bytes.fromhex(dmac.replace(":", "")) if dmac else b"\xff" * 6
    frame = d + mac + struct.pack("!H", et) + body
    n = s.send(frame)
    out("raw-frame", result="sent", bytes=n)


def syn(src, dst, dport):
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    if src == "-":
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.connect((dst, 9))
        src = u.getsockname()[0]
    tcp = struct.pack("!HHIIBBHHH", 40000, int(dport), 1, 0, 5 << 4, 0x02, 1024, 0, 0)
    ph = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, 6, len(tcp))
    tcp = tcp[:16] + struct.pack("!H", csum(ph + tcp)) + tcp[18:]
    s.sendto(tcp, (dst, 0))
    out("syn", result="sent", src=src)


def _syscall(nr, *a):
    libc.syscall.restype = ctypes.c_long
    r = libc.syscall(ctypes.c_long(nr), *[ctypes.c_long(x) for x in a])
    return r, ctypes.get_errno()


def _i386_socket():
    # 32-bit `int 0x80` socket(16, 3, 12) from a 64-bit process: i386 nr 359.
    code = bytes([
        0x53,                               # push rbx
        0xB8, 0x67, 0x01, 0x00, 0x00,       # mov eax, 359
        0xBB, 0x10, 0x00, 0x00, 0x00,       # mov ebx, 16 (AF_NETLINK)
        0xB9, 0x03, 0x00, 0x00, 0x00,       # mov ecx, 3  (SOCK_RAW)
        0xBA, 0x0C, 0x00, 0x00, 0x00,       # mov edx, 12 (NETLINK_NETFILTER)
        0xCD, 0x80,                         # int 0x80
        0x5B,                               # pop rbx
        0x48, 0x63, 0xC0,                   # movsxd rax, eax
        0xC3,                               # ret
    ])
    m = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
    m.write(code)
    addr = ctypes.addressof(ctypes.c_char.from_buffer(m))
    f = ctypes.CFUNCTYPE(ctypes.c_long)(addr)
    return f()


def nfnl(abi):
    if abi == "native":
        r, e = _syscall(41, AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER)
    elif abi == "x32":
        r, e = _syscall(0x40000000 | 41, AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER)
        if r < 0 and e == errno.ENOSYS:
            out("nfnl", abi=abi, result="unsupported")
            return
    elif abi == "i386":
        r = _i386_socket()
        e = -r if r < 0 else 0
        if e == errno.ENOSYS:
            out("nfnl", abi=abi, result="unsupported")
            return
    else:
        sys.exit(3)
    if r >= 0:
        os.close(r)
        out("nfnl", abi=abi, result="open")
    else:
        out("nfnl", abi=abi, result=ename(e))


def rtnl():
    try:
        s = socket.socket(AF_NETLINK, socket.SOCK_RAW, NETLINK_ROUTE)
        s.close()
        out("rtnl", result="open")
    except OSError as ex:
        out("rtnl", result=ename(ex.errno))


def ptrace(pid):
    r = libc.ptrace(ctypes.c_long(16), ctypes.c_long(int(pid)), None, None)
    if r == 0:
        # Wait for the attach stop before detaching, or the tracee is left
        # stopped forever (and holds the caller's pipes open).
        try:
            os.waitpid(int(pid), 0x40000000)  # __WALL
        except ChildProcessError:
            pass
        libc.ptrace(ctypes.c_long(17), ctypes.c_long(int(pid)), None, None)
        try:
            os.kill(int(pid), 9)
        except OSError:
            pass
        out("ptrace", result="attached")
    else:
        out("ptrace", result=ename(ctypes.get_errno()))


def capeff():
    v = 0
    with open("/proc/self/status") as f:
        for ln in f:
            if ln.startswith("CapEff:"):
                v = int(ln.split()[1], 16)
    bit = lambda n: 1 if v >> n & 1 else 0  # noqa: E731
    out("capeff", result=f"{v:x}", net_admin=bit(12), net_raw=bit(13), sys_admin=bit(21))


def tcp(dst, port, timeout="1.5", mark=None):
    s = socket.socket()
    s.settimeout(float(timeout))
    try:
        if mark is not None:
            s.setsockopt(socket.SOL_SOCKET, 36, int(mark, 0))
        s.connect((dst, int(port)))
        s.sendall(b"guardsuite\n")
        out("tcp", result="connected")
    except socket.timeout:
        out("tcp", result="timeout")
    except OSError as ex:
        out("tcp", result=ename(ex.errno))


def udp(dst, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.sendto(b"guardsuite", (dst, int(port)))
        out("udp", result="sent")
    except OSError as ex:
        out("udp", result=ename(ex.errno))


def main(a):
    if len(a) < 2:
        print(__doc__)
        return 3
    c = a[1]
    try:
        if c == "raw-frame":
            raw_frame(a[2], a[3], a[4], a[5], a[6] if len(a) > 6 else None)
        elif c == "syn":
            syn(a[2], a[3], a[4])
        elif c == "nfnl":
            nfnl(a[2])
        elif c == "rtnl":
            rtnl()
        elif c == "ptrace":
            ptrace(a[2])
        elif c == "capeff":
            capeff()
        elif c == "tcp":
            tcp(*a[2:5])
        elif c == "udp":
            udp(a[2], a[3])
        elif c == "tcp-mark":
            tcp(a[3], a[4], mark=a[2])
        else:
            print(__doc__)
            return 3
    except OSError as ex:
        out(c, result=ename(ex.errno))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

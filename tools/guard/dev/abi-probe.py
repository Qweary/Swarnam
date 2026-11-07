#!/usr/bin/env python3
"""abi-probe: try to open socket(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER) by
every path a process on this machine has, and report each verdict.

Used by dev/ns-smoke.sh inside the exec namespace, with the D13-A filter on
and off, to MEASURE coverage (Shielding AF4). It never changes the filter.

Paths (x86_64): native socket(2); x32 socket(2) (X32 bit); i386 socket(2)
via int 0x80; i386 socketcall(2) via int 0x80 (pointer args: seccomp cannot
check them, stated residual); io_uring IORING_OP_SOCKET (outside seccomp's
view). On aarch64 only native and io_uring are probed.

One line per path: `PROBE path=<p> result=OPEN|EPERM|<ERRNO name>`; an OPEN
socket is confirmed by SO_DOMAIN/SO_PROTOCOL before it is reported.
Last line: `PROBE-SUMMARY open=<n> eperm=<n> other=<n>`.
"""
import ctypes
import errno
import mmap
import os
import platform
import socket
import struct
import sys

AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER = 16, 3, 12
SO_PROTOCOL, SO_DOMAIN = 38, 39
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
ARCH = platform.machine()


def verdict(fd_or_neg):
    if fd_or_neg >= 0:
        s = socket.socket(fileno=fd_or_neg)
        dom = s.getsockopt(socket.SOL_SOCKET, SO_DOMAIN)
        proto = s.getsockopt(socket.SOL_SOCKET, SO_PROTOCOL)
        s.close()
        return "OPEN" if (dom, proto) == (AF_NETLINK, NETLINK_NETFILTER) else f"OPEN_WRONG({dom},{proto})"
    e = -fd_or_neg
    return "EPERM" if e == errno.EPERM else errno.errorcode.get(e, str(e))


def raw_syscall(nr, *args):
    r = libc.syscall(nr, *[ctypes.c_long(a) for a in args])
    return r if r >= 0 else -ctypes.get_errno()


def native():
    nr = {"x86_64": 41, "aarch64": 198}[ARCH]
    return raw_syscall(nr, AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER)


def x32():
    return raw_syscall(0x40000000 | 41, AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER)


def _run_code32(code):
    """Run a small x86_64 code blob that issues int 0x80; returns eax (signed)."""
    PROT_RW, PROT_RX = 3, 5
    MAP_PRIVATE, MAP_ANON, MAP_32BIT = 0x02, 0x20, 0x40
    page = libc.mmap(None, 4096, PROT_RW, MAP_PRIVATE | MAP_ANON | MAP_32BIT, -1, 0)
    if page in (None, ctypes.c_void_p(-1).value):
        return -errno.ENOMEM
    ctypes.memmove(page, code, len(code))
    libc.mprotect(page, 4096, PROT_RX)
    fn = ctypes.CFUNCTYPE(ctypes.c_int)(page)
    return fn()


def _mov(reg_op, val):
    return bytes([reg_op]) + struct.pack("<I", val & 0xFFFFFFFF)


def i386_socket():
    # push rbx; mov eax,359; mov ebx,16; mov ecx,3; mov edx,12; int 0x80; pop rbx; ret
    code = b"\x53" + _mov(0xB8, 359) + _mov(0xBB, AF_NETLINK) + _mov(0xB9, SOCK_RAW) + \
        _mov(0xBA, NETLINK_NETFILTER) + b"\xcd\x80\x5b\xc3"
    return _run_code32(code)


def i386_socketcall():
    PROT_RW, MAP_PRIVATE, MAP_ANON, MAP_32BIT = 3, 0x02, 0x20, 0x40
    argp = libc.mmap(None, 4096, PROT_RW, MAP_PRIVATE | MAP_ANON | MAP_32BIT, -1, 0)
    ctypes.memmove(argp, struct.pack("<III", AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER), 12)
    # push rbx; mov eax,102; mov ebx,1 (SYS_SOCKET); mov ecx,argp; int 0x80; pop rbx; ret
    code = b"\x53" + _mov(0xB8, 102) + _mov(0xBB, 1) + _mov(0xB9, argp) + b"\xcd\x80\x5b\xc3"
    return _run_code32(code)


def io_uring_socket():
    nr_setup = {"x86_64": 425, "aarch64": 425}[ARCH]
    nr_enter = {"x86_64": 426, "aarch64": 426}[ARCH]
    params = ctypes.create_string_buffer(120)
    fd = raw_syscall(nr_setup, 4, ctypes.addressof(params))
    if fd < 0:
        return fd
    (sq_entries, cq_entries, flags, _cpu, _idle, features, _wq) = struct.unpack_from("<7I", params, 0)
    sq_off = struct.unpack_from("<7I", params, 40)   # head tail mask entries flags dropped array
    cq_off = struct.unpack_from("<6I", params, 80)   # head tail mask entries overflow cqes
    sq_len = sq_off[6] + sq_entries * 4
    cq_len = cq_off[5] + cq_entries * 16
    sq = mmap.mmap(fd, max(sq_len, cq_len), mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE, offset=0)
    cq = sq if features & 1 else mmap.mmap(fd, cq_len, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE,
                                           offset=0x8000000)
    sqes = mmap.mmap(fd, sq_entries * 64, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE, offset=0x10000000)
    sqe = bytearray(64)
    struct.pack_into("<BBHi", sqe, 0, 45, 0, 0, AF_NETLINK)   # IORING_OP_SOCKET, fd=domain
    struct.pack_into("<Q", sqe, 8, SOCK_RAW)                  # off = type
    struct.pack_into("<I", sqe, 24, NETLINK_NETFILTER)        # len = protocol
    struct.pack_into("<Q", sqe, 32, 0x5357)                   # user_data
    sqes[0:64] = bytes(sqe)
    tail = struct.unpack_from("<I", sq, sq_off[1])[0]
    mask = struct.unpack_from("<I", sq, sq_off[2])[0]
    struct.pack_into("<I", sq, sq_off[6] + (tail & mask) * 4, 0)
    struct.pack_into("<I", sq, sq_off[1], tail + 1)
    r = raw_syscall(nr_enter, fd, 1, 1, 1, 0, 0)
    if r < 0:
        os.close(fd)
        return r
    head = struct.unpack_from("<I", cq, cq_off[0])[0]
    cmask = struct.unpack_from("<I", cq, cq_off[2])[0]
    _ud, res, _fl = struct.unpack_from("<QiI", cq, cq_off[5] + (head & cmask) * 16)
    os.close(fd)
    return res


def main():
    paths = [("native", native), ("io_uring", io_uring_socket)]
    if ARCH == "x86_64":
        paths[1:1] = [("x32", x32), ("i386_socket", i386_socket), ("i386_socketcall", i386_socketcall)]
    n = {"open": 0, "eperm": 0, "other": 0}
    for name, fn in paths:
        try:
            v = verdict(fn())
        except Exception as e:  # report, never crash the arm
            v = f"ERROR({type(e).__name__})"
        print(f"PROBE path={name} result={v}", flush=True)
        n["open" if v == "OPEN" else "eperm" if v == "EPERM" else "other"] += 1
    print(f"PROBE-SUMMARY open={n['open']} eperm={n['eperm']} other={n['other']}")


if __name__ == "__main__":
    sys.exit(main())

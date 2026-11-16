#!/usr/bin/env python3
"""
sw-tcp-helper.py -- the jumpbox end of the TCP-ONLY front (s4e7 A2a; plan
S4E7-A2-PLAN-SE.md section 1 "Jumpbox helper" and section 2 "Helper, per
frame", as amended by the Shielding and Penetration Tester gates and by the
operator's ruling G1).

THE CONTRACT IS sw-socks.py's MODULE DOCSTRING: the SWC2/SWT2/SWR2 frames
(Pentest L1 authenticated frames and Shielding FL9's per-helper nonce, under
new magics per H5), the reason PAIRING rule and the normative HELPER
OBLIGATIONS H1-H10. That text is authoritative. This docstring says how this
file meets it, and it specifies the control channel, which is this file's
own.

Started by sw-tunnel (`sw-tunnel tcp`) over the operator's ssh through a
stdin bootstrap; wired into no unit, apply, generator, verify or watchdog.
The TCP-ONLY refusal in sw-guard, sw-guard-gen.py and sw-preflight stands,
and sw-tunnel refuses unless the applied mode is TCP-ONLY, so nothing starts
this helper on a jumpbox while that refusal stands.

Runs as the operator's own account on the jumpbox, in the foreground of the
operator's ssh session. Python >= 3.7 standard library, ONE file, no Swarnam
imports. It writes nothing to disk, never forks, never daemonizes and never
starts a process. Stdin EOF, SIGHUP, SIGTERM or SIGINT closes everything and
exits at once.

Usage: sw-tcp-helper.py [--listen tcp:127.0.0.1:<port>]
  The data listener. Default tcp:127.0.0.1:0, an ephemeral loopback port that
  HELLO reports (the operator's ssh forward is added to it). Only 127.0.0.1 is
  accepted. Nothing else is configurable: there is NO knob, environment
  variable or config key, and none changes Tier B, staleness, the floor, the
  caps or the time budgets (Shielding B7 applied to the helper). A test that
  needs other values mutates its own scratch copy of this file.

══════════════════════════ CONTROL CHANNEL ══════════════════════════════════
stdin carries laptop -> helper frames, stdout helper -> laptop frames, one
JSON object per line (ASCII, "\\n"-terminated). A line longer than CTRL_MAX
is discarded whole and the scope is DROPPED (only a SCOPE can be that long;
fail closed). A line that is not a JSON object with a known string `type` is
a CORRUPT CHANNEL: the scope is dropped, the window is read as unknown
(expired), every relay closes and every waiting request is refused, until
fresh SCOPE and WINDOW frames arrive. Nothing is accepted before the first
valid SCOPE and WINDOW (H6).

Laptop -> helper:
  KEY     {"type":"KEY","k":"<64 lowercase hex>"}, key-closed: the 32-byte
          session key of Pentest L1, sent by sw-tunnel once, first, over this
          stdin (never argv or the environment block, so never readable
          under /proc/<pid>). A second KEY is refused (the first stays); a malformed
          one sets none. Until a key is set every data frame is malformed
          (closed, no reply, counted malformed_no_key). The key is never
          echoed: HELLO, ACK, PONG and BYE carry only whether one is set.
          Answer: ACK {"of":"KEY","ok":true|false,..}.
  SCOPE   {"type":"SCOPE","v":1,"gen_id":..,"allow":[..],"deny":[..],
           "infra_tcp":[..],"ruleset_sha":..(optional)}
          exactly scope.json's schema and checks (sw-socks.py parse_scope),
          key-closed, at most SCOPE_ENTRIES_MAX entries. It REPLACES the scope
          atomically. One malformed entry rejects the WHOLE frame, and a
          rejected frame leaves NO scope (never the previous one; H6 b). Every
          open relay is re-checked under H1 against the new scope (or none),
          and each failing one is closed, reason scope_changed (Pentest gate
          B2). Answer: ACK {"of":"SCOPE","ok":true|false,..}.
  WINDOW  {"type":"WINDOW","state":S,"remaining_s":R,"end_wall":E,
           "laptop_wall_high":H,"extend_id":X}, key-closed.
          S is OPEN, CLOSING, CLOSED or ABSENT. MISSING (the laptop could not
          read its token) and ANY OTHER value read as EXPIRED (Shielding B5),
          not latched: the next valid frame re-evaluates. CLOSED latches.
          For OPEN and CLOSING, R, E, H are finite numbers and X a string of
          1-64 printable characters; for ABSENT only X is required; for
          CLOSED nothing else is. A frame missing a required field, with a
          wrong type or with an extra key is malformed: expired, not latched.
          Only an OPEN, CLOSING, CLOSED or ABSENT frame that parses is a
          REFRESH for staleness (H7). Answer: ACK {"of":"WINDOW",..}.
          What sw-tunnel sends (its obligation, stated here so the
          differential arm can pin it): from swwindow.read_token and
          evaluate(persist=False) on the laptop,
            no token            -> {"state":"MISSING"}
            ABSENT              -> {"state":"ABSENT","extend_id":window_id}
            CLOSED with no end  -> {"state":"CLOSED"}
            otherwise           -> state = the token's, end_wall = the end
              (epoch s), laptop_wall_high = end - remaining_s (evaluate's
              wall_high), remaining_s = min(end - wall_high, boot_left) where
              boot_left = (end_boot_ns - boottime_ns) / 1e9 on the token's
              boot and 0 on any other boot, extend_id = the token's window_id.
  PING    {"type":"PING","n":<int>}  -> PONG with n echoed, the window and
          scope state and every counter.
  CLOSE   {"type":"CLOSE"}  -> every connection closed, BYE, exit 0.
          On every exit the LISTENER is closed before BYE is written, so
          nothing listens on the helper's port once BYE is read (the helper
          smoke reads the jumpbox's socket table at BYE). A data connection
          still open then is closed without a reset, so the kernel can keep
          the port NUMBER unbindable (TIME_WAIT, up to 60 s) with nothing
          listening on it.
  LISTEN  reserved for A3: refused, REFUSED {"of":"LISTEN","reason":
          "listen_unavailable"}; the helper never listens for anyone else.
Helper -> laptop: HELLO (once, first: pid, build, helper_nonce, the bound
listener, the Tier B label, every constant below and the fd limit; `build`
is the bootstrap's verified digest under sw-tunnel, Shielding B4;
`nondumpable` is this process's OWN reading of whether another process of
the same account can open its /proc files, true only when prctl's
PR_GET_DUMPABLE reads 0 AND /proc/self/fd is not owned by this uid, false
when either says dumpable, null when neither could be read. sw-tunnel
WARNS and records it when it is not true, and goes on (operator ruling G6;
Pentest R-4, F-D). It is self-reported:
it shows a missing ctypes or an rc file's preload, and a hostile account
can make it say anything), ACK, PONG, REFUSED,
REJECT, EVENT (window, staleness and exit transitions) and BYE (the last
line, with the exit reason and the counters). Output is buffered without
blocking; past CTRL_OUT_MAX it is dropped and counted ctrl_out_dropped.

═════════════════════════ PER DATA CONNECTION ═══════════════════════════════
  1. accept, and send the SWC2 challenge at once (C_MAGIC, HELPER_NONCE, a
     fresh per-connection nonce; L1, FL9). Until its MAC verifies (step 2)
     a connection is PRE-AUTH: it sits in its own pool of at most
     PREAUTH_MAX, which takes no data or busy slot and never pauses the
     listener. An accept with that pool full EVICTS the oldest pre-auth
     connection (closed, no reply, counted preauth_evicted; Pentest F-C =
     Shielding FL-7). PREAUTH_MAX is above the front's DEFAULT connection
     cap (sw-socks MAX_CONNS_DEFAULT 512; the helper smoke's
     consts.preauth_pair pins the pair), so a front at its default never
     evicts its own requests. That holds at the default ONLY (Shielding
     FL-R3): the front accepts a configured max_conns up to 65536, and a
     front configured above PREAUTH_MAX can evict its own. Whoever writes
     the front's config (W3's apply) must leave max_conns at or below
     PREAUTH_MAX. A co-tenant without the key therefore takes no data
     slot and cannot pause the listener, but a flood fast enough to accept
     PREAUTH_MAX connections inside one front round trip can still evict a
     real request: this bounds that denial of service, it does not remove
     it (only keeping other uids off the helper's listener would).
     Once its MAC verifies, past DATA_MAX live connections it is
     answered status 5 busy (counted cap_busy); past BUSY_MAX of those the
     listener pauses (counted cap_paused). Pentest F5.
  2. read EXACTLY one SWT2 by length under FRAME_S from accept (H4, Pentest
     F3; FRAME_S is also the short pre-auth deadline of F-C): the 4-byte magic (checked alone, so a wrong one closes at once),
     the rest of the T_HEAD-byte header, then alen + 2 + MAC_LEN. An unknown magic
     (H5; SWT1 is retired and counted magic_retired), an atype other than 1
     and 3 (0xF0 included, H3) or a bad length is malformed: closed, no
     reply. Then the MAC over L_REQ, THIS connection's challenge and the
     frame (H10): no key yet, or a MAC that does not verify (a co-tenant
     without the key; a frame replayed from another connection, whose
     challenge differs) is malformed, closed with no reply and nothing done
     (counted malformed_no_key, auth_fail). Only then port 0 or a bad name
     is malformed likewise. The client is not read again before the reply.
  3. W5a, then staleness (H6 a, H7) -> scope_denied/window. BEFORE any
     resolution.
  4. no scope (H6 b, Pentest F4) -> scope_denied/no_scope.
  5. atype 1, or a name this process's libc reads as numeric (inet_aton,
     then getaddrinfo AI_NUMERICHOST; H3), is that one address. Any other
     name is resolved AF_INET only (H8) through a pool of DNS_THREADS
     threads behind a token bucket (DNS_RATE per second, burst DNS_BURST)
     and a queue cap (DNS_QUEUE_MAX), within RESOLVE_BUDGET_S. Rate or pool
     full -> busy/rate. No A record -> no_address; a resolver error or the
     budget spent -> no_address/resolve. On the resolver thread the answers
     are deduplicated with a set, in answer order, and cut to RAW_CAP
     distinct addresses (the cut counted cand_raw_cap; Pentest RN4): that
     bounds the parse into addresses and step 6a, not all of the thread's
     work (the dedup pass still visits every answer, and getaddrinfo itself
     is not bounded; Shielding N3a). "Answer order", here and in step 6b,
     is getaddrinfo's order: the order after libc's destination-address
     sort (RFC 3484/6724 on glibc), which need not be the order on the wire
     (Pentest PN4).
  6. H1, FILTER-FIRST (Shielding N6 and Pentest Part B rulings 1 and 2). In
     this order, an atype-1 request being the same path with one candidate:
     a. the FLOOR, then the scope lists (deny, then allow and infra_tcp, as
        admits() does), on EVERY candidate. Both are pure: no syscall. The
        lists are looked up by bisection over their merged, sorted ranges,
        O(log n) per candidate, with the answer sw-socks.py's linear
        admits() gives (Pentest PN3). The smoke's diff.h1 and scope.bisect
        differentials pin it at the lookup's edges, at a one-address gap
        between merged ranges, and on non-IPv4 input (Shielding S1); they
        sample, so they pin those cases, not every scope. A failure is reason scope. None left
        -> scope_denied/scope ("nothing
        this resolves to is yours to touch"), with NO netlink lookup, so
        jumpbox locality is never disclosed for an out-of-scope address.
     b. the cap: the first MAX_CANDIDATES of the SCOPE-ADMITTED list, in
        answer order (the rest counted cand_capped). It bounds the netlink
        lookups and the connect attempts; CONNECT_TOTAL_S bounds the time.
     c. the jumpbox-local check on each kept candidate: the kernel is asked,
        per candidate and per request (netlink RTM_GETROUTE): a route of type
        local, broadcast, anycast or multicast is local; "network/host
        unreachable" is not; a blackhole or prohibit route (EINVAL, EACCES:
        routing POLICY) is local, counted local_check_policy; any other
        answer, a netlink error or a timeout is local too, counted
        local_check_error. Both fail closed. None left -> scope_denied/local
        (every capped in-scope candidate is the jumpbox itself; locality is
        disclosed only for in-scope addresses, which atype 1 can probe
        anyway) and NOTHING is connected.
     So an address that is floor and local (127.0.1.1) is reason scope, an
     out-of-scope or deny-listed local address is scope, and an in-scope
     local address is local. refusal() states this one order, and steps 7
     and 8 and recheck_scope use it unchanged.
  7. connect the admitted candidates in order, to the checked numeric address
     itself (N4 a), CONNECT_ATTEMPT_S per attempt and CONNECT_TOTAL_S in all
     (H9). The last attempt's outcome is the reply; candidates left untried
     when the total runs out give timeout. IMMEDIATELY BEFORE EVERY connect
     (the first candidate and every retry; next_attempt holds the only
     connect_ex): H1 again on that candidate in step 6's order (the local
     check asked at the SYN, not up to CONNECT_TOTAL_S earlier), and THEN,
     LAST, W5a and staleness (Shielding B1 = Pentest HB1; Pentest RN1 =
     Shielding R1: the clock is read after the netlink lookup, which can
     take up to NETLINK_S). Between that read and connect_ex there is no
     blocking syscall, only socket(), setblocking(False) (an fcntl) and the
     non-blocking connect_ex (Shielding S3). That
     holds for syscalls: the interpreter can still switch the GIL to a
     resolver thread in that span, which can delay the SYN (its switch
     interval is 5 ms by default; the delay is not measured here).
     Window failing -> scope_denied/window, which outranks the
     candidate's own reason; else H1 failing -> scope_denied with its
     reason. A denial here ends the request: the next candidate is not
     tried (accepted, Shielding R2 = Pentest RN3).
  8. After the connect, in the same order as at the SYN (Pentest PN5 =
     Shielding Q4): H1 again on the connected address (the scope may have
     changed meanwhile; its netlink lookup can take up to NETLINK_S), THEN,
     LAST, W5a and staleness. Window failing -> scope_denied/window, which
     outranks H1's reason; else H1 failing -> scope_denied with its reason.
     Either way the target leg is reset and no OK reply is sent.
  9. SWR2 ok with the connected address (its MAC binds the challenge and the
     front's nonce, H10), then a byte relay: BUF per
     direction, reads paused while a buffer is full, half-close propagated,
     no idle timeout. A failure reply carries 0.0.0.0 (F11), is followed by
     FIN, and whatever the client still sends is DISCARDED (bounded,
     DRAIN_S / DRAIN_MAX): bytes after a refused frame are never parsed and
     never forwarded (Pentest F3).
Every reply obeys the PAIRING rule (guard reasons only with scope_denied,
rate only with busy).

═══════════════════════════ W5a, THE WINDOW ══════════════════════════════════
A stdlib port of the swwindow section 3.2 algebra (plan section 1; class
Window; the smoke's differential arm pins it to swwindow.evaluate on a case
table generated from swwindow itself). Each OPEN or CLOSING frame yields two
jumpbox deadlines, measured at receipt:
  boottime   CLOCK_BOOTTIME at receipt + remaining_s
  wall       end_wall - laptop_wall_high + realtime at receipt (end_wall less
             the measured offset), compared with this process's realtime
             HIGH-WATER, so setting the jumpbox clock back cannot un-expire it
expired :=  no usable WINDOW in force (none yet, or the last was MISSING,
            unknown or malformed)
         or CLOSED
         or CLOCK_BOOTTIME >= the boottime deadline
         or realtime high-water >= the wall deadline        (>=, as swwindow)
A passed deadline LATCHES: the window is then CLOSED for the helper's life,
exactly as a pushed CLOSED is, and no later frame reopens it. Both deadlines
are MONOTONE: a frame can only bring them earlier, except one that carries
an extend_id different from the one in force (Shielding FL6), which replaces
them. ABSENT (no window declared, D-E1-A) is never expired by a deadline;
its deadlines are infinite, so they too only move under a new extend_id.
The first frame's transport delay makes the deadlines late by that delay
(milliseconds over ssh); later frames cannot make them later.

STALENESS AND EXIT (H7; operator ruling G1 = C): STALE_S 120 s without a
refresh closes every relay and every waiting request and refuses new ones
(reason window); a fresh refresh reopens unless the window is latched.
EXIT_STALE_S 900 s after the last refresh (after start, when none came) the
helper exits (rc 3); END_GRACE_S 30 s after the window latched it exits
(rc 4), whichever comes first. END_GRACE_S is the "short grace" of G1: long
enough for sw-tunnel to read the CLOSED state in a PONG, short enough that
nothing outlives the window by more than half a minute.

TIER B (s4e3 W3, as the runner, the sink and the front do it): timerfds via
ctypes on NON-ALARM clocks (CLOCK_BOOTTIME for the boottime deadline and for
the stale/exit deadline, CLOCK_REALTIME with TFD_TIMER_CANCEL_ON_SET for the
wall deadline), plus a TICK_S tick that evaluates everything. Without ctypes
or timerfd it runs tick-only and HELLO says so ("tick"); its select then
waits min(TICK_S, max(0, the next Tier B instant - now)) (next_deadline:
the two window deadlines and the stale, exit and grace instants; an
instant already passed but not yet acted on gives 0), so an idle loop
wakes at the instant, to the selector's 1 ms resolution, not up to TICK_S
after it (Pentest RN2: the kernel's own SYN retransmit of an in-window
connect left after D). A loop pass that is busy across the instant still
delays housekeeping until that pass ends. If the clamp raises an Exception,
the wait is TICK_S, the wait before RN2, counted clamp_error (Shielding
N5). On window expiry,
on staleness and on a corrupt channel every relay is FULLY closed: the data
connection is closed and the target leg is reset (SO_LINGER 0), so no
buffered byte reaches the target afterwards; every waiting request is
answered scope_denied/window and its target leg reset. Tier B is NOT what
keeps a late resolution from connecting: the loop handles resolver results
before its housekeeping, so an answer processed after the deadline would
reach a connect before Tier B ran (by the loop's latency in both modes; by
up to TICK_S in tick mode before the RN2 clamp). Step 7's check at the SYN,
taken last, refuses it in both modes (Shielding B1 = Pentest HB1, RN1 = R1).

The soft RLIMIT_NOFILE is raised toward the hard limit (this process only)
and DATA_MAX is clamped to what it allows after the busy and pre-auth pools
(HELLO data_max).

Built in s4e8 W2 (were deferred): Pentest L1's authenticated frames and
FL9's per-helper nonce (SWC2/SWT2/SWR2, H5, H10); the KEY control frame;
HELLO's build from the bootstrap digest (B4). L1 does NOT cure the front's
Geiger N-1: the front MACs whatever request it admits, an outsider's
included, so N-1 is cured at the front by peer admission (sw-socks.py) and
by the kernel input drop (the generator), never here.
Deferred (not this build), each with its firing condition:
  - The F9 PROBE frame: with apply's front=ok (sw-tunnel's forward=ok uses
    an ordinary authenticated request for a floor address instead, which
    connects to nothing). LISTEN: A3.
  - Per-candidate netlink lookups block the loop for at most NETLINK_S each
    on a hung netlink socket. The counts are UPPER BOUNDS, read from the
    code (Shielding R3 and N3c) and pinned by the smoke's `order` arms: 0
    for a candidate step 6a refuses; at most 1 at step 6c for each of the
    at most MAX_CANDIDATES kept; at most 1 more at the SYN for each
    candidate that reaches it; at most 1 more at step 8 for the connected
    one. Each "at most" is 0 instead when the scope no longer admits the
    candidate, because refusal() runs the pure checks first. So at most 3
    for a connected candidate, 2 for one attempted that failed, 1 for one
    never attempted, 0 for one out of scope, and at most
    2 * MAX_CANDIDATES + 1 per request; recheck_scope adds at most 1 per
    open relay per SCOPE frame (0 for a relay the new scope refuses on the
    pure checks, and 0 with no scope). Fires on any local_check_error above 0,
    or any clamp_error above 0 (Shielding S4: a persistent clamp error
    silently reverts tick mode to the wait before RN2), on a real jumpbox;
    local_check_policy (blackhole/prohibit routes) is counted apart and does
    not fire it.

Value-free: no addresses, hostnames or tokens.
"""

import bisect
import collections
import errno
import hashlib
import hmac
import ipaddress
import json
import os
import queue
import resource
import selectors
import signal
import socket
import struct
import sys
import threading
import time

try:
    import ctypes
except ImportError:                  # tick-only Tier B, reported in HELLO
    ctypes = None

# ── code constants: no knob, env var or config key changes any of them ──
STALE_S = 120.0              # H7: no WINDOW refresh this long -> close and refuse
EXIT_STALE_S = 900.0         # H7: exit this long after the last refresh (or start)
END_GRACE_S = 30.0           # H7: exit this long after the window latched
FRAME_S = 2.0                # H4: the whole SWT2 within this of accept (the pre-auth deadline, F-C)
RESOLVE_BUDGET_S = 3.0       # H9
CONNECT_ATTEMPT_S = 1.5      # H9, Pentest B4
CONNECT_TOTAL_S = 4.5        # H9
TICK_S = 0.25                # Tier B tick
DATA_MAX = 768               # live data connections (Pentest F5)
BUSY_MAX = 64                # past DATA_MAX: answered busy; past this the listener pauses
PREAUTH_MAX = 576            # F-C: pre-auth connections (MAC not yet verified); the oldest is evicted
DNS_THREADS = 8              # resolver pool (Pentest F5)
DNS_QUEUE_MAX = 64           # resolutions waiting for a pool thread
DNS_RATE = 20.0              # resolutions per second (token bucket)
DNS_BURST = 40.0
MAX_CANDIDATES = 16          # on the SCOPE-ADMITTED list, in getaddrinfo's order (counted cand_capped)
RAW_CAP = 256                # distinct answers kept by resolve() (counted cand_raw_cap)
BUF = 16384                  # per direction, per relay
DRAIN_S = 2.0                # after a failure reply: discard, then close
DRAIN_MAX = 65536
CTRL_MAX = (1 << 20) + 4096
CTRL_OUT_MAX = 1 << 18
SCOPE_ENTRIES_MAX = 65536
NETLINK_S = 0.5
FLOOR = tuple(ipaddress.IPv4Network(n) for n in
              ("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4"))

# L1 + FL9 (H5: the magic IS the version; SWT1/SWR1 are retired and read as
# malformed): SWC2 challenge, SWT2 authenticated request, SWR2 authenticated reply
C_MAGIC, T_MAGIC, R_MAGIC = b"SWC2", b"SWT2", b"SWR2"
NONCE_LEN, MAC_LEN, KEY_LEN = 16, 16, 32
T_HEAD = 4 + 4 + NONCE_LEN + 2          # magic, seq, front nonce, atype, alen
R_LEN = 14 + MAC_LEN
L_REQ, L_REP = b"swarnam-l1-req\0", b"swarnam-l1-rep\0"
HELPER_NONCE = os.urandom(NONCE_LEN)    # FL9: this helper instance, fixed for its life
ST_OK, ST_REFUSED, ST_UNREACH, ST_TIMEOUT, ST_SCOPE, ST_BUSY, ST_NOADDR = range(7)
STATUS_NAMES = {ST_OK: "ok", ST_REFUSED: "refused", ST_UNREACH: "unreachable",
                ST_TIMEOUT: "timeout", ST_SCOPE: "scope_denied", ST_BUSY: "busy",
                ST_NOADDR: "no_address"}
R_NONE, R_WINDOW, R_SCOPE, R_NO_SCOPE, R_LOCAL, R_MALFORMED, R_RATE, R_RESOLVE = range(8)
REASON_NAMES = {R_NONE: "none", R_WINDOW: "window", R_SCOPE: "scope", R_NO_SCOPE: "no_scope",
                R_LOCAL: "local", R_MALFORMED: "malformed", R_RATE: "rate", R_RESOLVE: "resolve"}

KEY_KEYS = {"type", "k"}
SCOPE_KEYS = {"type", "v", "gen_id", "allow", "deny", "infra_tcp", "ruleset_sha"}
SCOPE_REQUIRED = {"type", "v", "gen_id", "allow", "deny", "infra_tcp"}
WINDOW_KEYS = {"type", "state", "remaining_s", "end_wall", "laptop_wall_high", "extend_id"}
KNOWN_STATES = ("OPEN", "CLOSING", "CLOSED", "ABSENT")
LDH = frozenset(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")
INF = float("inf")
BOOT_CLOCK = getattr(time, "CLOCK_BOOTTIME", time.CLOCK_MONOTONIC)
BOOT_CLOCK_NAME = "boottime" if hasattr(time, "CLOCK_BOOTTIME") else "monotonic"
NO_RECORD = frozenset(getattr(socket, n) for n in ("EAI_NONAME", "EAI_NODATA", "EAI_ADDRFAMILY")
                      if hasattr(socket, n))

# connection states
FRAME, WAIT, RESOLVE, CONNECT, RELAY, DRAIN = range(6)
PENDING = (WAIT, RESOLVE, CONNECT)


def _build():
    """The build identity HELLO reports (Shielding B4). Under sw-tunnel's
    stdin bootstrap there is no __file__: the bootstrap has checked the
    payload's sha256 against the digest it carries (taken by sw-tunnel from
    the root-owned install manifest) and passes that digest in as
    __sw_build__, so the bootstrap's digest IS the build. Run from a file,
    the build is the file's sha256 (the same value for the same bytes).
    This detects truncation and corruption in transit only (Shielding
    FL-6): the compare runs in code the jumpbox account controls, so a
    hostile jumpbox account can report any build it likes. The laptop half
    of B4 (sw-tunnel's own digest check before sending) is the control."""
    b = globals().get("__sw_build__")
    if isinstance(b, str) and len(b) == 64 and all(c in "0123456789abcdef" for c in b):
        return b
    p = globals().get("__file__")
    if not p:
        return "unknown"
    try:
        with open(os.path.realpath(p), "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest()
    except OSError:
        return "unknown"


BUILD = _build()


def _nondumpable():
    """This process's own dumpable state, for HELLO (Pentest R-4, F-D): True
    only when BOTH readings say non-dumpable, False when either says
    dumpable, None when neither could be taken. Two readings, because an
    interposed prctl that does nothing also answers 0: the kernel hands a
    non-dumpable process's /proc/<pid>/fd to root, so a directory still
    owned by this uid is dumpable whatever prctl said. (As root the
    ownership reading says nothing and prctl stands alone.)"""
    got = None
    if ctypes is not None:
        try:
            got = ctypes.CDLL(None, use_errno=True).prctl(3, 0, 0, 0, 0) == 0     # PR_GET_DUMPABLE
        except Exception:
            got = None
    own = None
    try:
        if os.getuid() != 0:
            own = os.stat("/proc/self/fd").st_uid != os.getuid()
    except OSError:
        own = None
    if got is False or own is False:
        return False
    if got is None and own is None:
        return None
    return True


def now():
    return time.clock_gettime(BOOT_CLOCK)


def log(msg):
    try:
        sys.stderr.write("sw-tcp-helper: %s\n" % msg)
        sys.stderr.flush()
    except (OSError, ValueError):
        pass


# ─────────────────────────────── scope (H1) ───────────────────────────────

def in_floor(a):
    return any(a in n for n in FLOOR)


class Ranges:
    """A list of IPv4Networks as merged, sorted, disjoint [lo, hi] integer
    ranges (Pentest PN3). has(x) is True exactly when the address whose
    integer is x lies in one of the networks, i.e. any(a in n for n in nets),
    in O(log n): the merge is of the union, so it does not depend on how the
    input was collapsed."""

    def __init__(self, nets):
        lo, hi = [], []
        for s, e in sorted((int(n.network_address), int(n.broadcast_address)) for n in nets):
            if hi and s <= hi[-1] + 1:
                if e > hi[-1]:
                    hi[-1] = e
            else:
                lo.append(s)
                hi.append(e)
        self.lo, self.hi = lo, hi

    def has(self, x):
        i = bisect.bisect_right(self.lo, x) - 1
        return i >= 0 and x <= self.hi[i]


class Scope:
    """admitted(a, p) as sw-socks.py's Scope.admits (H1): for an
    IPv4Address, the same answer as its linear scan, with the deny and allow
    lists looked up by bisection (Ranges). Anything that is not an
    IPv4Address (an IPv6Address, an IPv4Network, a str) is refused, never
    raised on (Shielding S2): every caller passes an IPv4Address today, and
    a raise in recheck_scope would end its sweep early."""

    def __init__(self, gen_id, allow, deny, infra):
        self.gen_id, self.allow, self.deny, self.infra = gen_id, allow, deny, infra
        self.allow_r, self.deny_r = Ranges(allow), Ranges(deny)

    def admits(self, a, port):
        if not isinstance(a, ipaddress.IPv4Address):     # Shielding S2: refuse, never raise
            return False
        x = int(a)
        if any(a in n for n in FLOOR) or self.deny_r.has(x):
            return False
        return self.allow_r.has(x) or (a, port) in self.infra


def parse_scope(d):
    """A SCOPE frame -> Scope. The checks are sw-socks.py parse_scope's; any
    failure raises and rejects the whole frame."""
    if not isinstance(d, dict) or set(d) - SCOPE_KEYS or SCOPE_REQUIRED - set(d):
        raise ValueError("keys")
    if d["v"] != 1 or isinstance(d["v"], bool):
        raise ValueError("version")
    g = d["gen_id"]
    if not isinstance(g, str) or not 1 <= len(g) <= 64 or not g.isprintable():
        raise ValueError("gen_id")
    if "ruleset_sha" in d and (not isinstance(d["ruleset_sha"], str) or len(d["ruleset_sha"]) > 128):
        raise ValueError("ruleset_sha")
    if not all(isinstance(d[k], list) for k in ("allow", "deny", "infra_tcp")):
        raise ValueError("lists")
    if sum(len(d[k]) for k in ("allow", "deny", "infra_tcp")) > SCOPE_ENTRIES_MAX:
        raise ValueError("too_many")

    def nets(xs):
        out = []
        for x in xs:
            if not isinstance(x, str):
                raise ValueError("entry")
            out.append(ipaddress.IPv4Network(x, strict=True))
        return tuple(ipaddress.collapse_addresses(out))
    infra = set()
    for x in d["infra_tcp"]:
        if not isinstance(x, str):
            raise ValueError("entry")
        h, _, p = x.rpartition(":")
        a, p = ipaddress.IPv4Address(h), int(p)
        if not 1 <= p <= 65535 or str(p) != x.rpartition(":")[2]:
            raise ValueError("port")
        infra.add((a, p))
    return Scope(g, nets(d["allow"]), nets(d["deny"]), frozenset(infra))


# ─────────────────────────────── names (H3) ───────────────────────────────

def numeric_v4(s):
    """The IPv4 address this process's libc reads `s` as, or None. Never a
    resolver query: inet_aton, then getaddrinfo with AI_NUMERICHOST."""
    try:
        return ipaddress.IPv4Address(socket.inet_aton(s))
    except (OSError, ValueError):
        pass
    try:
        ai = socket.getaddrinfo(s, None, socket.AF_INET, socket.SOCK_STREAM, 0, socket.AI_NUMERICHOST)
        return ipaddress.IPv4Address(ai[0][4][0])
    except (socket.gaierror, OSError, ValueError, IndexError):
        return None


def parse_name(b):
    """('v4', IPv4Address) for a name this libc reads as numeric (H3),
    ('name', str), or None (malformed: not LDH plus underscore, a label
    outside 1..63, a trailing dot, or a label with a leading/trailing '-')."""
    if not 1 <= len(b) <= 253 or not all(c in LDH or c == 0x2E for c in b):
        return None
    s = b.decode("ascii")
    labels = s.split(".")
    if any(not 1 <= len(lab) <= 63 for lab in labels):
        return None
    a = numeric_v4(s)
    if a is not None:
        return ("v4", a)
    if any(lab[0] == "-" or lab[-1] == "-" for lab in labels):
        return None
    return ("name", s)


def resolve(name):
    """('ok', [IPv4Address, ...], dropped) | ('none', None, 0) | ('error', None, 0).
    Runs on a resolver thread (step 5 of the module docstring). AF_INET only
    (H8): a non-IPv4 result is never a candidate. Duplicates are dropped with
    a SET, keeping getaddrinfo's order (after libc's destination-address
    sort, which need not be the wire order; Pentest PN4), then at most
    RAW_CAP distinct answers are
    kept; `dropped` (counted cand_raw_cap by the loop) is how many distinct
    answers the raw cap cut. Linear in the answer count (Pentest RN4: the
    list scan this replaces was quadratic, 566 ms at 4,090 answers, and the
    thread holds the GIL against the loop). The 16-candidate cap is NOT
    here: it applies to the scope-admitted list (check_candidates)."""
    try:
        ai = socket.getaddrinfo(name, None, socket.AF_INET, socket.SOCK_STREAM)
    except socket.gaierror as e:
        return ("none", None, 0) if e.errno in NO_RECORD else ("error", None, 0)
    except Exception:
        return ("error", None, 0)
    out, seen, dropped = [], set(), 0
    for fam, _t, _p, _c, sa in ai:
        if fam != socket.AF_INET or sa[0] in seen:
            continue
        seen.add(sa[0])
        if len(out) >= RAW_CAP:                  # the raw cap: counted, never parsed
            dropped += 1
            continue
        try:
            out.append(ipaddress.IPv4Address(sa[0]))
        except ValueError:
            continue
    return ("ok", out, dropped) if out else ("none", None, 0)


# ───────────────────────── jumpbox-local check (H1) ───────────────────────

RTM_NEWROUTE, RTM_GETROUTE, NLMSG_ERROR, NLM_F_REQUEST, RTA_DST = 24, 26, 2, 1, 1
LOCAL_TYPES = frozenset((2, 3, 4, 5))     # RTN_LOCAL, RTN_BROADCAST, RTN_ANYCAST, RTN_MULTICAST
NOT_LOCAL_ERRNOS = frozenset((errno.ENETUNREACH, errno.EHOSTUNREACH))
POLICY_ERRNOS = frozenset((errno.EINVAL, errno.EACCES))   # blackhole, prohibit: local (fail closed)


class LocalCheck:
    """Is `a` local to this host, NOW? One netlink RTM_GETROUTE per call,
    never cached (H1, Pentest F2 / N4 c). Fail closed: any answer other than
    a route or 'network/host unreachable' reads as local: a blackhole or
    prohibit route counted local_check_policy, anything else (a netlink
    error, a timeout, an unexpected answer) counted local_check_error."""

    def __init__(self, counts):
        self.sock, self.seq, self.counts = None, 0, counts

    def _sock(self):
        if self.sock is None:
            s = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM | socket.SOCK_CLOEXEC, 0)
            s.bind((0, 0))
            s.settimeout(NETLINK_S)
            self.sock = s
        return self.sock

    def is_local(self, a):
        self.counts["local_checks"] += 1
        try:
            s = self._sock()
            self.seq = (self.seq % 0x7FFFFFFF) + 1
            body = struct.pack("=BBBBBBBBI", socket.AF_INET, 32, 0, 0, 0, 0, 0, 0, 0)
            body += struct.pack("=HH", 8, RTA_DST) + a.packed
            s.send(struct.pack("=IHHII", 16 + len(body), RTM_GETROUTE, NLM_F_REQUEST, self.seq, 0) + body)
            while True:
                data = s.recv(65536)
                off = 0
                while off + 16 <= len(data):
                    ln, typ, _fl, seq, _pid = struct.unpack_from("=IHHII", data, off)
                    if ln < 16:
                        raise ValueError("netlink length")
                    if seq == self.seq:
                        if typ == NLMSG_ERROR:
                            err = -struct.unpack_from("=i", data, off + 16)[0]
                            if err in NOT_LOCAL_ERRNOS:
                                return False
                            if err in POLICY_ERRNOS:
                                self.counts["local_check_policy"] += 1
                                return True
                            raise OSError(err, "route lookup")
                        if typ == RTM_NEWROUTE:
                            return data[off + 16 + 7] in LOCAL_TYPES
                    off += (ln + 3) & ~3
        except Exception:
            self.counts["local_check_error"] += 1
            if self.sock is not None:
                try:
                    self.sock.close()
                except OSError:
                    pass
                self.sock = None
            return True


# ──────────────────────────────── W5a ─────────────────────────────────────

def _num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool) and v == v and v not in (INF, -INF)


def _ident(v):
    return isinstance(v, str) and 1 <= len(v) <= 64 and v.isprintable()


class Window:
    """W5a (module docstring). Pure: every method takes the clocks it reads,
    so the smoke's differential drives it with synthetic ones."""

    def __init__(self):
        self.known = False           # a usable WINDOW frame is in force
        self.state = "none"
        self.latched = None          # why the window is CLOSED for life
        self.expired_at = None       # boottime of the latch
        self.boot_dl = INF           # CLOCK_BOOTTIME deadline
        self.wall_dl = INF           # realtime deadline, against the high-water
        self.extend_id = None
        self.high = 0.0              # realtime high-water
        self.last_refresh = None     # boottime of the last refresh (H7)

    def wall_high(self, wall):
        if wall > self.high:
            self.high = wall
        return self.high

    def latch(self, why, boot):
        if self.latched is None:
            self.latched, self.expired_at = why, boot

    def update(self, f, boot, wall):
        """Apply one WINDOW frame; returns ok, closed, unknown or malformed."""
        self.wall_high(wall)
        st = f.get("state") if isinstance(f, dict) else None
        if not isinstance(f, dict) or set(f) - WINDOW_KEYS or not isinstance(st, str):
            self.known, self.state = False, "malformed"
            return "malformed"
        if st not in KNOWN_STATES:                 # MISSING or anything else: expired (B5)
            self.known, self.state = False, "unknown"
            return "unknown"
        if st == "CLOSED":
            self.state = "CLOSED"
            self.latch("closed", boot)
            self.last_refresh = boot
            return "closed"
        eid = f.get("extend_id")
        if not _ident(eid):
            self.known, self.state = False, "malformed"
            return "malformed"
        if st == "ABSENT":
            boot_c = wall_c = INF
        else:
            rem, end, lwh = f.get("remaining_s"), f.get("end_wall"), f.get("laptop_wall_high")
            if not (_num(rem) and _num(end) and _num(lwh)):
                self.known, self.state = False, "malformed"
                return "malformed"
            boot_c = boot + rem                    # the boottime arm
            wall_c = end - lwh + wall              # end_wall less the measured offset
        if self.extend_id is None or eid == self.extend_id:
            self.boot_dl = min(self.boot_dl, boot_c)     # FL6: monotone, never later
            self.wall_dl = min(self.wall_dl, wall_c)
        else:
            self.boot_dl, self.wall_dl = boot_c, wall_c  # an explicit extend id
        self.extend_id = eid
        self.known, self.state = True, st
        self.last_refresh = boot
        return "ok"

    def expired(self, boot, wall):
        """THE W5a answer (H6 a). A passed deadline latches."""
        wh = self.wall_high(wall)
        if self.latched is not None:
            return True
        if not self.known:
            return True
        if boot >= self.boot_dl:
            self.latch("boottime", boot)
            return True
        if wh >= self.wall_dl:
            self.latch("wall", boot)
            return True
        return False

    def stale(self, boot):
        """H7: no refresh for STALE_S. Not a latch: a refresh reopens."""
        return self.last_refresh is not None and boot - self.last_refresh >= STALE_S


# ─────────────────────────────── Tier B ───────────────────────────────────

CLOCK_REALTIME = 0
TFD_TIMER_ABSTIME, TFD_TIMER_CANCEL_ON_SET = 1, 2
if ctypes is not None:
    class _ts(ctypes.Structure):
        _fields_ = [("tv_sec", ctypes.c_long), ("tv_nsec", ctypes.c_long)]

    class _its(ctypes.Structure):
        _fields_ = [("it_interval", _ts), ("it_value", _ts)]


class Timers:
    """Three timerfds on non-ALARM clocks: `boot` (the boottime deadline),
    `wall` (the wall deadline, CLOCK_REALTIME, CANCEL_ON_SET) and `life` (the
    next stale or exit instant, boottime). Tick-only when unavailable."""

    def __init__(self, counts):
        self.fds, self.lib, self.armed, self.counts = {}, None, {}, counts
        self.label = "tick"
        if ctypes is None:
            return
        made = {}
        try:
            lib = ctypes.CDLL(None, use_errno=True)
            boot_id = 7 if BOOT_CLOCK_NAME == "boottime" else 1
            for name, clk in (("boot", boot_id), ("wall", CLOCK_REALTIME), ("life", boot_id)):
                fd = lib.timerfd_create(clk, os.O_NONBLOCK | os.O_CLOEXEC)
                if fd < 0:
                    raise OSError(ctypes.get_errno(), "timerfd_create")
                made[name] = fd
        except Exception:
            for fd in made.values():
                os.close(fd)
            return
        self.lib, self.fds = lib, made
        self.label = "timerfd:%s+realtime" % BOOT_CLOCK_NAME

    def arm(self, name, t_abs):
        """Arm `name` at absolute t_abs on its clock; None or inf disarms."""
        fd = self.fds.get(name)
        if fd is None:
            return
        if t_abs is not None and t_abs == INF:
            t_abs = None
        if self.armed.get(name, "x") == t_abs:
            return
        if t_abs is None:
            sec = nsec = 0
        else:
            t = min(max(t_abs, 1e-6), 1e12)      # never wrap a C long; early fire is harmless
            sec = int(t)
            nsec = max(1 if sec == 0 else 0, int((t - sec) * 1e9))
        flags = TFD_TIMER_ABSTIME | (TFD_TIMER_CANCEL_ON_SET if name == "wall" else 0)
        its = _its(_ts(0, 0), _ts(sec, nsec))
        if self.lib.timerfd_settime(fd, flags, ctypes.byref(its), None) != 0:
            self.counts["timer_arm_error"] += 1
            self.armed.pop(name, None)
            return
        self.armed[name] = t_abs

    def ready(self, fd):
        try:
            os.read(fd, 8)
            return "fired"
        except BlockingIOError:
            return None
        except OSError as e:
            if e.errno == errno.ECANCELED:
                self.armed.clear()
                return "cancelled"
            raise

    def name_of(self, fd):
        for k, v in self.fds.items():
            if v == fd:
                return k
        return "?"


# ───────────────────────────── resolver pool ──────────────────────────────

class Resolver:
    """DNS_THREADS threads (started at the first name), a queue cap and a
    token bucket (Pentest F5). A thread stuck in getaddrinfo keeps its slot,
    so a hung resolver fills the pool and further names are answered
    busy/rate: bounded, never unbounded threads."""

    def __init__(self, wake):
        self.wake, self.jobs, self.done = wake, queue.Queue(), collections.deque()
        self.lock, self.inflight, self.started = threading.Lock(), 0, False
        self.tokens, self.t = DNS_BURST, now()

    def admit(self):
        t = now()
        self.tokens = min(DNS_BURST, self.tokens + (t - self.t) * DNS_RATE)
        self.t = t
        if self.tokens < 1.0:
            return "dns_rate_limited"
        with self.lock:
            if self.inflight >= DNS_THREADS + DNS_QUEUE_MAX:
                return "dns_pool_full"
            self.inflight += 1
        self.tokens -= 1.0
        return None

    def submit(self, cid, name):
        if not self.started:
            self.started = True
            for _ in range(DNS_THREADS):
                threading.Thread(target=self._work, daemon=True).start()
        self.jobs.put((cid, name))

    def _work(self):
        while True:
            cid, name = self.jobs.get()
            res = resolve(name)
            with self.lock:
                self.inflight -= 1
                self.done.append((cid, res))
            try:
                self.wake.send(b"r")
            except OSError:
                pass

    def results(self):
        out = []
        with self.lock:
            while self.done:
                out.append(self.done.popleft())
        return out


# ─────────────────────────────── helper ───────────────────────────────────

def mac16(key, *parts):
    """HMAC-SHA256 over the parts, truncated to MAC_LEN (L1)."""
    return hmac.new(key, b"".join(parts), hashlib.sha256).digest()[:MAC_LEN]


def swr2(key, chal, fnonce, seq, status, reason, addr=None):
    """SWR2: the 14-byte SWR1 body under the new magic, then its MAC over
    L_REP, this connection's challenge and the front's nonce, so a reply is
    bound to one request on one connection to this helper (L1). Every
    non-OK reply carries 0.0.0.0 (F11)."""
    a = addr.packed if (addr is not None and status == ST_OK) else b"\0\0\0\0"
    body = R_MAGIC + struct.pack(">IBB", seq, status, reason) + a
    return body + mac16(key, L_REP, chal, fnonce, body)


def outcome_of(err):
    if err in (errno.ECONNREFUSED, errno.ECONNRESET):
        return ST_REFUSED
    if err == errno.ETIMEDOUT:
        return ST_TIMEOUT
    return ST_UNREACH


def reset(s):
    """Close a target leg with RST: nothing still buffered is sent."""
    if s is None:
        return
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    except OSError:
        pass
    try:
        s.close()
    except OSError:
        pass


class Conn:
    __slots__ = ("id", "sock", "tgt", "st", "buf", "need", "deadline", "seq", "addr", "name", "port",
                 "busy", "cands", "tried", "outcome", "total_dl", "taddr", "c2t", "t2c", "cout",
                 "c_eof", "t_eof", "t_shut", "c_shut", "shut_after", "drained", "closed", "masks",
                 "chal", "fnonce", "pre")

    def __init__(self, cid, sock, deadline, busy):
        self.id, self.sock, self.tgt, self.st = cid, sock, None, FRAME
        self.buf, self.need, self.deadline = bytearray(), 4, deadline       # the magic first
        self.seq, self.addr, self.name, self.port, self.busy = 0, None, None, 0, busy
        self.cands, self.tried, self.outcome, self.total_dl, self.taddr = [], 0, None, 0.0, None
        self.c2t, self.t2c, self.cout = bytearray(), bytearray(), bytearray()
        self.c_eof = self.t_eof = self.t_shut = self.c_shut = self.shut_after = False
        self.drained, self.closed, self.masks = 0, False, {}
        # L1: the challenge sent at accept (C_MAGIC, HELPER_NONCE, a fresh nonce)
        self.chal = C_MAGIC + HELPER_NONCE + os.urandom(NONCE_LEN)
        self.fnonce = None
        self.pre = True                      # F-C: pre-auth until the MAC verifies


class Helper:
    def __init__(self, listen_port):
        self.counts = collections.Counter()
        self.sel = selectors.DefaultSelector()
        self.conns, self.by_id, self.next_id = set(), {}, 0
        self.n_live = self.n_busy = 0
        self.pre = collections.OrderedDict()   # F-C: pre-auth connections, oldest first
        self.paused = False
        self.scope, self.scope_state = None, "none"
        self.key = None                      # L1: set once by a KEY frame; never echoed
        self.window = Window()
        self.local = LocalCheck(self.counts)
        self.timers = Timers(self.counts)
        self.started = now()
        self.stopping, self.stop, self.rc = None, False, 0
        self.ibuf, self.obuf, self.discarding = bytearray(), bytearray(), False
        self.out_reg = False
        self.sig = None
        self.last_view = None
        self.nofile = self._raise_nofile()
        soft = self.nofile[0]
        self.data_max = (DATA_MAX if soft == resource.RLIM_INFINITY
                         else max(1, min(DATA_MAX, (soft - 64 - BUSY_MAX - PREAUTH_MAX) // 2)))
        self.listen_port = listen_port

    @staticmethod
    def _raise_nofile():
        """Soft RLIMIT_NOFILE toward the hard limit, this process only."""
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        want = hard if hard != resource.RLIM_INFINITY else max(soft, 65536)
        if soft != resource.RLIM_INFINITY and soft < want:
            try:
                resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))
            except (ValueError, OSError):
                pass
        return resource.getrlimit(resource.RLIMIT_NOFILE)

    # ── output (stdout) ──
    def emit(self, d):
        b = (json.dumps(d, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
        if len(self.obuf) + len(b) > CTRL_OUT_MAX:
            self.counts["ctrl_out_dropped"] += 1
            return
        self.obuf += b
        self.flush_out()

    def flush_out(self):
        while self.obuf:
            try:
                n = os.write(1, self.obuf)
            except (BlockingIOError, InterruptedError):
                break
            except OSError:
                self.obuf = bytearray()
                return self.shutdown("stdout_closed")
            del self.obuf[:n]
        want = bool(self.obuf)
        if want != self.out_reg and not self.stop:
            try:
                if want:
                    self.sel.register(1, selectors.EVENT_WRITE, ("stdout", None))
                else:
                    self.sel.unregister(1)
                self.out_reg = want
            except (KeyError, ValueError, OSError):
                pass

    # ── input (stdin) ──
    def on_stdin(self):
        try:
            b = os.read(0, 65536)
        except (BlockingIOError, InterruptedError):
            return
        except OSError:
            return self.shutdown("stdin_error")
        if not b:
            return self.shutdown("eof")
        self.ibuf += b
        while self.ibuf and not self.stop:
            i = self.ibuf.find(b"\n")
            if self.discarding:
                if i < 0:
                    self.ibuf = bytearray()
                    return
                del self.ibuf[:i + 1]
                self.discarding = False
                continue
            if i < 0:
                if len(self.ibuf) > CTRL_MAX:
                    self.ibuf, self.discarding = bytearray(), True
                    self.oversize()
                return
            line = bytes(self.ibuf[:i])
            del self.ibuf[:i + 1]
            if len(line) > CTRL_MAX:
                self.oversize()
                continue
            if line.strip():
                self.control(line)

    def oversize(self):
        self.counts["ctrl_oversize"] += 1
        self.scope, self.scope_state = None, "oversize"
        self.recheck_scope()
        self.emit({"type": "ACK", "of": "SCOPE", "ok": False, "why": "oversize"})

    def control(self, line):
        try:
            f = json.loads(line.decode("ascii"))
            if not isinstance(f, dict) or not isinstance(f.get("type"), str):
                raise ValueError("not a frame")
        except Exception:                    # RecursionError, MemoryError, anything
            return self.corrupt("unparseable")
        t = f["type"]
        self.counts["ctrl_" + t.lower()[:16] if t in ("KEY", "SCOPE", "WINDOW", "PING", "CLOSE", "LISTEN")
                    else "ctrl_unknown"] += 1
        if t == "KEY":
            return self.on_key(f)
        if t == "SCOPE":
            return self.on_scope(f)
        if t == "WINDOW":
            return self.on_window(f)
        if t == "PING":
            return self.emit(self.pong(f.get("n")))
        if t == "CLOSE":
            return self.shutdown("close")
        if t == "LISTEN":                    # A3 not built
            return self.emit({"type": "REFUSED", "of": "LISTEN", "reason": "listen_unavailable"})
        return self.corrupt("unknown_type")

    def on_key(self, f):
        """L1: the session key, once, over stdin only (never argv or env). A
        second KEY is refused and the first stays; a malformed one sets none.
        The key is never echoed (HELLO, ACK, PONG, BYE and stderr carry only
        whether one is set)."""
        if self.key is not None:
            self.counts["key_rejected"] += 1
            return self.emit({"type": "ACK", "of": "KEY", "ok": False, "why": "key_set"})
        k = f.get("k")
        if (set(f) != KEY_KEYS or not isinstance(k, str) or len(k) != 2 * KEY_LEN
                or any(ch not in "0123456789abcdef" for ch in k)):
            self.counts["key_rejected"] += 1
            return self.emit({"type": "ACK", "of": "KEY", "ok": False, "why": "malformed"})
        self.key = bytes.fromhex(k)
        self.emit({"type": "ACK", "of": "KEY", "ok": True})

    def corrupt(self, why):
        """Fail closed: no scope, window unknown, every relay closes."""
        self.counts["ctrl_corrupt"] += 1
        self.scope, self.scope_state = None, "corrupt"
        self.window.known, self.window.state = False, "corrupt"
        self.close_all("ctrl_corrupt")
        self.emit({"type": "REJECT", "why": why})

    def on_scope(self, f):
        try:
            sc = parse_scope(f)
        except Exception as e:              # one bad entry rejects the whole frame
            self.counts["scope_rejected"] += 1
            self.scope, self.scope_state = None, "invalid"
            self.recheck_scope()
            return self.emit({"type": "ACK", "of": "SCOPE", "ok": False,
                              "why": (str(e.args[0]) if e.args else type(e).__name__)[:40]})
        self.scope, self.scope_state = sc, "ok"
        self.recheck_scope()
        self.emit({"type": "ACK", "of": "SCOPE", "ok": True, "gen_id": sc.gen_id})

    def on_window(self, f):
        res = self.window.update(f, now(), time.time())
        self.counts["window_" + res] += 1
        self.housekeeping()
        w = self.window
        self.emit({"type": "ACK", "of": "WINDOW", "ok": res in ("ok", "closed"), "result": res,
                   "state": w.state, "latched": w.latched})

    def pong(self, n):
        boot, wall = now(), time.time()
        w = self.window
        exp = w.expired(boot, wall)
        return {"type": "PONG", "n": n if isinstance(n, int) and not isinstance(n, bool) else None,
                "pid": os.getpid(), "build": BUILD, "key": self.key is not None,
                "window": {"state": w.state, "known": w.known, "expired": exp, "latched": w.latched,
                           "stale": w.stale(boot), "extend_id": w.extend_id,
                           "boot_left": None if w.boot_dl == INF else round(w.boot_dl - boot, 3),
                           "wall_left": None if w.wall_dl == INF else round(w.wall_dl - w.high, 3),
                           "refresh_age": None if w.last_refresh is None else round(boot - w.last_refresh, 3)},
                "scope": {"state": self.scope_state,
                          "gen_id": self.scope.gen_id if self.scope is not None else None},
                "conns": len(self.conns), "relays": sum(1 for c in self.conns if c.st == RELAY),
                "live": self.n_live, "busy": self.n_busy, "preauth": len(self.pre), "paused": self.paused,
                "tier_b": self.timers.label, "counts": dict(sorted(self.counts.items()))}

    # ── window and scope enforcement ──
    def refusing(self):
        """W5a or staleness: every new request is refused (H6 a)."""
        boot, wall = now(), time.time()
        return self.window.expired(boot, wall) or self.window.stale(boot)

    def refusal(self, a, port, local=True):
        """None when (a, port) is admitted, else its reason. H1, in the order
        FLOOR, then the scope lists (deny, then allow and infra_tcp, as
        admits() does), then jumpbox-local: the first two are pure (no
        syscall) and give scope; the last asks the kernel NOW (one netlink
        lookup) and gives local. So locality is asked, and disclosed, only
        for an address that is in scope (Shielding N6, Pentest Part B ruling
        1): an out-of-scope or deny-listed jumpbox address is reason scope.
        local=False stops after the pure checks (check_candidates' step 6a).
        Every caller uses this one order: check time, the SYN (step 7), step
        8 and recheck_scope."""
        if in_floor(a):
            return R_SCOPE
        if self.scope is None or not self.scope.admits(a, port):
            return R_SCOPE
        if local and self.local.is_local(a):
            return R_LOCAL
        return None

    def close_all(self, why):
        """Tier B (H4): every relay closes (target leg reset), every request
        still waiting is answered scope_denied/window."""
        for c in list(self.conns):
            if c.closed:
                continue
            if c.st == RELAY:
                self.close(c, why, rst=True)
            elif c.st in PENDING:
                self.reply_fail(c, ST_SCOPE, R_WINDOW, why)

    def recheck_scope(self):
        """Pentest gate B2: every open relay's connected (address, port)
        under H1 again; each failing one closes, reason scope_changed."""
        for c in list(self.conns):
            if c.st == RELAY and not c.closed and self.refusal(c.taddr, c.port) is not None:
                self.close(c, "scope_changed", rst=True)

    # ── selector plumbing ──
    def _set(self, c, sock, mask, tag):
        if sock is None:
            return
        cur = c.masks.get(tag, 0)
        if mask == cur:
            return
        if cur == 0:
            self.sel.register(sock, mask, (tag, c))
        elif mask == 0:
            self.sel.unregister(sock)
        else:
            self.sel.modify(sock, mask, (tag, c))
        c.masks[tag] = mask

    def rearm(self, c):
        if c.closed:
            return
        R, Wm = selectors.EVENT_READ, selectors.EVENT_WRITE
        tm = 0
        if c.st == FRAME:
            cm = R | (Wm if c.cout else 0)
        elif c.st in (WAIT, RESOLVE):
            cm = 0                                   # never read before the reply (F3)
        elif c.st == CONNECT:
            cm, tm = 0, Wm
        elif c.st == DRAIN:
            cm = Wm if c.cout else (0 if c.c_eof else R)
        else:
            cm = (R if not c.c_eof and len(c.c2t) < BUF else 0) | (Wm if c.t2c else 0)
            tm = (R if not c.t_eof and len(c.t2c) < BUF else 0) | (Wm if c.c2t else 0)
        self._set(c, c.sock, cm, "c")
        self._set(c, c.tgt, tm, "t")

    def _drop_tgt(self, c, rst=True):
        if c.tgt is None:
            return
        if c.masks.get("t"):
            try:
                self.sel.unregister(c.tgt)
            except (KeyError, ValueError):
                pass
        c.masks.pop("t", None)
        if rst:
            reset(c.tgt)
        else:
            try:
                c.tgt.close()
            except OSError:
                pass
        c.tgt = None

    # ── lifecycle ──
    def accept(self):
        for _ in range(64):
            if self.n_live >= self.data_max and self.n_busy >= BUSY_MAX:
                return self.pause()
            try:
                s, _peer = self.lsock.accept()
            except (BlockingIOError, InterruptedError):
                return
            except OSError as e:
                self.counts["accept_error_%s" % errno.errorcode.get(e.errno, "x").lower()] += 1
                if e.errno in (errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM):
                    self.pause()
                return
            s.setblocking(False)
            if len(self.pre) >= PREAUTH_MAX:            # F-C: the oldest pre-auth connection goes
                self.counts["preauth_evicted"] += 1
                self.close(next(iter(self.pre.values())), "preauth_evicted")
            self.next_id += 1
            c = Conn(self.next_id, s, now() + FRAME_S, False)
            self.pre[c.id] = c
            c.cout = bytearray(c.chal)              # L1: the challenge first, before any frame
            self.conns.add(c)
            self.by_id[c.id] = c
            self.counts["accepted"] += 1
            self.rearm(c)

    def promote(self, c):
        """F-C: the MAC verified; the connection leaves the pre-auth pool and
        takes a data slot, or past DATA_MAX a busy one (Pentest F5)."""
        self.pre.pop(c.id, None)
        c.pre = False
        busy = self.n_live >= self.data_max         # Pentest F5: the data cap
        c.busy = busy
        if busy:
            self.n_busy += 1
            self.counts["cap_busy"] += 1
        else:
            self.n_live += 1

    def pause(self):
        if not self.paused:
            self.sel.unregister(self.lsock)
            self.paused = True
            self.counts["cap_paused"] += 1

    def resume(self):
        if self.paused and not self.stop and (self.n_live < self.data_max or self.n_busy < BUSY_MAX):
            self.sel.register(self.lsock, selectors.EVENT_READ, ("listen", None))
            self.paused = False

    def close(self, c, why, rst=False):
        if c.closed:
            return
        self.counts["closed_" + why] += 1
        if c.masks.get("c"):
            try:
                self.sel.unregister(c.sock)
            except (KeyError, ValueError):
                pass
        c.masks.pop("c", None)
        try:
            c.sock.close()
        except OSError:
            pass
        self._drop_tgt(c, rst=rst)
        c.closed = True
        self.conns.discard(c)
        self.by_id.pop(c.id, None)
        if c.pre:
            self.pre.pop(c.id, None)
        elif c.busy:
            self.n_busy -= 1
        else:
            self.n_live -= 1
        self.resume()

    def malformed(self, c, why):
        self.counts["malformed"] += 1
        self.counts["malformed_" + why] += 1
        self.close(c, "malformed")

    def reply_fail(self, c, status, reason, key):
        """A failure reply (0.0.0.0), then FIN, then bounded discard."""
        if c.closed:
            return
        self.counts["reply_" + STATUS_NAMES[status]] += 1
        self.counts["refused_" + key] += 1
        self._drop_tgt(c, rst=True)
        c.cout = bytearray(swr2(self.key, c.chal, c.fnonce, c.seq, status, reason))
        c.shut_after = True
        c.st = DRAIN                          # F3: nothing after a refused frame is parsed or forwarded
        c.deadline = now() + DRAIN_S
        self.rearm(c)

    # ── data connection: frame ──
    def on_client(self, c, mask):
        if mask & selectors.EVENT_WRITE and c.cout:
            try:
                n = c.sock.send(c.cout)
                del c.cout[:n]
            except (BlockingIOError, InterruptedError):
                pass
            except OSError:
                return self.close(c, "client_error")
            if not c.cout and c.shut_after:
                c.shut_after = False
                try:
                    c.sock.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
        if c.closed:
            return
        if mask & selectors.EVENT_READ:
            if c.st == FRAME:
                return self.frame_read(c)
            if c.st == DRAIN:
                try:
                    b = c.sock.recv(4096)
                except (BlockingIOError, InterruptedError):
                    b = None
                except OSError:
                    return self.close(c, "drained")
                if b is not None:
                    c.drained += len(b)
                    self.counts["drained_bytes"] += len(b)
                    if not b or c.drained > DRAIN_MAX:
                        return self.close(c, "drained")
        self.rearm(c)

    def frame_read(self, c):
        try:
            b = c.sock.recv(c.need - len(c.buf))      # exactly the frame, never past it (F3)
        except (BlockingIOError, InterruptedError):
            return
        except OSError:
            return self.close(c, "client_error")
        if not b:
            return self.close(c, "client_eof")
        c.buf += b
        if len(c.buf) < c.need:
            return
        if c.need == 4:                                  # the magic alone, so a wrong one closes at once
            if bytes(c.buf[:4]) != T_MAGIC:             # H5: unknown magic (SWT1 included: retired)
                if bytes(c.buf[:4]) == b"SWT1":
                    self.counts["magic_retired"] += 1
                return self.malformed(c, "magic")
            c.need = T_HEAD
            return
        if c.need == T_HEAD:
            atype, alen = c.buf[T_HEAD - 2], c.buf[T_HEAD - 1]
            if not ((atype == 1 and alen == 4) or (atype == 3 and 1 <= alen <= 253)):
                return self.malformed(c, "atype")       # 0xF0 and every other atype (H3)
            c.need = T_HEAD + alen + 2 + MAC_LEN
            return
        f, c.buf = bytes(c.buf), bytearray()
        # L1: nothing in the frame is acted on before its MAC verifies under the
        # session key, over this connection's own challenge (a replay from any
        # other connection carries another challenge's MAC)
        if self.key is None:
            return self.malformed(c, "no_key")
        if not hmac.compare_digest(f[-MAC_LEN:], mac16(self.key, L_REQ, c.chal, f[:-MAC_LEN])):
            self.counts["auth_fail"] += 1
            return self.malformed(c, "auth")
        self.promote(c)
        c.seq = struct.unpack(">I", f[4:8])[0]
        c.fnonce = f[8:8 + NONCE_LEN]
        alen = f[T_HEAD - 1]
        a0 = T_HEAD + alen
        c.port = struct.unpack(">H", f[a0:a0 + 2])[0]
        if c.port == 0:
            return self.malformed(c, "port")
        if f[T_HEAD - 2] == 1:
            c.addr = ipaddress.IPv4Address(f[T_HEAD:T_HEAD + 4])
        else:
            p = parse_name(f[T_HEAD:T_HEAD + alen])
            if p is None:
                return self.malformed(c, "name")
            if p[0] == "v4":
                c.addr = p[1]
                self.counts["numeric_name"] += 1
            else:
                c.name = p[1]
        self.counts["frames"] += 1
        c.st = WAIT
        self.rearm(c)
        if c.busy:
            return self.reply_fail(c, ST_BUSY, R_NONE, "cap_busy")
        self.admit(c)

    # ── the check order (module docstring, steps 3-8) ──
    def admit(self, c):
        if self.refusing():                                   # W5a + staleness, BEFORE any resolution
            return self.reply_fail(c, ST_SCOPE, R_WINDOW, "window")
        if self.scope is None:                                # Pentest F4
            return self.reply_fail(c, ST_SCOPE, R_NO_SCOPE, "no_scope")
        if c.addr is not None:
            return self.check_candidates(c, [c.addr])
        why = self.resolver.admit()
        if why is not None:
            self.counts[why] += 1
            return self.reply_fail(c, ST_BUSY, R_RATE, why)
        c.st = RESOLVE
        c.deadline = now() + RESOLVE_BUDGET_S
        self.counts["resolves"] += 1
        self.resolver.submit(c.id, c.name)

    def on_resolved(self, cid, res):
        c = self.by_id.get(cid)
        if c is None or c.closed or c.st != RESOLVE:
            self.counts["resolve_late"] += 1
            return
        kind, addrs, dropped = res
        if dropped:
            self.counts["cand_raw_cap"] += dropped
        if kind == "none":
            return self.reply_fail(c, ST_NOADDR, R_NONE, "no_address")
        if kind != "ok":
            return self.reply_fail(c, ST_NOADDR, R_RESOLVE, "resolve_error")
        self.check_candidates(c, addrs)

    def check_candidates(self, c, cands):
        """H1 BEFORE any connect (module docstring step 6, Pentest Part B
        ruling 2, FILTER-FIRST). An atype-1 request is the same path with one
        candidate."""
        ins = []
        for a in cands:                                # 6a: floor + scope lists, pure, EVERY candidate
            if self.refusal(a, c.port, local=False) is None:
                ins.append(a)
            else:
                self.counts["candidate_scope"] += 1
        if not ins:
            return self.reply_fail(c, ST_SCOPE, R_SCOPE, "denied_scope")
        if len(ins) > MAX_CANDIDATES:                  # 6b: the cap, on the scope-admitted list
            self.counts["cand_capped"] += len(ins) - MAX_CANDIDATES
            del ins[MAX_CANDIDATES:]
        kept, reasons = [], set()
        for a in ins:                                  # 6c: jumpbox-local (netlink), after the cap
            r = self.refusal(a, c.port)
            if r is None:
                kept.append(a)
            else:
                reasons.add(r)
                self.counts["candidate_" + REASON_NAMES[r]] += 1
        if not kept:
            r = R_LOCAL if reasons == {R_LOCAL} else R_SCOPE
            return self.reply_fail(c, ST_SCOPE, r, "denied_" + REASON_NAMES[r])
        c.cands, c.tried, c.outcome = kept, 0, None
        c.total_dl = now() + CONNECT_TOTAL_S
        self.next_attempt(c)

    def next_attempt(self, c):
        t = now()
        if c.tried >= len(c.cands):
            st = c.outcome if c.outcome is not None else ST_UNREACH
            return self.reply_fail(c, st, R_NONE, STATUS_NAMES[st])
        if t >= c.total_dl:
            self.counts["connect_budget_spent"] += 1
            return self.reply_fail(c, ST_TIMEOUT, R_NONE, "timeout")
        a = c.cands[c.tried]
        c.tried += 1
        r = self.refusal(a, c.port)                    # H1 again AT THE SYN: the local check asked now
        if self.refusing():                            # W5a + staleness LAST before the SYN (RN1 = R1)
            return self.reply_fail(c, ST_SCOPE, R_WINDOW, "window_at_syn")
        if r is not None:                              # the window outranks the candidate's own reason
            return self.reply_fail(c, ST_SCOPE, r, "denied_at_syn_" + REASON_NAMES[r])
        # no blocking syscall from refusing() to connect_ex: socket(),
        # setblocking(False) (an fcntl; Shielding S3) and a non-blocking connect_ex only (a slow netlink answer above is read
        # BEFORE the clock, Pentest RN1 = Shielding R1). GIL switches to a
        # resolver thread can still fall here (module docstring, step 7).
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
        s.setblocking(False)
        self.counts["connect_attempts"] += 1
        c.tgt, c.taddr, c.st = s, a, CONNECT
        c.deadline = min(t + CONNECT_ATTEMPT_S, c.total_dl)
        err = s.connect_ex((str(a), c.port))           # the checked numeric address itself (N4 a)
        if err in (0, errno.EINPROGRESS):
            return self.rearm(c)
        self.attempt_failed(c, outcome_of(err))

    def attempt_failed(self, c, outcome):
        self._drop_tgt(c, rst=True)
        c.outcome = outcome
        self.counts["attempt_" + STATUS_NAMES[outcome]] += 1
        self.next_attempt(c)

    def on_target(self, c, mask):
        if c.st == CONNECT:
            err = c.tgt.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            if err != 0:
                return self.attempt_failed(c, outcome_of(err))
            return self.connected(c)
        self.relay(c, mask, tgt_side=True)

    def connected(self, c):
        """Step 8: H1 again on what was connected, THEN, LAST, W5a and
        staleness, as at the SYN (Pentest PN5 = Shielding Q4): the OK is
        queued only on a window read taken after the netlink lookup, never
        on one taken up to NETLINK_S before it."""
        r = self.refusal(c.taddr, c.port)              # H1 again on the connected address
        if self.refusing():                            # W5a + staleness LAST before the OK (PN5 = Q4)
            return self.reply_fail(c, ST_SCOPE, R_WINDOW, "window_at_reply")
        if r is not None:
            return self.reply_fail(c, ST_SCOPE, r, "denied_at_reply")
        self.counts["relays_opened"] += 1
        c.t2c = bytearray(swr2(self.key, c.chal, c.fnonce, c.seq, ST_OK, R_NONE, c.taddr))
        c.st = RELAY
        self.rearm(c)

    # ── relay ──
    def relay(self, c, mask, tgt_side):
        src = c.tgt if tgt_side else c.sock
        inbuf, outbuf = (c.t2c, c.c2t) if tgt_side else (c.c2t, c.t2c)
        if mask & selectors.EVENT_WRITE and outbuf:
            try:
                n = src.send(outbuf)
                del outbuf[:n]
            except (BlockingIOError, InterruptedError):
                pass
            except OSError:
                return self.close(c, "relay_error", rst=True)
        if mask & selectors.EVENT_READ and len(inbuf) < BUF:
            try:
                b = src.recv(BUF - len(inbuf))
            except (BlockingIOError, InterruptedError):
                b = None
            except OSError:
                return self.close(c, "relay_error", rst=True)
            if b is not None:
                if b:
                    inbuf += b
                elif tgt_side:
                    c.t_eof = True
                else:
                    c.c_eof = True
        if c.c_eof and not c.c2t and not c.t_shut:
            c.t_shut = True
            try:
                c.tgt.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        if c.t_eof and not c.t2c and not c.c_shut:
            c.c_shut = True
            try:
                c.sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        if c.c_shut and c.t_shut:
            return self.close(c, "eof")
        self.rearm(c)

    # ── tick (Tier B) ──
    def guard(self, name, fn):
        """A timer-path exception never leaves the loop; it fails closed."""
        try:
            fn()
            return
        except Exception as e:
            k = "tick_error_" + name
            self.counts[k] += 1
            if self.counts[k] == 1:
                log("%s %s: %s" % (k, type(e).__name__, str(e)[:120]))
        try:
            if name == "exit":
                self.shutdown("tick_error")          # cannot bound its own life: end it
            else:
                self.window.known, self.window.state = False, "error"
                self.close_all("tick_error")
        except Exception:
            self.counts["tick_error_failclosed"] += 1
            self.stop = True

    def housekeeping(self):
        self.guard("window", self._hk_window)
        self.guard("deadlines", self._hk_deadlines)
        self.guard("exit", self._hk_exit)
        self.guard("timers", self._hk_timers)

    def _hk_window(self):
        boot, wall = now(), time.time()
        w = self.window
        exp = w.expired(boot, wall)
        stale = w.stale(boot)
        if exp or stale:
            if any(c.st in PENDING or c.st == RELAY for c in self.conns):
                self.close_all("window" if exp else "stale")
        view = (exp, stale, w.latched, w.state)
        if view != self.last_view:
            self.last_view = view
            self.emit({"type": "EVENT", "what": "window", "expired": exp, "stale": stale,
                       "latched": w.latched, "state": w.state})

    def _hk_deadlines(self):
        t = now()
        for c in list(self.conns):
            if c.closed or t < c.deadline:
                continue
            if c.st == FRAME:
                self.counts["frame_deadline"] += 1
                self.close(c, "frame_deadline")
            elif c.st == RESOLVE:
                self.counts["resolve_timeout"] += 1
                self.reply_fail(c, ST_NOADDR, R_RESOLVE, "resolve_timeout")
            elif c.st == CONNECT:
                self.attempt_failed(c, ST_TIMEOUT)
            elif c.st == DRAIN:
                self.close(c, "drained")

    def exit_due(self, boot):
        w = self.window
        ref = w.last_refresh if w.last_refresh is not None else self.started
        if boot >= ref + EXIT_STALE_S:
            return "stale_exit"
        if w.expired_at is not None and boot >= w.expired_at + END_GRACE_S:
            return "window_end"
        return None

    def _hk_exit(self):
        why = self.exit_due(now())
        if why is not None:
            self.shutdown(why)

    def _life(self, t):
        """The stale, exit and grace instants (boottime)."""
        w = self.window
        ref = w.last_refresh if w.last_refresh is not None else self.started
        life = [ref + EXIT_STALE_S]
        if w.last_refresh is not None and not w.stale(t):
            life.append(w.last_refresh + STALE_S)
        if w.expired_at is not None:
            life.append(w.expired_at + END_GRACE_S)
        return life

    def _hk_timers(self):
        w = self.window
        live = w.latched is None and w.known
        self.timers.arm("boot", w.boot_dl if live else None)
        self.timers.arm("wall", w.wall_dl if live else None)
        self.timers.arm("life", min(self._life(now())))

    def next_deadline(self, t):
        """Tick mode's select clamp (Pentest RN2): the earliest finite Tier B
        instant on the boottime clock, or None. Its members: the window's
        boottime deadline and its wall deadline (both only while the window
        is known and not latched), and the stale, exit and grace instants
        (_life, which omits the stale instant once it is stale).
        The wall deadline is converted at REALTIME, not at the high-water
        (Pentest PN2): the high-water only advances once realtime passes it,
        and a high-water at or past the deadline has already latched it (the
        handler that raised the high-water or lowered the deadline runs
        expired() before it returns), so while the member exists, realtime
        reaching the deadline is when the wall arm can fire. The realtime
        read here ALSO raises the high-water (Pentest PN6): a read at or past
        the wall deadline is therefore seen by the next housekeeping, which
        latches, even when realtime reads earlier again by then. A clock set
        back therefore moves the wake later (TICK_S and the boottime deadline
        still bound it), never into a run of short waits. A clock set forward
        BEFORE this read brings the wake nearer; one set forward DURING a
        wait is seen only at the wake, up to TICK_S later, as before RN2
        (root-only on the jumpbox; timerfd mode sees it at once through
        TFD_TIMER_CANCEL_ON_SET).
        An instant already passed is KEPT, not dropped (Shielding N1 =
        Pentest PN1), so one that passed after housekeeping read its clock
        gives a wait of 0, not TICK_S. A member found passed here is either
        ended by the next housekeeping (the boottime and wall deadlines by
        latching, after which they are no longer members; the exit and grace
        instants by exiting) or no longer passed at the next read (a refresh
        moves the exit instant later; the realtime clock set back in between
        moves the wall one). The spin Pentest PN6 measured (a realtime
        phase-locked to read past the deadline here and before it in
        housekeeping, 90,871 wakes) is closed by the high-water raise above,
        and the smoke's clamp.oscillating arm pins it; that is a claim about
        that clock, not a proof that no clock can make this loop spin."""
        w = self.window
        ds = self._life(t)
        if w.latched is None and w.known:
            ds.append(w.boot_dl)
            if w.wall_dl != INF:
                wn = time.time()
                w.wall_high(wn)          # Pentest PN6: this read raises the high-water too
                ds.append(t + (w.wall_dl - wn))
        ds = [d for d in ds if d < INF]
        return min(ds) if ds else None

    def tick_timeout(self):
        """Tick mode's select timeout: min(TICK_S, max(0, next_deadline -
        now)), or TICK_S when there is no instant. An Exception raised here
        falls back to TICK_S, the wait before RN2, and is counted
        clamp_error (Shielding N5), so it does not end the loop, and with it
        Tier B's reset path."""
        try:
            t = now()
            nd = self.next_deadline(t)
            return TICK_S if nd is None else min(TICK_S, max(0.0, nd - t))
        except Exception as e:                       # Shielding N5: never leaves the loop
            self.counts["clamp_error"] += 1
            if self.counts["clamp_error"] == 1:
                log("clamp_error %s: %s" % (type(e).__name__, str(e)[:120]))
            return TICK_S

    def on_timer(self, fd):
        what = self.timers.ready(fd)
        if what == "fired":
            self.counts["timer_fired_" + self.timers.name_of(fd)] += 1
        elif what == "cancelled":
            self.counts["clock_set"] += 1

    # ── start and stop ──
    def shutdown(self, why):
        if self.stopping is not None:
            return
        self.stopping, self.stop = why, True       # stop first: nothing re-registers now
        self.rc = {"stale_exit": 3, "window_end": 4, "tick_error": 5}.get(why, 0)
        for c in list(self.conns):
            self.close(c, "exit", rst=True)
        try:
            if not self.paused:
                self.sel.unregister(self.lsock)
            self.lsock.close()
        except (OSError, KeyError, ValueError, AttributeError):
            pass
        self.emit({"type": "BYE", "why": why, "counts": dict(sorted(self.counts.items()))})
        end = now() + 1.0
        while self.obuf and now() < end:
            try:
                n = os.write(1, self.obuf)
                del self.obuf[:n]
            except (BlockingIOError, InterruptedError):
                time.sleep(0.01)
            except OSError:
                break

    def hello(self):
        return {"type": "HELLO", "v": 2, "writer": "sw-tcp-helper", "pid": os.getpid(), "build": BUILD,
                "helper_nonce": HELPER_NONCE.hex(), "frames": "SWC2/SWT2/SWR2", "key": self.key is not None,
                "python": "%d.%d.%d" % sys.version_info[:3], "listen": "127.0.0.1:%d" % self.listen_port,
                "tier_b": self.timers.label, "boot_clock": BOOT_CLOCK_NAME,
                "stale_s": STALE_S, "exit_stale_s": EXIT_STALE_S, "end_grace_s": END_GRACE_S,
                "frame_s": FRAME_S, "resolve_budget_s": RESOLVE_BUDGET_S,
                "connect_attempt_s": CONNECT_ATTEMPT_S, "connect_total_s": CONNECT_TOTAL_S,
                "data_max": self.data_max, "data_max_code": DATA_MAX, "busy_max": BUSY_MAX,
                "preauth_max": PREAUTH_MAX, "nondumpable": _nondumpable(),
                "dns_threads": DNS_THREADS, "dns_queue_max": DNS_QUEUE_MAX, "dns_rate": DNS_RATE,
                "dns_burst": DNS_BURST, "nofile": list(self.nofile), "listen_frame": "refused_until_A3"}

    def serve(self, lsock):
        self.lsock = lsock
        self.sel.register(lsock, selectors.EVENT_READ, ("listen", None))
        wr, wk = socket.socketpair()
        wr.setblocking(False)
        wk.setblocking(False)
        self.resolver = Resolver(wk)
        sr, sw = socket.socketpair()
        sr.setblocking(False)
        sw.setblocking(False)
        signal.set_wakeup_fd(sw.fileno())
        self.sel.register(wr, selectors.EVENT_READ, ("wake", wr))
        self.sel.register(sr, selectors.EVENT_READ, ("wake", sr))

        def _sig(signum, _frame):
            self.sig = signum
        signal.signal(signal.SIGHUP, _sig)
        signal.signal(signal.SIGTERM, _sig)
        signal.signal(signal.SIGINT, _sig)
        signal.signal(signal.SIGPIPE, signal.SIG_IGN)
        for fd in self.timers.fds.values():
            self.sel.register(fd, selectors.EVENT_READ, ("timer", fd))
        os.set_blocking(0, False)
        os.set_blocking(1, False)
        self.sel.register(0, selectors.EVENT_READ, ("stdin", None))
        self.emit(self.hello())
        self.housekeeping()
        while not self.stop:
            timeout = TICK_S
            if not self.timers.fds:                  # tick mode: wake AT the next deadline (Pentest RN2)
                timeout = self.tick_timeout()
            try:
                events = self.sel.select(timeout)
            except InterruptedError:
                continue
            for key, mask in events:
                what, c = key.data
                try:
                    if what == "listen":
                        self.accept()
                    elif what == "stdin":
                        self.on_stdin()
                    elif what == "stdout":
                        self.flush_out()
                    elif what == "wake":
                        try:
                            c.recv(4096)
                        except OSError:
                            pass
                    elif what == "timer":
                        self.on_timer(c)
                    elif c.closed:
                        continue
                    elif what == "c":
                        if c.st == RELAY:
                            self.relay(c, mask, tgt_side=False)
                        else:
                            self.on_client(c, mask)
                    elif what == "t":
                        self.on_target(c, mask)
                except Exception as e:          # one bad connection never stops the helper
                    self.counts["handler_error"] += 1
                    log("handler %s %s: %s" % (what, type(e).__name__, str(e)[:120]))
                    if isinstance(c, Conn):
                        self.close(c, "handler_error", rst=True)
                if self.stop:
                    break
            if self.stop:
                break
            if self.sig is not None:
                self.shutdown({signal.SIGHUP: "sighup", signal.SIGTERM: "sigterm"}.get(self.sig, "sigint"))
                break
            for cid, res in self.resolver.results():
                try:
                    self.on_resolved(cid, res)
                except Exception as e:
                    self.counts["handler_error"] += 1
                    log("resolved %s: %s" % (type(e).__name__, str(e)[:120]))
            self.housekeeping()
        return self.rc


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    port = 0
    if argv:
        if len(argv) != 2 or argv[0] != "--listen" or not argv[1].startswith("tcp:127.0.0.1:"):
            sys.stderr.write("usage: sw-tcp-helper.py [--listen tcp:127.0.0.1:<port>]\n")
            return 2
        p = argv[1].rsplit(":", 1)[1]
        if not p.isdigit() or not 0 <= int(p) <= 65535:
            sys.stderr.write("sw-tcp-helper: bad port\n")
            return 2
        port = int(p)
    ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
    try:
        ls.bind(("127.0.0.1", port))
        ls.listen(1024)
    except OSError as e:
        sys.stdout.write(json.dumps({"type": "BYE", "why": "listen:%s" % type(e).__name__}) + "\n")
        sys.stdout.flush()
        return 2
    ls.setblocking(False)
    h = Helper(ls.getsockname()[1])
    return h.serve(ls)


if __name__ == "__main__":
    rc = main()
    try:
        sys.stdout.flush()
    except (OSError, ValueError):
        pass
    os._exit(rc)

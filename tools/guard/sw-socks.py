#!/usr/bin/env python3
"""
sw-socks.py -- the TCP-ONLY SOCKS front (s4e7 A2a; plan S4E7-A2-PLAN-SE.md
section 2 "Front (sw-socks), per connection", as amended by the Penetration
Tester's and Shielding's gates).

STANDALONE in this build: no unit, no `sw-guard apply` branch, no generator,
verify or watchdog wiring (installed by sw-manifest's install set, run by
nothing: Geiger N-6, resolved by the wiring). The TCP-ONLY refusal in
sw-guard, sw-guard-gen.py and sw-preflight stands (it is the safe state)
until the never-cut set lands.

What it is. A SOCKS5 server that exec's tools reach (proxychains, curl
--socks5h, msf Proxies). It never resolves a name and never opens an INET
connection of its own: every admitted request becomes ONE frame (SWT2) on a
fresh connection to the jumpbox helper, reached through the operator's ssh
Unix-socket local forward at the code-constant path FWD_SOCK, authenticated
under the session key sw-tunnel shares with that helper (H10). The helper
resolves, applies its own admission check to every candidate BEFORE any
connect (HELPER OBLIGATIONS H1, below), connects and only then replies
(SWR2); the front maps that
reply to a SOCKS5 code and, on success, relays bytes.

SOCKS5 CONNECT only (RFC 1928, method 0x00 "no auth"). No SOCKS4/4a (cut,
Pentest Q5: its own later item, fires when a named tool can neither speak
SOCKS5 nor run under proxychains). No transparent-redirect path and no
SO_ORIGINAL_DST handling (Pentest B1: an A2b opt-in at most).

Per connection, in this order (plan section 2, front; nothing is skipped):
  1. accept; a peer whose address is not `exec_peer` (exec's own address on
     its veth) is closed at once, before a byte is read, and counted
     `peer_refused` (Geiger N-1, the front's half; the kernel input drop on
     every non-exec-veth arrival is the generator's half). It is counted,
     never put in the ring: an outsider must not be able to evict the
     agent's refusals. At `max_conns` live connections the listener is
     paused, so new clients wait in the kernel backlog (never a false
     answer); each pause is counted `busy`.
  2. strict handshake against ONE total deadline (`handshake_s`, at most
     10 s, measured from accept and never reset by a read). Only
     protocol-bounded lengths are read, exactly (greeting <= 257 B, request
     <= 262 B); a byte past the request is never read before the reply.
  3. command and address type: BIND and UDP ASSOCIATE (and any other
     command) -> 0x07; IPv6 or unknown address type -> 0x08; RSV != 0, port 0
     or a bad name -> 0x01 (counted malformed); version != 5 -> closed, no
     reply. A greeting without method 0x00 -> 05 FF.
  4. `swwindow.evaluate(token, persist=False).expired` -> 0x02 reason window.
     The token is read fresh per request. A token that is missing,
     unreadable, unparseable, not a regular file, not root-owned, or group/
     world-writable is read as MISSING, i.e. EXPIRED, never ABSENT
     (Shielding B5).
  5. layer 1 (allow minus deny, plus infra TCP pairs, port-exact; plus a
     code-constant floor: 0/8, 127/8, 169.254/16, 224/4, 240/4 never pass)
     for address requests AND for IPv4 literals sent in name form, in every
     form inet_aton accepts ("127.1", "0x7f.0.0.1", "2130706433"; Pentest
     F10). A literal is then sent as address type 1, so the helper connects to
     exactly what was checked. `localhost` and `*.localhost` -> 0x02 reason
     local. Any other name gets a syntax check only (LDH plus underscore,
     labels 1-63, <= 253, ASCII); the front never resolves (A2.3). With no
     valid scope every request, name or address, gets 0x02 reason no_scope.
  6. the client socket is no longer read (early data stays in the kernel
     buffer, unparsed and unforwarded, until after the reply; A2.2).
  7. read TUNNEL_CRED (sw-tunnel's credential for the current helper; see
     read_cred): missing, unsafe or invalid -> 0x01 reason no_cred, nothing
     sent. Connect to FWD_SOCK. SO_PEERCRED on that connection must show
     uid == operator_uid AND pid == the credential's master_pid (Shielding
     Q4, Pentest F1); otherwise 0x01 reason impostor and 0 frames are sent.
     A missing or refusing socket -> 0x01 reason no_tunnel; a full helper
     backlog -> 0x01 reason helper_busy.
  8. read the helper's SWC2 challenge; its helper nonce must be the
     credential's (FL9), else 0x01 reason helper_nonce and the request is
     never sent. The helper nonce is PUBLIC (Pentest F-B = Shielding
     FL-5): the helper sends SWC2 to every connection it accepts, so any
     jumpbox account that can reach its port while it lives learns it. The
     check therefore keeps the request (its target included) only from a
     listener that never talked to the live helper; a listener that did,
     and then holds the port after the helper exits, receives the request
     frame. It still cannot forge a reply (the reply MAC). What keeps the
     request from it is that the forward never outlives the helper
     (sw-tunnel's teardown and its PR_SET_PDEATHSIG on the master). Send ONE SWT2 frame built from the parsed values (never
     relayed client bytes; F10) and MACed (H10), await SWR2 for at most
     `reply_s` (<= 10 s) from connect, verify its MAC (else 0x01 reason
     helper_auth), map it, re-check the window and layer 1 (for a name, on
     the address the helper reports it connected to), reply, relay. Failure
     replies carry BND 0.0.0.0:0, never a resolved address (F11).

Relays: 16 KiB per direction, reads paused while a buffer is full; half-close
is propagated; no idle timeout (shells are legitimate).

Scope reload (Pentest B2, front half): the scope file is polled every
`poll_s`; on any change layer 1 is re-applied to every open relay and to every
request waiting on the helper, and each failing one is closed, reason
scope_changed. An invalid or unsafe scope file is NO scope: everything is
refused and every relay closes. ANY exception while reading or parsing
scope.json (RecursionError from deep nesting, MemoryError, anything) makes
the scope `invalid`, and any exception while reading the window token makes
it MISSING (expired). Every timer-path function (window, scope poll,
deadlines, status) runs under a guard that counts `tick_error_<name>` and
fails closed (scope -> `error`, window -> expired), so no timer path can
kill the front (Pentest F1 = Shielding FL3).

Tier B (s4e3 W3, as the runner and the sink do it): swwindow.Timers on the
process's own selector plus a 1 s tick. While the window is expired every
request is refused and every relay and pending request is closed. There is NO
config key, environment variable or flag that disables Tier B (Shielding B7):
the config is key-closed and this file reads no environment. A test that needs
Tier B off mutates its own scratch copy of this file.

Status (Pentest F8, SB1, SB2): `status` is JSON, rewritten atomically every
STATUS_S (0.5 s) WHETHER OR NOT ANYTHING CHANGED. It is a LIVENESS signal:
  pid      this process (in the writer's pid namespace)
  beat     an integer that rises by one on every write, from 1
  t        wall time of the write, epoch seconds (float); `updated` is the
           same instant as UTC text
  state    "listening" while serving, "stopped" on a clean exit
CONSUMER CONTRACT (verify, the watchdog, the agent's status reader): the
front is `front=down` when the file is missing or unparseable, when
now - t > 3 s (or, for a consumer that will not compare clocks, when `beat`
has not risen across two reads >= 3 s apart), when `pid` is not a live
process (absent, or a zombie), or when `state` is not "listening". Anything
else is `front=up`. A hung front (SIGSTOP, a blocked syscall) and a dead one
both read down within 3 s of their last write.
The status also carries the window and scope state and counters, and the
GUARD-REFUSAL RING: a bounded ring (RING_MAX) of recent `{t, dst, code,
reason}` entries for the refusals and closes this guard made: window, scope,
local, no_scope, scope_changed, impostor, no_tunnel, every helper_* and
helper-side refusal (scope_denied, busy), malformed, method, command, atype.
TARGET OUTCOMES (the target said no: refused, unreachable, timeout,
no_address) never enter that ring; they are counted only, under
`targets` and `counts`. So a scan's closed ports cannot evict a scope
refusal: through proxychains every refusal looks like a closed port, and
this ring is the agent's only way to tell them apart. A name in `dst` is
kept whole (at most 253 characters; Pentest F2).

Config (one JSON file, root-written, root-owned, not group/world-writable,
key-closed; anything else and the front refuses to start):
  listen        "a.b.c.d:port" (exec's host-side link address; 0.0.0.0 refused)
  exec_peer     "a.b.c.d": exec's own address on its veth (the only peer
                served; Geiger N-1), from sw-ns.py's contract, written by apply
  scope         path of scope.json (format below)
  window_token  path of the window token (/run/swarnam/window.json)
  status        path of the status file this process writes
  operator_uid  int: the uid the forward's listener, and TUNNEL_CRED, must have
  max_conns     int, default 512 (clamped to what RLIMIT_NOFILE allows,
                reported as max_conns_effective)
  poll_s        scope poll interval, default 1.0, clamped to [0.2, 5]
  handshake_s   default 10, clamped to (0, 10]: a config can shorten it only
  reply_s       default 10, clamped to (0, 10]: likewise
The ssh master's pid is NOT in this config (s4e8 W2): it is in TUNNEL_CRED,
which sw-tunnel rewrites for every helper it starts, so a fresh master
(after an extend or a restart) needs no new config (Shielding FL6 d). The
operator's uid stays root-written here and is what TUNNEL_CRED's owner and
the forward's listener are checked against. The socket and credential PATHS
are code constants, never read from any file (Shielding, read_untrusted
uses).

scope.json (root-written, root-owned 0644; key-closed; one malformed entry
rejects the whole file):
  {"v": 1, "gen_id": "<1-64 printable>", "allow": ["a.b.c.d/n", ...],
   "deny": ["a.b.c.d/n", ...], "infra_tcp": ["a.b.c.d:port", ...],
   "ruleset_sha": "<optional, <= 128>"}
  admitted(a, p) := a not in FLOOR and a not in deny and
                    (a in allow or (a, p) in infra_tcp)

══════════════════ DATA-CONNECTION FRAMES (authoritative spec) ══════════════
This section is THE specification the jumpbox helper (sw-tcp-helper.py) is
built against. One challenge, one request frame and one reply frame per data
connection; after an OK reply the connection is a plain byte relay in both
directions. All integers are unsigned, big-endian (network order).
Version 2 (s4e8 W2; Pentest L1 authenticated frames, Shielding FL9's
per-helper nonce). Version 1 (SWT1/SWR1, no challenge, no MAC) is RETIRED:
under H5 an SWT1 or SWR1 is an unknown magic on either side.
K is the 32-byte session key sw-tunnel generates for each helper it starts
and gives to the helper (KEY over its stdin) and to this front (TUNNEL_CRED).
MAC(x) = HMAC-SHA256(K, x) truncated to 16 bytes.

SWC2, helper -> front, sent by the helper immediately on accept:
  off size field
   0   4   magic         b"SWC2"
   4  16   helper_nonce  fixed for the helper's life (FL9); this front
                         requires it to equal TUNNEL_CRED's helper_nonce
  20  16   conn_nonce    fresh random bytes for THIS connection
  Total: 36 bytes. Call these 36 bytes CHAL.

SWT2, front -> helper, sent once, after CHAL:
  off size field
   0   4   magic   b"SWT2"
   4   4   seq     u32, the front's request number (echoed in SWR2)
   8  16   fnonce  fresh random bytes chosen by the front for this request
  24   1   atype   1 = IPv4 address, 3 = domain name
                   (0xF0 reserved for the F9 no-connect PROBE; never sent by
                   this build; every other value is malformed)
  25   1   alen    atype 1: exactly 4; atype 3: 1..253
  26 alen  addr    atype 1: 4 address bytes; atype 3: ASCII name, LDH plus
                   underscore, dot-separated labels of 1..63, no trailing dot,
                   never an IPv4 literal (those are sent as atype 1)
  26+alen 2 port   1..65535
  28+alen 16 mac   MAC("swarnam-l1-req\0" || CHAL || bytes 0..27+alen)
  Total: 48 bytes (atype 1) or 45+alen..297 bytes (atype 3). The helper reads
  EXACTLY this many bytes (Pentest F3) under its frame deadline; anything
  else, and any frame whose mac does not verify under K over THIS
  connection's CHAL, is malformed and the connection is closed without a
  reply. Control verbs never appear on a data connection.

SWR2, helper -> front, sent once, after the helper has resolved, checked
every candidate under H1 and connected (or failed to):
  off size field
   0   4   magic     b"SWR2"
   4   4   seq       u32, equal to the request's seq
   8   1   status    see table
   9   1   reason    see table (informational; carried into the front's ring)
  10   4   resolved  IPv4 the helper CONNECTED to when status = 0 (non-zero,
                     equal to the requested address for atype 1);
                     0.0.0.0 for every other status (F11)
  14  16   mac       MAC("swarnam-l1-rep\0" || CHAL || fnonce || bytes 0..13)
  Total: 30 bytes. Bytes after the 30th are target data (relay). A reply
  whose mac does not verify is 0x01 reason helper_auth, and nothing in it is
  used.
What the frames buy (H10): a peer without K gets no service from the helper
(a co-tenant on the jumpbox that reaches its loopback port), and cannot make
this front accept a reply (a listener that takes the helper's port after it
exits). They do NOT keep the request's target from such a listener if it
learned the helper nonce (public, step 8) and the forward outlived the
helper; that case is closed only by the forward not outliving the helper. A request replayed on another connection fails, since the helper's
conn_nonce differs; a reply replayed to another request fails, since the
front's fnonce differs.

status  name          SOCKS5 reply the front sends
  0     ok            0x00 (BND = resolved:port)
  1     refused       0x05
  2     unreachable   0x04
  3     timeout       0x06
  4     scope_denied  0x02
  5     busy          0x01
  6     no_address    0x04 (name has no A record; AAAA-only included)
  other (malformed)   0x01, counted helper_proto
Front-side outcomes with no frame or no valid reply: no credential, tunnel
missing, helper backlog full, impostor listener, a challenge with another
helper nonce, helper EOF, bad magic, seq mismatch, a MAC that does not
verify, OK with a resolved address of 0.0.0.0 or != the requested address ->
0x01; no SWR2 within reply_s -> 0x01 reason helper_timeout; OK whose
resolved address fails the front's layer 1 -> 0x02 reason scope.

reason  name
  0     none
  1     window          (W5a: expired before anything was done)
  2     scope           (every resolved or requested address outside scope)
  3     no_scope        (no SCOPE frame received yet; Pentest F4)
  4     local           (an address local to the jumpbox; Pentest F2)
  5     malformed
  6     rate            (resolver pool or rate cap)
  7     resolve         (resolver error other than no record)
  8     scope_changed   (reserved: relay closes, never in an SWR2)
  other values are shown as "r<n>" in a ring entry and are COUNTED under one
  key, "<status>/r_other" (Pentest F3), so a helper cannot grow the counts.

PAIRING (Pentest N2; NORMATIVE for the helper, ENFORCED by this front in
reply()). The ring is classified by status, so a guard reason under a target
status would be count-only and never seen. Therefore:
  reasons 1-4 (window, scope, no_scope, local) are legal ONLY with status 4
                 scope_denied;
  reason 6 (rate) is legal ONLY with status 5 busy;
  reasons 5 (malformed) and 8 (scope_changed) never appear in an SWR2 (a
                 malformed frame is closed without a reply; scope_changed is
                 a close, never a reply).
An SWR2 that breaks any of these, including status 0 with reason 1-4, is
`helper_proto`: 0x01, counted, and in the ring. Reason 0, reason 7 and the
reasons no table names keep the rules above (r<n>, r_other) under any status
the table allows them with.

HELPER OBLIGATIONS (NORMATIVE; Pentest SB3 = Shielding FL1). sw-tcp-helper.py
is built to these, and its smoke arms each of them. "Must" is binding.
 H1 Predicate (FL1 a). The helper's admission predicate is EXACTLY the
    front's admitted(a, p) above: the same code-constant FLOOR (0/8, 127/8,
    169.254/16, 224/4, 240/4; a constant in the helper's own code, never read
    from scope, config or the network), the same allow/deny/infra_tcp
    semantics, PLUS a jumpbox-local check (Pentest F2): an address assigned
    to any of the jumpbox's own interfaces is refused, reason local. It must
    be applied to every atype-1 request and to EVERY candidate a name
    resolves to, and it must be applied BEFORE ANY connect(): the helper
    never sends so much as a SYN to an address that fails it. A name with no
    admitted candidate gets status 4 scope_denied and the helper connects to
    nothing: reason scope when no candidate passed the FLOOR and the scope
    lists; reason local when the scope-admitted list was non-empty and every
    capped member of it failed the local check. The helper connects only to
    an admitted candidate and reports, in `resolved`, the one it connected
    to.
    - The jumpbox-local check is EVALUATED PER REQUEST, at the time of the
      check (Pentest F2, N4 c): an address assigned after the helper started
      (a docker bridge, a second NIC) is refused from the next request on.
      It is never a set captured at startup.
    - The helper connects to THE CHECKED ADDRESS ITSELF, as a numeric IPv4
      address (Pentest N4 a). The name is never handed to a second
      resolution (no create_connection((name, port)), no connect by name),
      so a resolver that answers differently the second time cannot move
      the connect off the checked address.
    - Precedence (Pentest N4 d, as amended by Shielding N6 and Pentest Part
      B ruling 1): for each candidate the FIRST failing check, in the order
      FLOOR, then deny/allow/infra_tcp, then jumpbox-local, names that
      candidate's reason: FLOOR gives scope, the scope lists give scope,
      local gives local. The first two are pure; the local check is asked
      only for an address that passed them, so jumpbox locality is never
      disclosed for an out-of-scope address. So an address that is both
      floor and local (127.0.1.1) is reason scope; an out-of-scope or
      deny-listed address that is local is reason scope; an in-scope
      address that is local is reason local. The same order holds at every
      check: before the connect, at the SYN, after the connect, and on a
      scope change.
    - Truncation (Pentest Part B ruling 2, FILTER-FIRST): a name's answers
      are deduplicated and at most 256 distinct ones are kept (the rest are
      never candidates); the FLOOR and the scope lists run on every kept
      answer; then at most 16 SCOPE-ADMITTED candidates are kept, in answer
      order, and only those are given the local check and connected. Answer
      order is the helper's getaddrinfo order: the order after its libc's
      destination-address sort (RFC 3484/6724 on glibc), which need not be
      the order on the wire, so the first 256 are the first 256 distinct
      answers in that order (Pentest PN4). So an in-scope answer among the first 256 is never lost behind
      out-of-scope ones; one past the 256th distinct answer is dropped,
      unseen.
    - At the SYN the window (H6 a) is checked LAST, after H1, immediately
      before the connect, and outranks the candidate's own reason. After
      the connect it is checked last again, after H1 on the connected
      address, before the OK reply is queued (Pentest PN5 = Shielding Q4).
 H2 The front's re-check is defence in depth ONLY (FL1 b). The front
    re-applies layer 1 to the reported `resolved` address, but it cannot see
    the jumpbox leg. It catches a BUGGY helper (one that reports what it
    connected to, where that fails the front's predicate); it does NOT
    contain a LYING helper: one that connects off-scope and reports an
    in-scope address is invisible to the front (Shielding probe D). H1 in the
    helper is the control; a front PASS says nothing about the helper.
 H3 Numeric-looking names, reserved atypes (FL1 c). This front sends every
    string ITS inet_aton reads as IPv4 as atype 1. The helper must still
    treat an atype-3 name that the HELPER'S OWN libc parses as numeric
    (inet_aton, or getaddrinfo with AI_NUMERICHOST) as that address: H1 is
    applied to the parsed address, and the name is never handed to a
    resolver that could read it differently. atype 0xF0 is MALFORMED (closed,
    no reply) until the PROBE frame (F9) is specified and built; every atype
    other than 1 and 3 is malformed likewise.
 H4 Closes and deadlines (FL1 d). The helper must read the whole SWT2 within
    a 2 s frame deadline from accept, else close without a reply (it is also
    the helper's pre-auth deadline, Pentest F-C). It must
    FULLY close the data connection and its target leg on window expiry, on
    a scope change whose new scope fails the connected (address, port) under
    H1, and when its own window or scope knowledge goes stale (the bound is
    H7's 120 s). No SWR2 ever follows the first: a close is the only later
    signal.
 H5 Versioning (FL1 e). The magic IS the version. A frame never changes
    shape under its magic; any new field means a new magic, and a frame with
    an unknown magic is malformed on either side: closed, never parsed by
    guesswork. Version 2 (SWC2/SWT2/SWR2) added the nonces and MACs; the
    version-1 magics SWT1/SWR1 are retired and are unknown magics now.
 H6 New requests are refused BEFORE resolving (Shielding re-check gap 1).
    H4 closes what is open; this governs what is new. Every new request is
    answered status 4 scope_denied, BEFORE any resolution and before any
    connect, when the helper
      (a) reads its window as expired, or is stale (H7): reason window. The
          window is expired when no WINDOW frame has been received yet, when
          the last one had a missing or unknown state or was malformed (an
          unknown state is EXPIRED, never open; Shielding B5), when it is
          CLOSED, or when either derived deadline has passed. The window is
          checked FIRST, so with neither window nor scope the reason is
          window;
      (b) has no valid scope: none received yet, or the last SCOPE frame was
          rejected (a rejected SCOPE is NO scope, as an invalid scope.json is
          here; the previous scope is never kept): reason no_scope.
    A helper that keeps using its last good scope, or applies the window to
    open connections only, fails open. The jumpbox-local check (H1) is
    evaluated per request.
 H7 Staleness, a stated bound (operator ruling G1 = C; Shielding Q9 and B3,
    Pentest B3). All three numbers are code constants of the helper; no
    knob, environment variable or config key changes or disables them.
      120 s with no valid WINDOW refresh: the helper closes every relay and
          every request still waiting on it, and refuses new requests
          (reason window). A fresh valid WINDOW frame REOPENS it, unless the
          window is CLOSED: a CLOSED window, or one whose deadline passed,
          never reopens for the helper's life.
      900 s (15 min) after the last valid refresh (after start, when none
          came), the helper EXITS.
      30 s after its window expired or was pushed CLOSED, the helper EXITS
          (window end plus grace), whichever exit comes first.
    Stdin EOF or SIGHUP closes everything and exits at once.
 H8 IPv4 only (Shielding re-check gap 3, Pentest N4 b). Names are resolved
    for AF_INET only (A records). The helper never connects to a non-IPv4
    candidate: an IPv6 result, an IPv4-mapped IPv6 address (::ffff:a.b.c.d)
    and a NAT64 address (64:ff9b::/96) are never connect targets. (Where the
    resolver itself returns an IPv4 address for such an entry, as glibc's
    files backend does for ::ffff:a.b.c.d and ::1, that IPv4 address is a
    candidate like any other and H1 checks it.) A name with no IPv4
    candidate is status 6 no_address.
 H9 Time budget below `reply_s` (Shielding re-check gap 4, Pentest B4). The
    helper's per-attempt connect timeout is 1.5 s, its total connect time per
    request 4.5 s, and its resolution budget 3 s, so its whole time on one
    request stays under 8 s, below this front's REPLY_S_MAX (10 s). A
    filtered port therefore comes back as status 3 timeout (a target
    outcome: counted, never in the guard ring), not as this front's
    helper_timeout (a guard entry), and a scan of filtered ports cannot
    flood the ring. A wiring step must not shorten `reply_s` below 8 s.
    When a name's admitted candidates all fail, the reply carries the last
    attempted candidate's outcome; candidates left untried when the total
    budget runs out give status 3 timeout.
 H10 Authentication (Pentest L1, Shielding FL9). The helper takes the
    session key ONLY from its control channel (stdin, the operator's ssh),
    never from argv, the environment or a file, and never echoes it. It sends
    SWC2 at once on every accept, with a fresh conn_nonce per connection, and
    acts on NOTHING in a request (no window answer, no resolution, no
    connect, no busy reply) before the request's mac verifies over that
    connection's CHAL; without a key, every request is malformed. Every reply
    carries the mac above. L1 does NOT cure Geiger N-1: this front MACs any
    request it admits, so who may ask is decided at the front (exec_peer) and
    by the kernel, never by the key.

Value-free: no addresses, hostnames or tokens.
"""

import collections
import errno
import hashlib
import hmac
import ipaddress
import json
import os
import re
import resource
import selectors
import signal
import socket
import stat
import struct
import sys
import time

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, HERE)
import swwindow as W  # noqa: E402

# The forward is a CODE CONSTANT (Shielding Q4 / Pentest F1). Never read it
# from a file another uid can write, and never from the config.
FWD_SOCK = "/run/swarnam-tcp/fwd.sock"
# sw-tunnel's credential for THIS helper (Pentest L1, Shielding FL9): the
# session key, the master's pid and the helper's nonce. A code constant beside
# FWD_SOCK, never read from the config or any other file.
TUNNEL_CRED = os.path.join(os.path.dirname(FWD_SOCK), "tunnel.json")
CRED_MAX = 4096
ROOT_UID = 0                 # owner of the config, the token and scope.json
HANDSHAKE_S_MAX = 10.0
REPLY_S_MAX = 10.0
MAX_CONNS_DEFAULT = 512
BUF = 16384                  # per direction, per relay
DRAIN_S = 2.0                # after a failure reply: discard, then close
DRAIN_MAX = 65536
RING_MAX = 32
STATUS_S = 0.5               # status heartbeat period (written even when idle)
# The target said no: counted only, never in the guard-refusal ring (SB1).
TARGET_OUTCOMES = frozenset(("refused", "unreachable", "timeout", "no_address"))
CFG_MAX = 65536
SCOPE_MAX = 1 << 20
SCOPE_ENTRIES_MAX = 65536
TICK_S = 0.1
FLOOR = tuple(ipaddress.IPv4Network(n) for n in
              ("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4"))

CFG_KEYS = {"listen", "exec_peer", "scope", "window_token", "status", "operator_uid",
            "max_conns", "poll_s", "handshake_s", "reply_s"}
CFG_REQUIRED = {"listen", "exec_peer", "scope", "window_token", "status", "operator_uid"}
CRED_KEYS = {"v", "key", "master_pid", "helper_nonce"}
SCOPE_KEYS = {"v", "gen_id", "allow", "deny", "infra_tcp", "ruleset_sha"}
SCOPE_REQUIRED = {"v", "gen_id", "allow", "deny", "infra_tcp"}

# H5: the magic IS the version. SWT1/SWR1 are retired (an SWR1 reply is
# helper_proto); L1 + FL9 frames are SWC2 (challenge), SWT2, SWR2.
C_MAGIC, T_MAGIC, R_MAGIC = b"SWC2", b"SWT2", b"SWR2"
NONCE_LEN, MAC_LEN, KEY_LEN = 16, 16, 32
C_LEN = 4 + 2 * NONCE_LEN
R_LEN = 14 + MAC_LEN
L_REQ, L_REP = b"swarnam-l1-req\0", b"swarnam-l1-rep\0"
ST_OK, ST_REFUSED, ST_UNREACH, ST_TIMEOUT, ST_SCOPE, ST_BUSY, ST_NOADDR = range(7)
STATUS_TO_SOCKS = {ST_OK: 0x00, ST_REFUSED: 0x05, ST_UNREACH: 0x04, ST_TIMEOUT: 0x06,
                   ST_SCOPE: 0x02, ST_BUSY: 0x01, ST_NOADDR: 0x04}
STATUS_NAMES = {ST_OK: "ok", ST_REFUSED: "refused", ST_UNREACH: "unreachable",
                ST_TIMEOUT: "timeout", ST_SCOPE: "scope_denied", ST_BUSY: "busy",
                ST_NOADDR: "no_address"}
REASONS = {0: "none", 1: "window", 2: "scope", 3: "no_scope", 4: "local", 5: "malformed",
           6: "rate", 7: "resolve", 8: "scope_changed"}
# PAIRING (Pentest N2, module docstring): guard reasons ride on scope_denied
# only, rate on busy only; malformed and scope_changed never in an SWR2.
GUARD_REASONS = frozenset((1, 2, 3, 4))
NEVER_IN_SWR1 = frozenset((5, 8))


def pairing_ok(status, reason):
    if reason in NEVER_IN_SWR1:
        return False
    if reason in GUARD_REASONS:
        return status == ST_SCOPE
    if reason == 6:
        return status == ST_BUSY
    return True

# connection states
GREET1, GREET2, REQ1, REQ_V4, REQ_NLEN, REQ_NAME, FWD, RELAY, DRAIN, FWD_CHAL = range(10)
HANDSHAKE = (GREET1, GREET2, REQ1, REQ_V4, REQ_NLEN, REQ_NAME)
WAITING = (FWD_CHAL, FWD)              # a request waiting on the helper
LDH = set(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")


class ConfigError(Exception):
    pass


def log(msg):
    sys.stderr.write("sw-socks: %s\n" % msg)
    sys.stderr.flush()


def utc():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


# ───────────────────────── root-owned inputs ──────────────────────────────

def read_root_file(path, cap):
    """Bytes of a file only root may have written: regular, no symlink at the
    last component, owner ROOT_UID, not group- or world-writable, <= cap.
    Raises OSError or ValueError (the caller decides what failure means)."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("not_regular")
        if st.st_uid != ROOT_UID:
            raise ValueError("not_root_owned")
        if st.st_mode & 0o022:
            raise ValueError("writable_by_others")
        data = os.read(fd, cap + 1)
        if len(data) > cap:
            raise ValueError("too_large")
        return data, st
    finally:
        os.close(fd)


def read_token_checked(path):
    """The window token through swwindow.read_token, or None. None means
    MISSING to swwindow.evaluate, i.e. EXPIRED (Shielding B5): a token that is
    unreadable, missing, unparseable, not regular, not root-owned or
    writable by others is never read as ABSENT. The file is identified
    (dev, ino) before and after read_token, so a swap between the owner check
    and the parse also reads as MISSING."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_uid != ROOT_UID or st.st_mode & 0o022:
        return None
    tok = W.read_token(path=path)
    try:
        st2 = os.lstat(path)
    except OSError:
        return None
    if (st2.st_dev, st2.st_ino, st2.st_uid) != (st.st_dev, st.st_ino, ROOT_UID) or st2.st_mode & 0o022:
        return None
    return tok


def _intval(v, name, lo, hi):
    if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
        raise ConfigError("%s must be an integer in %d..%d" % (name, lo, hi))
    return v


def _numval(v, name):
    if isinstance(v, bool) or not isinstance(v, (int, float)) or v != v:
        raise ConfigError("%s must be a number" % name)
    return float(v)


def load_config(path):
    try:
        raw, _st = read_root_file(path, CFG_MAX)
        d = json.loads(raw.decode("ascii"))
    except (OSError, ValueError, UnicodeDecodeError) as e:
        raise ConfigError("unreadable:%s" % (e.args[0] if isinstance(e, ValueError) and e.args
                                            else type(e).__name__))
    except Exception as e:                     # RecursionError, MemoryError: refuse to start
        raise ConfigError("unreadable:%s" % type(e).__name__)
    if not isinstance(d, dict):
        raise ConfigError("not_an_object")
    extra = set(d) - CFG_KEYS
    if extra:
        raise ConfigError("unknown_key:%s" % sorted(extra)[0][:40])
    missing = CFG_REQUIRED - set(d)
    if missing:
        raise ConfigError("missing_key:%s" % sorted(missing)[0])
    host, _, port = str(d["listen"]).rpartition(":")
    try:
        la = ipaddress.IPv4Address(host)
        if not re.fullmatch(r"[0-9]{1,5}", port):
            raise ValueError(port)
        lp = int(port)
    except ValueError:
        raise ConfigError("listen must be a.b.c.d:port")
    if la.is_unspecified or not 1 <= lp <= 65535:
        raise ConfigError("listen must name one address and a port 1..65535")
    try:
        ep = ipaddress.IPv4Address(d["exec_peer"]) if isinstance(d["exec_peer"], str) else None
    except ValueError:
        ep = None
    if ep is None or ep.is_unspecified or ep.is_multicast:
        raise ConfigError("exec_peer must be exec's one IPv4 address on its veth")
    for k in ("scope", "window_token", "status"):
        if not isinstance(d[k], str) or not os.path.isabs(d[k]):
            raise ConfigError("%s must be an absolute path" % k)
    cfg = {
        "listen": (str(la), lp), "exec_peer": str(ep),
        "scope": d["scope"], "window_token": d["window_token"], "status": d["status"],
        "operator_uid": _intval(d["operator_uid"], "operator_uid", 0, 2 ** 32 - 2),
        "max_conns": _intval(d.get("max_conns", MAX_CONNS_DEFAULT), "max_conns", 1, 65536),
        "poll_s": min(5.0, max(0.2, _numval(d.get("poll_s", 1.0), "poll_s"))),
    }
    for k, mx in (("handshake_s", HANDSHAKE_S_MAX), ("reply_s", REPLY_S_MAX)):
        v = _numval(d.get(k, mx), k)
        if v <= 0:
            raise ConfigError("%s must be > 0" % k)
        cfg[k] = min(mx, v)                    # a config may shorten, never lengthen
    return cfg


def read_cred(operator_uid):
    """sw-tunnel's credential for the current helper, read fresh for each
    request (a new helper after an extend or a restart is picked up at once):
    {"v":1, "key":"<64 hex>", "master_pid":<int>, "helper_nonce":"<32 hex>"},
    key-closed. TUNNEL_CRED must be a regular file, no symlink at the last
    component, owned by operator_uid, mode 0600 or 0640 (group swtcp through
    the setgid directory), at most CRED_MAX. Raises ValueError(reason)."""
    try:
        fd = os.open(TUNNEL_CRED, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        raise ValueError("missing")
    except OSError:
        raise ValueError("unreadable")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != operator_uid or stat.S_IMODE(st.st_mode) not in (0o600, 0o640):
            raise ValueError("unsafe")
        raw = os.read(fd, CRED_MAX + 1)
    finally:
        os.close(fd)
    try:
        d = json.loads(raw.decode("ascii")) if len(raw) <= CRED_MAX else None
    except Exception:
        d = None
    hexd = "0123456789abcdef"
    if (not isinstance(d, dict) or set(d) != CRED_KEYS or d["v"] != 1 or isinstance(d["v"], bool)
            or not isinstance(d["key"], str) or len(d["key"]) != 2 * KEY_LEN or any(c not in hexd for c in d["key"])
            or not isinstance(d["helper_nonce"], str) or len(d["helper_nonce"]) != 2 * NONCE_LEN
            or any(c not in hexd for c in d["helper_nonce"])
            or not isinstance(d["master_pid"], int) or isinstance(d["master_pid"], bool)
            or not 2 <= d["master_pid"] <= 2 ** 22):
        raise ValueError("invalid")
    return {"key": bytes.fromhex(d["key"]), "master_pid": d["master_pid"],
            "helper_nonce": bytes.fromhex(d["helper_nonce"])}


def mac16(key, *parts):
    return hmac.new(key, b"".join(parts), hashlib.sha256).digest()[:MAC_LEN]


# ─────────────────────────────── scope ────────────────────────────────────

class Scope:
    def __init__(self, gen_id, allow, deny, infra):
        self.gen_id, self.allow, self.deny, self.infra = gen_id, allow, deny, infra

    def admits(self, a, port):
        if any(a in n for n in FLOOR) or any(a in n for n in self.deny):
            return False
        return any(a in n for n in self.allow) or (a, port) in self.infra


def parse_scope(raw):
    d = json.loads(raw.decode("ascii"))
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


# ─────────────────────────────── names ────────────────────────────────────

def name_check(b):
    """(kind, value): ('v4', IPv4Address) for any IPv4 literal inet_aton
    accepts (with or without a trailing dot), ('local', name), ('name', str
    without trailing dot), or ('bad', None)."""
    if not 1 <= len(b) <= 254 or not all(c in LDH or c == 0x2E for c in b):
        return "bad", None
    s = b.decode("ascii")
    n = s[:-1] if s.endswith(".") else s
    if not n or len(n) > 253:
        return "bad", None
    try:
        return "v4", ipaddress.IPv4Address(socket.inet_aton(n))
    except OSError:
        pass
    for lab in n.split("."):
        if not 1 <= len(lab) <= 63 or lab[0] == "-" or lab[-1] == "-":
            return "bad", None
    low = n.lower()
    if low == "localhost" or low.endswith(".localhost"):
        return "local", n
    return "name", n


def build_frame(key, chal, fnonce, seq, addr=None, name=None, port=0):
    """SWT2 from parsed values only (F10), MACed over L_REQ, the helper's
    challenge and the frame (L1)."""
    if addr is not None:
        body = T_MAGIC + struct.pack(">I", seq) + fnonce + bytes((1, 4)) + addr.packed + struct.pack(">H", port)
    else:
        nb = name.encode("ascii")
        body = T_MAGIC + struct.pack(">I", seq) + fnonce + bytes((3, len(nb))) + nb + struct.pack(">H", port)
    return body + mac16(key, L_REQ, chal, body)


def socks_reply(code, addr=None, port=0):
    a = addr.packed if addr is not None else b"\0\0\0\0"
    return bytes((5, code, 0, 1)) + a + struct.pack(">H", port if addr is not None else 0)


# ─────────────────────────────── server ───────────────────────────────────

class Conn:
    __slots__ = ("sock", "fwd", "st", "buf", "need", "deadline", "seq", "dst", "addr", "name",
                 "port", "c2f", "f2c", "cout", "fout", "rbuf", "c_eof", "f_eof", "f_shut",
                 "c_shut", "shut_after", "drained", "closed", "masks", "cred", "chal", "fnonce")

    def __init__(self, sock, deadline):
        self.sock, self.fwd, self.st = sock, None, GREET1
        self.buf, self.need, self.deadline = bytearray(), 2, deadline
        self.seq, self.dst, self.addr, self.name, self.port = 0, "?", None, None, 0
        self.c2f, self.f2c, self.cout, self.fout, self.rbuf = (bytearray(), bytearray(),
                                                                bytearray(), bytearray(), bytearray())
        self.c_eof = self.f_eof = self.f_shut = self.c_shut = self.shut_after = False
        self.drained, self.closed, self.masks = 0, False, {}
        self.cred = self.chal = self.fnonce = None


class Front:
    def __init__(self, cfg):
        self.cfg = cfg
        self.sel = selectors.DefaultSelector()
        self.conns = set()
        self.seq = 0
        self.stop = False
        self.ring = collections.deque(maxlen=RING_MAX)      # guard refusals only (SB1)
        self.counts = collections.Counter()
        self.targets = collections.Counter()                 # target outcomes: counts only
        self.beat = 0
        self.paused = False
        self.timers = W.Timers()
        self.win_key, self.win_ev, self.win_next, self.win_expired = None, None, 0.0, True
        self.scope, self.scope_state, self.scope_id, self.scope_next = None, "missing", None, 0.0
        self.dirty, self.status_next, self.dl_next = True, 0.0, 0.0
        self.cred_state = "unread"
        with open(os.path.realpath(__file__), "rb") as f:
            self.build = hashlib.sha256(f.read()).hexdigest()
        self.max_conns, self.nofile_clamped = self._fd_budget(cfg["max_conns"])

    @staticmethod
    def _fd_budget(want):
        """Raise the soft RLIMIT_NOFILE toward the hard limit (process-local),
        and clamp max_conns to what it allows (two fds per relay)."""
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        need = 2 * want + 64
        if soft != resource.RLIM_INFINITY and soft < need:
            new = need if hard == resource.RLIM_INFINITY else min(hard, need)
            try:
                resource.setrlimit(resource.RLIMIT_NOFILE, (new, hard))
                soft = new
            except (ValueError, OSError):
                pass
        if soft != resource.RLIM_INFINITY and soft < need:
            return max(1, (soft - 64) // 2), True
        return want, False

    # ── window (Tier B: timers + tick) ──
    def window_now(self):
        """(token, evaluation). ANY exception reading or evaluating the token
        (RecursionError on deep nesting, MemoryError, anything) reads as
        MISSING, i.e. expired (Pentest F1 = Shielding FL3)."""
        run_dir = os.path.dirname(self.cfg["window_token"])
        try:
            tok = read_token_checked(self.cfg["window_token"])
            ev = W.evaluate(tok, run_dir, persist=False)
        except Exception:
            self.counts["token_parse_error"] += 1
            tok = None
            ev = W.evaluate(None, run_dir, persist=False)
        return tok, ev

    def window_refresh(self, force=False):
        now = time.monotonic()
        if not force and now < self.win_next:
            return
        self.win_next = now + 1.0
        tok, ev = self.window_now()
        key = None if tok is None else (tok.get("window_id"), tok.get("end_wall"), tok.get("state"))
        if key != self.win_key or self.win_ev is None:
            for fd in self.timers.fds():
                try:
                    self.sel.unregister(fd)
                except (KeyError, ValueError):
                    pass
            for fd in self.timers.arm(tok if not ev["expired"] else None):
                self.sel.register(fd, selectors.EVENT_READ, ("window", fd))
            self.win_key = key
        if ev["expired"] != self.win_expired or self.win_ev is None or ev["state"] != self.win_ev["state"]:
            self.dirty = True
        self.win_ev, self.win_expired = ev, ev["expired"]
        if ev["expired"]:
            self.close_all("window")

    def window_timer(self, fd):
        what = self.timers.ready(fd)
        if what == "cancelled":
            self.counts["clock_cancelled"] += 1
            self.win_key = None
        if what is not None:
            self.window_refresh(force=True)

    def close_all(self, reason):
        """Tier B: every relay and every request waiting on the helper ends."""
        for c in list(self.conns):
            if c.st == RELAY:
                self.close(c, reason, ring=True)
            elif c.st in WAITING:
                self.fail(c, 0x02, reason)

    # ── scope (layer 1) ──
    def scope_poll(self, force=False):
        now = time.monotonic()
        if not force and now < self.scope_next:
            return
        self.scope_next = now + self.cfg["poll_s"]
        p = self.cfg["scope"]
        try:
            st = os.lstat(p)
            ident = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns,
                     st.st_uid, st.st_mode)
        except OSError:
            ident = None
        if ident == self.scope_id and not force:
            return
        self.scope_id = ident
        old = self.scope
        try:
            raw, _st = read_root_file(p, SCOPE_MAX)
            self.scope, self.scope_state = parse_scope(raw), "ok"
        except FileNotFoundError:
            self.scope, self.scope_state = None, "missing"
        except (OSError, ValueError, UnicodeDecodeError) as e:
            unsafe = isinstance(e, ValueError) and e.args and e.args[0] in (
                "not_root_owned", "writable_by_others", "not_regular")
            self.scope, self.scope_state = None, "unsafe" if unsafe else "invalid"
        except Exception:                    # RecursionError, MemoryError, anything: no scope
            self.counts["scope_parse_error"] += 1
            self.scope, self.scope_state = None, "invalid"
        self.dirty = True
        if old is not None or self.scope is not None:
            self.counts["scope_reloads"] += 1
            self.recheck_scope()

    def recheck_scope(self):
        """Pentest B2, front half: layer 1 re-applied to every open relay and
        to every request waiting on the helper; each failing one closes."""
        for c in list(self.conns):
            if c.st not in (RELAY,) + WAITING:
                continue
            if c.addr is not None and self.admits(c.addr, c.port):
                continue
            if c.addr is None and self.scope is not None:
                continue                     # a name: checked on the helper's answer
            if c.st == RELAY:
                self.close(c, "scope_changed", ring=True)
            else:
                self.fail(c, 0x02, "scope_changed")

    def admits(self, a, port):
        return self.scope is not None and self.scope.admits(a, port)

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
        if c.st in HANDSHAKE:
            cm, fm = (Wm if c.cout else R), 0
        elif c.st == FWD:
            cm, fm = 0, (Wm if c.fout else R)
        elif c.st == FWD_CHAL:
            cm, fm = 0, R
        elif c.st == DRAIN:
            cm, fm = (Wm if c.cout else (0 if c.c_eof else R)), 0
        else:
            cm = (R if not c.c_eof and len(c.c2f) < BUF else 0) | (Wm if c.f2c else 0)
            fm = (R if not c.f_eof and len(c.f2c) < BUF else 0) | (Wm if c.c2f else 0)
        self._set(c, c.sock, cm, "c")
        self._set(c, c.fwd, fm, "f")

    # ── lifecycle ──
    def accept(self, lsock):
        for _ in range(64):
            if len(self.conns) >= self.max_conns:
                break
            try:
                s, peer = lsock.accept()
            except (BlockingIOError, InterruptedError):
                break
            except OSError as e:
                if e.errno in (errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM):
                    self.counts["accept_" + errno.errorcode[e.errno].lower()] += 1
                    self.pause()
                break
            if peer[0] != self.cfg["exec_peer"]:    # Geiger N-1: exec's peer only
                self.counts["peer_refused"] += 1     # counted, never in the ring (an outsider cannot evict it)
                self.dirty = True
                try:
                    s.close()
                except OSError:
                    pass
                continue
            s.setblocking(False)
            c = Conn(s, time.monotonic() + self.cfg["handshake_s"])
            self.conns.add(c)
            self.counts["accepted"] += 1
            self.rearm(c)
        if len(self.conns) >= self.max_conns:
            self.pause()

    def pause(self):
        if not self.paused:
            self.sel.unregister(self.lsock)
            self.paused = True
            self.counts["busy"] += 1
            self.dirty = True

    def resume(self):
        if self.paused and len(self.conns) < self.max_conns:
            self.sel.register(self.lsock, selectors.EVENT_READ, ("listen", None))
            self.paused = False
            self.dirty = True

    def close(self, c, reason, ring=False):
        if c.closed:
            return
        if ring:
            self.note(c.dst, "closed", reason)
        self.counts["closed_" + reason] += 1
        for tag, s in (("c", c.sock), ("f", c.fwd)):
            if s is None:
                continue
            if c.masks.get(tag):
                try:
                    self.sel.unregister(s)
                except (KeyError, ValueError):
                    pass
            try:
                s.close()
            except OSError:
                pass
        c.masks.clear()
        c.closed = True
        self.conns.discard(c)
        self.dirty = True
        self.resume()

    def note(self, dst, code, reason):
        self.ring.append({"t": utc(), "dst": dst, "code": code, "reason": reason})
        self.dirty = True

    def fail(self, c, code, reason, raw=None, ckey=None):
        """Refuse: the reply (BND 0.0.0.0:0), then FIN, then discard whatever
        the client still sends (bounded) and close. Nothing the client sent
        past its request is ever forwarded. A guard refusal enters the ring; a
        target outcome (TARGET_OUTCOMES) is counted only (SB1). `ckey` is the
        count key when it differs from the ring's reason (F3)."""
        if c.closed:
            return
        base = reason.split("/", 1)[0]
        if base not in TARGET_OUTCOMES:
            self.note(c.dst, "%02x" % code if raw is None else raw.hex(), reason)
        else:
            self.targets[base] += 1
        self.counts["refused_" + (ckey or reason)] += 1
        if c.fwd is not None:
            if c.masks.get("f"):
                self.sel.unregister(c.fwd)
                c.masks.pop("f", None)
            try:
                c.fwd.close()
            except OSError:
                pass
            c.fwd = None
        c.cout = bytearray(raw if raw is not None else socks_reply(code))
        c.shut_after = True
        c.st = DRAIN
        c.deadline = time.monotonic() + DRAIN_S
        self.rearm(c)

    # ── client side ──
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
            if c.st in HANDSHAKE:
                return self.handshake_read(c)
            if c.st == DRAIN:
                try:
                    b = c.sock.recv(4096)
                except (BlockingIOError, InterruptedError):
                    b = None
                except OSError:
                    return self.close(c, "drained")
                if b is not None:
                    c.drained += len(b)
                    if not b or c.drained > DRAIN_MAX:
                        return self.close(c, "drained")
        self.rearm(c)

    def handshake_read(self, c):
        try:
            b = c.sock.recv(c.need - len(c.buf))
        except (BlockingIOError, InterruptedError):
            return
        except OSError:
            return self.close(c, "client_error")
        if not b:
            return self.close(c, "client_eof")
        c.buf += b
        if len(c.buf) < c.need:
            return
        buf, c.buf = bytes(c.buf), bytearray()
        st = c.st
        if st == GREET1:
            if buf[0] != 5:
                self.counts["malformed"] += 1
                return self.close(c, "bad_version")
            if buf[1] == 0:
                return self.fail(c, 0xFF, "method", raw=b"\x05\xff")
            c.st, c.need = GREET2, buf[1]
        elif st == GREET2:
            if 0 not in buf:
                return self.fail(c, 0xFF, "method", raw=b"\x05\xff")
            c.cout += b"\x05\x00"
            c.st, c.need = REQ1, 4
        elif st == REQ1:
            ver, cmd, rsv, atyp = buf
            if ver != 5:
                self.counts["malformed"] += 1
                return self.close(c, "bad_version")
            if rsv != 0:
                self.counts["malformed"] += 1
                return self.fail(c, 0x01, "malformed")
            if cmd != 1:
                return self.fail(c, 0x07, "command")
            if atyp == 1:
                c.st, c.need = REQ_V4, 6
            elif atyp == 3:
                c.st, c.need = REQ_NLEN, 1
            else:
                return self.fail(c, 0x08, "atype")
        elif st == REQ_V4:
            return self.admit(c, ipaddress.IPv4Address(buf[:4]), None, struct.unpack(">H", buf[4:])[0])
        elif st == REQ_NLEN:
            if buf[0] == 0:
                self.counts["malformed"] += 1
                return self.fail(c, 0x01, "malformed")
            c.st, c.need = REQ_NAME, buf[0] + 2
        elif st == REQ_NAME:
            return self.admit(c, None, buf[:-2], struct.unpack(">H", buf[-2:])[0])
        self.rearm(c)

    def admit(self, c, addr, rawname, port):
        """Steps 3-8 of the check order (module docstring). The client socket
        is not read again before the reply (A2.2)."""
        c.port = port
        kind = "v4"
        if rawname is not None:
            kind, val = name_check(rawname)
            shown = rawname.decode("ascii", "replace") if kind != "bad" else "<bad-name>"   # whole (F2)
            if kind == "v4":
                addr = val
                c.dst = "%s(%s):%d" % (shown, addr, port)
            else:
                c.dst = "%s:%d" % (shown, port)
        else:
            c.dst = "%s:%d" % (addr, port)
        if port == 0 or kind == "bad":
            self.counts["malformed"] += 1
            return self.fail(c, 0x01, "malformed")
        if kind == "local":
            return self.fail(c, 0x02, "local")
        _tok, ev = self.window_now()
        if ev["expired"]:
            return self.fail(c, 0x02, "window")
        if self.scope is None:
            return self.fail(c, 0x02, "no_scope")
        if addr is not None:
            if not self.admits(addr, port):
                return self.fail(c, 0x02, "scope")
            c.addr = addr
        else:
            c.name = val
        self.connect_fwd(c)

    def connect_fwd(self, c):
        try:
            c.cred = read_cred(self.cfg["operator_uid"])     # L1: this helper's key, read fresh
            self.cred_state = "ok"
        except ValueError as e:
            self.cred_state = e.args[0] if e.args else "invalid"
            self.dirty = True
            return self.fail(c, 0x01, "no_cred")
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
        s.setblocking(False)
        try:
            s.connect(FWD_SOCK)
        except (BlockingIOError, InterruptedError):
            s.close()
            return self.fail(c, 0x01, "helper_busy")
        except OSError:
            s.close()
            return self.fail(c, 0x01, "no_tunnel")
        try:
            pid, uid, _gid = struct.unpack("iII", s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                                                                struct.calcsize("iII")))
        except OSError:
            pid = uid = -1
        if uid != self.cfg["operator_uid"] or pid != c.cred["master_pid"]:
            s.close()
            self.counts["impostor"] += 1
            return self.fail(c, 0x01, "impostor")
        self.seq = (self.seq + 1) & 0xFFFFFFFF
        c.seq = self.seq
        c.fwd = s
        c.st = FWD_CHAL                       # L1: the helper's challenge comes first
        c.deadline = time.monotonic() + self.cfg["reply_s"]
        self.rearm(c)

    def challenged(self, c):
        """L1 + FL9: the helper's SWC2. Its magic must be SWC2 and its helper
        nonce the one sw-tunnel recorded for the current helper; only then is
        the request built, MACed and sent. Anything else: 0x01, and the
        request (its target included) is never sent to THAT peer. The helper
        nonce is public (module docstring, step 8): a peer that learned it
        from the live helper passes this check, so this does not keep the
        target from a listener that holds the port after the helper exits;
        the forward not outliving the helper does."""
        chal, rest = bytes(c.rbuf[:C_LEN]), c.rbuf[C_LEN:]
        c.rbuf = bytearray()
        if chal[:4] != C_MAGIC or rest:
            self.counts["helper_proto"] += 1
            return self.fail(c, 0x01, "helper_proto")
        if not hmac.compare_digest(chal[4:4 + NONCE_LEN], c.cred["helper_nonce"]):
            self.counts["helper_nonce"] += 1
            return self.fail(c, 0x01, "helper_nonce")
        c.chal, c.fnonce = chal, os.urandom(NONCE_LEN)
        c.fout = bytearray(build_frame(c.cred["key"], c.chal, c.fnonce, c.seq,
                                       addr=c.addr, name=c.name, port=c.port))
        c.st = FWD
        self.counts["frames_sent"] += 1
        self.rearm(c)

    # ── helper side ──
    def on_fwd(self, c, mask):
        if c.st in WAITING:
            return self.fwd_wait(c, mask)
        self.relay(c, mask, fwd_side=True)

    def fwd_wait(self, c, mask):
        if mask & selectors.EVENT_WRITE and c.fout:
            try:
                n = c.fwd.send(c.fout)
                del c.fout[:n]
            except (BlockingIOError, InterruptedError):
                pass
            except OSError:
                return self.fail(c, 0x01, "helper_eof")
        if mask & selectors.EVENT_READ:
            try:
                b = c.fwd.recv(BUF)
            except (BlockingIOError, InterruptedError):
                b = None
            except OSError:
                return self.fail(c, 0x01, "helper_eof")
            if b is not None:
                if not b:
                    return self.fail(c, 0x01, "helper_eof")
                c.rbuf += b
                if c.st == FWD_CHAL and len(c.rbuf) >= C_LEN:
                    return self.challenged(c)
                if c.st == FWD and len(c.rbuf) >= R_LEN:
                    return self.reply(c)
        self.rearm(c)

    def reply(self, c):
        r, rest = bytes(c.rbuf[:R_LEN]), c.rbuf[R_LEN:]
        c.rbuf = bytearray()
        magic, seq, status, reason = r[:4], struct.unpack(">I", r[4:8])[0], r[8], r[9]
        resolved = ipaddress.IPv4Address(r[10:14])
        if magic != R_MAGIC or seq != c.seq or status not in STATUS_TO_SOCKS:
            self.counts["helper_proto"] += 1
            return self.fail(c, 0x01, "helper_proto")
        # L1: the reply's MAC binds this connection's challenge and the
        # front's own fresh nonce; nothing in it is used before it verifies
        if not hmac.compare_digest(r[14:R_LEN], mac16(c.cred["key"], L_REP, c.chal, c.fnonce, r[:14])):
            self.counts["helper_auth"] += 1
            return self.fail(c, 0x01, "helper_auth")
        if not pairing_ok(status, reason):           # Pentest N2
            self.counts["helper_proto"] += 1
            self.counts["helper_proto_pairing"] += 1
            return self.fail(c, 0x01, "helper_proto")
        rname = REASONS.get(reason, "r%d" % reason)
        if status != ST_OK:
            sfx = "" if reason == 0 else "/" + rname
            ksfx = "" if reason == 0 else "/" + REASONS.get(reason, "r_other")     # bounded keys (F3)
            return self.fail(c, STATUS_TO_SOCKS[status], STATUS_NAMES[status] + sfx,
                             ckey=STATUS_NAMES[status] + ksfx)
        if int(resolved) == 0 or (c.addr is not None and resolved != c.addr):
            self.counts["helper_proto"] += 1
            return self.fail(c, 0x01, "helper_proto")
        _tok, ev = self.window_now()
        if ev["expired"]:
            return self.fail(c, 0x02, "window")
        if not self.admits(resolved, c.port):
            return self.fail(c, 0x02, "scope")
        if c.name is not None:
            c.dst = "%s(%s):%d" % (c.name, resolved, c.port)
        c.addr = resolved
        c.f2c = bytearray(socks_reply(0x00, resolved, c.port)) + rest
        c.st = RELAY
        self.counts["relays_opened"] += 1
        self.dirty = True
        self.rearm(c)

    # ── relay ──
    def on_relay_client(self, c, mask):
        self.relay(c, mask, fwd_side=False)

    def relay(self, c, mask, fwd_side):
        src = c.fwd if fwd_side else c.sock
        inbuf, outbuf = (c.f2c, c.c2f) if fwd_side else (c.c2f, c.f2c)
        if mask & selectors.EVENT_WRITE and outbuf:
            try:
                n = src.send(outbuf)
                del outbuf[:n]
            except (BlockingIOError, InterruptedError):
                pass
            except OSError:
                return self.close(c, "relay_error")
        if mask & selectors.EVENT_READ and len(inbuf) < BUF:
            try:
                b = src.recv(BUF - len(inbuf))
            except (BlockingIOError, InterruptedError):
                b = None
            except OSError:
                return self.close(c, "relay_error")
            if b is not None:
                if b:
                    inbuf += b
                elif fwd_side:
                    c.f_eof = True
                else:
                    c.c_eof = True
        # propagate half-close once the side's buffer has drained
        if c.c_eof and not c.c2f and not c.f_shut:
            c.f_shut = True
            try:
                c.fwd.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        if c.f_eof and not c.f2c and not c.c_shut:
            c.c_shut = True
            try:
                c.sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        if c.c_shut and c.f_shut:
            return self.close(c, "eof")
        self.rearm(c)

    # ── tick ──
    def deadlines(self):
        now = time.monotonic()
        if now < self.dl_next:
            return
        self.dl_next = now + TICK_S
        for c in list(self.conns):
            if c.st == RELAY or now < c.deadline:
                continue
            if c.st in HANDSHAKE:
                self.counts["slow_handshake"] += 1
                self.close(c, "handshake_deadline")
            elif c.st in WAITING:
                self.fail(c, 0x01, "helper_timeout")
            elif c.st == DRAIN:
                self.close(c, "drained")

    def status(self, force=False):
        """The liveness heartbeat (SB2): written every STATUS_S whether or not
        anything changed; the consumer contract is in the module docstring."""
        now = time.monotonic()
        if not force and now < self.status_next:
            return
        self.status_next, self.dirty = now + STATUS_S, False
        self.beat += 1
        ev = self.win_ev or {}
        wall = time.time()
        doc = {
            "v": 1, "writer": "sw-socks", "pid": os.getpid(), "build": self.build,
            "beat": self.beat, "t": round(wall, 3),
            "updated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(wall)),
            "state": "stopped" if self.stop else "listening",
            "listen": "%s:%d" % self.cfg["listen"], "exec_peer": self.cfg["exec_peer"],
            "cred": self.cred_state, "frames": "SWC2/SWT2/SWR2",
            "window": {"state": W.state_of(ev) if ev else "MISSING",
                       "expired": bool(ev.get("expired", True)), "armed": self.timers.label()},
            "scope": {"state": self.scope_state,
                      "gen_id": self.scope.gen_id if self.scope is not None else None},
            "conns": len(self.conns),
            "relays": sum(1 for c in self.conns if c.st == RELAY),
            "max_conns": self.max_conns, "max_conns_cfg": self.cfg["max_conns"],
            "nofile_clamped": self.nofile_clamped, "at_cap": self.paused,
            "handshake_s": self.cfg["handshake_s"], "reply_s": self.cfg["reply_s"],
            "poll_s": self.cfg["poll_s"], "ring_max": RING_MAX,
            "counts": dict(sorted(self.counts.items())),
            "targets": {k: self.targets.get(k, 0) for k in sorted(TARGET_OUTCOMES)},
            "ring": list(self.ring),
        }
        p = self.cfg["status"]
        tmp = os.path.join(os.path.dirname(p), ".%s.tmp" % os.path.basename(p))
        try:
            # Shielding FL2 = Pentest F6: never open what is already at the temp
            # path (a FIFO there would block the whole loop). Unlink it, then
            # create exclusively and non-blocking; if something we cannot
            # unlink is there, O_EXCL fails and the write is counted unwritable.
            try:
                os.unlink(tmp)
            except OSError:
                pass
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_NONBLOCK
                         | os.O_CLOEXEC, 0o644)
            try:
                os.write(fd, (json.dumps(doc, sort_keys=True) + "\n").encode())
            finally:
                os.close(fd)
            os.replace(tmp, p)
        except OSError as e:
            self.counts["status_unwritable"] += 1
            if self.counts["status_unwritable"] == 1:
                log("status unwritable: %s" % type(e).__name__)

    # ── timer-path guard (Pentest F1 = Shielding FL3) ──
    def tick(self, name, fn):
        """Run one timer-path function; an exception never leaves the loop. It
        is counted `tick_error_<name>` and FAILS CLOSED: a scope error drops
        the scope (state `error`, every relay re-checked, so all close); a
        window error reads as expired (every relay and pending request
        closes)."""
        try:
            fn()
            return
        except Exception as e:
            k = "tick_error_" + name
            self.counts[k] += 1
            if self.counts[k] == 1:
                log("%s error %s: %s" % (k, type(e).__name__, str(e)[:120]))
        try:
            if name == "scope":
                self.scope, self.scope_state, self.scope_id = None, "error", None
                self.recheck_scope()
            elif name == "window":
                self.win_key, self.win_expired = None, True
                self.win_ev = W.evaluate(None, os.path.dirname(self.cfg["window_token"]), persist=False)
                self.close_all("window")
        except Exception:
            self.counts["tick_error_failclosed"] += 1

    # ── main loop ──
    def serve(self):
        host, port = self.cfg["listen"]
        self.lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
        self.lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.lsock.bind((host, port))
        self.lsock.listen(min(4096, max(128, self.max_conns)))
        self.lsock.setblocking(False)
        self.sel.register(self.lsock, selectors.EVENT_READ, ("listen", None))
        wr, wk = socket.socketpair()
        wr.setblocking(False)
        wk.setblocking(False)
        signal.set_wakeup_fd(wk.fileno())
        self.sel.register(wr, selectors.EVENT_READ, ("wake", None))

        def _stop(_s, _f):
            self.stop = True
        signal.signal(signal.SIGTERM, _stop)
        signal.signal(signal.SIGINT, _stop)
        signal.signal(signal.SIGPIPE, signal.SIG_IGN)
        self.tick("scope", lambda: self.scope_poll(force=True))
        self.tick("window", lambda: self.window_refresh(force=True))
        self.tick("status", lambda: self.status(force=True))
        print("SW-SOCKS verdict=PASS state=listening listen=%s:%d max_conns=%d window=%s scope=%s "
              "armed=%s" % (host, port, self.max_conns, W.state_of(self.win_ev), self.scope_state,
                            self.timers.label()))
        sys.stdout.flush()
        while not self.stop:
            try:
                events = self.sel.select(TICK_S)
            except InterruptedError:
                continue
            for key, mask in events:
                what, c = key.data
                try:
                    if what == "listen":
                        self.accept(self.lsock)
                    elif what == "wake":
                        try:
                            wr.recv(64)
                        except OSError:
                            pass
                    elif what == "window":
                        self.tick("window", lambda: self.window_timer(c))
                    elif c.closed:
                        continue
                    elif what == "c":
                        if c.st == RELAY:
                            self.on_relay_client(c, mask)
                        else:
                            self.on_client(c, mask)
                    elif what == "f":
                        self.on_fwd(c, mask)
                except Exception as e:        # one bad connection never stops the front
                    self.counts["handler_error"] += 1
                    log("handler %s error %s: %s" % (what, type(e).__name__, str(e)[:120]))
                    if isinstance(c, Conn):
                        self.close(c, "handler_error")
            self.tick("window", self.window_refresh)
            self.tick("scope", self.scope_poll)
            self.tick("deadlines", self.deadlines)
            self.tick("status", self.status)
        for c in list(self.conns):
            self.close(c, "stopping")
        self.status(force=True)
        self.timers.close()


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 2 or argv[0] != "--config":
        print("usage: sw-socks.py --config <root-owned config.json>", file=sys.stderr)
        return 2
    try:
        cfg = load_config(argv[1])
    except ConfigError as e:
        print("SW-SOCKS verdict=FAIL reason=config:%s" % str(e)[:80])
        return 2
    f = Front(cfg)
    try:
        f.serve()
    except OSError as e:
        print("SW-SOCKS verdict=FAIL reason=listen:%s" % type(e).__name__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

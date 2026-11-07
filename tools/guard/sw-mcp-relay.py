#!/usr/bin/env python3
"""
sw-mcp-relay.py -- the kali MCP recording relay (unit C7, slice 1).

Runs as its own account (`swrelay`) in the AGENT namespace and keeps the
address `.mcp.json` names, so the stdio MCP client Claude Code starts needs
no change. It holds no sink authority (F15, FBB-R2-4): it is a runner client
exactly like `sw`, admitted by the runner by its uid.

Each HTTP request it accepts becomes ONE runner `call/1` request, channel
`mcp` (addendum C item 2): the runner records the request body by digest and
stores it BEFORE forwarding; a dropped `swexec` child in the exec namespace
connects to the MCP server on exec loopback (the destination is the runner's
channel table row, never anything in the request), and the response comes
back as chained segments (stream `resp`, A6, P4-3) stored in the runner body
store. `sw fetch --mcp <req_id> --which req|resp` serves both bodies.

The upstream MCP server runs as `swexec` inside the exec namespaces as a
RECORDED runner session (design 6, N10): `--server-cmd` makes the relay start
it through the runner at startup, bound to loopback with debug off, and wait
for its health endpoint through the same recorded path. The session is
started ON THE RELAY'S CHANNEL (`session.start/1` with `channel`): the
runner runs it as that channel's principal and admits it only for a client
of that channel, one live server session per channel (Shielding F7: the
relay reaches a principal only through its own channel, never `run`).

Calls stay concurrent (capability first, A6.5): one thread per connection.
The runner counts overlapping MCP calls `mcp_ambiguous` (N-R3-1), because the
tracer can attribute the server's subprocesses only by session and window.

Refusal (FIB-A-7, D8-A): when the runner can write the call record nowhere it
refuses, and the relay answers 503 with `SW-LOG-REFUSED`; the MCP server
never sees the request.

HTTP handling is a positive grammar, not a filter list: one request per
connection; request line METHOD SP PATH SP HTTP/1.0|1.1; a body only by
Content-Length (any other transfer coding is answered 501); hop-by-hop
headers dropped and `Connection: close` set so the response ends at EOF.
The relay never parses the response; it is a byte relay.

Value-free. Exit 1 with one `SW-RELAY verdict=FAIL` line on startup failure.
"""

import argparse
import base64
import json
import os
import re
import socket
import sys
import threading
import time

FRAME_MAX = 65536
CHUNK = 40 * 1024
HEAD_MAX = 64 * 1024
BODY_MAX = 16 << 20
REQ_LINE = re.compile(rb"^([A-Z]{1,16}) ([\x21-\x7e]{1,2048}) HTTP/1\.[01]\Z")
HOP = {b"connection", b"keep-alive", b"proxy-connection", b"te", b"upgrade", b"trailer",
       b"transfer-encoding"}
LOCK = threading.Lock()
STATS = {"calls": 0, "refused": 0, "errors": 0}


def b64(b):
    return base64.b64encode(b).decode("ascii")


class Link:
    def __init__(self, path):
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.s.settimeout(600)
        self.s.connect(path)

    def send(self, obj):
        self.s.send(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("ascii"))

    def recv(self):
        raw = self.s.recv(FRAME_MAX)
        if not raw:
            raise ConnectionError("runner closed")
        return json.loads(raw.decode("ascii"))

    def ask(self, obj, body=b""):
        self.send(dict(obj, body_len=len(body)))
        for i in range(0, len(body), CHUNK):
            self.send({"t": "chunk/1", "b": b64(body[i:i + CHUNK])})
        return self.recv()

    def close(self):
        self.s.close()


def say(msg):
    with LOCK:
        sys.stdout.write("SW-RELAY " + msg + "\n")
        sys.stdout.flush()


def reply_plain(conn, code, reason, text):
    body = text.encode("ascii", "replace") + b"\n"
    conn.sendall(b"HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n"
                 b"Connection: close\r\n\r\n%s" % (code, reason.encode(), len(body), body))


def read_request(conn):
    """(request_bytes, tool) or (None, (code, reason, text))."""
    buf = b""
    while b"\r\n\r\n" not in buf:
        b = conn.recv(8192)
        if not b:
            return None, (400, "Bad Request", "incomplete request")
        buf += b
        if len(buf) > HEAD_MAX:
            return None, (431, "Request Header Fields Too Large", "header too large")
    head, rest = buf.split(b"\r\n\r\n", 1)
    lines = head.split(b"\r\n")
    m = REQ_LINE.match(lines[0])
    if not m:
        return None, (400, "Bad Request", "bad request line")
    method, path = m.group(1), m.group(2)
    keep, clen = [], 0
    for ln in lines[1:]:
        if b":" not in ln or ln[:1] in (b" ", b"\t"):
            return None, (400, "Bad Request", "bad header line")
        k, v = ln.split(b":", 1)
        lk = k.strip().lower()
        if lk == b"transfer-encoding":
            return None, (501, "Not Implemented", "only Content-Length bodies are relayed")
        if lk == b"content-length":
            try:
                clen = int(v.strip())
            except ValueError:
                return None, (400, "Bad Request", "bad content-length")
            if clen < 0 or clen > BODY_MAX:
                return None, (413, "Payload Too Large", "body too large")
        if lk in HOP:
            continue
        keep.append(ln)
    body = rest
    while len(body) < clen:
        b = conn.recv(min(65536, clen - len(body)))
        if not b:
            return None, (400, "Bad Request", "short body")
        body += b
    body = body[:clen]
    req = lines[0] + b"\r\n" + b"\r\n".join(keep + [b"Connection: close"]) + b"\r\n\r\n" + body
    tool = (method + b" " + path.split(b"?", 1)[0]).decode("ascii")[:128]
    return req, tool


def runner_call(sock_path, channel, tool, req, sink=None, claim=None, on_receipt=None):
    """Submit one call; stream the response bytes to `sink(b)`. Returns
    (status, req_id, rc) with status ok | refused | error:<why>."""
    L = Link(sock_path)
    try:
        fr = {"t": "call/1", "channel": channel, "tool": tool}
        if claim:
            fr["minion_claim"] = claim
        r = L.ask(fr, req)
        if r.get("t") == "refused/1":
            return "refused", None, None
        if r.get("t") != "receipt/1":
            return "error:%s" % r.get("why"), None, None
        rid, cur = r["req_id"], 0
        if on_receipt:
            on_receipt(rid)
        while True:
            L.send({"t": "read/1", "req_id": rid, "stream": "out", "cursor": cur, "wait_ms": 5000})
            d = L.recv()
            if d.get("t") != "rd/1":
                return "error:%s" % d.get("why"), rid, None
            b = base64.b64decode(d["b"])
            if b and sink:
                sink(b)
            cur = d["next"]
            if d.get("ended"):
                return "ok", rid, (d.get("end") or {}).get("rc")
    finally:
        L.close()


def handle(conn, a):
    try:
        conn.settimeout(120)
        req, tool = read_request(conn)
        if req is None:
            reply_plain(conn, *tool)
            return
        status, rid, rc = runner_call(
            a.runner_sock, a.channel, tool, req, sink=conn.sendall,
            on_receipt=lambda rid: say("call req_id=%s tool=%s status=started" % (rid, tool.replace(" ", "_"))))
        with LOCK:
            STATS["calls"] += 1
            if status == "refused":
                STATS["refused"] += 1
            elif status != "ok":
                STATS["errors"] += 1
        if status == "refused":
            reply_plain(conn, 503, "Service Unavailable",
                        "SW-LOG-REFUSED the runner could write the record nowhere; the call did not run")
        elif status != "ok":
            reply_plain(conn, 502, "Bad Gateway", "runner " + status)
        say("call req_id=%s tool=%s status=%s rc=%s" % (rid, tool.replace(" ", "_"), status, rc))
    except (OSError, ValueError) as e:
        say("connection error %s" % type(e).__name__)
    finally:
        try:
            conn.close()
        except OSError:
            pass


def start_server(a):
    """Start the upstream MCP server as a recorded runner session (N10)."""
    L = Link(a.runner_sock)
    try:
        r = L.ask({"t": "session.start/1", "cmd": b64(os.fsencode(a.server_cmd)),
                   "cwd": b64(b"."), "labels": "mcp-server", "name": "mcp-server",
                   "channel": a.channel})
    finally:
        L.close()
    if r.get("t") != "receipt/1":
        return None, r.get("t") + ":" + str(r.get("why"))
    return r["req_id"], None


def health(a, tries):
    req = b"GET " + a.health_path.encode() + b" HTTP/1.1\r\nHost: mcp\r\nConnection: close\r\n\r\n"
    for _ in range(tries):
        out = []
        st, rid, rc = runner_call(a.runner_sock, a.channel, "GET " + a.health_path, req, sink=out.append)
        if st == "ok" and b" 200 " in b"".join(out)[:32]:
            return True, rid
        time.sleep(0.5)
    return False, None


def main():
    p = argparse.ArgumentParser(prog="sw-mcp-relay.py")
    p.add_argument("--listen", default="127.0.0.1:5000", help="HOST:PORT the .mcp.json client names")
    p.add_argument("--runner-sock", default=os.environ.get("SW_RUNNER_SOCK", "/run/swarnam/runner.sock"))
    p.add_argument("--channel", default="mcp")
    p.add_argument("--server-cmd", help="start the upstream MCP server as a recorded runner session")
    p.add_argument("--health-path", default="/health")
    a = p.parse_args()
    host, _, port = a.listen.rpartition(":")
    try:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, int(port)))
        srv.listen(64)
    except (OSError, ValueError) as e:
        print("SW-RELAY verdict=FAIL reason=listen:%s" % type(e).__name__)
        return 1
    sess = None
    if a.server_cmd:
        sess, why = start_server(a)
        if sess is None:
            print("SW-RELAY verdict=FAIL reason=server_start:%s" % why)
            return 1
    ok, hrid = health(a, 40 if a.server_cmd else 1)
    print("SW-RELAY verdict=PASS state=listening listen=%s channel=%s server_session=%s health=%s health_req=%s"
          % (a.listen, a.channel, sess or "external", "ok" if ok else "down", hrid))
    sys.stdout.flush()
    while True:
        try:
            conn, _ = srv.accept()
        except InterruptedError:
            continue
        threading.Thread(target=handle, args=(conn, a), daemon=True).start()


if __name__ == "__main__":
    sys.exit(main() or 0)

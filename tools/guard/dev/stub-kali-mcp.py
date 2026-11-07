#!/usr/bin/env python3
"""
stub-kali-mcp.py -- a STUB of the kali MCP HTTP API for the C7 dev smoke.
Never the real service. Value-free.

Shape copied from the upstream API the stdio MCP client calls: GET /health,
POST /api/command {"command": ...} -> {"stdout","stderr","return_code","success"}.
Two test endpoints: POST /api/slow {"seconds": n} (concurrency arm) and
GET /stats (how many /api/command and /api/slow requests reached the stub, so
a refusal arm can show the server never saw a refused call).
Binds only the address it is given (loopback), debug never on.
"""

import argparse
import json
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

COUNT = {"command": 0, "slow": 0}
LOCK = threading.Lock()


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_a):
        pass

    def _json(self, code, obj):
        body = json.dumps(obj, sort_keys=True).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            return self._json(200, {"status": "healthy", "stub": True})
        if self.path == "/stats":
            with LOCK:
                return self._json(200, dict(COUNT))
        self._json(404, {"error": "not found"})

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        try:
            req = json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            return self._json(400, {"error": "bad json"})
        if self.path == "/api/command":
            with LOCK:
                COUNT["command"] += 1
            try:
                p = subprocess.run(["bash", "--norc", "--noprofile", "-c", str(req.get("command", ""))],
                                   capture_output=True, timeout=60)
                out = {"stdout": p.stdout.decode("utf-8", "replace"),
                       "stderr": p.stderr.decode("utf-8", "replace"),
                       "return_code": p.returncode, "success": p.returncode == 0}
            except subprocess.TimeoutExpired:
                out = {"stdout": "", "stderr": "timeout", "return_code": -1, "success": False}
            return self._json(200, out)
        if self.path == "/api/slow":
            with LOCK:
                COUNT["slow"] += 1
            time.sleep(min(float(req.get("seconds", 1)), 10))
            return self._json(200, {"slept": req.get("seconds", 1)})
        self._json(404, {"error": "not found"})


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--bind", default="127.0.0.1")
    p.add_argument("--port", type=int, default=5000)
    a = p.parse_args()
    srv = ThreadingHTTPServer((a.bind, a.port), H)
    print("STUB-MCP listening bind=%s port=%d" % (a.bind, a.port), flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()

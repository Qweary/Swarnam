#!/usr/bin/env python3
"""Stub sink writer and independent chain checker for the T2 arms.

Written from tools/guard/PROTOCOL.md sections 3, 4 and 7, NOT from
sw-sinkd.py or swcommon.py: it does not import the code under test, so a
defect shared by the sink and its own library cannot hide here.

  stub.py frame <kind> <epoch> <rseq> [key=json ...] [--req-id X]
      print one rec/1 frame (default fields for the kind, overridden by
      key=json; key `-name` removes a field; `+name=json` adds an extra one).
      Defaults carry only REQUIRED fields plus, for input/call/heartbeat,
      the fields PROTOCOL 3 lists as optional (`opt`); `-name` drops one to
      build a writer that predates it. `heartbeat` and `refused` take a
      req_id only when --req-id is given.
  stub.py send <socket> <frame-file> [<frame-file> ...]
      send each frame on ONE connection, print one reply line per frame:
      `STUB ack dup=<0|1> lineno=<n>` | `STUB nak why=<why>` | `STUB noreply`
  stub.py state <state-file> <writer> [<epoch>] <rseq_high>
      write a writer state file (section 4) durably
  stub.py check <chain.jsonl>
      recompute PH, RH, LH and prev for every line (section 7); print
      `CHAIN lines=<n> bad_hash=<n> bad_prev=<n> bad_lineno=<n>
       missing_fields=<n> chain_ids=<n> v1=<n>`
  stub.py field <chain.jsonl> <lineno> <dotted.path>
      print one value from a line (JSON), or __absent__
"""
import base64
import hashlib
import json
import os
import socket
import sys

IDENTITY = ("v", "chain_id", "lineno", "prev", "necromancer", "minion", "writer",
            "epoch", "rseq", "kind", "ts", "feed_argv")
B = lambda s: base64.b64encode(s.encode()).decode()  # noqa: E731
H0 = "0" * 64
HX = hashlib.sha256(b"gs\n").hexdigest()        # digest of the 3-byte segment "gs\n"
H1 = hashlib.sha256(bytes(32) + bytes.fromhex(HX)).hexdigest()   # PROTOCOL 8: segment 1
HE = hashlib.sha256(b"").hexdigest()            # digest of no bytes: END of a request with no input
IN1 = b"gs-in-1\n"                              # default input / call body (under the 16 KiB inline cap)
HI = hashlib.sha256(IN1).hexdigest()

DEFAULTS = {
    "start": {"mode": "run", "cmd": B("id"), "cwd": B("/"), "labels": "gs",
              "minion_claim": "gs-sub", "principal": "swexec", "timeout_s": 60,
              "run_id": "gs-run-1", "batch_id": "gs-batch-1", "session": None},
    "end": {"rc": 0, "signal": None, "cause": "exit", "stdout_digest": HX,
            "stdout_bytes": 3, "stderr_digest": HX, "stderr_bytes": 0,
            "stdin_digest": HE, "stdin_bytes": 0, "dur_ms": 5, "detached": 0},
    # PROTOCOL 9a input accounting: one delivered input (idx 0) carrying its
    # bytes inline; its END must say stdin_bytes=len(IN1), stdin_digest=HI.
    "input": {"idx": 0, "src": "stdin", "digest": HI, "bytes": len(IN1), "body_stored": True,
              "path": None, "input_inline": base64.b64encode(IN1).decode(), "input_len": len(IN1),
              "input_sha256": HI, "input_cap": 16384, "input_body_dropped": 0},
    # A `call` is its own input: its END says stdin_bytes=req_bytes, stdin_digest=req_digest.
    "call": {"channel": "mcp", "tool": "gs.tool", "req_digest": HI, "req_bytes": len(IN1),
             "req_stored": True, "rc": 0, "input_inline": base64.b64encode(IN1).decode(),
             "input_len": len(IN1), "input_sha256": HI, "input_cap": 16384, "input_body_dropped": 0},
    "heartbeat": {"rseq_high": 0, "write_state": "ok", "spool": 0, "gap": 0, "hb_s": 30,
                  "held": 0, "persist_failed": 0, "refused_unwritable": 0},
    "refused": {"verb": "run", "why": "held_unwritable"},
    "runner_stop": {"rseq_high": 0},
    "output_mark": {"seg_idx": 1, "seg_off": 0, "seg_len": 3, "seg_digest": HX,
                    "h": H1, "body_stored": True, "stream": "out"},
    "paste_issued": {"text": B("echo gs")},
    "runner_start": {"prev_rseq_high": 0, "ended_on_restart": 0, "version": "gs", "hb_s": 30},
    "tracer_start": {"method": "PROC", "hb_s": 30, "version": "gs"},
    "flowlog_start": {"hb_s": 30, "version": "gs"},
    "dnslog_start": {"hb_s": 30, "version": "gs"},
    "flow": {"dst": "198.51.100.10", "dport": 443, "proto": "tcp", "bytes_out": 1,
             "bytes_in": 1, "first_ts": "2026-01-01T00:00:00Z",
             "last_ts": "2026-01-01T00:00:00Z", "count": 1},
    "callback_accept": {"src": "192.0.2.20"},
}
NEEDS_REQ = {"start", "end", "output_mark", "paste_issued", "input", "call", "callback_accept"}


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def cmd_frame(a):
    kind, epoch, rseq = a[0], a[1], int(a[2])
    f = dict(DEFAULTS.get(kind, {}))
    req_id, extra = None, {}
    i = 3
    while i < len(a):
        x = a[i]
        if x == "--req-id":
            req_id = a[i + 1]
            i += 2
            continue
        if x.startswith("-") and "=" not in x:
            f.pop(x[1:], None)
        elif x.startswith("+"):
            k, v = x[1:].split("=", 1)
            extra[k] = json.loads(v)
        else:
            k, v = x.split("=", 1)
            f[k] = json.loads(v)
        i += 1
    fr = {"t": "rec/1", "epoch": epoch, "rseq": rseq, "kind": kind, "f": f}
    if req_id or kind in NEEDS_REQ:
        fr["req_id"] = req_id or "gs-req-1"
    fr.update(extra)
    sys.stdout.write(json.dumps(fr))
    return 0


def cmd_send(a):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    s.settimeout(5)
    try:
        s.connect(a[0])
    except OSError as e:
        print(f"STUB noconnect err={e.errno}")
        return 0
    for path in a[1:]:
        with open(path, "rb") as fh:
            data = fh.read()
        try:
            s.send(data)
            rep = s.recv(65536)
        except OSError:
            rep = b""
        if not rep:
            print("STUB noreply")
            continue
        try:
            r = json.loads(rep.decode("utf-8", "replace"))
        except ValueError:
            print("STUB unparsed")
            continue
        t = r.get("t", "")
        if t.startswith("ack"):
            print(f"STUB ack dup={r.get('dup')} lineno={r.get('lineno', '-')}")
        elif t.startswith("nak"):
            print(f"STUB nak why={r.get('why')}")
        else:
            print(f"STUB other t={t}")
    return 0


def cmd_state(a):
    path, writer = a[0], a[1]
    if len(a) == 4:
        epoch, high = a[2], int(a[3])
    else:
        epoch, high = os.urandom(16).hex(), int(a[2])
        try:
            with open(path) as fh:
                epoch = json.load(fh)["epoch"]
        except (OSError, ValueError, KeyError):
            pass
    tmp = path + ".tmp"
    with open(tmp, "wb") as fh:
        fh.write(canon({"epoch": epoch, "rseq_high": high, "writer": writer}) + b"\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, 0o600)
    os.rename(tmp, path)
    print(epoch)
    return 0


def cmd_check(a):
    n = bad_h = bad_p = bad_l = miss = v1 = 0
    ids = set()
    prev = H0
    with open(a[0], "rb") as fh:
        for raw in fh:
            n += 1
            try:
                ln = json.loads(raw)
                proj, rest = ln["proj"], ln["rest"]
            except (ValueError, KeyError, TypeError):
                bad_h += 1
                prev = None
                continue
            ph = hashlib.sha256(canon(proj)).hexdigest()
            rh = hashlib.sha256(canon(rest)).hexdigest()
            lh = hashlib.sha256(bytes.fromhex(ph) + bytes.fromhex(rh)).hexdigest()
            if ph != ln.get("ph") or rh != ln.get("rh") or lh != ln.get("line_hash"):
                bad_h += 1
            if proj.get("prev") != prev:
                bad_p += 1
            if proj.get("lineno") != n:
                bad_l += 1
            miss += sum(1 for k in IDENTITY if k not in proj)
            if proj.get("v") == 1:
                v1 += 1
            cid = proj.get("chain_id")
            if isinstance(cid, str) and len(cid) == 32 and all(c in "0123456789abcdef" for c in cid):
                ids.add(cid)
            else:
                miss += 1
            prev = ln.get("line_hash")
    print(f"CHAIN lines={n} bad_hash={bad_h} bad_prev={bad_p} bad_lineno={bad_l} "
          f"missing_fields={miss} chain_ids={len(ids)} v1={v1}")
    return 0


def cmd_field(a):
    want = int(a[1])
    with open(a[0], "rb") as fh:
        for i, raw in enumerate(fh, 1):
            if i == want:
                o = json.loads(raw)
                for p in a[2].split("."):
                    if not isinstance(o, dict) or p not in o:
                        print("__absent__")
                        return 0
                    o = o[p]
                print(json.dumps(o) if not isinstance(o, str) else o)
                return 0
    print("__absent__")
    return 0


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 3
    fn = {"frame": cmd_frame, "send": cmd_send, "state": cmd_state,
          "check": cmd_check, "field": cmd_field}.get(argv[1])
    if not fn:
        print(__doc__)
        return 3
    return fn(argv[2:])


if __name__ == "__main__":
    sys.exit(main(sys.argv))

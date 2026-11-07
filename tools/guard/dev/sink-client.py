#!/usr/bin/env python3
"""Author's test client for sw-sinkd (not the T2 suite). Sends one record
using the reference client in swcommon and prints one SINK-CLIENT line."""
import argparse, json, os, secrets, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(__file__)), os.pardir))
import swcommon as C

p = argparse.ArgumentParser()
p.add_argument("--socket", required=True)
p.add_argument("--state", help="writer state file; omitted = throwaway epoch")
p.add_argument("--writer", default="runner")
p.add_argument("--kind", required=True)
p.add_argument("--req-id")
p.add_argument("--fields", default="{}")
p.add_argument("--rseq", type=int, help="resend under this rseq (dup / altered tests)")
a = p.parse_args()
if a.state:
    st = C.WriterState(a.state, a.writer)
    epoch, rseq = st.epoch, (a.rseq if a.rseq else st.next_rseq())
else:
    epoch, rseq = secrets.token_hex(16), a.rseq or 1
fields = json.loads(a.fields)
for k, v in list(fields.items()):
    if isinstance(v, str) and v.startswith("b64:"):
        fields[k] = C.b64(v[4:].encode())
try:
    c = C.SinkClient(a.socket)
    reply = c.send_frame(C.make_frame(epoch, rseq, a.kind, fields, a.req_id))
except (OSError, ValueError) as e:
    reply = {"t": "error", "why": type(e).__name__}
print("SINK-CLIENT uid=%d rseq=%d reply=%s" % (os.getuid(), rseq, json.dumps(reply, sort_keys=True)))

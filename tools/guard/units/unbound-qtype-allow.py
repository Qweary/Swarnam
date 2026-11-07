# unbound python module for the EXEC DNS instance (design 4.5, D3-A, N13).
#
# Query-type ALLOWLIST for names under the declared competition zones: only
# ordinary types are forwarded toward a competition resolver; every other type
# (zone transfers AXFR/IXFR, ANY, and anything not listed) is answered REFUSED
# locally and never leaves this host. Names outside the competition zones are
# not touched (D5-B: exec keeps ordinary internet DNS).
#
# The allowlist is the control; nothing here is a deny list. Zones are read
# from the JSON file named by SW_DNS_ZONES_FILE, written by sw-ns.py from
# validated operator input, and re-read on reload (SIGHUP, FI-6).
import json
import os

# A, NS, CNAME, SOA, PTR, MX, TXT, AAAA, SRV
ALLOWED_QTYPES = {1, 2, 5, 6, 12, 15, 16, 28, 33}
ZONES = []


def _load_zones():
    global ZONES
    path = os.environ.get("SW_DNS_ZONES_FILE", "")
    try:
        with open(path) as f:
            ZONES = [z.lower().rstrip(".") for z in json.load(f)]
    except (OSError, ValueError):
        ZONES = []


def _in_competition(qname):
    q = qname.lower().rstrip(".")
    return any(q == z or q.endswith("." + z) for z in ZONES)


def init(id, cfg):
    _load_zones()
    log_info("sw-qtype: zones=%d" % len(ZONES))
    return True


def init_standard(id, env):
    _load_zones()
    return True


def deinit(id):
    return True


def inform_super(id, qstate, superqstate, qdata):
    return True


def operate(id, event, qstate, qdata):
    if event in (MODULE_EVENT_NEW, MODULE_EVENT_PASS):
        if _in_competition(qstate.qinfo.qname_str) and qstate.qinfo.qtype not in ALLOWED_QTYPES:
            qstate.return_rcode = RCODE_REFUSED
            qstate.ext_state[id] = MODULE_FINISHED
            return True
        qstate.ext_state[id] = MODULE_WAIT_MODULE
        return True
    if event == MODULE_EVENT_MODDONE:
        qstate.ext_state[id] = MODULE_FINISHED
        return True
    qstate.ext_state[id] = MODULE_ERROR
    return True

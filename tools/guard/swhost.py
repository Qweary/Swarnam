"""swhost: host-side layout and helpers shared by C8 and C9 (s4e2 slice 1).

Used by sw-preflight, sw-guard and sw-launch. One place for the installed
layout, the account table, the L3 tunnel link plan (which must equal the
constants in jumpbox-l3.sh) and the rules for reading files another uid owns.

Value-free: no addresses, hostnames or tokens. The tunnel link plan is
link-local and never a target.
"""

import hashlib
import importlib.util
import ipaddress
import json
import os
import pwd
import grp
import re
import stat

HERE = os.path.dirname(os.path.realpath(__file__))

# Accounts (Shielding SF1, design section 3): dedicated, non-zero uid AND gid,
# no other passwd entry sharing the uid. swtcp (TCP-ONLY) and swnecro
# (NECROMANCER) arrive with s4e3 and s4e4.
ACCOUNTS = {
    "swarnam": "agent: Claude Code, the sw client",
    "swexec": "exec principal: submitted commands, sessions, MCP server",
    "swrun": "runner: CAP_SETUID and CAP_SETGID only",
    "swrelay": "MCP relay in the agent namespace (a runner client)",
    "swsink": "sink daemon",
}
# One DNS forwarder account per DNS instance the namespace contract declares
# (`dns.<kind>_listen`): sw-ns runs each instance as its own non-zero uid and
# fences its egress by that uid, so the set of kinds is read from the
# contract, never listed here. The account name is DNS_ACCOUNT_FMT % kind;
# sw-guard always passes the uid and gid explicitly (--<kind>-dns-uid/gid).
DNS_ACCOUNT_FMT = "swdns-%s"
LOG_GROUP = "swlog"          # sink socket group; swrun is its only member
AGENT_SIDE = ("swarnam", "swrelay")    # uids that live in the agent netns (B4)
AGENT_CLIENT = "swarnam"     # the one runner client that submits as a principal directly (F7)
# Which guard path each view bind kind names (the kinds themselves, and which
# view binds which, come from the contract's `view_binds_on_top`).
BIND_KIND_PATH = {"workspace": lambda P: [P.ws], "agent_home": lambda P: [P.agent_home],
                  "runner_dir": lambda P: [P.runner_dir], "agent_rw": lambda P: []}
VIEW_KEYS = ("view_private_by_view", "view_binds_on_top", "view_binds_hidden_under_private",
             "view_pseudo_roots")

# L3 tunnel link plan: MUST equal JB_TUN / LAPTOP_TUN / TUN_PLEN in jumpbox-l3.sh.
L3_JB_TUN = "169.254.74.1"
L3_LAPTOP_TUN = "169.254.74.2"
L3_PLEN = 30
L3_DEFAULT_PORT = 51820
KEYLINE_RE = re.compile(r"^l3v1:([A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=):(\d{1,5}):(\d{3,5}):"
                        r"(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,3}(?:\.\d{1,3}){3})\Z")
WGKEY_RE = re.compile(r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=\Z")
SLICE2 = "s4e3"


class HostFail(Exception):
    pass


class Paths:
    """Installed layout. `prefix` relocates every path for rootless dev runs;
    production is prefix "/"."""

    def __init__(self, prefix="/"):
        self.prefix = prefix
        j = lambda *p: os.path.join(prefix, *p)
        self.etc = j("etc", "swarnam")
        self.site = j("etc", "swarnam", "site.yaml")
        self.install_rec = j("etc", "swarnam", "install.json")
        self.l3 = j("etc", "swarnam", "l3")
        self.l3_key = j("etc", "swarnam", "l3", "laptop.key")
        self.l3_peer = j("etc", "swarnam", "l3", "peer.json")
        self.run = j("run", "swarnam")
        self.gen = j("run", "swarnam", "gen")
        self.lock = j("run", "swarnam", "apply.lock")
        self.applied = j("run", "swarnam", "applied.json")
        self.watchdog = j("run", "swarnam", "watchdog.json")
        self.nsup = j("run", "swarnam", "ns-up.json")
        self.launch_session = j("run", "swarnam", "launch-session")
        self.sink_dir = j("run", "swarnam", "sink")
        self.sink_sock = j("run", "swarnam", "sink", "sink.sock")
        self.runner_dir = j("run", "swarnam", "rn")
        self.runner_sock = j("run", "swarnam", "rn", "runner.sock")
        self.runner_sock_link = j("run", "swarnam", "runner.sock")
        self.sink_cfg = j("run", "swarnam", "sink.json")
        self.runner_cfg = j("run", "swarnam", "runner.json")
        self.relay_env = j("run", "swarnam", "relay.env")
        # engagement window (s4e3 W2): token and its wall-clock high-water.
        # Root-owned 0644, bound into NO view (FM5).
        self.window_token = j("run", "swarnam", "window.json")
        self.window_high = j("run", "swarnam", "window.high")
        # holder identity recorded at `up` (D-HOLD-A: re-apply restarts stale holders)
        self.holder_ident = j("run", "swarnam", "holder-identity.json")
        # sw-window.timer drop-in apply writes (runtime, gone at reboot by design)
        self.window_dropin = j("run", "systemd", "system", "sw-window.timer.d", "50-window.conf")
        # PROTOCOL 4b: the runner's filesystem fence (runtime drop-in apply writes
        # from these Paths) and the tracer's own root store
        self.runner_dropin = j("run", "systemd", "system", "sw-runner.service.d", "50-fs.conf")
        self.tracer_store = j("var", "lib", "swarnam", "tracer")
        self.lib = j("var", "lib", "swarnam")
        self.store = j("var", "lib", "swarnam", "runner")
        self.ws_parent = j("var", "lib", "swarnam", "swexec")
        self.ws = j("var", "lib", "swarnam", "swexec", "work")
        self.agent_home = j("var", "lib", "swarnam", "agent")
        self.log = j("var", "log", "swarnam")
        self.chain = j("var", "log", "swarnam", "chain.jsonl")
        self.agent_net = j("run", "swarnam", "ns", "agent", "net")
        self.agent_mnt = j("run", "swarnam", "ns", "agent", "mnt")
        self.exec_ns = j("run", "swarnam", "ns", "swexec")


def account(name, passwd=None):
    """(uid, gid) of a dedicated account, or HostFail naming why not (SF1)."""
    entries = passwd if passwd is not None else [(p.pw_name, p.pw_uid, p.pw_gid) for p in pwd.getpwall()]
    rows = [e for e in entries if e[0] == name]
    if not rows:
        raise HostFail("account_missing:%s" % name)
    _, uid, gid = rows[0]
    if uid == 0:
        raise HostFail("account_uid_zero:%s" % name)
    if gid == 0:
        raise HostFail("account_gid_zero:%s" % name)
    if sum(1 for e in entries if e[1] == uid) != 1:
        raise HostFail("account_uid_shared:%s" % name)
    return uid, gid


_CONTRACT = {}


def contract(sw_ns=None):
    """The C3 namespace contract, read from sw-ns itself (one source), cached."""
    path = sw_ns or os.path.join(HERE, "sw-ns.py")
    if path not in _CONTRACT:
        import subprocess
        import sys
        r = subprocess.run([sys.executable, "-I", path, "contract"], capture_output=True, text=True)
        try:
            _CONTRACT[path] = json.loads(r.stdout)
        except ValueError:
            raise HostFail("contract_unreadable:%s" % os.path.basename(path))
    return _CONTRACT[path]


def dns_kinds(c=None):
    """DNS instance kinds the contract declares, from its `<kind>_listen` keys."""
    d = (c if c is not None else contract()).get("dns") or {}
    kinds = sorted(k[:-len("_listen")] for k in d if k.endswith("_listen"))
    if not kinds:
        raise HostFail("contract_declares_no_dns_instance")
    return kinds


def account_names(c=None):
    return list(ACCOUNTS) + [DNS_ACCOUNT_FMT % k for k in dns_kinds(c)]


def accounts(passwd=None, c=None):
    return {n: account(n, passwd) for n in account_names(c)}


def preexisting_refusals(passwd=None, c=None):
    """SF1 before install changes anything: every account the guard needs that
    ALREADY exists must be dedicated (non-zero uid and gid, uid not shared).
    A missing account is not a refusal: install creates it."""
    entries = passwd if passwd is not None else [(p.pw_name, p.pw_uid, p.pw_gid) for p in pwd.getpwall()]
    names = {e[0] for e in entries}
    out = []
    for n in account_names(c):
        if n in names:
            try:
                account(n, entries)
            except HostFail as e:
                out.append(str(e))
    return out


def view_layout(c=None):
    """The view rows of the contract, or HostFail naming the first absent or
    malformed one. Never guessed: a guard that cannot read how the views are
    built cannot say what they hide."""
    c = c if c is not None else contract()
    roots = lambda v: isinstance(v, list) and all(isinstance(x, str) and x.startswith("/") for x in v)
    for k in VIEW_KEYS:
        v = c.get(k)
        ok = roots(v) if k == "view_pseudo_roots" else (
            isinstance(v, dict) and v and all(isinstance(x, list) for x in v.values())
            and (k == "view_binds_on_top" or all(roots(x) for x in v.values())))
        if not ok:
            raise HostFail("contract_lacks_%s (sw-ns too old for this sw-guard; install the matching tree)" % k)
    return {k: c[k] for k in VIEW_KEYS}


def hidden_by(path, roots):
    """The private root that hides `path` (resolved) in a view, or None."""
    p = os.path.realpath(path)
    for r in roots:
        r = r.rstrip("/") or "/"
        if p == r or p.startswith(r + "/"):
            return r
    return None


def placement_refusals(P, layout):
    """Static, before anything changes, and ONLY what the contract says a view
    would hide: a bound path on a pseudo filesystem the view builds itself
    (`view_pseudo_roots`), or under a root the view declares its binds hidden
    under (`view_binds_hidden_under_private`, per view). A path under /tmp or
    /run is legitimate when the view binds on top of its private mounts. A
    guard path whose kind no view binds is refused too: it would be absent.
    The measured view-check after `up` remains the authority."""
    out = []
    bound = set()
    for view, kinds in sorted(layout["view_binds_on_top"].items()):
        hidden = layout["view_binds_hidden_under_private"].get(view, [])
        for kind in kinds:
            bound.add(kind)
            for path in BIND_KIND_PATH.get(kind, lambda P: [])(P):
                r = hidden_by(path, layout["view_pseudo_roots"])
                if r:
                    out.append("%s_on_pseudo_fs:%s:under_%s" % (kind, os.path.realpath(path), r))
                    continue
                r = hidden_by(path, hidden)
                if r:
                    out.append("%s_hidden_by_view:%s:%s_under_%s" % (kind, os.path.realpath(path), view, r))
    for kind in ("workspace", "agent_home", "runner_dir"):
        if kind not in bound:
            out.append("%s_not_bound_by_any_view (contract view_binds_on_top)" % kind)
    return out


def workspace_refusal(path, uid, gid):
    """sw-ns F5, stated to the operator before `up`: the workspace is a
    directory owned by the exec principal with no group or other bit."""
    try:
        st = os.lstat(path)
    except OSError:
        return "workspace_missing:%s" % path
    if not stat.S_ISDIR(st.st_mode):
        return "workspace_not_directory:%s" % path
    if st.st_uid != uid or st.st_gid != gid:
        return "workspace_owner:%d:%d_want_%d:%d" % (st.st_uid, st.st_gid, uid, gid)
    if st.st_mode & 0o077:
        return "workspace_mode:%04o_want_0700" % stat.S_IMODE(st.st_mode)
    return None


def group_gid(name):
    try:
        return grp.getgrnam(name).gr_gid
    except KeyError:
        raise HostFail("group_missing:%s" % name)


def read_untrusted(path, cap=1 << 20):
    """Read a file another uid controls: no symlink at the last component,
    regular file only, size-capped (design 5.9, root handling of agent-owned
    files). Returns bytes or raises HostFail."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as e:
        raise HostFail("unreadable:%s:%s" % (os.path.basename(path), e.__class__.__name__))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise HostFail("not_regular:%s" % os.path.basename(path))
        if st.st_size > cap:
            raise HostFail("too_large:%s" % os.path.basename(path))
        data = b""
        while len(data) <= cap:
            b = os.read(fd, 65536)
            if not b:
                break
            data += b
        if len(data) > cap:
            raise HostFail("too_large:%s" % os.path.basename(path))
        return data
    finally:
        os.close(fd)


def write_atomic(path, data, mode=0o644):
    d = os.path.dirname(path)
    tmp = os.path.join(d, ".%s.tmp" % os.path.basename(path))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    try:
        os.write(fd, data if isinstance(data, bytes) else data.encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(tmp, mode)
    os.replace(tmp, path)
    dfd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 16), b""):
            h.update(b)
    return h.hexdigest()


def load_module(fname, modname):
    spec = importlib.util.spec_from_file_location(modname, os.path.join(HERE, fname))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def gen_module():
    return load_module("sw-guard-gen.py", "sw_guard_gen")


def ns_module():
    return load_module("sw-ns.py", "sw_ns")


def parse_keyline(line):
    """The jumpbox's `SW-L3 verdict=PASS key=<line>` value."""
    line = line.strip()
    if line.startswith("SW-L3 "):
        m = re.search(r"\bkey=(\S+)", line)
        line = m.group(1) if m else ""
    m = KEYLINE_RE.match(line)
    if not m:
        raise HostFail("l3_keyline_malformed")
    pub, port, mtu, cf, jbt, lpt = m.groups()
    port, mtu = int(port), int(mtu)
    if not 1 <= port <= 65535 or not 1280 <= mtu <= 9000:
        raise HostFail("l3_keyline_out_of_range")
    for a in (cf, jbt, lpt):
        ipaddress.ip_address(a)
    if jbt != L3_JB_TUN or lpt != L3_LAPTOP_TUN:
        raise HostFail("l3_keyline_link_plan_mismatch")
    return {"pub": pub, "port": port, "mtu": mtu, "cf_addr": cf, "jb_tun": jbt, "laptop_tun": lpt}


def link_exists(name):
    """By netlink (`ip link`), never /sys/class/net: sysfs shows the network
    namespace that mounted it, which is not always the caller's."""
    import subprocess
    r = subprocess.run(["ip", "-o", "link", "show", "dev", name], capture_output=True, text=True)
    return r.returncode == 0 and bool(r.stdout.strip())


def link_mtu(name, default=1500):
    import subprocess
    r = subprocess.run(["ip", "-o", "link", "show", "dev", name], capture_output=True, text=True)
    m = re.search(r" mtu (\d+)", r.stdout)
    return int(m.group(1)) if m else default


def cidr_list(nets):
    return ",".join(str(n) for n in nets)


def model_args(**kw):
    """An argparse-like namespace for sw-guard-gen.build_model."""
    class A:
        pass
    a = A()
    defaults = {"profile": None, "site": None, "prior": None, "jumpbox_addrs": None,
                "route_oracle": None, "sw_ns": os.path.join(HERE, "sw-ns.py")}
    defaults.update(kw)
    for k, v in defaults.items():
        setattr(a, k, v)
    return a


def json_dump(obj):
    return json.dumps(obj, indent=1, sort_keys=True) + "\n"

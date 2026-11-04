"""Static scan: whole-value regex grammars whose end anchor is `$` used with match semantics.

A pattern anchored at its start (`^` or `\\A`) is a whole-value grammar. Its end anchor
`$` also matches just before a trailing newline, so under `re.match` / `re.search` the
grammar accepts value + newline. Default-deny: a `$`-ended whole-value grammar is a
finding unless every use resolved for it is `fullmatch` (an unresolved holder is a
finding too). `\\Z` is the end anchor that means the end of the value.

scan({module: source}) -> (examined, findings); tool_sources(dir) collects every
Python source in a directory (by .py suffix or a python shebang)."""

import ast, os, sys
try:
    import re._parser as sre_parse
    import re._constants as sre_c
except ImportError:          # Python < 3.11
    import sre_parse
    import sre_constants as sre_c

MATCHING = {"match", "search"}


def _pattern_text(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        return _pattern_text(node.left)
    return None


def _multiline(call):
    for a in list(call.args[1:]) + [k.value for k in call.keywords]:
        if "MULTILINE" in ast.dump(a) or "'M'" in ast.dump(a):
            return True
    return False


def _walk(items, out):
    for op, av in items:
        if op is sre_c.AT:
            out.append(av)
        elif op is sre_c.SUBPATTERN:
            _walk(av[-1], out)
        elif op is sre_c.BRANCH:
            for b in av[1]:
                _walk(b, out)
        elif op in (sre_c.MAX_REPEAT, sre_c.MIN_REPEAT, getattr(sre_c, "POSSESSIVE_REPEAT", None)):
            _walk(av[2], out)
        elif op in (sre_c.ASSERT, sre_c.ASSERT_NOT):
            _walk(av[1], out)


def _anchors(p):
    if isinstance(p, bytes):
        p = p.decode("latin-1")
    try:
        parsed = sre_parse.parse(p)
    except Exception:
        return None
    ats = []
    _walk(list(parsed), ats)
    return ats


def whole_value_dollar(p):
    """True when pattern `p` is a whole-value grammar (anchored at the start) whose
    end anchor is `$`, which also matches before a trailing newline."""
    ats = _anchors(p)
    if not ats:
        return False
    starts = {sre_c.AT_BEGINNING, sre_c.AT_BEGINNING_STRING}
    return any(a in starts for a in ats) and sre_c.AT_END in ats


def _root(expr, aliases):
    """The holder name an expression reads a pattern from, or None."""
    while True:
        if isinstance(expr, ast.Name):
            return expr.id
        if isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name):
            return expr.attr if expr.attr in aliases else expr.value.id + "." + expr.attr
        if isinstance(expr, ast.Subscript):
            expr = expr.value
            continue
        if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "get":
            expr = expr.func.value
            continue
        return None


def scan(sources):
    """sources: {module_name: source_text}. Returns (examined, findings)."""
    trees = {m: ast.parse(s) for m, s in sources.items()}
    holders = {}           # holder name -> [(module, pattern)]
    examined, findings = 0, []
    for mod, tree in trees.items():
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name) and node.func.value.id == "re"
                    and node.func.attr in ("compile", "match", "search", "fullmatch") and node.args):
                continue
            p = _pattern_text(node.args[0])
            if p is None or _multiline(node):
                continue
            ats = _anchors(p) or []
            if not any(a in (sre_c.AT_BEGINNING, sre_c.AT_BEGINNING_STRING) for a in ats):
                continue
            examined += 1
            if not whole_value_dollar(p):
                continue
            if node.func.attr in MATCHING:
                findings.append((mod, node.lineno, "inline re.%s" % node.func.attr, p))
            elif node.func.attr == "compile":
                holders.setdefault(id(node), (mod, node.lineno, p))
    # resolve each compiled holder to the name(s) it is stored under
    names = {}
    for mod, tree in trees.items():
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                for sub in ast.walk(node.value):
                    if id(sub) in holders:
                        names.setdefault(id(sub), set()).update({node.targets[0].id, mod + "." + node.targets[0].id})
    # aliases: local names assigned from a holder (g = HOLDER.get(k), g = HOLDER[k])
    all_names = set().union(*names.values()) if names else set()
    uses = {}
    for mod, tree in trees.items():
        local = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                r = _root(node.value, all_names)
                if r in all_names or (r and mod + "." + r in all_names):
                    local[node.targets[0].id] = r if r in all_names else mod + "." + r
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and \
                    node.func.attr in ("match", "search", "fullmatch"):
                r = _root(node.func.value, all_names)
                if r is None:
                    continue
                r = local.get(r, r)
                for cand in (r, mod + "." + r):
                    if cand in all_names:
                        uses.setdefault(cand, set()).add(node.func.attr)
    for hid, (mod, line, p) in holders.items():
        used = set()
        for n in names.get(hid, ()):
            used |= uses.get(n, set())
        if not used:
            findings.append((mod, line, "compiled, no fullmatch-only use resolved", p))
        elif used & MATCHING:
            findings.append((mod, line, "compiled, used with %s" % ",".join(sorted(used & MATCHING)), p))
    return examined, findings


def tool_sources(tools):
    out = {}
    for f in sorted(os.listdir(tools)):
        p = os.path.join(tools, f)
        if not os.path.isfile(p):
            continue
        with open(p, "rb") as fh:
            head = fh.readline()
        if f.endswith(".py") or (head.startswith(b"#!") and b"python" in head):
            out[f[:-3] if f.endswith(".py") else f] = open(p, encoding="utf-8").read()
    return out



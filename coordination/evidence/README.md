# `coordination/evidence/` — the ev-v1 evidence ledger

Built in s4a from the evidence-pipeline design debrief §3 under the security
review's pre-build requirements (neither document is published).

**The record is the evidence; an image is an optional attachment to a record.**
Every target-facing command writes one structured record per target at the moment
it runs. Findings are generated from records, never assembled from screenshots
taken afterwards.

## What is here

| Path | Tracked? | What it is |
|---|---|---|
| `README.md` | **yes** | this file |
| `EVIDENCE-LOG.schema.json` | **yes** | the ev-v1 schema. **The schema travels; the records do not.** |
| `.gitignore` | **yes** | ignores this directory's own contents, allowlists the three tracked files (same pattern as `coordination/fleet/`) |
| `EVIDENCE-LOG.jsonl` | no | the live, append-only, hash-chained ledger |
| `EVIDENCE-LOG.spill.jsonl` | no | records that could not be chained (lock timeout, bad tail, unsafe file); provisional ids |
| `EVIDENCE-LOG.lock`, `EVIDENCE-LOG.spill.lock` | no | flock(2) lock files |
| `out/<batch_id>.txt` | no | raw tool output exactly as captured, after a header block |
| `img/` | no | bound images (`ev-shot`) |
| `bundles/F<NN>/` | no | per-finding upload sets (written by the later `finding-pack.py`) |
| `.hmac-key` | no | per-engagement HMAC key, 32 bytes, 0600. Never printed, never copied into a bundle |
| `box-map.json` | no | team ranges + host octets for team/host derivation (engagement data) |
| `ev-shot.json` | no | the capture backend configuration |

## Session start

```bash
tools/ev --init        # creates this dir 0700, out/ img/ bundles/, and .hmac-key (0600) if absent
tools/ev --clock [--target <IPv4>]   # one `clock` record: the jumpbox's `date -u` if reachable, else the target's SMB time through the runner; `source` names which answered
tools/ev --verify      # walk the chain; exit 1 names the first bad seq
```

The key is created **only** by `--init`. If it is missing when `ev` runs, that is a
logging fault (`EV-LOG-FAIL hmac-key-absent`): `cmd_hmac` is null and there is no
fallback to a bare sha256, which would be a password oracle for short command lines.

## Through the runner (s4e2)

When the runner socket exists, `ev` submits every command with `sw run` (it never runs a
target command itself) and binds each record to the runner's receipt:

```bash
tools/ev -a <class> [-t <team>] [-c <claim>] -- '<tool and args>'   # EV-OK req_id=<id> <event ids>
tools/ev --session -a <class> -- '<long job>'                       # prints the session req_id
tools/ev --cite <req_id> <A-B> [-a <class>] [-c <claim>]            # session_action over stored segments A..B
tools/ev --paste < block.txt                                        # shown only after the runner recorded it
tools/ev --backing                                                  # EV-BACKING: claim-bearing records with no req_id
```

- `action` records carry `req_id` and `run_id`. `out` is `out/<batch>.stdout` (stdout only,
  the bytes the runner digested); `hdr` is `out/<batch>.txt` (header + stdout, the gate
  format); `err` is `out/<batch>.stderr`.
- A claim-bearing record with no `req_id`, or one the runner never recorded, is UNBACKED
  (`sw-verify` FAILs it). Local mode (no runner socket) writes such records by design.
  `sw-verify` and `ev --backing` apply in runner mode only; in default (local) mode they are
  not a gate, and an unbacked local record is expected, not a failure.
- `SW-LOG-REFUSED` means nothing ran: no record, exit 75. `ev` never falls back to running
  the command elsewhere and never asks the operator to run it.
- `paste_issued` records use the runner's req_id (the `SW-PASTE req_id=` line).
- The gate and finding-pack read a runner record's header from `hdr` and accept it only when
  `hdr`, the stdout file `out` and the runner end line all hold (`hdr` output byte-identical
  to `out`). A record without `hdr` is read exactly as before.
- `mcp_action` is a registered kind with no writer yet. Deferred to s4e3 (cut line), owed by
  another unit before a writer is useful: the agent needs a way to learn the runner req_id
  of an MCP call (the relay records it only in its own log today).
- Timestamps stay second-precision UTC (`%Y-%m-%dT%H:%M:%SZ`).

### Team and host derivation

`ev` derives team and host from the IPv4 addresses in the command. The source is,
in order: an `evidence_box_map` key in `engagement-profile.yaml`, else `box-map.json`
here. Both are optional. The shape (documentation addresses shown):

```json
{"teams": [{"cidr": "192.0.2.0/24", "team": 1}, {"cidr": "198.51.100.0/24", "team": 2}],
 "host_octets": {"10": "DC", "11": "WEB"},
 "jump_hosts": ["jumpbox"], "jump_addrs": []}
```

An address no range resolves records `team: null`, and such a record is never
`success`. `-t <team>` fills in a team only when derivation found none; the record
then carries `team_source: "hint"` and is never `success` (a hint is not a
derivation; an attest still raises it, because the attest shows the team to you).
If the hint contradicts a derived team the record carries `team_hint_conflict: true`
and stays `unknown`. A missing box map is the logging fault `box-map-absent`. Where a
box map exists, the gate re-derives each bound record's team from it and REJECTs a
mismatch. Reverse-DNS names are never used for attribution.

## Operator usage

```bash
tools/ev -a <class> [-t <team>] [-c <claim>] [-g <agent>] -- '<command>'
```

`<class>`: `access_check priv_esc cred_recovery data_recovery persistence impact defacement verify`.
`<claim>` (optional): one of the scoring claims (`root_access`, `user_access`, …,
`change_made`). It replaces the Block-6 `ssh jumpbox '<cmd>' | tee coordination/scans/<name>.txt`
shape: same keystrokes, no file name to invent.

- **The command runs first, exactly once, unconditionally.** stdout and stderr stream live
  through `tee`, unchanged. `ev` exits with **the wrapped command's** status.
- A logging fault never alters the command. It prints, after the command's output,
  `EV-LOG-FAIL <reason> <id>` on stderr (`<id>` is the event id, or the provisional
  `S<ULID>` if the record was spilled), or `EV-LOG-FAIL NO-RECORD <reason>` when neither
  the ledger nor the spill accepted it. A finding with no record fails closed at the gate.
- Ctrl-C (or SIGTERM to `ev`) writes the record with `interrupted: true`, `rc: null`,
  `result: "unknown"`.
- A command that touches N targets writes N `action` records sharing one `batch_id` and
  one `out/` file.
- **`ev` records; it is not a gate.** Nothing it writes is ROE clearance.

After any `EV-LOG-FAIL` naming an `S…` id: `tools/ev --reconcile` (idempotent).

### What `result` will be

**`unknown`, as shipped, for every tool.** A parser may emit `success` only from the
declared, versioned registry in `tools/ev_parsers.py`, under all six registry conditions
(registered tool, anchored per-host framing, attribution to one commanded address, rc in
the tool's success set, no contradicting marker or second status line, no fault). The
registry ships **one** parser (`nxc-auth@1`) written against synthetic fixtures only and
**not selected** (`verified_against_real_output = False`) until a dry run on the training
range confirms the real tool's framing. Until then success comes only from an operator
attest. Any logging fault, truncation, interrupt, unresolved team or team conflict forces
`unknown`.

### The out/ header

Every `out/` file starts with a `#`-prefixed header: schema, batch id, event ids, seq
range, UTC start/end, operator, agent, action class, targets, rc, parser, `cmd_masked`, the
**masked** command text (JSON-quoted on one line), and any logging faults, then
`# --- output begins …`, then the raw bytes. `out.lines` in a record counts lines of the
whole file, header included.

**Masking is a positive list.** Declared credential-bearing shapes (credential flags of the
listed tools, `user%secret` / `user:secret` values of the listed flags, auth headers and
cookies, URL userinfo, impacket-style `user:secret@host`, credential env assignments) become
`<CRED:h:XXXXXXXX>`: the first 8 hex of the keyed HMAC of the value, a pointer you can match
against the credential store with the key, never the value. Anything credential-looking
that is **not** a declared shape, any quoting the tokenizer cannot parse, and an ambiguous
short flag on an unlisted tool make the header `cmd_masked: false`. So do: a request-body or
tool data flag (`-d`, `--data*`, `--post-data`, `--form`, `--json`, …), a `key=value` /
`key:value` pair (also `&`-joined) whose key looks credential-bearing, a positional after
the share path in `smbclient`, and any literal fed to stdin (`echo`/`printf` piped in, a
here-string or heredoc). That header may exist here; **`finding-pack` must refuse it**
until a human masks it.

**Outward command text is rendered from an allowlist.** The local header keeps
the masker's text. Every copy that leaves the laptop (the header inside each bundle file, and
the "Steps taken" notes in `submit.md`) is re-rendered by `ev_build.render_outward`, and only
these survive:

- the command word of each simple command, and a wrapper's declared options
  (`WRAPPER_BOOL_FLAGS`, `WRAPPER_ARG_FLAGS`; a wrapper option's argument is masked);
- single-letter short flags, long flags, and the multi-character short flags declared for that
  tool (`OUT_SHORT_FLAGS`);
- a bare number of up to 5 digits, only right after a flag declared numeric for that tool
  (`OUT_NUMERIC_FLAGS`);
- protocol words, shell operators, and a redirection's fd number when it is one digit;
- an IPv4 address, `ip:port` or CIDR, only as a whole token or a URL authority (after a
  scheme, a leading `//` or `\\`, or a leading `user@`), and only when spelled canonically;
- `<CRED:h:XXXXXXXX>` / `<CRED:?>` pointers. The masker mints these; a command whose text
  already contains the pointer spelling is `cmd_masked: false`.

A token holding whitespace is re-rendered as a nested command only at the two declared
command-string positions: the argument right after a shell's own `-c`, and the remote command
after an ssh destination. Every other token, or run inside a token, becomes `<MASKED>`, so a
secret the masker did not recognise still does not leave. As a separate layer, `finding-pack`
and the gate run the secret detector over every bundled text file and over `submit.md`; a hit
refuses the pack and REJECTs the gate.

Header values are one line each: CR, LF and control bytes are stripped and length is
capped, and a header with a repeated key is treated as having no header. The
**outward** header is rendered per key: a value survives only if its key is one `ev`
writes and the value matches that key's grammar; otherwise the line reads `# <key>:
<MASKED>` (an unknown key: `# <MASKED>: <MASKED>`), and the line count is unchanged so attest
line numbers still hold. `-g` / `EV_AGENT` and `EV_OPERATOR` must match
`[A-Za-z0-9._-]{1,32}`; a value outside it is not recorded (fault `bad-agent-label` /
`bad-operator-label`), and the command still runs.

Records follow a **closed schema**: `evlog.validate` declares a grammar for every key of every
kind, and a record carrying an undeclared key, or a value outside its grammar, is
record-invalid (spilled, never chained).

`contains_secrets` is forced true for `cred_recovery` and `data_recovery`, and for any
output over the 8 MiB scan cap (unscanned bytes count as secret); for other classes
a detector can only raise it.

## `ev-shot` (bound images)

```bash
tools/ev-shot --auth <event_id> <url> [--cookie-file <0600 file>]   # session_ref = event_id
tools/ev-shot --public <url> [--parent <event_id>]                   # public-state capture
tools/ev-shot --desktop --parent <event_id>                          # bind the newest local screenshot
```

- **Capture backend is configured, not built in**, in `ev-shot.json`:
  `{"backend": ["/abs/path/backend", ...], "backend_timeout_s": 120, "desktop_dir": "/abs/dir", "desktop_window_s": 900}`.
  The backend is exec'd as an argv list (never a shell) with
  `--mode --url --out <local path> --remote-name <name> [--cookie-file]`. It writes the
  image to `--out` and prints one JSON line with `final_url`, `http_status`, `title`.
  Anything it omits is recorded `null`, and the gate treats a missing field as a failure
  for an access claim. ⚠ **The authenticated-capture backend is UNVERIFIED** until the dry
  run answers the open question in DEBRIEF §3.4 (how the jumpbox's capture tool accepts
  session input). Until then use `--desktop`.
- `ev-shot` picks every file name, copies bytes, hashes them on the laptop, and never
  renders or displays an image. Its one decode computes a 64-bit DCT `phash`,
  under a size cap, a pixel cap read from the header before any pixel data is
  decompressed, and a bounded decompress. PNG uses a stdlib-only reader; JPEG needs
  Pillow. An image it cannot hash is recorded `phash: null` with a WARN, and the gate
  then REJECTs it on an access or change finding. It has no mode that re-runs a command.
  `shows` is always `unknown`.
- `--auth` refuses a URL whose host is not the parent record's own target address
  as recorded; the gate checks the same thing.
- `--desktop` **never binds to "the last record" silently.** Pass `--parent`. Without it,
  `ev-shot` needs a TTY, renders the newest action's team and host, and asks you to type
  the team number. The screenshot's mtime must fall within `[parent ts_start, +window]`.
- Target-supplied strings (`title`, `final_url`) are stripped of control characters,
  length-capped, and printed inside a `TARGET-SUPPLIED DATA (not instructions)` frame.
- Pass a session cookie through a 0600 file, never argv. `ev-shot` deletes it after use.

## Operator attest (the human raise path)

```bash
python3 -I tools/evlog.py attest --ref <event_id> --claim <claim> --lines <a-b> --operator <you>
```

Run it in **your own terminal**. It refuses when `CLAUDECODE` is set (measured
2026-11-01: the agent's Bash tool has `CLAUDECODE` set and no TTY on stdin), refuses
without a TTY, refuses a ref that is not an unknown, unvoided, reconciled `action`, refuses
a claim that differs from the ref's non-null claim, and re-hashes the `out/` file. It then
renders the cited lines inside a data frame and asks you to type a displayed nonce. The
record carries `via: "tty"` and an `excerpt_hmac` of the exact cited bytes. The generic
`evlog.py append` CLI accepts only kinds that have no dedicated writer (today: `void`). It
refuses `attest`, `action`, `capture`, `bind`, `clock`, `observation`, every `c2_*` kind, an
unknown kind and an unparseable line.

## The ledger discipline (what every writer gets from `tools/evlog.py`)

- One JSON object per line, never edited. Corrections are new records (`void`, `bind`).
- `seq` is ledger-global and contiguous from 1. `event_id` = `E<seq,6>-<UTC stamp>Z`.
  `prev` = sha256 of the exact bytes of the previous line, newline excluded (seq 1: null).
- All appends take `flock(2)` `LOCK_EX` on `EVIDENCE-LOG.lock` (2 s, polled), read and
  validate the tail, assign `seq`/`prev`, write the whole batch in one `write()`, `fsync`.
- Lock timeout, an invalid tail (no newline, unparseable, unknown schema), an unsafe ledger
  (symlink, not a regular file) or a write failure: the batch goes to the spill under its
  own lock with `prev: null`, `unchained: true`, `provisional_id: S<ULID>`. Reconcile
  appends it under the main lock, keeps `provisional_id`, never rewrites the spill.
- Records are validated before append (required fields per kind, integer-or-null team,
  enums, claim from the enum or JSON `null`, the **string** `"null"` rejected, 4 KB cap).
  An invalid record never enters the ledger; it spills with `invalid: true` and reconcile
  refuses it. A caller record carrying `seq`, `prev`, `event_id`, `unchained` or
  `provisional_id` is rejected.
- Files are opened relative to a directory fd with `O_NOFOLLOW`; new files are 0600 and
  `O_EXCL`; directories 0700.
- Content by reference only: paths + digests. No bulk output, no secrets, no key.

## Interfaces for the later builds (`evidence-check.py`, `finding-pack.py`, `tools/c2`)

Import from `tools/` (resolve the directory from your own `__file__`, then
`sys.path.insert(0, that_dir)`; run interpreters with `-I`):

```python
import evlog, ev_parsers
evlog.SCHEMA                      # "ev-v1": the one schema string; never retype it
evlog.KINDS, evlog.C2_KINDS, evlog.ACTION_CLASSES, evlog.CLAIMS, evlog.RESULTS, evlog.INDICATORS
evlog.append(records, evdir=None, batch=False, finalize=None) -> AppendResult(status, ids, reason, batch_id, faults)
    # status "ledger" | "spill" | "none". Never raises for logging faults.
    # finalize(assign, recs) runs under whichever lock the batch lands under; returns per-record patches.
evlog.validate(record) -> [error tokens]
evlog.verify(evdir) -> (ok, first_bad_seq, message)          # gate: must pass
evlog.reconcile(evdir) -> (appended, already_present, refused_invalid)
evlog.Ledger(evdir).resolve(id) -> (record, "ledger"|"spill") | (None, None)
    # event_id and provisional_id are ALIASES. A ref that resolves only to "spill" is unreconciled -> REJECT.
evlog.read_out_lines(evdir, "out/<f>", "a-b") -> (file_sha256, cited_bytes)   # safe open, range-checked
evlog.keyed_digest(evlog.load_key(evdir), data)                # recompute cmd_hmac / excerpt_hmac
evlog.attest_preflight(evdir, ref, claim, lines, require_tty=False)  # writer-side subset of the attest conditions
evlog.sanitize(text, cap), evlog.data_frame(label, lines)     # target-derived text
ev_parsers.get("<id>@<version>") -> parser | None              # exact version; works even if unselected
ev_parsers.run(parser, argv, targets, output_bytes, rc, faults, claim) -> ParseResult
    # .get(addr) -> {"result","indicator","lines"}; lines count RAW output (subtract the out/ header).
```

Rules the consumers must keep (security review): reject a referenced record whose `schema` is
not `evlog.SCHEMA`; ignore and never count a `kind` you do not know (exact match only);
re-run the named parser over the cited lines and require the same result; rehash
every referenced `out/` and `img/` file; `c2_arm` / `c2_intent` / `c2_submit` /
`c2_inventory` count as evidence of nothing, and a `c2_task` action with `claim: null`
satisfies no claim; refuse any header with `cmd_masked: false`; never copy an `out/` file
with `contains_secrets: true` verbatim; never write `.hmac-key` bytes into a bundle; strip
`cmd_hmac` and `params_hmac` on any forward.

`tools/c2` writes its kinds through `evlog.append()` (the library accepts them; the CLI
does not). For submit-before-log it should treat `AppendResult.status == "none"` as
"refuse the submit".

## Packing and the pre-submission gate (s4b)

```bash
python3 -I tools/finding-pack.py F30 --claim root_access --refs <E…|S…|B…>[,…] [--teams 1,2] [--verbatim <E…>[,…]]
python3 -I tools/evidence-check.py F30          # exit non-zero = do not submit
```

- `finding-pack` writes `bundles/F30/` (the upload set, ≤20 files), `bundles/F30.submit.md`
  (portal fields in a machine block, plus notes) and one `bind` per claim, then runs the gate;
  its last line is the gate's verdict. It refuses a `cmd_masked:false` header. Every `out/` file,
  whatever its class, is bundled by default as the **masked derivative**: the outward
  header, a note line saying what the derivative keeps, then the output with every token that is
  not an IPv4 address, `ip:port`, status glyph or protocol name replaced by `<MASKED>`.
- **What the scorer sees by default, and when to pass `--verbatim`.** With no flag the scorer
  sees only addresses, ports, status glyphs and protocol names from your output, so the
  lines that **prove** an access claim (the user, the privilege, the command result) arrive
  masked. The gate still PASSes, because rule 0 is proven from the ledger, but a scorer may not
  accept a fully masked proof. To show it, name the proof action with
  `--verbatim <E…>[,<E…>]`. Only a record whose output is not secret is accepted: not
  `contains_secrets`, not truncated, and not `cred_recovery`/`data_recovery`. That file is then
  copied with its output unchanged (the header is still rendered outward). The flag is written
  into every bind of the batch, and both tools print it: `FINDING-PACK: VERBATIM …`, and the gate
  line `VERBATIM by operator flag (bind …, recorded operator (not authenticated) …)`. With no
  flag the gate prints `verbatim: none`. Option names must be spelled in full: a prefix of
  `--verbatim` is a usage refusal.
- **Review the bundle before you submit.** Open every file in `bundles/F30/`, verbatim copies
  and images especially: images leave as bytes, and nothing masks what is on screen in them.
- `submit.md` is bound by digest: every bind records its sha256 and the gate requires a byte
  match. Any edit after packing is a REJECT; re-pack instead.
- `evidence-check` verifies the chain, re-hashes every cited file, re-runs the named parser,
  re-checks every attest, recomputes the masked derivative, enumerates the bundle itself,
  and prints every attest it relies on with its basis lines and `attests=<n>`. Exit 0 PASS,
  1 REJECT, 2 ERROR, 3 USAGE; the last line is always `EVIDENCE-CHECK: PASS|REJECT <F##> reasons=<n>`.
- Images on `access` or `change` findings need a `phash` in their capture record; `ev-shot`
  computes it. An image recorded `phash: null` REJECTs on such a finding.
- The gate REJECTs an empty bundle, and a bundle that lacks the `out/` file of any record
  rule 0 relied on. It accepts success from a parser only if that parser is marked
  verified; `evlog.py append` refuses every `action` record (only `ev` writes them).
- Re-packing appends a new bind batch; the gate reads only the newest one for the finding.

## Residuals (stated, not hidden)

- **Single OS user.** Any process running as the operator's user, including the
  agent, can append an `attest` that passes every structural check the gate applies.
  The gate stops stale, mismatched and claim-upgrading attests, not forged ones. The
  `CLAUDECODE`/TTY/nonce checks are speed bumps against a compliant agent, not a
  mechanism against a steered one (it can call the library directly or edit the code).
  The control against forgery is a **practice**: read the gate's rendering of every
  relied-on attest before submitting. It becomes a mechanism only when attest authority
  moves to a separate account.
- **The chain is tamper-evident, not tamper-proof.** A same-user writer can rewrite the
  whole file and re-chain it. The newest line has no successor, so an edit to it alone is
  invisible to `verify`; `verify` prints the tail hash so it can be noted elsewhere.
- **The lock is held while the `out/` file is written**, so a very large output lengthens
  lock hold and concurrent writers may spill (never block). Reconcile recovers them.
- **Parsing is narrow on purpose.** With no verified parser, every record is `unknown`
  until attested. That costs one attest per finding; it removes the parser fail-open.
- **The authenticated-capture backend is UNVERIFIED**, and so is `nxc-auth@1` against
  real tool output. Both are named items for the training-range dry run.

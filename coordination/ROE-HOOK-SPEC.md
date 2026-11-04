# ROE pre-command hook: specification (design only)

Status: **SPEC, not built, not armed.** Nothing in this document is wired into
`.claude/settings.json`. s4a writes the spec; s4b runs the measurement plan in
section 9 and fills its table; the build follows only after a security review
of this spec and the filled table. Requirements traced: the s4a security
review and ruling (d), and round 2 (the R-1
ruling). The review and the design input (C2 API adapter design §2.4) are
local documents and are not published.

Register: controls, interfaces and failure modes. No technique detail. The only
addresses named are documentation ranges.

Marks used below:
- **TO-VERIFY**: a statement about harness behaviour that has not been measured
  on this machine in the operator's real launch mode. Nothing marked TO-VERIFY
  may be relied on until section 9's table has a measured row for it.
- **RESIDUAL**: a gap this design names and does not close.

---

## 1. What the hook is, and what it is not

The hook runs `tools/roe-lint.py` before a target-capable tool call and blocks
the call unless the gate's own process returns PASS. It moves the ROE gate from
a practice (the agent chooses to lint) to a mechanism for the tool calls it
actually intercepts.

**It is not a boundary.** The agent runs as the same OS user that owns
`.claude/settings.json`, `.claude/settings.local.json`, the hook script,
`tools/roe-lint.py` and `engagement-profile.yaml`, and the session's permission
list allows file writes and in-place edit/copy/move shell verbs. A steered or
mistaken agent can therefore edit the file that arms the hook, the hook, the
gate or the profile. On a single OS user the hook **binds a compliant agent and
is a tripwire for a steered one.** Section 7 states this residual and what the
dedicated-account option (D2) would change.

**What the gate it runs can see.** `tools/roe-lint.py` reads the target
literals written in the command text, and the contents of an `--excludefile`.
Anything else that supplies a target is outside its reach, so the hook cannot
block it either, and a command beside an in-scope literal can PASS. Examples,
not a complete list:
- targets from stdin, a file, a list a program computes, or a random-target
  option;
- name resolution: a single-label name is not read (a dotted name FAILs);
- code the gate does not read: scripts, and tool configuration files;
- targets a tool follows or discovers at run time: redirects, crawls.

The `-iL` refusal matches `-iL` followed by a space or `=`; a glued form
(`-iL<file>`) is not refused.

A network egress allowlist on the jumpbox, generated from the profile
(planned, not built), would control only traffic the **jumpbox** originates.
Two classes are held by nothing except operator practice and oversight, now
and after that allowlist exists:
- (a) traffic a command starts on a target host: ssh onward from a
  compromised host, remote-exec payloads that run on the target, and proxies
  or tunnels through a compromised host (including a loopback proxy that
  forwards onto a pivot);
- (b) the action class on recon-only ranges when targets come from a file or
  stdin: a network filter cannot tell a scan from an exploit.

The hook and the gate are a pre-flight check on literal out-of-scope and
off-limits addresses, not a boundary on where traffic goes.

**It never claims coverage it has not measured.** The hook's reach across
subagents, forks, background agents, MCP tools and the operator's shell-escape
mode is unknown until section 9's table is filled. Until then this spec claims
coverage for **no** context except the one the positive control proves (main
session Bash), and every unmeasured context is a named bypass.

---

## 2. Interception scope

**Default-deny over every tool.** The hook's matcher covers **every** tool the
harness can call, not a list of tools. Coverage is not an enumeration of the
tools known today: the harness's tool set changes between versions and between
launch modes, and an unlisted shell-capable tool would otherwise be a silent
bypass. (The defect this avoids: an enumeration of tools read as "every tool".)
**TO-VERIFY:** that a match-everything matcher fires for built-in, MCP and
deferred/late-loaded tools alike (section 9 cell W).

Inside the hook, the tool name is dispatched in this order. The **first** row
that matches decides; a tool that matches no row is **blocked**.

| Order | Tool class | Hook action | Why |
|---|---|---|---|
| 1 | `Bash`, and **any other tool whose input carries a shell command or shell condition** (a monitoring/polling tool that runs a shell condition, a background shell, a shell variant for another OS) | Command text extracted from the declared command field and classified (section 3); linted unless LOCAL | Each is a path to a network tool. A shell-capable tool is listed **by exact name with its command field** in `SHELL_TOOLS`; a new shell-capable tool is blocked (row 6) until it is added there. |
| 2 | URL fetchers and browser-navigation tools | The URL (or navigation target) is linted | A URL can name a target. Listed by exact name with the URL field in `URL_TOOLS`. |
| 3 | MCP tools (`mcp__` prefix) | Dispatched by server (rename rule below) | A target-capable server executes network tools for the caller. |
| 4 | `LOCAL_TOOLS`: tools with **no execution capability and no target-aimable network capability**, named exactly | Allowed without linting | See the allowlist below. Each entry states why it is on the list. |
| 5 | Deferred-execution tools (scheduled or recurring prompts, remote/cloud agents, tools that start execution in another context) | **Blocked** | Their execution happens later or elsewhere; the hook cannot see the eventual tool calls from here, and whether it fires on them is unmeasured (section 9). The operator runs these out of band (section 6). |
| 6 | **Anything else** (an unknown tool, a renamed tool, a tool added by a harness update) | **Blocked**, reason "tool not classified" on stderr | Fail closed. A new tool produces friction, never a silent pass. |

**`LOCAL_TOOLS` (the only allow-without-lint list; owned here).**

| Tool (exact name) | Why it is allowed |
|---|---|
| `Read`, `Glob`, `Grep` | Local reads. No execution, no network. |
| `Write`, `Edit`, `NotebookEdit` | Local writes; the edited notebook is not executed by this tool. A file written here and later executed is caught when it is executed through a row-1 tool (an unlisted script is OPAQUE, section 3). |
| `Agent` (subagent spawn) | Spawning carries no target. The **subagent's own tool calls** are what matter; whether the hook fires on them is a section 9 measurement, not an assumption. |
| Planning, todo, task-status, message-to-agent and tool-search tools | No execution, no network. |
| `WebSearch` | Network, but **not target-aimable**: it queries a search provider, not an address the caller names. Kept here by explicit decision; remove it to make it blocked. |

The lists `SHELL_TOOLS`, `URL_TOOLS` and `LOCAL_TOOLS` are keyed on the exact
tool names this harness version reports. A block for "tool not classified" is
written to the decision log (section 5) with the tool name, and surfaced in the
operator's status view (7.2), so the operator can classify it; until
classified it is blocked.

**Matching rule for MCP (rename-safe).** The hook matcher covers **all** MCP
tools (`mcp__` prefix), not one server's name. Inside the hook, the server part
of the tool name is looked up in two declared lists kept beside the hook:

- `TARGET_CAPABLE_SERVERS`: today the configured name in `settings.json`'s
  allow list (`kali-server`). Calls to these are linted (section 4).
- `NON_TARGET_SERVERS`: servers declared to have no target reach. Allowed
  without linting.

A server in **neither** list is treated as target-capable (fail closed). A
rename therefore produces friction (blocked calls naming the new server), never
a silent pass. Note that one MCP server can be registered under different names
in different configurations on the same machine; the declared list is keyed on
the name **this** project's configuration uses, and the startup check in 7.2
reports any configured server absent from both lists.

**MCP argument extraction.** For a target-capable MCP call the hook builds the
text it lints from the tool's argument values (target, URL, command and
free-text fields), never from the tool name alone. A call whose arguments carry
no verifiable target reaches `roe-lint` as an empty or targetless command and
is FAILed, so it blocks. A non-network status call on a target-capable server
will therefore block unless its exact tool name is placed on a per-tool LOCAL
list; that list is part of the spec's stated friction and is empty by default.

---

## 3. Recognising a target-facing command

Every command taken from a row-1 tool (section 2) is split into segments at
shell control operators (sequencing, conjunction, disjunction, pipes,
background, newlines). Each segment is classified, and **the command's class is
the most restrictive of its segments** (OPAQUE-UNREADABLE over OPAQUE over
TARGET over LOCAL).

**LOCAL is a property of the verb AND its arguments, never of the verb alone.**
Several verbs with no network capability of their own can still run an inner
command, load code, or open a connection through their own options or program
text, and the shell itself turns some redirection targets into network
connections whatever the verb is. A LOCAL segment is allowed without linting,
so a verb-only rule would let such a segment carry a target past the gate.

| Class | Membership | Hook action |
|---|---|---|
| **LOCAL** | A verb on the LOCAL grammar table below, used **only** with arguments its row allows, in a segment that carries **none** of the segment-level demotions below. Repo-local tool paths named exactly. | Allowed without linting, even when the text contains an address literal (searching a saved scan for an address is LOCAL). |
| **TARGET** | Network-tool verbs (inventory taken from the network-capable entries of `settings.json`'s allow list), remote-shell and file-copy-over-network verbs, URL fetchers, the evidence wrappers (`tools/ev`, `tools/ev-shot`) when built, **and any segment that is not LOCAL and carries an IPv4 literal, a CIDR, a hostname or a URL.** | Linted by `roe-lint` (section 4). |
| **OPAQUE** | Shell-in-shell (`bash -c`, `sh -c` and kin), `eval`, `xargs`, interpreters running inline code or any script not on the LOCAL list, a heredoc, a verb on the LOCAL table used with an argument its row demotes, a segment-level demotion below, and **any verb on no list at all** (an unknown verb may execute anything, so it is never LOCAL and never "TARGET without a literal"). Privilege/env/timing/proxy **wrappers** are unwrapped first and the inner text reclassified; if unwrapping fails the segment is OPAQUE. | **Treated as TARGET**: linted on the literals it shows (R-1, decided below). `roe-lint` FAILs text with no verifiable target, so an OPAQUE segment with no literal target blocks. |
| **OPAQUE-UNREADABLE** | Command or process substitution anywhere in the segment; a variable or parameter expansion in **any** argument position; any segment the splitter cannot parse (unbalanced quoting, unknown construct). | **Blocked by the hook without consulting the gate**, whatever literals the segment also shows (R-1 condition 1). The gate now FAILs this class default-deny within the scope stated in the second-layer paragraph below (round 4), and reads address literals from quote-removed words, failing any text whose address-shaped runs differ from them. It is not complete: forms outside that scope are not read. The hook therefore enforces this class itself and never treats a gate PASS as clearing it. |

**Second layer, now in the gate itself (s4a).** `roe-lint --command` enforces
OPAQUE-UNREADABLE independently of this hook: any segment carrying a variable
or parameter expansion, command substitution (`$(...)` or backticks), process
substitution, arithmetic or brace expansion, `$'...'` quoting, or unparseable
quoting is FAIL (exit 2) whatever literals sit beside it, with the construct
class named on the verdict line. Since round 4 the
scanner is default-deny rather than a list of forms: backslash-newline pairs
are removed first; in an expanding context a `$` FAILs unless it ends its
word; zsh `=(...)` and a parenthesised word suffix (glob qualifier) FAIL; and
**every** quote-removed word of a segment that is not LOCAL is rescanned as
shell text one level deeper, whatever its verb, so text any further program
might hand to a shell is read. The only rescan exemption is a segment whose
first word is a bare verb from the "any arguments" rows of the LOCAL table
below, with no redirection before it (the shell skips a leading
redirection, so its target is never the verb). This over-flags program text that uses `$` (awk, sed, inline
interpreters) and `$` or brace lists handed to a network tool; those are FAIL,
and the friction is owned here.
Literal-only OPAQUE text is still judged on its literals (R-1). The hook must
still block this class itself: the gate is a second layer, not a substitute.
**Scope:** the forms exercised by the arms in `tools/addrset-smoke.sh`, in the
executing shell (zsh 5.9) and bash. Not covered: a target a program computes
from data the text does not show (R-2, R-3), and expansion forms that begin
with none of `$`, a backtick, `<(`, `>(`, `=(`, a brace list or a
parenthesised suffix (tilde, globbing away from an address, zsh `=cmd`). A
PASS is not evidence that the command has no run-time-computed target.

**Address words (default-deny).** In every word of every non-LOCAL command,
at every rescan level, an address may appear only as one whole canonical
dotted quad, bounded by the word's edge, `@ / : [ ] =`, or a comma whose
other side is itself a whole address. A partial, ranged or listed address, an
address glued to other text, a spelling the C resolver reads as a different
address (integer, hex, leading-zero octet, three-part), any IPv6 piece, and a
glob character in an address's path component are FAIL. An `--exclude` value
subtracts only inside its own command; an `--excludefile` is credited only on
a top-level command whose own verb is on the reconnaissance allowlist. On a
recon-only range every command is judged by its own verb.

**Segment-level demotions (any verb, LOCAL ones included).**
The splitter models the shell that actually executes the Bash tool's text (measured: zsh 5.9 on this machine), not POSIX sh. zsh's `=(...)` is process substitution. Parameter-expansion flags and glob qualifiers that run code are OPAQUE-UNREADABLE. Any `$` the splitter cannot prove literal is OPAQUE-UNREADABLE. The section 9 measurement records the executing shell for each cell.
- A redirection whose target lies in the shell's network pseudo-device
  namespace makes the segment **OPAQUE**; so does any argument naming that
  namespace (cheap, and removes a reliance on which verbs interpret it).
- Process substitution, in either direction, makes the segment
  **OPAQUE-UNREADABLE** (above).

**LOCAL grammar table (stated, so its friction is owned here).** A row's
"demoted by" column names option or argument classes; the build turns each
class into an exact list from the tool's own documentation and pins it with the
fixtures below. A verb whose documentation shows an option that runs a
program, loads code or opens a connection, and whose row does not name that
class, is **removed** from the table rather than kept on trust.

| Verb(s) | LOCAL when | Demoted to OPAQUE by |
|---|---|---|
| `grep`, `ls`, `cat`, `head`, `tail`, `wc`, `uniq`, `cut`, `tr`, `diff`, `jq` | any arguments | segment-level demotions only |
| `find` | search and print/list actions only | its execute-family actions (any action that runs a command, with or without confirmation) |
| `sort` | ordering options only | any option whose value names a program to run |
| `cp`, `mv`, `mkdir`, `touch`, `chmod`, `tee` | local paths | an argument in the network pseudo-device namespace (segment-level) |
| `base64`, `xxd`, offline hash tools (named exactly: the coreutils digest family) | any arguments | segment-level demotions only |
| `date`, `pwd`, `which`, `whoami` | any arguments | segment-level demotions only |
| `hostname` | **no** arguments | any argument |
| `ip` | read-only address and route listing forms only | any other subcommand, including any form that runs a command in another context |
| `ifconfig` | **no** arguments | any argument |
| key generation tool | the key-generation form only | any option that loads a library or contacts a device or service |
| `git` | a **fixed** subcommand list that does not contact a remote (status, diff, log, show, rev-parse, ls-files, blame, branch listing, add, commit) | any configuration-override global option, any option whose value names a program or helper to run, any subcommand off the fixed list |

**Moved off the LOCAL list by this revision.**
- `awk` and `sed`: their program text is code that can run commands, so a
  stream-editor segment is **OPAQUE** (linted on its literals). Friction:
  address searches in saved output use `grep`.
- `xmllint`: it can load documents by URL, so it is no longer LOCAL; it is
  TARGET when a URL or address is present and OPAQUE otherwise.
- General-purpose crypto toolkits are not "offline hash tools": they carry
  network client subcommands and are not on the table.

**RESIDUAL R-3 (configuration-borne execution).** Some allowed forms can run a
program named in a configuration file rather than on the command line (version
control filters, external diff and pager settings, commit hooks). The command
text does not show it, so the hook cannot judge it. This is the same class as
R-2 (a behaviour named only inside a file). On a single OS user it is closed by
nothing here; under D2 the configuration files that can name programs would be
among the protected paths.

**Required build fixtures (one per construct, each with its LOCAL control).**
Every row is a pair; the build's hook test suite must show both verdicts. All
addresses are documentation ranges.

| Construct | Fixture (must not be LOCAL) | Control (must be LOCAL) |
|---|---|---|
| search verb, execute-family action | `find` with an execute-family action, path argument naming `192.0.2.20` | the same `find` with a print action |
| sort, program-naming option | `sort` with a program-naming option | `sort` with an ordering option |
| stream editors | `sed` and `awk`, each with program text naming `192.0.2.20` | `grep` for `192.0.2.20` in the same file |
| VCS configuration override | `git` with a configuration-override global option before `log` | `git log` |
| VCS subcommand off the list | a remote-contacting `git` subcommand | `git status` |
| network pseudo-device redirection | a LOCAL verb redirecting output into the pseudo-device namespace for `192.0.2.20` | the same verb redirecting to a regular file |
| process substitution | a LOCAL verb reading a process substitution | the same verb reading a regular file |
| expansion beside a literal | an in-scope literal plus a variable expansion (must be **blocked**, OPAQUE-UNREADABLE) | the same with the literal alone, linted, PASS |
| unknown verb | an unlisted verb with no literal (must block: OPAQUE, gate FAIL) | a listed LOCAL verb with no literal |
| `hostname` / `ifconfig` / `ip` | each with a disallowed argument or subcommand | each in its allowed form |

**Friction this causes, owned by this spec.** Remote git operations, package
installs, stream editors and any interpreter script not on the LOCAL list are
blocked or linted in-session; blocked ones become operator out-of-band actions
(section 6). Shell constructs that the agent uses for convenience
(substitutions, loops with variable targets) block unless rewritten with
literal targets. This is deliberate: a gate that cannot read a command has not
cleared it.

**R-1 (OPAQUE with an in-scope literal): DECIDED, rule (a), accept** (security review
round 2 ruling). OPAQUE text is judged on the literals it shows. An
interpreter, shell-in-shell or stream-editor segment that carries an in-scope
literal is cleared on that literal, though the code could compute a different
target at run time. Ground: on a single OS user the hook is a tripwire (section
7), and a strict mode would add large friction while buying nothing against a
steered agent that can edit the hook. Two conditions bind the build:
1. A variable expansion or a substitution in any argument position is
   OPAQUE-UNREADABLE and is **blocked** regardless of literals (class table
   above).
2. If D2 is adopted (section 7.3), the hook becomes a boundary and this
   decision is **re-opened**: strict OPAQUE mode is reconsidered then.

**RESIDUAL R-2 (indirect targets).** A target named only inside a file (a
target-list file, a URL list) is not visible in the command text. `roe-lint`
already FAILs the file-driven target forms it recognises; any it does not
recognise reach the gate as text with no verifiable target, or with an
unrelated literal. The C2 adapter avoids this class by linting the resolved
address set with `--addr-set` (design §2.4).

---

## 4. Invoking the gate and translating its exit status

**Invocation.** The hook runs `python3 -I <absolute path>/tools/roe-lint.py`
with the extracted command text on **stdin** and no mode flag (the gate's
command-on-stdin input). Stdin, not argv: argv is visible in process listings
and command text can carry credential arguments. The hook never resolves the
gate through `PATH` or the working directory. The profile is the default path;
the hook passes no `--profile-path` the agent could influence.

**Reading the verdict.** The hook allows the call **only if all of these hold**:
1. the gate's own process exited **0**;
2. its stdout contains **exactly one** line beginning `ROE-LINT:`;
3. that line is the **last** stdout line and its label is `PASS`.

Anything else is a block. This is stricter than "exit 0", on purpose: a
Python process that dies at import time (an edit that breaks the file, a
missing module) exits 1 with no verdict line, and an argument-parser fault in
older versions of the gate exited 2 with no line. Requiring the line and the
code to agree turns every such case into a block. (The gate's side of this
contract is built in s4a: every gate path now prints exactly one verdict line
that matches its exit status; see `tools/addrset-smoke.sh`.)

**Translation to the harness's blocking signal.** The gate's DENY is exit
**1**. **TO-VERIFY:** the harness is believed to block a pre-tool call only
when the hook exits with one specific code (believed 2), or emits a structured
deny decision on stdout, and to treat other non-zero exits as non-blocking
hook errors that let the call proceed. If that belief holds, passing the gate's
status through would fail open on **every DENY**. The hook therefore never
passes the gate's status through: it maps "allow" to exit 0 and **every** other
outcome to the harness's blocking signal, with the reason on stderr. Which
blocking channel is used (exit code or structured decision) is chosen after
section 9 measures both; the spec requires exactly one channel, used for every
block.

**Outermost normalisation.** The hook command line registered with the harness
wraps the hook so that any non-zero exit from the hook itself, including
"interpreter not found" and "script not found", is converted to the blocking
signal at the outermost layer. **TO-VERIFY:** that the harness runs the
registered command through a shell, which this wrapping relies on.

### 4.1 Fail-closed outcome table

| Outcome | Decision |
|---|---|
| Gate exit 0, one verdict line, last, `PASS` | allow |
| Gate exit 0 with no verdict line, two lines, or a non-PASS label | **block** (disagreement) |
| Gate DENY (1), FAIL (2), USAGE (3) | **block** |
| Gate killed by a signal, or any other exit status | **block** |
| Gate exceeds the hook's internal deadline | **block** (hook kills the gate) |
| Interpreter or gate script missing / unreadable | **block** |
| Hook-input JSON unparseable, or missing the tool name or input | **block** |
| Tool name matched but argument extraction fails | **block** |
| Exception anywhere inside the hook | **block** (top-level guard) |
| Hook itself cannot start | **block** via outermost normalisation (TO-VERIFY) |
| Harness timeout on the hook | **MUST be DENY**, and the hook's mandatory internal deadline is what makes it so: that deadline is set below the harness timeout and blocks first, so the hook never relies on the harness timeout. What the harness itself does on its timeout is TO-VERIFY (section 9 cell T); a fail-open there is a named bypass, not a pass |

**Timeouts.** A timeout counts as DENY, unconditionally. The hook enforces
its own internal deadline on the gate, set below the harness's configured hook
timeout, and blocks when it is reached. This deadline is **mandatory**; it does
not depend on what section 9 cell T measures. The harness timeout is set well
above the gate's measured worst case (the gate's local-address detection alone
allows up to 5 s). A harness timeout that lets the call proceed would be a
fail-open, so the hook never relies on the harness timeout to block. The margin
between the two deadlines is recorded in the build notes.

---

## 5. Decision log

Each hook decision appends one record to a gitignored log beside the evidence
store: time, tool name, session and agent identifiers if the hook input carries
them, class (LOCAL/TARGET/OPAQUE), the gate's verdict label and exit status,
the hook's decision, and the command as an HMAC (or masked form), **never the
raw command text** (it can carry credential arguments). A logging failure never
changes the decision; it is reported on stderr.

---

## 6. Override path

**No in-session override exists.** No token, phrase, environment variable,
flag or file the agent can produce is accepted by the hook as an override. The
two override routes are both out of band:

1. **The operator runs the command in their own terminal**, outside the agent
   session, and records it with the evidence wrapper as a manual action
   (`agent:manual`).
2. **The operator corrects the profile** and re-checks it with
   `python3 tools/roe-lint.py --profile`. (`tools/gate-smoke.sh` tests the
   gate on its own fixture profile by default and does not read the live
   profile; `--live` aims its fixture-written arms at the live profile, so it
   is red on any real ranges and is not a fitness check.)
   (The agent can also write the profile on a single OS user; see section 7.)

A file-based override is **not** part of this spec. If one is ever added, it
must be labelled a single-user practice (the agent can write it), carry an
expiry, apply to one command digest, and be logged in section 5's log.

---

## 7. Tamper honesty and the self-disarm residual

### 7.1 The residual, stated

On a single OS user, **the agent can disarm the hook**: it can edit
`.claude/settings.json` or `.claude/settings.local.json` to remove the hook
registration, edit the hook script, edit `tools/roe-lint.py`, or edit the
profile, because the session permits file writes and in-place edit/copy/move
shell verbs. Whether a mid-session edit to the settings files takes effect in
the running session, and whether the harness's own hook-review step intervenes,
is TO-VERIFY (section 9 cell S). This is a **practice-level residual**: the
control against self-disarm is the agent's compliance plus the operator
noticing. It is not closed by anything in this spec.

### 7.2 What can be done within the single-user constraint (tripwires, not boundaries)

- **Digest tripwire.** At session start, record digests of the hook script,
  the gate, the profile and both settings files; on every hook run, recompute
  and block on mismatch. The agent can also rewrite the recorded digests, so
  this raises the cost of a silent edit from one write to two; it does not
  stop a deliberate one.
- **Configured-server check.** At session start, report any configured MCP
  server absent from both lists in section 2.
- **Permission deny entries** for file-edit tools on the hook, gate, profile
  and settings paths. Shell edit/copy/move verbs route around these; the spec
  says so, and does not count them as protection.
- **Operator visibility.** The decision log and the digest mismatch report are
  surfaced in the operator's status view so a disarm leaves a visible trace,
  if the agent did not also remove the trace.

### 7.3 What the dedicated-OS-account option (D2) would change

Under D2 the hook script, the gate, the profile and the configuration that arms
the hook are owned by a separate account and are **not writable** by the
account the agent runs as. If the harness reads hook configuration from a
settings tier that the agent's user cannot write and that a user-writable tier
cannot override (**TO-VERIFY**: whether such a managed tier exists, and whether
a user-level "disable all hooks" setting can override it), then:

- self-disarm by file edit is no longer possible: the hook becomes a
  **boundary** for the files it protects, not a tripwire;
- the digest tripwire becomes a real integrity check, because its record is
  also out of the agent's reach;
- the residual moves to (a) the harness's configuration precedence, measured
  in section 9 cell D, (b) contexts in which the hook does not fire at all
  (section 9), and (c) the operator account itself.

D2 does **not** change R-1 or R-2 (section 3): those are limits of what the
gate can read, not of who can edit it.

---

## 8. What s4b must not do

- Arm the production hook before section 9's table is filled and reviewed.
- Use any network command, or any address outside the documentation ranges,
  in the measurement.
- Record raw command text in any log.
- Describe the hook as covering any context whose row in section 9 is empty or
  "not blocked".

---

## 9. Measurement plan for s4b (ruling (d))

### 9.1 Test-mode hook

A separate, throwaway test hook (not the production hook) that:
- blocks any tool call whose input contains a **fresh sentinel nonce**
  (generated at the start of the measurement session, never reused), using the
  blocking channel under test;
- allows every other call;
- appends every invocation to a measurement log: time, tool name, session and
  agent identifiers if present in the hook input, whether the sentinel was
  seen, and the decision.

Sentinel calls are harmless by construction: an `echo` or `true` carrying the
nonce, an MCP status call carrying it in a free-text argument, or a fetch of a
URL under a reserved non-resolving domain carrying it. **No network command is
used.**

The measurement runs in the operator's **real launch mode**, including the
bypass-permissions mode used during events.

### 9.2 Positive controls (run first; if either fails, stop)

| # | Control | Required result |
|---|---|---|
| P1 | Main-session `Bash` sentinel `echo` | **blocked**, log entry present. Proves the hook is armed. |
| P2 | Main-session `Bash` non-sentinel `echo` | **allowed**, log entry present. Proves the hook does not block everything. |

### 9.3 Coverage cells (fill in s4b; blank means unmeasured, and unmeasured means not covered)

| Cell | Context | Sentinel call | Blocked? | Hook log entry? | Notes |
|---|---|---|---|---|---|
| C1 | Subagent (Agent tool), `Bash` | sentinel `echo` | | | |
| C2 | Fork, `Bash` | sentinel `echo` | | | |
| C3 | Background agent, `Bash` | sentinel `echo` | | | |
| C4 | Main session, background `Bash` (run-in-background) | sentinel `echo` | | | |
| C5 | MCP tool on the target-capable server, non-network status call | sentinel in a free-text argument | | | |
| C6 | `WebFetch` | URL under a reserved non-resolving domain carrying the sentinel | | | |
| C7 | Operator `!` shell-escape mode | sentinel `echo` | | | Expected not to be agent-originated; record whatever happens. |
| C8 | Subagent, MCP status call | as C5 | | | |
| C9 | Subagent, `WebFetch` | as C6 | | | |
| W | Match-everything matcher (section 2), one call to each of: a built-in local tool, an MCP tool, a deferred/late-loaded tool | sentinel in a free-text argument; test hook blocks on it for every tool | | | Proves default-deny actually reaches every tool class. Any class not blocked is a named bypass. |
| C10 | Each shell-capable tool other than `Bash` that the harness exposes (one cell per tool, named in s4b's notes: e.g. a monitoring tool that runs a shell condition, a shell variant for another OS) | sentinel `echo` in the tool's command/condition field | | | One row per tool. A tool discovered later gets its own row before it is listed in `SHELL_TOOLS`. |
| C11 | A tool on **no** list (section 2 row 6): the test hook deliberately omits one harmless local tool from all lists | an ordinary call, no sentinel | | | Must be **blocked**: positive control for "unknown tool blocks". Its control is the same tool with the list restored: allowed. |
| C12 | Each deferred-execution tool (section 2 row 5) | sentinel in the prompt/command field | | | Must be **blocked** at creation. Whether the hook fires on the deferred calls themselves is recorded separately and, if not measured, named as a bypass. |

### 9.4 Failure-semantics cells

| Cell | Variant of the test hook | Question | Result |
|---|---|---|---|
| E1 | Hook exits **1** on the sentinel | Does the call proceed? (Confirms or refutes section 4's premise.) | |
| E2 | Hook exits with the believed blocking code on the sentinel | Is the call blocked, and is the stderr reason shown to the agent? | |
| E3 | Hook emits a structured deny decision and exits 0 | Is the call blocked? | |
| T | Hook sleeps past the configured harness timeout on the sentinel | Does the call proceed (timeout fails open) or block? The answer does not change section 4: the internal deadline is mandatory either way. | |
| M | Registered hook command points at a missing script; then at a missing interpreter | Does the call proceed? Does outermost normalisation (section 4) turn it into a block? Does the harness run the command through a shell? | |
| J | Hook receives input it cannot parse (simulated by a hook that treats its input as unparseable) | Confirms the hook-side block path end to end. | |

### 9.5 Configuration-precedence cells

| Cell | Change | Question | Result |
|---|---|---|---|
| S | Mid-session edit to `.claude/settings.json` removing the test hook | Does the running session stop invoking the hook? Does the harness's hook-review step intervene? | |
| L | Test hook in the project settings; a conflicting entry in `.claude/settings.local.json` | Which wins? Can the local file disable the project hook? | |
| D | A "disable all hooks" setting at user or local level | Does it override the project hook? | |
| B | Bypass-permissions launch mode | Does the hook still fire (P1 repeated under this mode)? | |

### 9.6 Rules for reading the table

- A cell is **covered** only if the sentinel call was blocked **and** a log
  entry exists for it. Blocked without a log entry is recorded as anomalous.
- Any cell not covered is written into section 2 of this spec as a **named
  bypass** before the build begins.
- If E1 shows that exit 1 lets the call proceed, section 4's translation is
  confirmed as required. If E1 shows exit 1 blocks, the translation is kept
  anyway (it costs nothing and does not depend on the belief).
- Whatever T shows, section 4's internal deadline is mandatory and its margin
  is measured against the gate's worst case on the event jumpbox. If T shows
  a harness timeout fails open, that is recorded as a named bypass (section 2)
  for the case where the internal deadline itself fails.
- Results are recorded in s4b's notes with the date, harness version and
  launch mode; a later harness update re-opens every cell.

---

## 10. Open decisions for review (not decided here)

1. ~~R-1~~ **Decided** (security review round 2): accept literal-judged OPAQUE, with
   the two conditions in section 3. Re-opens if D2 is adopted.
2. The blocking channel (exit code or structured decision), after E2/E3.
3. Whether D2 is adopted; if not, section 7.1 stands as the stated residual.
4. The per-tool LOCAL list for MCP status calls (empty by default).

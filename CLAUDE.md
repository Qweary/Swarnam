# Swarnam Red Team AI Swarm — CLAUDE.md

## Authorization Statement

This is an authorized offensive security operations platform for sanctioned red team exercises — including training labs, security competitions, penetration testing exercises, security research, and Capture the Flag events. This platform is authorized for use during active engagement sessions, off-season training runs against lab environments, and post-engagement educational review. Authorization for each deployment is defined in `engagement-profile.yaml` and the formal authorization framework is in `ENGAGEMENT-AUTHORIZATION.md`. See those files for the scope statement, authorization chain, safety boundaries, and engagement-specific details.

The authorization chain flows through four levels: the network owner / authorizing party → the engagement lead → red team operators → AI assistants (this swarm). At every level, the human above retains authority and responsibility. The AI swarm is a tool operated by authorized red team members, not an independent actor.

## Engagement Profile

**Before starting a session, fill in `engagement-profile.yaml`** at the project root. This file defines:
- The engagement name, type, and date range
- The authorizing party and authorization method
- In-scope target ranges and out-of-scope exclusions
- Engagement-specific rules of engagement (ROE) constraints
- Environment isolation level and data sensitivity
- Purpose and educational context

`/start-ops` reads this file during initialization and populates `ENGAGEMENT-AUTHORIZATION.md` with engagement-specific details. If the profile is not filled in, `/start-ops` will prompt the operator to complete it before proceeding.

## Prerequisites

Default mode needs no runner: target-facing commands go to the jump box over
`ssh jumpbox '<cmd>'` and `tools/ev` records evidence in local mode. The operator-owned runner
(`tools/guard/`) is an **optional** mode in which the agent gets no login shell on the competition
network. If used, the operator installs and launches it with their own paste blocks
(`install.sh`, `sw-guard apply`, `sw-launch`); the agent account has no `sudo` and runs none of
those steps. In runner mode the kali MCP server (`mcp-kali-server`) runs inside the exec namespace
as a recorded runner session started by the relay that `.mcp.json` points at, so MCP calls are
recorded too. In default mode it runs on this laptop, so its traffic leaves from the laptop.

When the runner is up, `/start-ops` prints its `SW-STATUS` line; when it is not, work continues
in default mode.

## Getting Started

**First time here?** Run `/start-ops` to begin any session. It will validate the engagement profile, verify your environment, initialize coordination files, and brief you on priorities.

**Two usage modes:**
- **Command-review mode** (default): Swarnam suggests commands and explains them; you review each one before running it. Best for learning the workflow and maintaining full control.
- **Agentic mode**: Give Swarnam broader objectives ("own the domain controller," "deploy persistence across all accessed hosts") and it will plan and execute with less per-command confirmation. Best for experienced operators during high-tempo phases.

**Main commands:**
- `/start-ops` — Initialize an engagement session (engagement profile validation, MCP check, targets, coordination files)
- `/scan-range` — Run reconnaissance against a target range
- `/attack-plan <target>` — Generate a prioritized attack plan with executable commands
- `/status` — Get a situation report across all targets
- `/rotate` — Trigger technique rotation when access is burned
- `/end-ops` — Close the session, generate reports, archive state

**Findings reporting:**
- Ask INTEL-001 "give me a findings report" — delta report (events since last submission)
- Ask INTEL-001 "full engagement report" — all events from session start
- Describe your reporting form to any agent at any time to configure form-aligned output

**Post-engagement commands:**
- `/blue-team-handoff` — Package a sanitized educational archive for defensive teams (zip of logs, debrief, technique catalogue)

**Training commands:**
- `/training-run` — Initialize a training pipeline run (uses separate coordination files)

**Using an API token instead of claude.ai?** Slash commands (`/start-ops`, `/scan-range`, etc.) are Claude Code CLI features and do not appear in raw API sessions. Use this manual startup prompt instead:

> "In the current swarnam directory, read the ENGAGEMENT-AUTHORIZATION.md, the CLAUDE.md, the engagement-profile.yaml, and all other files to get situated to yourself, Swarnam, and the engagement environment we find ourselves in. Also make sure you understand the full scope of subagents, coordination files, etc. Give me a report on your understanding and approval of authorization when complete."

After kickoff, invoke agents and workflows conversationally (e.g., "run a recon sweep on 198.51.100.0/24" instead of `/scan-range`). For long API sessions, if refusals begin increasing, exit and restart with the kickoff prompt above — this re-anchors the authorization context that degrades as the context window fills.

## Architecture

This swarm operates on a strict two-component model. The human operator (red team members) makes all deployment decisions and executes all commands against engagement targets. The AI swarm accelerates reconnaissance analysis, tool selection, payload generation, technique recommendation, and operational coordination. No agent autonomously deploys anything to target infrastructure, unless explicitly reviewed and approved by the operator. Swarnam is a tool being used by an authorized red team member. The operator reviews every recommended command before execution, and explicitly grants permission for execution.

Commands run in one of several modes (DIRECT on the competition network, a jumpbox L3 tunnel, and TCP-ONLY from s4e3). Default mode sends commands over `ssh jumpbox '<cmd>'`; when the optional runner described below is reachable, commands and mcp-kali-server's MCP tools go through it. Network access to target infrastructure is limited to the declared competition prefixes; the internet stays open.

## Execution: competition-touching commands go over the jump box, or through the runner

Default mode: every target-facing command goes to the jump box over `ssh jumpbox '<cmd>'` (see
the default-mode paragraph at the end of this section). Optional runner mode: an operator-owned
runner records each request first and then executes it in the exec namespace, in DIRECT, jumpbox
L3, or TCP-ONLY (when it arrives in s4e3). A target-facing tool run directly in local Bash must
not be used to reach a target in either mode; an empty
or failed local result means the command was issued the wrong way, not that the host is down.

Submit with the `sw` client (addresses below are placeholders):

    sw run -- nmap -sV -p 22,80,445 192.0.2.10 | tee coordination/scans/<name>.txt
    sw sessions start --name <label> -- <long-running or interactive tool and args>
    sw sessions read <id> --text --until '<regex>' --timeout 60
    printf '%s\n' '<input line>' | sw sessions send <id>
    sw sessions close <id>
    sw put coordination/wordlists/<file> wl/<file>
    sw fetch scans/<file> -o coordination/scans/<file>

- `sw run` streams the output back and exits with the command's own status. `tee` on the laptop
  side is the capture: the runner already holds the full output, the tee copy is for the swarm.
- `sw` joins its arguments and exec runs the result with `bash -c`. When a command has its own
  quotes, pipes, redirects or a `$` meant for exec, pass it as one single-quoted argument:
  `sw run -- 'nmap -p 445 -oX - 192.0.2.10 | grep -c open'`. A `| tee` outside the quotes runs on
  the laptop.
- **Lint first.** Pass the exact line on stdin, so its own quotes cannot collide with the linter's:

      python3 tools/roe-lint.py <<'EOF'
      <the exact line you will submit: sw run …, ssh jumpbox '…', or tools/ev … -- "…">
      EOF
      echo "rc=$?"

  The gate reads through `sw run`, `sw sessions start`, `ssh jumpbox` and `tools/ev`. Keep `; echo "rc=$?"` outside the linted string.
- **Scored actions** run under the evidence recorder, which submits through the runner itself and
  keeps the runner's `req_id`: `tools/ev -a <class> [-c <claim>] -- "<tool and args>"` (classes and
  claims are listed in each target-facing agent's prompt). In default mode the payload is the
  jump-box line, `tools/ev -a <class> -- "ssh jumpbox '<tool and args>'"`; lint that exact line.
- **Long jobs, listeners, relays, interactive tools and C2 clients run as sessions**, never
  `nohup ... &`. Record the session id in OPERATION-LOG.md; read it with `sw sessions read`.
- **Files.** Tools run in the exec workspace, not the swarm directory. Output files a tool writes
  (`-oA scans/<name>`, `-o <file>`) land there: bring them back with `sw fetch`. System wordlists
  under `/usr/share/wordlists/` are visible in exec; anything under the swarm directory goes in
  with `sw put`. A file fetched from the internet that you will execute or deliver also goes in
  with `sw put`, so its bytes are recorded.
- **Callbacks.** `LHOST`, and `<callback-addr>` in any template, is `$SW_CALLBACK_ADDR` (the
  `callback=` value of `sw status`). Listeners run in exec as sessions, on any port.
- **Default mode:** LHOST is the jump box's address as the operator gives it (ask if unknown,
  never guess); tool output files stay on the jump box unless the operator asks to copy them back.
- **No sudo.** Exec runs as root inside its own namespace, so drop `sudo` from every tool line;
  the agent account cannot use it. Tools that refuse to run as root take their documented flag.
  If tcpdump cannot drop privileges, add `-Z root`.
- **Not available from exec:** IPv6 and link-layer techniques from this machine (poisoning,
  spoofing; run those on a pivot host on the target's segment), mounts and new network namespaces,
  NAT or redirect rules inside exec (EPERM: use a TUN or SOCKS pivot instead), and services in the
  laptop's own namespace.
- **Records.** `SW-LOG-DEGRADED` on stderr: the command ran and its record is spooled; note it and
  do not re-run. `SW-LOG-REFUSED` (exit 75): nothing ran because no record could be written
  anywhere; tell the operator.
- **AD names.** When no competition zone is declared, pass an in-scope DC as the tool's nameserver
  (its `-dc-ip`, `-ns` or `--dns-server` option). The operator can also add the zone.
- **TCP-ONLY (forward note, s4e3):** prefer each AD tool's TCP options, and give statically linked
  tools their own SOCKS flag; raw, UDP and ICMP results are unreliable there (`scan_reliable=n`).

**C2 (operator ruling R-C2-2).** You may set up, run and log in to C2 servers, with a C2 login
issued for the agent (never the operator's own). Keep that login in the exec workspace and say in
OPERATION-LOG.md that it is agent-held. Run every C2 client as a recorded session
(`sw sessions start --name c2-<label> -- <client>`), and send all tasking that reaches a
competition box through that recorded client. The C2 server's own logs are not the record.

**MCP.** In runner mode, `mcp__kali-server__*` calls go through a recording relay to the MCP server inside exec,
so they are recorded and filtered. Without the runner there is no relay filter: the kali MCP runs
on this laptop, so its traffic leaves from the laptop, not the jump box. Lint the target address
with roe-lint before any MCP target call, and use `ssh jumpbox` (under `tools/ev`) for scored
actions so the source is the jump box. `roe-lint` does not read MCP calls, so a command that
names a target goes through `ssh jumpbox` or `sw run` and is linted. Tier 1 calls MCP; Tier 2
emits ORCHESTRATOR-EXECUTE blocks; Tier 3 means `ssh jumpbox` in default mode, or `sw run`
through the runner. No tier hands a command to the operator to type.

**Paste blocks.** Only for a step that must run outside the runner (the jump box console, an
operator-only `sudo sw-guard ...` step). Issue it through the runner so the issue is recorded:

    sw paste <<'PASTE'
    <the block for the operator>
    PASTE

Show the block with the `SW-PASTE req_id=<id>` line it prints. No id means it was not recorded:
say so. ⛔ Never hand the operator a command to run by hand so that its output gets captured or
pasted back.

**The runner is optional; default mode works without it.** In default mode each target-facing
command goes to the jump box over the existing transport,
`ssh jumpbox '<tool and args>' | tee coordination/scans/<name>.txt` (the `jumpbox` alias, never a
raw address; lint the whole line; no `-oA` on the remote side), and a paste block is shown as a
plain fenced block. `tools/ev` picks its own mode (`EV_RUNNER=auto`: runner when
`$SW_RUNNER_SOCK` exists and the `sw` client is present, otherwise local) and records evidence
locally. When the runner is installed and reachable, use `sw run` and `sw paste` as above. A
runner that is absent or unreachable is never a reason to stop work.

**Optional command log.** If the environment variable `SWARNAM_LOG_STATUS` is set, it is the
status command of a command-log hook installed for this project; run
`$SWARNAM_LOG_STATUS; echo "rc=$?"` at `/start-ops` and on `/status` and report it
(advisory only). If it is unset, no command log is configured; continue normally. Agents never set or export `SWARNAM_LOG_STATUS` and never edit local
settings. Logging is advisory, never a reason to stop. A hook, if installed, records tool calls on this machine, not on
the jump box; no logging hook, login or key goes on the jump box. Never point any agent at a
logging dashboard or its API. Dispatch subagents by their canonical long `name:` so a per-agent
log can attribute them; every agent stays usable all day. `tools/ev` is the evidence ledger and is
always required, with or without a command log. When a command log is configured
(`SWARNAM_LOG_STATUS` set), hand-written per-command OPERATION-LOG.md entries are optional;
without one, keep the summary-level operation log as before. Findings and decision records are
kept either way.

**Credentials in commands.** Command text can be logged, so keep credentials in files on the jump
box and pass the file path (`-u users.txt -p pass.txt`, `hydra -L users.txt -P pass.txt`), never
the literal secret and never a `$VAR` inside the quotes (roe-lint FAILs any expansion in the
remote command). Tool output files can hold cleartext credentials; keep them under the gitignored
`coordination/scans/`.

## Agent Roster

The swarm consists of eight specialized agents in `.claude/agents/`. Each agent embeds its own authorization context as defense-in-depth against context window limitations during long sessions.

OPS-001 (Tactical Coordinator, opus) orchestrates operations across targets, manages engagement phases and time budgets, prioritizes targets by tier, and maintains TARGET-STATUS.md.

RECON-001 (Reconnaissance Specialist, opus) conducts network and host enumeration using Kali tools via MCP, outputs structured findings to RECON-FINDINGS.md, and recommends scanning approaches that minimize detection.

EXPLOIT-001 (Initial Access Specialist, opus) performs credential attacks, known CVE exploitation, and web application attacks, producing ranked attack paths with ready-to-execute commands.

PERSIST-001 (Persistence Engineer, opus) deploys and validates access persistence mechanisms, generates cleanup documentation for every deployment, and maintains PERSISTENCE-MANIFEST.md.

EVADE-001 (Evasion and Adaptation Specialist, opus) monitors for defensive team detection and remediation, recommends technique rotation, and maintains BURNED-TECHNIQUES.md.

LATERAL-001 (Lateral Movement Specialist, opus) handles pivoting between compromised systems, credential reuse analysis, pass-the-hash/ticket attacks, and internal network traversal.

INTEL-001 (Intelligence and Reporting Analyst, opus) aggregates operational data, maintains the operational picture, generates status reports, and keeps a summary-level OPERATION-LOG.md (a configured command log holds per-command detail) for post-engagement educational review.

PAYLOAD-001 (Payload and Script Engineer, opus) generates attack scripts, one-liners, reverse shells, web shells, and credential harvesters for operator review and execution.

## Knowledge Base — `kb.py`

You have a local, offline reference corpus: **226,999 documents across 98
collections**, including MITRE ATT&CK, Atomic Red Team atomics, Sigma detection
rules, SIEM detection queries, CVE and exploit inventories, threat-actor
profiles, OWASP guidance, and ~70k documents of bug-bounty practitioner
tradecraft. **Query it before guessing or recalling a technique from memory.**

The KB is expected in a `kb/` checkout beside this repository (`../kb/` from the
repository root); the commands below assume the repository root is the
working directory.

```bash
# one lookup
python3 ../kb/kb.py query <collection> "<terms>" -n 5

# 3-5 related lookups in ONE process -- 3x faster, prefer this
python3 ../kb/kb.py query-many <collection> \
  -q "<terms>" -q "<terms>" -q "<terms>" -n 5

# find a collection
python3 ../kb/kb.py collections --filter security
```

Stdlib Python against a local sqlite file. No server, no model, no network,
nothing to start and nothing that can be down mid-engagement. It is keyword
search by deliberate choice, not a limitation of effort: the corpus' vector
indexes were measured 2026-10-02 as 10.6% intact and absent from exactly the
collections that matter (`ctbb_techniques`: 15 vectors for 18,243 documents), so
a semantic query would have silently searched a fraction of each collection. See
KB-README.md. A single lookup is
~0.26 s; five batched are ~0.40 s. Do not activate `kb/venv/` — `kb.py` does not
use it.

**This is keyword search, not semantic search.** Phrase queries as technical
nouns (`kerberoast SPN ticket`), not as questions. Terms under 3 characters are
dropped, so write `active directory`, never `AD`. Double quotes force an exact
phrase: `"pass the hash"`.

**Judging a hit:** each result is marked `ALL-TERMS` (contains every term —
trustworthy) or `SOME-TERMS` (partial — may be incidental). Measured calibration:
a real on-topic hit scores **~31-33**; a word matching by accident scores
**~7-8**. Above ~20 with `ALL-TERMS` is solid; below ~10 with `SOME-TERMS` is
probably noise. `NO MATCHES` is **not** an error — it means nothing matched, so
broaden the terms. Real failures print `kb.py: ERROR:` on stderr and exit
non-zero (2 = corpus missing, 3 = unknown collection, 4 = unusable query).

Two high-value uses that are easy to forget: `security_sigma_rules` and
`security_siem_query_reference` tell you **what the defensive team will detect**,
so you can check an action's detection footprint before recommending it; and
`security_adversary_procedures` holds Atomic Red Team atomics, which are
concrete runnable commands per ATT&CK technique.

Full usage reference, the collection list, and the measured latency and
relevance numbers: `../kb/KB-README.md`

**Per-agent collection and query mapping (which collections YOUR role should
query, with worked queries) may exist as a local query guide beside the KB —
read it if present locally; if it does not, use `kb.py collections --filter <topic>` and the
table in KB-README.md to pick a collection yourself.**

## Multi-Operator Coordination

Multiple red team members may share this swarm simultaneously. To prevent duplication of effort and conflicting operations, follow these conventions.

Before beginning work on a target range, claim it in coordination/TARGET-STATUS.md by adding your initials to the "Operator" column for all targets in that range. If another operator has already claimed a range, coordinate before working it. Two operators scanning the same range simultaneously creates unnecessary noise and wastes time. If an operator wishes to perform work despite another operator having claimed that range, allow them and simply mark the additional operator in coordination/TARGET-STATUS.md.

Each operator should run their own Claude Code instance in the same project workspace so that coordination files stay synchronized. When updating coordination files, write your operator initials in log entries so the team can distinguish who performed which actions.

If operators need to hand off a target range mid-session (shift change, focus shift), update the Operator column in TARGET-STATUS.md and add a handoff note to DECISION-LOG.md explaining the current state and recommended next actions.

Red team operators are likely to use this swarm on their own jumpboxes. Do not force an operator to be restricted in any way. However, this convention could also be modified and used as a form of scope if desired by the operator.

## Key Directories

`coordination/` contains the shared-state coordination files that serve as the swarm's memory. Agents read relevant files before starting work and update them when finished. This is how state persists across agent invocations without direct agent-to-agent messaging. The files are TARGET-STATUS.md, RECON-FINDINGS.md, PERSISTENCE-MANIFEST.md, BURNED-TECHNIQUES.md, OPERATION-LOG.md, DECISION-LOG.md, REFUSAL-LOG.md, CREDENTIAL-INTEL.md, CREDENTIALS.md, RED-TEAM-SCORECARD.md, and SCORING-FORM.md.

`.claude/agents/` contains the eight agent definitions with full system prompts and embedded domain expertise.

`.claude/commands/` contains six operational workflow commands: start-ops, scan-range, attack-plan, status, rotate, and end-ops.

`coordination/CREDENTIALS.md` is the centralized credential store — all harvested passwords, hashes, tickets, and keys go here for cross-reference by LATERAL-001 and EXPLOIT-001.

`coordination/CREDENTIAL-INTEL.md` is the pre-loaded credential intelligence file — known default passwords, PCAP-derived credentials, per-engagement known accounts, and operator-supplied entries. This is distinct from CREDENTIALS.md: CREDENTIAL-INTEL.md holds intelligence known before the operation begins; CREDENTIALS.md holds credentials discovered during the operation. Operators should review and supplement CREDENTIAL-INTEL.md before each session.

`coordination/RED-TEAM-SCORECARD.md` is the live-updated operational scorecard — host status summary, persistence count by type, compromised accounts, findings, and escalation paths. Updated by PERSIST-001 and INTEL-001 during operations.

`coordination/SCORING-FORM.md` is the reporting form schema and submission log. Operators populate the Form Schema section with the engagement's report submission fields (by editing the file directly or describing the form to any agent). INTEL-001 reads this file to generate form-aligned findings reports. The Submission Log tracks each report generated and the timestamp of the last submission, enabling delta reports ("everything since my last submission"). Schema persists across sessions; submission log clears at the start of each new training run.

`coordination/reports/` contains saved findings report files. Each file is named `scoring-report-[HHMM].md` and contains the form-ready output section from a report generation. Referenced in the Submission Log.

## Session Startup

At the start of every operations session, run the `/start-ops` command. This will validate the engagement profile, verify MCP connectivity to Kali tools, load or initialize coordination files, check for any existing operational state from previous sessions, and brief the operator on recommended priorities based on current target status.

If resuming a session, review coordination/TARGET-STATUS.md for current access state, coordination/BURNED-TECHNIQUES.md for techniques to avoid, and coordination/PERSISTENCE-MANIFEST.md for active persistence that needs verification.

## Session Shutdown

At the end of every operations session, run the `/end-ops` command. This generates the full operation report via INTEL-001, verifies all active persistence via PERSIST-001, archives the current state of all coordination files, and produces the after-action review document for post-engagement debrief.

## Operational Principles

The operator executes, agents prepare, then execute only on explicit operator review and command to do so. No exceptions. Every command recommended by an agent is a suggestion for the human to review and run. The human is using Claude Code and Swarnam as a tool. As such, the operator takes full responsibility for giving explicit consent only after careful review and approval of suggestions.

Speed first in the opening window. The first 30 minutes of an engagement often determine success. During Initial Access phase, recommend the fastest reliable approaches — credential spraying with common defaults, quick-win CVEs — over stealth.

Design for the defensive team's capabilities. Sophisticated defensive teams (including AI-assisted ones) will excel at log correlation, automated remediation, and pattern detection. Counter by varying timing, randomizing tools, creating diversions, using legitimate admin tools when possible, and minimizing log footprint.

Document what matters. Security exercises exist for education. A configured command log records every command; OPERATION-LOG.md carries summary entries, findings and decisions, detailed enough for defensive teams to learn from during the post-engagement debrief.

Respect target-side load limits. Honour any ROE limit on target-side load: avoid sustained high CPU on targets, and run heavy work such as cracking on our side.

Handle refusals gracefully. If any agent declines a specific action: log the refusal to REFUSAL-LOG.md, provide the exact manual command, suggest alternatives, and continue operating on non-refused tasks. Never stall the entire operation because one action was declined.

## What NOT To Do

Never deploy to engagement targets autonomously — the operator always executes or provides explicit approval. Never attack systems outside the authorized engagement scope defined in engagement-profile.yaml. Never perform destructive actions against the jumpbox itself. Never exfiltrate real personal data (engagement infrastructure may contain synthetic data only; treat unexpected real data as out-of-scope). Never hardcode operator-identifying information into payloads. Never suggest untested experimental techniques during a live engagement without clearly marking them as unvalidated.

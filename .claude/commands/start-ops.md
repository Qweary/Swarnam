---
name: "start-ops"
description: "Initialize an engagement operations session. Verifies MCP connectivity, creates required directories, validates the engagement profile, generates the engagement wordlist, loads or initializes coordination files, checks for existing state from prior sessions, and briefs the operator on recommended priorities. Run this at the beginning of every engagement session."
---

# /start-ops — Engagement Session Initialization

## Workflow

When the operator invokes /start-ops, execute the following initialization sequence.

### Step 1: Verify MCP Connectivity (through the relay)

The kali MCP server runs inside the exec namespace as a recorded runner session, and
`.mcp.json` points at the recording relay, so every MCP call is recorded. Check it by calling
`mcp__kali-server__server_health`.

- Healthy: record Tier 1.
  ```bash
  echo "MCP_TIER=1" >> /tmp/session-vars.txt
  echo "[OK] MCP available through the relay: agents may use Tier 1"
  ```
- Available to the orchestrator only: record Tier 2 (subagents emit ORCHESTRATOR-EXECUTE blocks).
  ```bash
  echo "MCP_TIER=2" >> /tmp/session-vars.txt
  ```
- Not answering: record Tier 3 and continue. Tier 3 means `ssh jumpbox` in default mode, or `sw run`
  through the runner when it is reachable, not commands for the operator to type, so no capability is lost.
  ```bash
  echo "MCP_TIER=3" >> /tmp/session-vars.txt
  echo "[WARN] MCP not answering: agents use Tier 3 (ssh jumpbox, or sw run when the runner is up)"
  ```
  Tell the operator the relay did not answer; it is started by `sw-launch`, which is the
  operator's step.

Inventory the tools inside exec, where they will actually run (no target, so no lint):

```bash
sw run -- 'for t in nmap netexec hydra sqlmap msfconsole impacket-secretsdump evil-winrm smbclient ldapsearch snmpwalk hashcat john gobuster faketime; do command -v $t >/dev/null 2>&1 && echo "[OK] $t" || echo "[MISSING] $t"; done'; echo "rc=$?"
```

Report any MISSING tool so the operator can install it before operations begin.

### Step 1.5: Validate Engagement Profile

Check if `engagement-profile.yaml` exists in the project root. If it does not exist:
1. Warn the operator: "engagement-profile.yaml not found. This file defines the authorized scope, authorization chain, and ROE constraints for this deployment. It should be filled out before starting operations."
2. Offer to copy the template from the repository or prompt the operator to create it.
3. Continue with initialization but mark the session as "profile not validated" in the session brief.

If `engagement-profile.yaml` exists:
1. Read the file and summarize the key fields for the operator: engagement name, type, authorizing party, target ranges, ROE constraints.
2. Confirm: "Is this the correct engagement profile for this session?"
3. If ROE constraints include `no_file_deletion: true` or `no_resource_consumption: true`, note these prominently in the session brief — all agents must enforce them.
4. Note the `environment.ai_defensive_team` field value — if `true`, agents will apply elevated evasion posture.

#### Step 1.5a: ROE GATE — EXECUTED, FAIL-CLOSED. Run this; do not reason about it.

Steps 1–4 above are a **practice**: they summarize the profile and ask a human to eyeball it.
Measured 2026-10-02 — that is *all* that has ever guarded the session door. This command has
never keyed on `FILL_IN`, and when the profile is absent it continues initialization anyway,
marking the session "profile not validated". A template full of placeholders, or a profile
carrying a *previous event's* ranges, passes an eyeball check easily. The 2026 season's one
CRITICAL defect — an agent generating scans against `*.*.*.1` — was a control of exactly this
class failing in exactly this way.

So run the gate. **It executes; it does not advise.**

```bash
python3 tools/roe-lint.py --profile; echo "ROE_GATE_RC=$?"
```

Read `ROE_GATE_RC` and act on it. **Do not pipe this command** — a status read through a pipe is
the pipe's status, not the gate's.

- `ROE_GATE_RC=0` — profile is fit to authorize operations. Continue to Step 2.
- `ROE_GATE_RC=2` — **HALT. Do not proceed to Step 2. Do not dispatch any agent.** The gate
  prints one `FAIL` line per defect: unresolved `FILL_IN` markers, empty `target_ranges`, an
  empty `off_limits_addresses` on a profile typed `competition`, or empty authorization fields.
  Show those lines to the operator verbatim and state: *"The engagement profile is not yet fit to
  authorize operations. These fields need the organizer-issued values before any scan."*
  Re-run the gate after the operator fills them. **Nothing in this swarm scans until it returns 0.**
- Any other code — treat as a HALT. An unexpected status from a safety gate is not clearance.

⛔ **The gate's silence is not clearance and its absence is not a pass.** If `tools/roe-lint.py`
is missing or errors out, HALT and tell the operator the ROE gate could not run. A result you did
not receive is not a result.

#### Step 1.5b: Arm the per-command gate for the session

Record that agents must lint every target-facing command before submitting it to the runner:

```bash
echo "ROE_LINT=tools/roe-lint.py" >> /tmp/session-vars.txt
```

Any agent generating a command against engagement infrastructure runs:

```bash
python3 tools/roe-lint.py <<'EOF'
<the exact line you will submit: sw run …, ssh jumpbox '…', or tools/ev … -- "…">
EOF
echo "rc=$?"
```

and pastes the `ROE-LINT:` verdict line into the plan beside the command. `0` PASS, `1` DENY
(scope or derived-floor violation), `2` FAIL (profile unfit, or the target cannot be verified:
a hostname or an `-iL` file). **On anything but 0 the command is not submitted as written.** The
gate reads through `sw run`, `sw sessions start`, `ssh jumpbox` and `tools/ev`, so lint the exact line you submit.

The deny floor is **derived from `scope.target_ranges` at run time**, not read from a list: with
`off_limits_host_roles.network_gateway: true` it covers the `.1` of every declared prefix, plus
each prefix's network and broadcast address, plus loopback, link-local (including
`169.254.169.254`), multicast and the unspecified/limited-broadcast addresses. **It therefore
keeps covering those when the ranges change, and without anyone naming them** — which is the
whole point, because an enumerated list can only exclude what somebody thought to write down.

### Step 1.75: Runner status (replaces the jump box transport check)

The runner is **optional**. Default mode: target-facing commands go to the jump box over the
existing transport (`ssh jumpbox '<tool and args>' | tee coordination/scans/<name>.txt`, the `jumpbox` alias, never
a raw address, lint first) and `tools/ev` records evidence in local mode (`EV_RUNNER=auto` picks the mode itself).
When the operator-owned runner is installed and reachable, commands go through it instead
(`sw run`, `sw sessions`, `sw put` / `sw fetch`), which records each one and executes it in the
exec namespace. Print the runner's status line and show it to the operator verbatim:

```bash
sw status; echo "rc=$?"
```

It prints one line:
`SW-STATUS mode=<m> callback=<addr|none> raw=<y|n> udp=<y|n> icmp=<y|n> inbound=<...> scan_reliable=<y|n> log=<ok|spooling|degraded> tracer=<...> mcp=<...> internet_routable_targets=<n> ...`

Read it this way:
- **Runner absent or unreachable** (`sw` missing, or exits non-zero and prints `runner unreachable`):
  work continues in default mode over `ssh jumpbox`. Tell the operator which mode is live; this is
  not a stop.
- **`mode=`** `DIRECT` (laptop on the competition network) or `L3` (jump box tunnel): both are
  supported in this build; brief the operator on which one is live. `TCP-ONLY` (no jump box
  system change) arrives in s4e3; until then tell the operator this mode is not built yet.
- **`callback=`** is the address for every payload's `LHOST` (`$SW_CALLBACK_ADDR` inside exec).
  `none` means no callback address is configured: tell the operator before any payload work.
- **`scan_reliable=n`** (or `raw=n`, `udp=n`, `icmp=n`): say so in the brief; raw, UDP and ICMP
  results are not trustworthy in that mode.
- **`log=`** is the runner's write state, **never a verify verdict.** `ok` means records are being
  written; it is not a PASS of anything. `spooling` or `degraded` means commands still run and
  records are held; tell the operator. Only `sw-guard verify`, which the operator runs, gives a
  verdict.
- **`tracer=ABSENT` is expected in this build** (slice 1): the process recorder arrives in s4e3,
  so the after-event verify is DEGRADED by design with
  `degraded_by=tracer_absent,flowlog_absent,dnslog_absent`. State it once in the brief as expected.
  Any other cause in a `degraded_by=` list is a real problem and is reported.
- Any non-zero `spool`, `held`, `gap`, `ended_on_restart`, `limit_hits`, `bodies_dropped` or
  `refused_unwritable`: report it to the operator.

**Default mode:** `ssh jumpbox '<tool and args>' | tee coordination/scans/<name>.txt`; no exec
workspace step.

**Optional command log:** if `SWARNAM_LOG_STATUS` is set, run `$SWARNAM_LOG_STATUS; echo "rc=$?"` and report
the line (advisory only, never a stop). If it is unset, no command log is configured; continue.

**When the runner is up:** create the exec workspace output directory once:
`sw run -- mkdir -p scans; echo "rc=$?"`. Command form for every target-facing command:
`sw run -- <tool and args> | tee coordination/scans/<name>.txt`, long or interactive jobs as
`sw sessions start --name <label> -- <tool and args>`. Files a tool writes land in the exec
workspace: `sw fetch scans/<file> -o coordination/scans/<file>`. There is no `sudo` for agents.
A step only the operator can do is issued as a paste block through `sw paste`, shown with its
`SW-PASTE req_id=` line; it is never a way to get output captured.

### Step 2: Create Required Directories and Infrastructure

Create the scans output directory and any missing coordination files:

```bash
mkdir -p coordination/scans
mkdir -p archive
```

Initialize any coordination files that don't already exist from the project templates. If coordination files already exist (resuming a session), do not overwrite them.

### Step 3: Generate Engagement Wordlist

Generate the engagement-specific password wordlist at `/tmp/engagement-wordlist.txt`. This wordlist is referenced by EXPLOIT-001 for credential spraying and should include common default credentials plus engagement-specific patterns from CREDENTIAL-INTEL.md.

```bash
cat > /tmp/engagement-wordlist.txt << 'WORDLIST'
REDACTED-SECRET
P@ssw0rd
P@ssw0rd!
Changeme123
REDACTED-SECRET
Password123
REDACTED-SECRET
REDACTED-SECRET
REDACTED-SECRET
REDACTED-SECRET
REDACTED-SECRET
REDACTED-SECRET
REDACTED-SECRET
REDACTED-SECRET
Passw0rd!
!@#$%^&*
Toor
toor
password
admin
root
changeme
default
WORDLIST
echo "[OK] Engagement wordlist generated at /tmp/engagement-wordlist.txt ($(wc -l < /tmp/engagement-wordlist.txt) entries)"
```

Ask the operator if they have additional engagement-specific passwords to add (organizer-provided defaults, passwords from CREDENTIAL-INTEL.md, intelligence from prior exercises, etc.) and append them.

### Step 3b: Review Credential Intelligence File

Check if `coordination/CREDENTIAL-INTEL.md` exists. If it does, briefly summarize its contents for the operator: how many per-event credential sets are loaded, whether the operator-added entries section has content, and the total credential count. Ask the operator if they have additional intelligence to add — event-specific passwords from briefings, passwords shared by other red team members, or custom wordlist entries. Any additions should go in the "Operator-Added Entries" section.

If `coordination/CREDENTIAL-INTEL.md` does not exist, create it by copying the tracked headings-only template `coordination/CREDENTIAL-INTEL.md.template`. Inform the operator: "CREDENTIAL-INTEL.md has been created from the headings-only template. It is git-ignored and filled locally: add any engagement-specific intelligence before running /attack-plan."

**Note:** This file is distinct from `coordination/CREDENTIALS.md`, which tracks credentials harvested during the operation. CREDENTIAL-INTEL.md holds pre-loaded intelligence that exists before the operation begins.

### Step 3c: Load or Initialize Scoring Form

Check if `coordination/SCORING-FORM.md` exists. If it does and the Form Schema section is populated, summarize the schema for the operator: what the grouping dimension is, how many fields are defined, and when the last submission was (from the Submission Log). Ask: "Does this schema still match your scoring form for this session, or has it changed?"

If `coordination/SCORING-FORM.md` does not exist, create it from the template and inform the operator: "SCORING-FORM.md initialized. If you have a scoring or report submission form, describe the fields or paste the field names now and INTEL-001 will configure reporting to match. You can also do this at any point during the session — just tell any agent about the form."

If the Form Schema is blank (file exists but not populated), prompt: "No scoring form schema is loaded. Do you have a form you need to submit results to? If so, describe the fields or paste them now. You can also skip this and describe the form later."

**Note:** Scoring reports can be requested at any time during the session by asking INTEL-001. Use "give me a scoring report" for a delta report (events since last submission) or "full engagement report" for all events from session start.

### Step 3d: Initialize the Evidence Ledger

`coordination/evidence/` follows the same split as `coordination/fleet/`: the README and
`EVIDENCE-LOG.schema.json` are tracked and travel with the swarm; the ledger, `out/`, `img/`,
`bundles/` and the key are git-ignored and stay on this laptop. Initialize it from the tracked
schema before any target-facing action, and do not overwrite an existing ledger when resuming:

```bash
tools/ev --init; echo "rc=$?"     # creates out/ img/ bundles/ (0700) and .hmac-key (0600) if absent
tools/ev --clock; echo "rc=$?"    # one clock record through the runner; names its source (SMB target time read when the jump box is not reachable from exec)
tools/ev --verify; echo "rc=$?"   # walks the chain; exit 1 names the first bad seq
```

Ask the operator whether a box map is loaded (an `evidence_box_map` key in `engagement-profile.yaml`,
or `coordination/evidence/box-map.json`; shape in `coordination/evidence/README.md`). Without one,
`ev` cannot derive team and host from target addresses, prints `EV-LOG-FAIL box-map-absent`, and no
record it writes can prove a finding. If `--verify` fails, stop and tell the operator before any
action is recorded on top of a broken chain.

### Step 4: Prepare Listener Infrastructure

Listeners run in exec as recorded runner sessions, on any port; the operator's own binds always
win. Payloads call back to the `callback=` address from Step 1.75. Recommend:

```bash
# General-purpose listener on a common callback port
sw sessions start --name lsn-4444 -- nc -lvnp 4444

# Metasploit multi/handler for multiple simultaneous sessions
sw sessions start --name msf-handler -- 'msfconsole -q -x "use exploit/multi/handler; set PAYLOAD windows/x64/meterpreter/reverse_tcp; set LHOST $SW_CALLBACK_ADDR; set LPORT 4445; set ExitOnSession false; exploit -j"'

# Secondary listener for Linux targets
sw sessions start --name lsn-4446 -- nc -lvnp 4446
```

Interact with a listener through `sw sessions read <id>` and `sw sessions send <id>`. Record the
callback address for the session:

```bash
echo "CALLBACK_ADDR=<callback= value from sw status>" >> /tmp/session-vars.txt
```

### Step 5: Load or Initialize Target Ranges

Ask the operator to confirm the target ranges for this session. The operator should provide the IP ranges assigned by engagement coordinators. Record these in coordination/TARGET-STATUS.md as the authorized scope.

If resuming a session, read the existing TARGET-STATUS.md to restore the operational picture. Report the current state: how many targets are owned, what persistence is active, and what needs immediate attention.

### Step 6: Check Existing State

Read all coordination files to assess current operational state. Specifically check TARGET-STATUS.md for owned systems that may need persistence verification, PERSISTENCE-MANIFEST.md for active persistence mechanisms, BURNED-TECHNIQUES.md for techniques to avoid, and OPERATION-LOG.md for the last recorded action.

If resuming from a prior session (especially Day 2 morning after an overnight gap), PERSIST-001 should generate verification commands for all active persistence. Any persistence that survived overnight is extremely valuable and should be validated immediately.

### Step 7: Verify Apparition Delivery System Tooling (Optional)

Check if the Apparition Delivery System tooling is available in the workspace (look for src/ADS-OneLiner.ps1 or payloads/engagement-library.ps1). If available, note this for PERSIST-001 and PAYLOAD-001 integration.

### Step 8: Claim Operator Assignment

Ask the operator for their name/initials and which target ranges they will be working. Record this in TARGET-STATUS.md. If multiple operators are sharing the swarm, each should claim their assigned ranges to prevent duplication of effort. The convention is that an operator who begins work on a team range owns it until they explicitly release it or the session ends.

### Step 9: Brief the Operator

Produce a session startup brief that includes the current engagement phase (estimate based on time of day and any existing operational state), the `SW-STATUS` line with the mode, the callback address and listener sessions, a summary of the current operational picture (targets owned, persistence active, techniques burned), recommended immediate priorities based on the target tier framework, a reminder of the /scan-range → /attack-plan → persistence workflow, and any issues requiring operator attention.

### Step 10: Log Session Start

Append a session start entry to coordination/OPERATION-LOG.md with the timestamp, operator name, and session objectives.

## Example Invocation

```
/start-ops
```

The operator will then be prompted for target ranges if this is a new session, or will receive a state restoration brief if resuming.

---
name: "start-ops"
description: "Initialize an engagement operations session. Verifies MCP connectivity, creates required directories, validates the engagement profile, generates the engagement wordlist, loads or initializes coordination files, checks for existing state from prior sessions, and briefs the operator on recommended priorities. Run this at the beginning of every engagement session."
---

# /start-ops — Engagement Session Initialization

## Workflow

When the operator invokes /start-ops, execute the following initialization sequence.

### Step 1: Verify MCP Connectivity (HARD GATE)

CRITICAL: This step is a hard gate. Do NOT proceed to any subsequent step or dispatch any agent until MCP connectivity is confirmed.

Verify that mcp-kali-server is reachable by calling `mcp__kali-server__server_health`. If the tool is available and returns a healthy status, proceed to Step 2.

If `mcp__kali-server__server_health` fails, is unavailable, or the mcp__kali-server tools are not present in the active toolset:

1. HALT all further initialization.
2. Display this message to the operator:

```
[HARD STOP] MCP server (kali-server-mcp) is not available.
Agents dispatched as subagents will NOT have access to MCP tools (nmap, hydra, etc.).
Please start the MCP server before continuing:
  sudo systemctl enable --now kali-server-mcp
Then confirm it answered, and re-run /start-ops:
  curl -s -o /dev/null -w "health=%{http_code}\n" http://127.0.0.1:5000/health   # expect 200
```

3. Do NOT proceed to Step 2 or dispatch any agents. Wait for the operator to confirm MCP is running, then restart the /start-ops sequence from this step.

Once MCP connectivity is confirmed, record the result for subagent awareness:

```bash
echo "MCP_TIER=1" >> /tmp/session-vars.txt
echo "[OK] MCP available — agents will use Tier 1 (direct MCP access)"
```

If MCP verification fails but the operator chooses to proceed anyway (e.g., MCP will only be used by the orchestrator, not subagents), record the degraded state:

```bash
echo "MCP_TIER=2" >> /tmp/session-vars.txt
echo "[WARN] MCP available to orchestrator only — subagents will use Tier 2 (ORCHESTRATOR-EXECUTE blocks)"
```

If no MCP is available at all:

```bash
echo "MCP_TIER=3" >> /tmp/session-vars.txt
echo "[WARN] No MCP access — all agents will use Tier 3 (MANUAL-EXECUTE blocks for operator)"
```

Inform the operator: "In Tier 2 mode, subagents will output ORCHESTRATOR-EXECUTE blocks that you or I will need to run via MCP. In Tier 3 mode, all tool commands will be prefixed with MANUAL-EXECUTE for you to run in a terminal."

Also verify direct tool availability on the jumpbox by checking for critical binaries:

```bash
for tool in nmap netexec hydra sqlmap msfconsole impacket-secretsdump evil-winrm smbclient ldapsearch snmpwalk hashcat john gobuster; do
    which $tool 2>/dev/null && echo "[OK] $tool" || echo "[MISSING] $tool"
done
```

Report any missing tools so the operator can install them before operations begin.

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

Record that agents must lint every target-facing command before handing it to the operator:

```bash
echo "ROE_LINT=tools/roe-lint.py" >> /tmp/session-vars.txt
```

Any agent generating a command against engagement infrastructure runs:

```bash
python3 tools/roe-lint.py --command '<the exact command>'; echo "rc=$?"
```

and pastes the `ROE-LINT:` verdict line into the plan beside the command. `0` PASS, `1` DENY
(scope or derived-floor violation), `2` FAIL (profile unfit, or the target cannot be verified —
a hostname or an `-iL` file). **On anything but 0 the command does not go to the operator as
written.**

The deny floor is **derived from `scope.target_ranges` at run time**, not read from a list: with
`off_limits_host_roles.network_gateway: true` it covers the `.1` of every declared prefix, plus
each prefix's network and broadcast address, plus loopback, link-local (including
`169.254.169.254`), multicast and the unspecified/limited-broadcast addresses. **It therefore
keeps covering those when the ranges change, and without anyone naming them** — which is the
whole point, because an enumerated list can only exclude what somebody thought to write down.

### Step 1.75: Establish jump box transport

Swarnam runs on the operator's laptop. **Engagement targets are reachable only from the red team
jump box.** Every target-facing tool must therefore execute on the jump box, not here. Commands
run locally — including every `mcp__kali-server__*` call — cannot see the targets at all and will
return nothing useful.

1. Confirm the transport: `ssh -o BatchMode=yes jumpbox 'echo TRANSPORT_OK; hostname'; echo "rc=$?"`
   The SSH **alias** `jumpbox` must be configured in `~/.ssh/config`. ⛔ Never use a raw IP as the
   SSH destination: `roe-lint.py` cannot distinguish an SSH destination from a scan target and will
   DENY the command.
2. Inventory the jump box and record the result in DECISION-LOG.md:
   `ssh jumpbox 'for t in nmap netexec hydra impacket-secretsdump evil-winrm smbclient ldapsearch gobuster sqlmap; do printf "%-24s " $t; command -v $t >/dev/null 2>&1 && echo OK || echo MISSING; done'`
   A MISSING tool means every recommendation depending on it must be delivered as a paste block.
3. Push the credential wordlists, which live on the laptop:
   `scp /usr/share/wordlists/wrccdc/*.txt jumpbox:/tmp/` then move them into
   `/usr/share/wordlists/wrccdc/` on the jump box.
4. If the transport does not come up, **declare paste mode** in the session brief: agents emit
   command blocks, the operator runs them on the jump box console and pastes results back. This is
   a supported mode, not a failure — Swarnam's operating model already has the operator executing.

**Transport form for every target-facing command:**
`ssh jumpbox '<tool and args>' | tee coordination/scans/<name>.txt`
⛔ Never pass `-oA` to a remote command — it writes to the jump box's disk where this session
cannot read it. Use stdout, or `-oX -` when the output will be parsed.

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
tools/ev --clock; echo "rc=$?"    # one record of the jump box's UTC clock, so any skew is known
tools/ev --verify; echo "rc=$?"   # walks the chain; exit 1 names the first bad seq
```

Ask the operator whether a box map is loaded (an `evidence_box_map` key in `engagement-profile.yaml`,
or `coordination/evidence/box-map.json`; shape in `coordination/evidence/README.md`). Without one,
`ev` cannot derive team and host from target addresses, prints `EV-LOG-FAIL box-map-absent`, and no
record it writes can prove a finding. If `--verify` fails, stop and tell the operator before any
action is recorded on top of a broken chain.

### Step 4: Prepare Listener Infrastructure

Brief the operator on listener setup. They will need listeners ready before payloads are deployed. Recommend:

```bash
# Terminal 1: General-purpose netcat listener on a common callback port
rlwrap nc -lvnp 4444

# Terminal 2: Metasploit multi/handler for multiple simultaneous sessions
msfconsole -q -x "use exploit/multi/handler; set PAYLOAD windows/x64/meterpreter/reverse_tcp; set LHOST $(ip -4 addr show eth0 | grep -oP '(?<=inet\s)\d+(\.\d+){3}'); set LPORT 4445; set ExitOnSession false; exploit -j"

# Terminal 3: Secondary netcat for Linux targets
rlwrap nc -lvnp 4446
```

Record the jumpbox IP address for use in payloads throughout the session:

```bash
JUMPBOX_IP=$(ip -4 addr show eth0 | grep -oP '(?<=inet\s)\d+(\.\d+){3}')
echo "[*] Jumpbox IP: $JUMPBOX_IP"
echo "JUMPBOX_IP=$JUMPBOX_IP" > /tmp/session-vars.txt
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

Produce a session startup brief that includes the current engagement phase (estimate based on time of day and any existing operational state), the jumpbox IP and listener port assignments, a summary of the current operational picture (targets owned, persistence active, techniques burned), recommended immediate priorities based on the target tier framework, a reminder of the /scan-range → /attack-plan → persistence workflow, and any issues requiring operator attention.

### Step 10: Log Session Start

Append a session start entry to coordination/OPERATION-LOG.md with the timestamp, operator name, and session objectives.

## Example Invocation

```
/start-ops
```

The operator will then be prompted for target ranges if this is a new session, or will receive a state restoration brief if resuming.

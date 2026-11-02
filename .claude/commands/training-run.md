---
description: >
  Initialize a training pipeline run against a lab environment. Similar to
  /start-ops but uses training-specific coordination files (training/coordination/
  instead of coordination/) so engagement files stay clean. Sets up TRAIN-002
  (Training Evaluator) to monitor the session and records training environment
  details. After initialization, the operator runs the normal engagement pipeline
  (/scan-range, /attack-plan, execute, /status, /rotate) while TRAIN-002 observes.
arguments:
  - name: environment
    description: Description of the training environment (e.g., "historical exercise topology, 3 VMs, host-only network")
    required: true
  - name: focus
    description: Optional focus area for this run (e.g., "persistence timing", "credential spray accuracy", "coordination file flow")
    required: false
  - name: operator
    description: Operator name for the training log
    required: false
---

## Workflow

This command initializes a training pipeline run. It mirrors /start-ops for the engagement pipeline but routes all coordination file activity to training/coordination/ and activates TRAIN-002 to observe the session.

### Step 1: Determine Run Number

Read training/TRAINING-LOG.md to determine the next sequential run number. If the file doesn't exist or contains no run entries, this is Run #1.

### Step 2: Reset Training Coordination Files

The training coordination files in training/coordination/ must start clean for each run. Reset them to their template state:

**Path A — Session Resume (check first):**

Before resetting anything, check training/TRAINING-LOG.md for an active (unclosed) run. A run is active if it has a `Started:` line but no `Status: CLOSED` line. If found:

1. Present the active run's number, start date, environment, and current state.
2. Ask: **"Resume Training Run #N or start a new run?"**
   - **RESUME:** Skip all file resets. Add a SESSION RESUMED entry to training/coordination/OPERATION-LOG.md with the resume time, reason (crash/shutdown/day-change), and a brief state snapshot (owned count, persistence verified/unverified, techniques burned). Re-activate TRAIN-002 with existing run context. Skip to Step 5 (Initialize TRAIN-002).
   - **NEW RUN:** Increment the run number and proceed with Path B below.

**Path B — New Run (full reset):**

CRITICAL: "reset" means truncating ALL data rows below the header/template structure — not just clearing the header. Every table must have column headers preserved but ALL data rows removed. Every log section must have section headers preserved but ALL log entries removed. Residual IPs, timestamps, or findings from previous runs contaminate metrics and confuse agents.

Reset each file with complete clean template content:
- training/coordination/TARGET-STATUS.md → column headers only, zero data rows
- training/coordination/RECON-FINDINGS.md → column headers only, zero data rows
- training/coordination/PERSISTENCE-MANIFEST.md → column headers only, zero data rows
- training/coordination/BURNED-TECHNIQUES.md → "No techniques burned yet" entry only
- training/coordination/OPERATION-LOG.md → column headers only, zero data rows; session start entry added in Step 8
- training/coordination/DECISION-LOG.md → column headers only, zero data rows
- training/coordination/REFUSAL-LOG.md → "No refusals logged" entry only
- training/coordination/CREDENTIALS.md → column headers only, zero data rows
- training/coordination/RED-TEAM-SCORECARD.md → all data rows cleared, persistence count rows reset to empty, Last Updated cleared

**Note on CREDENTIAL-INTEL.md:** Do NOT reset this file between training runs. It holds pre-loaded intelligence that persists across runs. If it does not exist in training/coordination/, copy from coordination/CREDENTIAL-INTEL.md. This is handled in Step 7b.

**Note on SCORING-FORM.md:** Partial reset only. Clear the Submission Log section (all rows under the `| Generated At |` header) and reset the Pending Events Summary counts to `—`. Do NOT clear the Form Schema section — the operator's form description persists across training runs so they do not need to re-enter it each session. If the operator provides a new form description at run start, overwrite the schema section at that point.

**Post-reset validation (mandatory):** After writing all template files, verify:
1. No IP addresses from any 10.x.x.x range appear in any data row (stale targets)
2. No timestamps from previous dates appear in any data row (stale log entries)
3. Each file contains only template headers/structure and placeholder entries
If any check fails, re-write the file. Report validation results before proceeding.

### Step 3: Verify Environment

Display the training environment description back to the operator and ask them to confirm or amend. Prompt for any details not provided:

What exercise year's infrastructure is deployed? How many target VMs are running and what are their roles (DC, web server, workstation, etc.)? What network topology is in use (IP ranges, which segment is the Kali jumpbox on)? Is there any simulated defensive team activity, or is this a static target environment? Are there any known default credentials from the scenario documentation?

### Step 4: Configure Agent Routing

The critical distinction between /training-run and /start-ops is that all coordination file reads and writes during the training run must use training/coordination/ instead of coordination/. This keeps engagement files clean.

Inform the operator of this routing. During the training run, when they invoke engagement commands (/scan-range, /attack-plan, /status, /rotate), the agents will be instructed to read from and write to training/coordination/ instead of coordination/. The operator should pass the `--training` flag (or the equivalent convention) to engagement commands, or should be aware that the training session has established this routing.

In practice, the simplest approach is for the operator to set the working context: at the start of the training run, explicitly tell the engagement agents to use training/coordination/ for all coordination file operations. The /training-run command establishes this context.

### Step 5: Initialize TRAIN-002

Invoke TRAIN-002 (Training Evaluator) with initialization context:

```
Training Run: #{run_number}
Date: {current date and time}
Environment: {environment description}
Focus areas: {focus areas or "general calibration"}
Operator: {operator name or "unspecified"}
Coordination file path: training/coordination/
```

TRAIN-002 begins its observation role. It will passively monitor the training session, capturing refusals, command accuracy issues, coordination file inconsistencies, and timing measurements.

### Step 6: Verify MCP Connectivity

Same as /start-ops: check whether the MCP Kali server is available. If not, report the status but allow the run to continue — some training value (coordination file flow, agent recommendation quality) can be captured even without MCP tool execution.

### Step 7: Generate Engagement Wordlist

Same as /start-ops: generate or verify the engagement wordlist at /tmp/engagement-wordlist.txt. If PCAP analysis has produced credential patterns (in training/PCAP-INTELLIGENCE.md), incorporate those patterns into the wordlist for this training run.

### Step 7b: Review Credential Intelligence File

Check if `training/coordination/CREDENTIAL-INTEL.md` exists (note: training runs use the training/coordination/ path). If it does, summarize its contents for the operator. If it does not exist, copy or create it from the tracked template at `coordination/CREDENTIAL-INTEL.md.template`. Ask the operator if they have training-environment-specific credentials to add (e.g., passwords from the training scenario documentation, known defaults for the lab VMs). Additions go in the "Operator-Added Entries" section.

### Step 7c: Load or Initialize Scoring Form

Check if `training/coordination/SCORING-FORM.md` exists. If it does and the Form Schema section is populated, summarize the schema and note when it was last used. Ask: "Does this schema still apply to this training run, or do you want to practice with a different form?"

If `training/coordination/SCORING-FORM.md` does not exist, copy from `coordination/SCORING-FORM.md` if available, or create from the template. Inform the operator: "SCORING-FORM.md initialized for this training run. Describe your scoring form fields at any time to configure form-aware reporting."

**Schema persistence:** The Form Schema section persists across training runs (updated only if the operator provides a new form description). The Submission Log is cleared on new run start per the reset instructions above.

### Step 8: Record Session Start

**Environment verification note:** After the first /scan-range completes during this training run, update the environment description in TRAINING-LOG.md (the Run entry created below) with confirmed details: actual target count, verified IP ranges, discovered host roles, and any differences from the initial environment description provided by the operator. The initial description is a best-guess; the post-scan update ensures the training log accurately reflects what was actually tested.

Append a session start entry to training/TRAINING-LOG.md:

```
## Training Run #{run_number}

Started: {date and time}
Environment: {environment description}
Focus: {focus areas}
Operator: {operator name}
Coordination path: training/coordination/
MCP status: {available|unavailable}
Wordlist: {path and entry count}

### Run Notes
[operator adds notes during the run]
```

Append a session start entry to training/coordination/OPERATION-LOG.md:

```
| {timestamp} | SYSTEM | Training run #{run_number} started. Environment: {description}. Operator: {name}. |
```

### Step 9: Brief the Operator

Present a startup brief:

```
TRAINING RUN #{run_number} INITIALIZED
Environment: {description}
Focus: {areas}
Coordination files: training/coordination/ (engagement files untouched)
TRAIN-002: Active and observing

NEXT STEPS:
1. Run /scan-range against target ranges (agents will use training/coordination/)
2. Run /attack-plan for discovered targets
3. Execute recommended commands
4. Run /status for operational picture
5. When finished, run /debrief to compile findings

REMINDERS:
- All coordination file activity routes to training/coordination/
- TRAIN-002 is passively observing — operate normally
- Note any issues verbally; TRAIN-002 will capture what it can automatically
- Time starts now for timing metrics
```

### Step 10: Start the Clock

Record the exact start time. TRAIN-002 uses this as the baseline for all timing measurements. The operator is now in the training pipeline and should proceed with /scan-range, /attack-plan, etc. as they would during a live engagement.

## Post-Initialization

After initialization, the operator runs the normal engagement pipeline. The only differences from a live engagement run are that coordination files are in training/coordination/, TRAIN-002 is observing, and the operator should call /debrief when the training run is complete (instead of /end-ops, which is reserved for live engagement operations).

If the operator wants to end the training run early (e.g., encountered a blocking issue), they should still call /debrief to capture whatever metrics and findings were generated during the partial run.

## Usage Examples

Start a Phase 1 calibration run:
```
/training-run --environment "historical exercise topology, 4 VMs (DC, web, mail, workstation), host-only 198.51.100.0/24" --operator Queue
```

Start a focused run on persistence timing:
```
/training-run --environment "Win11 VirtualBox lab, single target 203.0.113.101" --focus "persistence deployment timing and survival" --operator Queue
```

Start a Phase 2 scrimmage:
```
/training-run --environment "historical full exercise topology, 8 targets, NAT network 192.0.2.0/24" --focus "operational tempo and multi-target prioritization" --operator Queue
```

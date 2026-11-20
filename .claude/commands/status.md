---
name: "status"
description: "Generate a quick-reference operational status report. Shows what is owned, what persistence is active, what has been burned, and what needs immediate attention. Usage: /status [--team <N>] [--full]"
---

# /status — Operational Status Report

## Workflow

When the operator invokes /status, INTEL-001 generates a concise situation report from current coordination files.

### Step 1: Read All Coordination Files

Read TARGET-STATUS.md, PERSISTENCE-MANIFEST.md, BURNED-TECHNIQUES.md, and OPERATION-LOG.md to build the current operational picture, print the runner status line with `sw status; echo "rc=$?"` (when the runner is installed), run `$SWARNAM_LOG_STATUS; echo "rc=$?"` if `SWARNAM_LOG_STATUS` is set (advisory only; if unset, no command log is configured), and run `python3 -I tools/evidence-check.py F<NN>` for each packed finding in `coordination/evidence/bundles/`.

### Step 2: Generate SITREP

Produce a situation report with the following sections.

Runner: the `SW-STATUS` line verbatim. `log=` is the runner's write state (`ok`, `spooling`, `degraded`), never a verify verdict; `tracer=ABSENT` is expected in this build. Report any non-zero `spool`, `held`, `gap`, `ended_on_restart`, `limit_hits`, `bodies_dropped` or `refused_unwritable`, and list open sessions from `sw sessions list`. If the runner is absent or unreachable, say so first: the swarm is in default mode (`ssh jumpbox` transport, `tools/ev` local); that is not a stop.

Command log: the status line from `$SWARNAM_LOG_STATUS`, or "not configured". Advisory only.

Operational Summary: One-line status — "X of Y targets owned, Z persistence mechanisms active, W techniques burned. Phase: [1/2/3]."

Immediate Attention: Any items requiring urgent operator action. This includes targets where access has been lost since last check, persistence mechanisms that have not been verified recently (more than 1 hour), burned techniques on high-value targets requiring /rotate, and unowned Tier 1 targets that should be prioritized.

Access Map: A table showing all targets with their current status (unscanned/enumerated/accessed/owned/burned), access method, persistence count, and last verified time. This is drawn directly from TARGET-STATUS.md.

Evidence State: For each finding packed under `coordination/evidence/bundles/`, the gate's verdict from `python3 -I tools/evidence-check.py F<NN>`: `PASS`, or `REJECT` with the first `REJECT rule …` line it printed. Report the gate's own last line, not a summary of it; a finding the gate was not run on is shown as `NOT CHECKED`, never as passing. List scoreable actions in OPERATION-LOG.md with no ledger record as `NO RECORD`. Do not report whether a screenshot exists: an image is evidence only when it is bound to a success record and shows the claim.

Recent Activity: The last 5–10 entries from OPERATION-LOG.md, showing what has happened since the last /status check.

Recommended Actions: The top 3 recommended next actions based on OPS-001's prioritization framework.

### Step 3: Optional Filters

If the operator specifies --team N, filter the report to show only targets within that team's range. If --full is specified, include detailed RECON-FINDINGS.md data for each target and the complete PERSISTENCE-MANIFEST.md.

## Example Invocations

```
/status
/status --team 3
/status --full
```

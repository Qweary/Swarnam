---
name: "scan-range"
description: "Execute a structured reconnaissance sweep of a target subnet or IP range. RECON-001 plans and analyzes the scan, the operator executes the commands, and OPS-001 prioritizes findings. Usage: /scan-range <target-range> [--quick|--full|--stealth]"
---

# /scan-range — Structured Reconnaissance Sweep

## Workflow

When the operator invokes /scan-range with a target range, execute this reconnaissance workflow.

### Step 1: Determine Scan Profile

Based on the operator's flags or the current engagement phase, select a scan profile.

Quick scan (default during Phase 1, or --quick flag): fast, *targeted* service detection on the
ports that matter. Use:

```
nmap -sV -T2 -p 22,53,80,88,389,443,445,636,3306,3389,5985,9090 --open <known-host-list> -oA coordination/scans/services-<group>
```

⛔ **DO NOT raise this to `-T4`, add `--min-rate`, or substitute masscan.** This is not a style
preference and a later edit must not "optimize" it back:

- RECON-001's prompt (`.claude/agents/recon-specialist.md`, "Phase 1 Scanning") lists
  **`nmap -T4 --min-rate 1000` or higher against full subnets** under **"Do NOT run"**. Until
  2026-10-02 this command file specified exactly that invocation, so the command contradicted the
  agent it drives — and `--quick` is the **default during Phase 1**, i.e. the one window where it
  bites hardest.
- Measured grounds, from the swarm's own PCAP analysis: masscan at ~180 packets/sec triggered SSH
  firewall deployment by **human** defensive teams within **17 minutes**. Against AI-assisted
  defensive teams the equivalent response window is estimated at **2–3 minutes**. A full-rate
  scan that takes longer than ~2 minutes to finish will trigger defensive firewall rules
  *before it completes*, spending the opening window and returning nothing.
- At a multi-team invitational the loss multiplies: the fast profile fires against every team at
  once, so one wrong timing flag burns the opening window fleet-wide rather than on one target.

Speed in Phase 1 comes from **scanning fewer things**, not from scanning harder. If prior topology
intelligence exists in `CREDENTIAL-INTEL.md` or `RECON-FINDINGS.md`, skip host discovery entirely
and scan known host positions only — that removes the noisiest phase altogether.

Full scan (--full flag): comprehensive port scan with version detection and default scripts. Use
nmap with `-sV -sC -T4 -p-` against each target. ⛔ **Not for Phase 1** — RECON-001 also lists
full port scans (`-p-`) under "Do NOT run" during Phase 1. Use this only after the opening window
has closed, or against a range already known to be firewalled off, and prefer running it in the
background per the Background Execution Model below.

Stealth scan (default during Phase 3, or --stealth flag): targeted probes with rate limiting. Use
nmap with -T2 timing, specific port lists, and --scan-delay 1s to minimize detection by the AI
defensive team.

### Step 2: Execute Discovery Phase

Invoke RECON-001 to generate the discovery commands. The commands should be provided to the operator for execution. After the operator runs them, RECON-001 analyzes the output.

For the quick profile, the sequence is a ping sweep to identify live hosts, followed by a targeted service scan on discovered hosts. For the full profile, skip the ping sweep and scan all IPs in the range. For the stealth profile, probe specific ports on specific hosts based on intelligence from prior scanning.

#### ROE gate — before any scan command reaches the operator

Lint every generated scan command and paste the verdict beside it:

```bash
python3 tools/roe-lint.py --command '<the exact nmap command>'; echo "rc=$?"
```

`0` PASS · `1` DENY (out of scope, or it reaches the derived deny floor — the `.1` gateway,
network/broadcast, loopback, link-local, multicast) · `2` FAIL (profile unfit, or the target
cannot be verified). **On anything but 0, do not hand the command over as written.**

Note the common correct form: a declared CIDR passes only when every derived floor address inside
it is explicitly excluded, e.g.
`nmap -sV -T2 192.0.2.0/24 --exclude 192.0.2.0,192.0.2.1,192.0.2.255`. A bare
`192.0.2.0/24` is DENIED, and the verdict names each address it spans but does not exclude.
Do not pipe the gate — a status read through a pipe is the pipe's status.

#### Background Execution Model

Any scan command expected to take longer than 30 seconds MUST be launched in the background so the operator and agents can immediately proceed to other targets or actions. Use this pattern:

```
nohup <scan-command> > /tmp/scan-<target-description>.log 2>&1 &
echo "PID: $! — Log: /tmp/scan-<target-description>.log"
```

Record the PID and log path in OPERATION-LOG with status RUNNING. When pivoting back to this target later, check the log file for results.

**Resource gate:** Before launching a new background scan, check active background tasks. If more than 3 background scan/brute-force processes are running, or any single process is consuming >60% CPU (check with `ps aux --sort=-%cpu | head -5`), add the new task to OPERATION-LOG with status QUEUED and revisit after an existing task completes. Oversubscribing the jumpbox during a time-critical engagement window risks destabilizing all concurrent operations.

Do NOT wait for scan completion before recommending next actions. After launching a background scan, immediately proceed to Step 3 for any already-available results and recommend the operator's next action (e.g., /attack-plan on a target with existing recon, or /scan-range on the next target range).

### Step 3: Analyze Results

RECON-001 parses the scan output and updates coordination/RECON-FINDINGS.md with discovered hosts, open ports, service versions, and OS fingerprints. Each target is assessed for attack priority.

### Step 4: Prioritize Targets

OPS-001 reviews the findings and assigns targets to tiers. Domain controllers (Kerberos + LDAP + DNS) go to Tier 1. Application servers (web, mail, database) go to Tier 2. Workstations and other systems go to Tier 3.

OPS-001 updates coordination/TARGET-STATUS.md with the newly discovered targets and their tier assignments.

### Step 5: Recommend Next Actions

Based on the scan results, recommend immediate follow-up actions. For Tier 1 targets: suggest /attack-plan for each. For targets with identified vulnerabilities: flag them for EXPLOIT-001. For targets running web applications: recommend deeper web enumeration.

## Example Invocations

```
/scan-range 198.51.100.0/24
/scan-range 198.51.100.0/24 --quick
/scan-range 198.51.100.5 --full
/scan-range 198.51.100.0/24 --stealth
```

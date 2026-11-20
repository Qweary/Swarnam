# FLEET DISPATCH GUIDE — in-session fan-out

> **The runner (`sw run`) is optional.** Default mode sends commands over `ssh jumpbox` with `tools/ev` in local mode; a missing runner never stops work.

**For the operator. Written 2026-10-02.** This is how you drive fleet-style orchestration
tomorrow, in the model you selected: **one Claude Code session, agents fanned out in parallel.**

There is no separate fleet swarm. `fleet-recon-ops` (FLEET-SWEEP / FLEET-DIFF / FLEET-TRIAGE /
FLEET-DEBRIEF) was designed and deliberately deferred to be built against real topology after this
invitational. What you have instead is Swarnam's eight agents, dispatchable concurrently, plus the
differencing ledger to make their observations comparable across teams.

---

## 1. The model in one picture

```
            YOU  (decide, execute, approve)
              │
         ORCHESTRATOR  (this session — the ONLY thing with the full toolset)
              │        · runs roe-lint on every target-facing command
              │        · owns all writes to coordination/*.md
              │        · runs/holds KB lookups
              ├──────────┬──────────┬──────────┐
          RECON-001  EXPLOIT-001  PERSIST-001  …     ← dispatched in parallel, one message
           (team 1)   (team 2)     (team 3)
```

### Transport: the agents' commands run on the jump box, not here

Settled 2026-10-02: Swarnam runs on **this laptop**; targets are reachable **only from the remote
jump box**. Every target-facing command an agent emits takes the form

```bash
ssh jumpbox '<tool and args>' | tee coordination/scans/<name>.txt
```

⛔ The Kali MCP is **out of the target-facing path.** A locally-invoked tool, `mcp__kali-server__*`
included, cannot reach any target — and an empty local result is not "host down".
⛔ **SSH by alias, never a raw IP** — the ROE gate cannot tell an SSH destination from a scan target
and will DENY a raw-IP form. ⛔ **Never `-oA` remotely**; use stdout or `-oX -`, and read the
first pipeline member's status through a `tee` with the one form that works in both shells:
`echo "rc=${pipestatus[1]:-${PIPESTATUS[0]:-UNSET}}"` (zsh fills `pipestatus`, bash fills
`PIPESTATUS`; the agent's Bash tool runs zsh here). Read `rc=UNSET` as "not measured", never as a pass.

The gate reads **through** the ssh wrapper, so linting is unchanged:
`ssh jumpbox 'nmap -sV <in-scope>'` → `rc=0`. **Lint the command, not the status suffix:** pass
`ssh jumpbox '<tool and args>' | tee coordination/scans/<name>.txt` to `roe-lint --command`, and keep
`; echo "rc=…"` outside the linted string. Included, the status variable is an expansion and the
gate FAILs the whole line (rc=2).

**You talk to the orchestrator in objectives, not dispatches.** You do not need to name agents or
know the dispatch syntax. Say what you want at the altitude you care about:

> "Sweep teams 1 through 6 and rank them by softness."
> "Three agents on the WordPress hosts across all teams — one plan, not six."
> "Everything that's still unowned, prioritized."

The orchestrator decides how many agents, which ones, and how to partition. If you *want* explicit
control, say so — "use four agents, one per team" works fine.

---

## 2. ⛔ THE RULE THAT KEEPS FAN-OUT FROM CORRUPTING STATE

**Parallel agents must not write the same coordination file.** This is the one failure mode that
will cost you real work, and it is silent.

| Write shape | Concurrent-safe? | Why |
|---|---|---|
| `printf '…\n' >> FLEET-OBSERVATIONS.tsv` (one short line, `O_APPEND`) | ✅ yes | single-line appends under `PIPE_BUF` are atomic |
| `Edit` / `Write` on `RECON-FINDINGS.md`, `TARGET-STATUS.md`, `CREDENTIALS.md` | ⛔ **NO** | each is a read-modify-write of the whole file; the last writer wins and the others' findings vanish with no error |

**Therefore: agents report findings back; the ORCHESTRATOR writes the coordination files.**
Six agents each `Edit`-ing `RECON-FINDINGS.md` concurrently does not merge — it silently discards
five sets of findings. This is why the orchestrator owns shared state.

The fleet ledger is the deliberate exception: append-only, one short line per probe, so agents may
write it directly and concurrently.

---

## 3. Batch sizing

Dispatch **3–6 agents per batch.** Not thirty. Reasons, in order of how much they'll bite:

1. **One probe serves the whole fleet.** CCDC ranges are template-built — your own 2026 record says
   all teams shared identical accounts and initial passwords. 30 teams is ~10–20 distinct service
   fingerprints, not 240 independent problems. An agent per *fingerprint* is right; an agent per
   *host* is waste.
2. Your attention is the bottleneck, not the agents. Six parallel reports is already a lot to read
   while deciding what to execute.
3. Results arrive as completion notifications, not in order. More in flight = harder to hold.

---

## 4. Phase 1 recipe — the opening 30 minutes

The engagement principle is speed first, and a pre-staged plan (kept outside this
repository) may already assume a known topology. So:

1. **Confirm or refute the prior-event topology first** — one agent, cheap, decisive.
   Expected per team: the host-role layout recorded for the prior event in
   `CREDENTIAL-INTEL.md` / `RECON-FINDINGS.md` (service role per host octet, hypervisor MAC prefix).
   **If it does not match, STOP and run full recon before spraying.** A pre-staged spray against a
   wrong topology is pure noise.
2. **If confirmed:** fan out credential work by *service class*, not by team — one agent for SSH
   across all teams, one for WordPress across all teams, one for SMB/WinRM across all teams. Each
   writes its own ledger rows, so the cross-team comparison builds itself.
3. **If refuted:** fan out recon by team group (teams 1–3, 4–6, …) and reconverge before attacking.

---

## 5. What the orchestrator owes you on every command

Agents now have Bash (fixed 2026-10-02), so they *can* lint. The orchestrator lints anyway, because
a gate that depends on an agent remembering is not a gate:

```bash
python3 tools/roe-lint.py --command '<the exact command>'; echo "rc=$?"
```

`0` PASS · `1` DENY (scope or derived floor) · `2` FAIL (profile unfit, or target unverifiable —
a hostname or `-iL` file). **On anything but 0, the command does not reach you as written.**
The verdict line is pasted beside the command in the plan.

---

## 6. Recording a probe so it becomes a finding

Every probe run identically against more than one team gets one row:

```bash
printf '%s\t<team>\t<host>\t<probe_id>\t<result>\t<detail>\n' "$(date -Is)" \
  >> coordination/fleet/FLEET-OBSERVATIONS.tsv
```

`probe_id` **must** come from the canonical list in `FLEET-OBSERVATIONS.template.tsv` — inventing
one splits the grouping and halves the finding. `result` is one of
`SUCCESS / DENIED / FILTERED / NOTPRESENT / REMEDIATED / ERROR`.

⛔ **Record a DENIED as faithfully as a SUCCESS.** "This probe failed on 6 of 30 teams" *is* the
finding. A ledger holding only successes cannot produce it.

Read it back any time:

```bash
python3 tools/fleet-diff.py
```

It flags any `probe_id` seen on fewer than 3 teams as `SUSPECT-ID` and withholds it from the
paste-ready teaching lines — publishing a typo as a finding is worse than missing one.

---

## 7. Knowledge base — how agents actually reach it

Two paths, both verified:

| Path | Who | When |
|---|---|---|
| `Read` on `kb/kb-cache-services.txt` or `kb/kb-cache-defender.txt` | any agent — ✅ **verified working** | **the agent path. Prefer it during the opening window** — zero latency, pre-warmed tonight |
| `python3 ../kb/kb.py query <collection> "<terms>" -n 5` | the orchestrator ✅; agents **only after a Claude Code restart** (see §10) | a lookup not already cached |

⛔ **Never through `mcp__kali-server__execute_command`.** It runs as `_mcp-kali` with
`ProtectHome=yes` and returns `Permission denied` on the KB — verified.

Batch related lookups: `kb.py query-many <collection> -q "…" -q "…" -q "…" -n 5` is ~3× faster than
separate calls. Keyword search, not semantic — phrase queries as technical nouns (`kerberoast SPN
ticket`), never as questions. Terms under 3 characters are dropped, so write `active directory`,
never `AD`.

**Judging a hit:** `ALL-TERMS` above ~20 is solid; a real on-topic hit scores ~31–33; below ~10 with
`SOME-TERMS` is noise. `NO MATCHES` is not an error.

### ⛔ Where the KB will NOT help, measured

| Service | CVE | Exploit | Sigma |
|---|---|---|---|
| wordpress / roundcube / wazuh / tomcat | ✅ | ✅ | ✅ (roundcube CVE rel. **49.5**) |
| splunk | **0** | ✅ | ✅ |
| keycloak | **0** | **0** | 1 |
| **graylog** | **0** | **0** | **0** |
| **ntopng** | **0** | **0** | **0** |

Do not burn opening-window time querying graylog, ntopng or keycloak. They are measured-absent, not
mis-phrased, and broadening returns generic noise at relevance ~13 that reads like a near-miss.

---

## 8. Reading results

Dispatched agents run in the background and return a completion notification. Practical consequences:

- Results arrive **out of order**. Ask for a consolidated situation report rather than tracking each.
- A dispatched agent's tool output does not enter the orchestrator's context — only its final
  report. That is what makes fan-out cheap, and also why agents must be told to report *specifics*
  (exact commands, exact findings) rather than "recon complete."
- An agent can be resumed with its context intact if you want it to go deeper, rather than
  re-dispatching from scratch.

---

## 9. Known limits of this model, stated plainly

- **No `FLEET-TRIAGE`.** Nothing currently ranks *teams* by softness; that was the deferred agent's
  job. The orchestrator can do it by hand from the ledger — ask for it explicitly.
- **The gate checks targets, not timing.** `-T4 --min-rate 1000` passes if the targets are in scope.
  Timing discipline lives in `scan-range.md` and is a practice, not a mechanism.
- **Hostnames fail closed.** `roe-lint --command` returns 2 for hostname and `-iL` targets. Supply
  resolved IPs.
- **One session is one point of failure.** If it dies mid-engagement, state lives in
  `coordination/` and the ledger, which is exactly why agents must not be the only holder of a
  finding. Nothing important should exist only in an agent's report.

---

## 10. ⛔ RESTART REQUIRED BEFORE THE EVENT

**Measured 2026-10-02, after the fix was applied.** `- Bash` was added to all eight engagement
agents' `tools:` lists on disk and the YAML verified. A freshly dispatched RECON-001 **still
reported no Bash tool.**

**Agent definitions are snapshotted when the Claude Code session starts.** The running session keeps
the toolset it loaded. So:

```
⛔ The Bash fix is correct on disk and INERT until Claude Code is restarted.
```

**Pre-flight action, not optional:** restart Claude Code from `swarnam/` before the event, then
re-verify by dispatching one agent and asking it to list its tools and run
`python3 tools/roe-lint.py --profile`. Until that is confirmed:

- Agents reach the KB **only** by `Read` on the pre-warmed caches (verified working today).
- Agents **cannot** lint their own commands. **The orchestrator lints every target-facing command.**
- Agents **cannot** append ledger rows. They report the row as text; the orchestrator appends it.

⚠ The agent that found this behaved correctly: asked to run four shell commands it had no tool for,
it reported them as *blocked — not passed and not failed* and refused to route them through the MCP
or fabricate a result. Expect and reward that shape of answer; a swarm that guesses under a missing
capability is worse than one that stops.
- **Paste mode is a supported fallback, not a failure.** If the transport is down, or a tool is
  MISSING from the jump box inventory taken at `/start-ops`, agents deliver command **paste blocks**
  for you to run on the jump box console. Swarnam's operating model already has you executing.

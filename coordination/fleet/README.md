# `coordination/fleet/` — cross-team differencing

Built before the first event of the season.

## What is here

| File | Tracked? | What it is |
|---|---|---|
| `FLEET-OBSERVATIONS.template.tsv` | **yes** | The schema and the **canonical `probe_id` list**. Copy it to start a ledger. |
| `FLEET-OBSERVATIONS.tsv` | **no — gitignored** | The live ledger. Holds real target addresses and per-team response fingerprints, so it is engagement data in the same class as `coordination/scans/` and `coordination/captures/`. |
| `../../tools/fleet-diff.py` | **yes** | Reads the ledger, groups by `probe_id`, prints majority + deviants. |

The `.gitignore` in this directory ignores its own contents and allowlists only
`README.md` and the template. **The schema travels; the observations do not.**
Verified by execution: `git add` refuses the live ledger and accepts the template.
No change to the swarm's root `.gitignore` was needed.

## Why it exists

Every one of the 2026 season's best teaching findings was a **differencing**
finding — *"0 of 32 teams detected in 5.5 hours"*, *"1 of 32 after 12 min"* —
and every one was **reconstructed retroactively from PCAP after the event was
over.** The swarm already generates those observations. It then dissolves them
into prose and they are lost.

This is not a new capability. It is an existing capability moved from post-hoc
to live, which is why it cost twenty minutes instead of a swarm.

```bash
python3 tools/fleet-diff.py
```

## The two rules that make it work

**1. Probe per SERVICE CLASS, not per host.** 30 teams × 5–8 boxes is 150–240
hosts, but CCDC ranges are template-built — the swarm's own 2026 record says
*"All 32 teams share identical user accounts and (initially) identical
passwords."* So there are ~10–20 distinct service fingerprints, not 240. One
probe definition serves the whole fleet, and that is exactly what makes
"24 of 30" a measurement rather than an anecdote.

**2. `probe_id` is the join key and the only thing that can defeat this.** If
one agent writes `smb-null` and another writes `smb-null-session`, the grouping
splits and the finding halves. Two guards: the canonical list lives in the
template where both agents read it, and `fleet-diff.py` flags any `probe_id`
seen on fewer than `--min-teams` (default 3) as **`SUSPECT-ID`**, refuses to
call it a fleet finding, and **withholds it from the paste-ready teaching
lines** — because publishing a typo as a finding is worse than missing one. It
also string-compares every pair of `probe_id`s and warns on near-identical
pairs outright.

---

## FORWARD NOTE — for whoever builds `fleet-recon-ops` after the invitational

⚠ **This section is a record, not a work order. Nothing here was designed to
tonight, deliberately.**

The operator approved deferring the fleet swarm so it can be **built against
real topology** rather than a guess, and was explicit that the deferral is an
endorsement:

> *"I love the idea of finally instituting fleets, and that the first
> specialization swarm for it, other than Swarnam, is a breadth-based
> (scout-like) one — I approve of where this concept is going."*

They further noted that when the time is right, there is likely **a good
equivalent in nature to develop the concept against**. That is recorded here
verbatim as a direction to explore, not a requirement, and it has not been
interpreted.

**The design input for that build is this ledger.** Run one invitational, then
read `fleet-diff.py`'s output and ask what it could not answer. That is a
better specification than anything written before the event.

Standing recommendation from the readiness assessment
(not published, §d), unchanged:

- Four agents, **breadth only**: `FLEET-SWEEP`, `FLEET-DIFF`, `FLEET-TRIAGE`
  (ranks **teams** by softness, which nothing currently does), `FLEET-DEBRIEF`
  (the 30 per-team findings packets).
- **The fleet swarm picks the targets; Swarnam kills them.** Swarnam stays a
  depth instrument.
- ⛔ If copying from `swarms/red-team-ops-v2/`, take the **package structure**
  and keep only `engage-coord` → `FLEET-TRIAGE` and `intel-analyst` →
  `FLEET-DEBRIEF`. **Discard the other seven** — they are kill-chain agents
  that duplicate Swarnam's, and Swarnam's are twenty patches better. Copying
  all nine would produce a second depth swarm, which is the wrong thing.

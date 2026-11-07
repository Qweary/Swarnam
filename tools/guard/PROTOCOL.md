# s4e guard wire protocol and file formats (slice 1)

Value-free. Binding for the runner (C4), the recorders (C6), apply/verify plumbing (C9), ev (C10) and the test author. The executable statement of every schema is `tools/guard/swcommon.py`; where this document and that file disagree, one of them is a defect and must be fixed, never worked around.

Design sources: `S4E-DESIGN.md` r3 sections 5.3 to 5.9, `S4E-DESIGN-ADDENDUM.md` A5, A6, B3, C, and the review fixes named inline.

## 1. Versions

- Record format `v = 1` (FIB-A-3). Stamped by the sink in every line.
- Frame types are versioned and registered: `rec/1` client to sink; `ack/1` and `nak/1` sink to client. An unknown type is refused (section C item 4), so a new verb is an addition.

## 2. Socket and admission

- `AF_UNIX`, `SOCK_SEQPACKET`, one path (production `/run/swarnam/sink.sock`, mode 0660). One frame per message, at most 65536 bytes either way.
- **Admission is by who the peer is, never by what it sends** (S-FIB-5, FIB-R3-1). At accept the sink reads the peer uid (`SO_PEERCRED`) and the peer pidfd (`SO_PEERPIDFD`), reads the pid's leaf cgroup (`/proc/<pid>/cgroup`, the `0::` line), then polls the pidfd; only if it is not readable (the process has not exited) is the read trusted. Polling needs no permission over the peer, so a sink running as its own account (`swsink`) admits writers of other uids (Shielding F3); a signal-0 check gets EPERM across uids and admits nobody. The sink unit must not set `ProtectProc=invisible`, because the sink reads other uids' `/proc/<pid>/cgroup`. The pair (uid, leaf cgroup) must equal one row of the writers table **exactly**. A child cgroup of an admitted writer (every runner request cgroup) is refused. Without `SO_PEERPIDFD` the sink falls back to `SO_PEERCRED` with a start-time re-check and says `admission=peercred` in `sink_start`.
- A refused peer gets one `nak/1 why=admission` after its first frame, then the connection closes. Nothing it sent is parsed. Counted `refused_peers`.
- The writer identity of every line comes from the admission row. A frame never names its writer.

## 3. Frames

Client to sink, `rec/1` (UTF-8 JSON object, no other keys):

| key | type | rule |
|---|---|---|
| `t` | `"rec/1"` | |
| `epoch` | 32 lowercase hex | the writer's epoch (section 4) |
| `rseq` | integer >= 1 | the writer's sequence number for this record |
| `kind` | string | must be registered for this writer in `swcommon.WRITERS` |
| `req_id` | `[A-Za-z0-9][A-Za-z0-9._:-]{0,63}` | required when the kind says so; optional otherwise (tracer and flow attribution) |
| `f` | object | exactly the kind's fields, each matching its grammar; none extra; none missing except those in the kind's `opt` set |

Optional fields (`opt` in `swcommon.py`) are fields ADDED inside `v = 1`, so a writer built before the addition stays admissible; every other field is required. An optional field may be absent, never unknown. Verify grades an absence wherever it would hide evidence (section 9a), so optional is never silently weaker.

Field grammars (`swcommon.check_field`): strings are printable ASCII only (no NUL, no control bytes); raw bytes (command, cwd, argv, paste text, qname, path) travel as canonical base64 with a decoded length cap; digests are lowercase sha256 hex.

Sink to client:
- `ack/1 {epoch, rseq, dup:0, lineno, line_hash}` after the line is written and fsync'd.
- `ack/1 {epoch, rseq, dup:1}` for an identical re-arrival under a seen (writer, epoch, rseq). Treat as delivered.
- `nak/1 {why, epoch?, rseq?}`. Reasons: `frame_too_big`, `nul`, `not_json`, `not_object`, `unknown_type`, `unknown_frame_key:<k>`, `bad_epoch`, `bad_rseq`, `reserved_kind`, `kind_not_permitted`, `bad_req_id`, `missing_req_id`, `bad_fields`, `unknown_field:<k>`, `bad_field:<k>`, `missing_field:<k>`, `reserve`, `io_error`, `admission`.

Writer behaviour on a reply:
- `ack`: delivered; delete any spool copy.
- `nak reserve` or `io_error`, or no reply / connection error: spool the exact frame bytes (section 5) and retry in order.
- Any other `nak` is a writer defect: the rseq is burned and verify will count it `lost` (FAIL). That is intended: a record the writer meant to keep did not land.

Different bytes under a seen (writer, epoch, rseq) are appended with `altered_dup: true` in the projection (verify FAIL). Kinds in `RESERVED_KINDS` (`callback_accept`, A3) are refused with `reserved_kind` until s4e3 registers them.

## 4. Writer state file (A5.3, A5.4, FIB-A-6)

Each writer owns `<state_dir>/<writer>.state` (runner, tracer, flowlog, dnslog), mode 0600, and its second slot `<state_dir>/<writer>.state.alt`. Each slot is one canonical JSON object padded with spaces to a fixed width (`WriterState.WIDTH`, 192 bytes including the final newline), so `json.loads` of the file reads it unchanged:

```
{"ck":"<16 hex>","epoch":"<32 hex>","rseq_high":<int>,"seq":<int>,"writer":"<name>"}   <spaces>\n
```

- `epoch`: 128-bit random, minted once when the file is first created. A reinstall makes a new epoch, so old and new rseqs never collide.
- `rseq_high`: bumped and made durable **before** the frame carrying that rseq leaves the writer. The file is therefore always at or above every rseq that exists anywhere, and verify uses it as the writer's high-water anchor: a whole-record tail cut leaves the chain valid but FAILs `tail=missing`.
- Both slots are record paths: either one sets the anchor whenever its write sequence is the higher, so both are collected by the reader and graded by `record_perms` (section 9a).
- **In place, never by rename (Detection FIX-3).** Both slots are preallocated at full width when the file is created; every bump overwrites them in place (`pwrite` plus `fsync`, `.alt` first, then the primary), so a full filesystem cannot stop it. `seq` counts writes; `ck` is the first 16 hex of `sha256(canon({epoch, rseq_high, seq, writer}))`. A reader takes the whole slot with the higher `seq`; a crash that tears one slot leaves the other whole. A failed `.alt` write is counted (`persist_failed`) and the anchor still moves; a failed primary write is an error the writer counts (runner: `persist_failed` in the heartbeat).
- Compatibility: a primary with no `ck` (a whole-file write by an older writer or a test tool) is read as written and wins outright; the next `WriterState` open converts it to the two-slot form.
- The sink keeps its own anchor at `<log_dir>/sink.state.writer` (plus `.alt`) in the same format, for its own `sink_*` records. Verify reads it from `log_dir` always, with or without `--state-dir` (Detection FIX-4). A sink record that lands nowhere gives its rseq back, as a runner heartbeat does, so no false `lost`.
- Reference implementation: `swcommon.WriterState`; reader `swcommon.read_anchor`. Dedupe key: (writer, epoch, rseq).
- **Filesystem assumption, stated because it is not universal (GEIGER N-R4-2).** "Overwriting allocated bytes needs no new block" holds for ext4 and tmpfs, which is what the install targets. On a copy-on-write filesystem (btrfs, zfs) an in-place `pwrite` can still return ENOSPC. The writer then counts `persist_failed` and continues, which is the honest path and is graded: any runner heartbeat with `persist_failed > 0` makes `runner_write_state=degraded`, and that is read over every heartbeat in the chain, not the latest, so a restart cannot erase it.

### 4a. What the anchor can and cannot witness

Stated here rather than left to be rediscovered. `rseq_high` is a number the runner writes **about itself**, and the slot `ck` is a tear check, not a MAC: anyone who can write the state file can set any anchor. A MAC would not change that, because the threat the anchor is read against is a defect in the runner itself, and the runner would hold the key; what excludes a third party is the file's permissions, not cryptography.

So **a uniform, self-consistent omission by the runner is out of reach in slice 1**, structurally and not for want of a check: if a defective or altered runner never writes a request's records AND never bumps `rseq_high`, the chain and the anchor agree, and nothing in the record set disagrees with anything else. The record of that command does not exist, and every instrument in slice 1 reads the record set. Saying otherwise would be a claim this unit cannot support.

What the record set does witness today, all of it graded:

- a **hole** in a writer's rseq run, where the anchor moved but the record did not (`lost`, FAIL);
- an anchor **above** the chain, which is a whole-record tail cut (`tail`, FAIL);
- a **missing input record**, caught by arithmetic the same writer states elsewhere: the input records must add up to END's own `stdin_bytes` and `stdin_digest` (`input_unrecorded`, FAIL; Pentest R4-1). This catches an omission on ONE path, not a request omitted whole;
- a request that **opened and never closed** (`open`, `incomplete`);
- the runner's own account of a degraded write path (`runner_write_state`);
- the runner **never having recorded at all** (`runner_absent`, FAIL, GEIGER GF-1), which closes the total case while the selective case stays open;
- an **ev citation with no backing record** (`unbacked`, FAIL), which is a second producer disagreeing. It is a witness only where the agent's wrapper recorded an action the runner did not; a command neither records is invisible, and ev is agent-side, so it is never a floor.

The designed answer to the selective case is an **independent observer**, which is why the design carries the tracer: a kernel-side record of execs that the runner does not write. It lands in s4e3. Until then the tracer is ABSENT, verify grades that DEGRADED and names `tracer_absent`, and that token is the honest statement that this witness does not exist yet. It should not be read as a formality.

## 5. Spool (runner)

- Directory of files named `<writer>-<epoch>-<rseq as 20 digits>.frame`, each holding the exact `rec/1` frame bytes that were or will be sent. Regular files, 0600, one frame each. The writer part of that name is matched from the registry (`swcommon.SPOOL_RE` is built from `WRITERS`), never from a second spelling of the writer names, so a writer added to the registry has its spool frames recognised with no further edit.
- Once any record is spooled, every later record goes through the spool, first in first out, until it drains (design 5.5). A drained file is deleted after its `ack`.
- Verify counts spool files whose key is not in the chain as `spool_backlog` (DEGRADED) and treats them as present for the `lost` computation; an ev record whose START is spool-only is `pending` (DEGRADED).
- **A spool file's NAME is not evidence (GEIGER GF-12).** Before a key counts as present, verify requires the file to hold a registered `rec/1` frame for that writer, carrying the epoch and rseq its name claims, with a req_id where the kind needs one and fields that validate. A file that fails that test is not a frame: it counts `spool_malformed` (DEGRADED) and the key it claims stays missing, so a hole in the rseq run keeps FAILing as `lost`. Otherwise one correctly named file per hole would convert the strongest FAIL row into a DEGRADED, and only the writer account can write that directory, which makes it the self-concealing class rather than an agent path.

## 5a. Runner hold queue and sink suspicion (runner section; owned by the runner author)

- **held**: a frame that exists only in runner memory, because at the moment it was recorded neither the sink acked it nor the spool could take it (spool full or its filesystem unwritable). Bounded: `HELD_MAX_FRAMES` frames and `HELD_MAX_BYTES` bytes (runner constants). A frame that does not fit is burned: its rseq stays used and verify grades it `lost` (FAIL).
- **What is held**: records about work already done or in progress (END, `output_mark`, `refused`, `runner_start`, `runner_stop`), and any frame that was sent but got no reply (it may already be in the sink). A heartbeat that was never sent and can be written nowhere is not held: it is a liveness gap counted in `gap` and its rseq is given back. An input-bearing record (START, INPUT, `call`, `paste_issued`) is never acted on from the hold queue: if it could only be held, the request is refused (`SW-LOG-REFUSED`, nothing runs) and the runner writes, behind it, an END with `signal: refused-unwritable` (START or `call`) and a `refused` record carrying the same `req_id` (`why: held_unwritable[:idx=<n>]`), so a landed input reads as not delivered (Detection FIX-10). A refused send burns its input idx.
- **When it is resent**: in order, ahead of everything spooled after it. On each record and each event-loop tick the runner first moves held frames into the spool when it can take them; the tick then drains held frames and the spool to the sink. Resends use the same (writer, epoch, rseq), so a frame that did land is acked `dup:1`, never duplicated.
- **Sink suspicion (Pentest F1)**: the first send that times out or fails marks the sink suspect. While suspect, or while anything is held or spooled, records go straight to the spool with no synchronous send; the tick drains with each attempt bounded by `PROBE_TIMEOUT`, each pass by `DRAIN_BUDGET`, and backoff `PROBE_MIN` to `PROBE_MAX` between failed probes. A request therefore waits on a stalled sink at most once (`sink_timeout_s`). `sw status` shows `sink_suspect` and `sink_timeouts`.
- **Heartbeat** (runner kind `heartbeat`): `write_state` (`ok`, `spooling` when anything is spooled, `degraded` when anything is held, `gap > 0`, a durable anchor write failed, or the sink refused a frame as a defect), `spool` (spooled frames), `gap` (durable count of records written nowhere, kept in `<store>/state/runner.gap`, updated in place so a full filesystem cannot stop it), `held` (frames held now), `persist_failed` (failed durable-anchor writes since start: writer state file and gap counter), `refused_unwritable` (requests refused because no record could be written, since start).

## 6. Sink configuration (written by apply from site.yaml)

JSON object, closed keys:

```
{"necromancer_id": "<label>", "machine_label": "<label>", "swarm": "<label>",
 "launch_session": "<label>", "launch_state_path": "<path, optional>",
 "feed_argv": "digest|full", "hb_s": 30, "reserve_bytes": <int>,
 "writers": [{"name": "runner", "uid": <uid>, "cgroup": "/system.slice/sw-runner.service"}, ...]}
```

Labels match `[A-Za-z0-9][A-Za-z0-9._-]{0,47}` (FIB-A-4); anything else is a startup FAIL. `launch_state_path`, if set, is a file holding the launch session label minted by `sw-launch`; it is read per record. `reserve_bytes`: when free space minus the line would fall below it, only reserve-eligible kinds are written (FIB-A-5; `output_mark` is reserve-eligible).

## 7. Canonical line (AF6, B3, FIB-A-3)

One line per record in `<log_dir>/chain.jsonl`, newline-terminated, canonical JSON (sorted keys, no whitespace, ASCII only):

```
{"line_hash": LH, "ph": PH, "proj": {...}, "rest": {...}, "rh": RH}
PH = sha256(canon(proj))      RH = sha256(canon(rest))
LH = sha256(bytes(PH) || bytes(RH))        (raw 32-byte digests concatenated)
```

`proj`, the feed projection, holds the sink-stamped identity `v, chain_id, lineno, prev, necromancer, minion, writer, epoch, rseq, req_id, kind, ts, feed_argv`, optional `altered_dup`, and `f`: the kind's feed fields. `prev` is the previous line's `LH` (line 1: 64 zeros). `chain_id` is 128-bit random, minted at sink creation. `minion` = `<swarm>/<machine_label>/<launch session>`.

`rest` holds the remaining fields under `f`, the writer-payload digest `wd`, `mono_ns` and `boot` (used for the wall-clock step check).

For byte fields in a kind's `argv` set (START `cmd`, exec `argv`, `paste_issued` `text`), the projection always carries `<f>_digest` and `<f>_bytes`; the text itself goes to the projection only under `feed_argv=full`, else to `rest`. A viewer holding a feed event (`proj` plus `RH`) recomputes `LH` and so checks that the displayed fields belong to the chained hash. Which fields are feed fields is the kind's `feed` entry in `swcommon.py`.

A crash between write and fsync can leave a partial last line. The sink never truncates: at its next start it terminates the line and writes `sink_start` with `torn_tail: true`; verify grades that `incomplete` (DEGRADED), not a chain break.

Storage errors while running (Detection FIX-5):
- **Short write** (ENOSPC partway through a line): the reply is `nak io_error` and the fragment is remembered. Before the next line the sink writes, in one `write()`, the newline that terminates the fragment and a `sink_torn {after_lineno, fragment_bytes}` record; verify grades the fragment-then-`sink_torn` pair `incomplete` (DEGRADED). A resend of the frame then lands as a new line.
- **fsync error after a complete write**: the line is in the file, so `lineno`, `prev` and the dedupe key advance at once; fsync is retried once and every failure is counted (`io_errors` in `sink_heartbeat`). The reply is `nak io_error`, and the writer's resend is acked `dup:1`, never written a second time under the same `lineno`.

## 8. Session and MCP output checkpoints (A6, P4-3)

`output_mark` records per (req_id, stream), stream `out` (session or run output) or `resp` (a `call` response, so a streaming C2 response is many segments and a one-shot call is one):

```
seg_idx = 1, 2, ...            contiguous
seg_off = previous seg_off + previous seg_len   (first: 0)
seg_digest = sha256(segment bytes)
h = sha256(bytes(h_prev) || bytes(seg_digest))  h_prev of segment 1 = 64 zeros
```

The runner stores each segment in its body store. When it cannot (quota), it sets `body_stored: false`; a citation of that segment grades `cited_body_dropped` (DEGRADED), never forged. Marks are emitted only when `seg_len > 0`.

## 9. What verify reads from ev (cross-check)

`<ev_dir>/EVIDENCE-LOG.jsonl`. A missing ledger file renders `ev=ABSENT` and its rows `n/a`, never a clean zero (Detection FIX-9). A line that is not one JSON object (truncated, corrupt), or a cited record too malformed to join, counts `ev_unreadable` (DEGRADED). A record of kind `action`, `session_action` or `mcp_action` that carries `target` or `claim` is joined against its OPENING record: START for `action` and `session_action`, `call` for `mcp_action` (Detection FIX-1):

| ev field | runner side | broken |
|---|---|---|
| `req_id` (absent) | | `unbacked` FAIL |
| `req_id` | opening record in chain; only in spool | `unbacked` FAIL if neither; `pending` DEGRADED if spool only |
| (the request ran) | not refused as a whole (no `refused` record naming no idx), and its END is not `cause: exit` with `rc: null` (the runner's close of a request that never started; a process that exits always has a status). A restart-ended request (`cause: runner-restart`) did run | `forged` FAIL if it never ran, whatever else the claim carries (Detection F-R4-1) |
| `ts_start` | opening record `ts`, within `--skew-s` (default 300). Both `...:SSZ` (tools/ev) and `...:SS.ffffffZ` (sink) parse, as UTC (`calendar.timegm`) | forged |
| `tool`, `channel`, `req_digest` (mcp_action, if present) | `call` `tool`, `channel`, `req_digest` | forged |
| `run_id` (if present) | exactly one START claims it | forged |
| `target.addr` | inside an address or CIDR written in the START command, or in the `call` request text `input_inline` (ev_build's IPv4 token grammar) | forged; `cited_body_dropped` if the call's request text is not in the chain (over the inline cap) |
| `rc` | END `rc` | forged |
| `out.sha256`, `out.path` | END `stdout_digest`; the file under `<ev_dir>` is re-hashed | forged |
| `segments {stream, from, to, path}` | the `output_mark` records `from..to`; the file at `path` is exactly those segments concatenated | forged; `cited_body_dropped` if a cited segment has `body_stored:false` |

An opening record no ev record cites counts `unwrapped` (informational). Parser re-run over verified stdout (design 5.8 last row) is not in slice 1: it lands with the C10 ev kinds.

## 9a. What verify grades from the runner's own records

- **Input capture** (Pentest B1, Shielding F2): an `input` or `call` whose `input_len` is at or under its `input_cap` must carry `input_inline` whose length and sha256 are `input_len` and `input_sha256`, with `input_body_dropped` 0; anything else counts `input_unrecorded` (FAIL), whatever the flag says. A record without the fields (a writer predating them) is judged on `bytes` / `req_bytes` against the 16 KiB cap. An over-cap body the input store could not keep (`input_body_dropped: 1`) counts `input_body_dropped` (DEGRADED, its own token, never folded into `bodies_dropped`). A store copy that failed still counts `bodies_dropped`, even when the inline bytes are whole.
- **Input accounting** (Pentest R4-1): for every request with an END, its input records must add up to what END says was delivered; any mismatch counts `input_unrecorded` (FAIL):
  - input `idx` values run 0..k-1 with no repeat, except an idx a `refused` record names (`why` ending `:idx=<n>`, Detection FIX-10): that idx is burned and its input, if it landed from the hold queue, was not delivered;
  - the delivered inputs' `bytes` sum to END `stdin_bytes`, and when every one carries `input_inline`, sha256 of their inline bytes joined in idx order is END `stdin_digest`;
  - a `call` is its own input: END `stdin_bytes` and `stdin_digest` equal the call's `req_bytes` and `req_digest`;
  - a request refused as a whole (a `refused` record naming no idx) delivered nothing: END `stdin_bytes` is 0;
  - an END the runner writes at restart (`cause: runner-restart`) does not know what was delivered, so only the idx rule applies to it.
- **Requests without END** (Detection FIX-8, Shielding F4): an opening record (START or `call`) with no END and no `refused` record for its `req_id` counts `incomplete` if a later `runner_start` exists, else `open` (DEGRADED).
- **Runner write state** (Detection FIX-7, FIX-6c, F-R4-2): EVERY runner `heartbeat` in the chain; any one with `write_state: degraded`, or any of `gap`, `held`, `persist_failed`, `refused_unwritable` above 0, grades `runner_write_state=degraded` (DEGRADED). Not the latest per epoch: the epoch survives a runner restart while those counters (other than `gap`) restart at 0 in the new process, so the latest heartbeat would erase them. `spooling` alone is not graded here: `spool_backlog` covers what has not landed.
- **`mcp_ambiguous`** (Detection FIX-11): derived by verify from the chain, never read from a count. A `call` on channel `mcp` is open from its line to its END line; one with no END stays open until the next `runner_start` (or the end of the chain). The value is the number of calls whose window overlaps another's, in line order (the sink serializes, so it is exact). Informational, always a number in slice 1 (presence: the chain). The runner's status count stays the live view; tracer-side attribution gets its own name in s4e3.
- **Empty chain** (Detection FIX-4): `<log_dir>/sink.state` present but no `sink_start` in the chain grades `chain=break`.
- **The two writers whose absence means the record is missing (GEIGER GF-1).** `runner` presence is LIVE from a `runner_start` record in the chain and `sink` presence from a `sink_start`; ABSENT is a **FAIL** for either (`runner_absent`, `sink_absent`). A slice-1 chain holding the sink's own records and nothing else is not a quiet hour, it is an unrecorded one, and before this it graded `DEGRADED` with exactly the `degraded_by` of a correct slice-1 install: a dead, never-started, misconfigured or admission-refused runner read as an hour in which the agent happened to run nothing.
- **The sink's own counters (GEIGER GF-1, GF-7).** Taken from `sink_heartbeat`, max per sink epoch summed over epochs, so a sink restart (counters back to 0 in the new process) cannot erase a dead process's bad news: `sink_altered_dup` and `sink_io_errors` and `sink_refused_frames` are FAIL rows, `sink_refused_peers` and `sink_reserve_refused` are DEGRADED rows, and `dup_suppressed` stays INFO. `sink_altered_dup` is the second witness for a rewritten record: the per-line `altered_dup` flag and this counter are written by different code paths, so dropping either one still leaves an instrument.
- **The record's own permissions (GEIGER GF-2, widened in r7).** `record_perms` is measured by verify from the record paths themselves, not reported to it. It is a FAIL row: `world_writable`, `group_writable`, `agent_owned` (owner inside the facts `invariant.agent_uids` or `walk.agent_uid`), `unreadable` for a path that was read and cannot now be stat'd, or `unmeasured` when no record was read at all.

  **The protected set is DERIVED, not listed.** It is every path a reader read a registered writer's record from, collected by those readers as they read (`swcommon.Reads`), plus the directory that directly contains each one. Today that is the chain and the log directory, both anchor slots of every writer in the registry and the directory holding them, and each valid spool frame and its directory. The r6 version of this row named `log_dir` and so covered the chain while leaving the anchors in `state_dir` and the pending frames in `spool_dir` open, which is the same defeat one directory over: `tail` and `lost` rest on those anchors, so a group-writable runner store lets a non-runner uid move the high-water mark `tail` compares against.

  The derivation rests on a property this protocol already has: a path can only reach the verdict by being read as the record of a writer in the schema registry, which is the same registry that decides whether such a record is admissible at all (section 3). So a record store added later is covered the moment it is read, with nothing for anyone to remember, and a path that is never read cannot affect the verdict and needs no covering. **Demonstrated** rather than asserted: registering one more writer in `swcommon.WRITERS` brings its anchor under the check with `sw-verify.py` byte identical (`dev/sink-smoke.sh`, arms `der_*`).

  **What is excluded, by the rule and not by omission.** The agent's ev ledger has no writer in the registry and the agent must be able to write it, so it is never collected. Ancestors above a record directory are not walked: a writable ancestor would let someone rename the directory aside, which is a real exposure, but grading it turns this row into an audit of system directories and it belongs to the install lane's arms.

  **A directory carries the same claim as the record in it**, because its write bit decides who may replace or unlink that record. The sticky bit is honoured: in a sticky directory only a file's own owner, the directory's owner or root may unlink or rename it, so neither the group nor the other write bit defeats this claim there. Creating a NEW file in such a directory is still possible and is not graded here, because a planted spool file is already refused on its contents rather than its name (section 5). Ownership is graded even when sticky, since a directory's owner may unlink anything in it.

  **Capability first, held from r6:** no owner is required, so an operator reading, copying or archiving their own log or store is never penalised; read access is not graded here (the agent's read path is an install-time arm); only write access by someone other than the record's owner is graded. Every mode the install declares (`d 700` for the log and the runner store, 0640 chain, 0600 anchors and spool frames) and every mode measured in r6 (0600, 0640, 0700, 0750, 0755) reads `ok`, so a correct install does not start failing. This is deliberately not folded into the `walk` row, whose predicate is the agent-to-exec channel: in a single-uid fixture every file the harness owns matches that predicate, so the record tree there would read as a cross-uid path when nothing is wrong. Two claims, two instruments.
- **Append-only state (GEIGER GF-2).** `append_only` comes from the facts `log` section and is a token on the verdict line: anything but `enabled` is DEGRADED, and an absent `log` section renders it `n/a` with `log=ABSENT` (DEGRADED, the state was not measured). `append_only=unsupported` stays an allowed install outcome on a filesystem that will not take the attribute; it stops being silent in apply's scrollback.

## 10. Host facts (verify `--facts`)

JSON object; each section optional. An absent section renders its rows `n/a` and its presence token `ABSENT` (DEGRADED unless noted). Produced by `sw-guard verify` (C9) as root.

```
"invariant": {"root_netns","agent_netns","exec_netns": "<ns id>",
              "agent_uids": [[lo,hi],...], "exec_uids": [[lo,hi],...],   (kernel uids; exec = swexec plus any mapped subordinate range, AF2)
              "runner_cgroup": "<runner unit leaf cgroup>",
              "holder_pids": [<holder>, <reaper>],
              "procs": [{"pid","uid","netns","cgroup","dumpable"}, ...]}
"maps":      {"uid_map": "<holder /proc uid_map text>", "gid_map": "...",
              "exec_uid": <swexec uid>, "exec_gid": <gid>, "subrange": [start,count] | null,
              "knobs": [<holder state `knobs`>]}       (Shielding N3; absent: presence knobs=ABSENT)
"probe":     {"holder_ns": {"user","mnt","net","pid"}, "child_ns": {...},
              "child_cap_eff": "<hex>", "child_log_path_present": bool, "runner_cap_eff": "<hex>"}
"rules":     {"expected_sha256", "loaded_sha256"}
"walk":      {"roots": [...], "agent_uid", "agent_gids": [...], "exec_uid", "exec_gids": [...], "max_entries"}
"log":       {"append_only": "enabled|unsupported|<other>"}   (GF-2; absent: log=ABSENT, DEGRADED)
"audit":     {"lost": <int>}                        (absent: informational, A4.5)
"preflight": {"internet_routable_targets": <int>}   (absent: informational)
```

Rules: B4 invariant (no agent-uid process in the root or exec netns; no exec-uid process in the root or agent netns; holder pids non-dumpable); `out_of_subtree` counts exec-uid processes outside `runner_cgroup/` other than the holder pids (FIB-R3-4, widened by AF2; the reaper of A1.1 is a holder pid). `uidmap`: line 1 must be `0 <exec_uid> 1`; with no `subrange` there must be no other line (P4-7), with one there must be exactly `1 <start> <count>` (AF2). `ns_join`: four namespace ids equal and the log path absent. `exec_caps`: NET_ADMIN and NET_RAW present, SYS_ADMIN absent (AF1). `runner_caps`: exactly SETUID and SETGID. `test_knobs` (Shielding N3): the number of test-build knobs the running holder reports (`sw-ns.py --test-build`); any is FAIL, because a holder with deliberately weakened controls must never grade clean. `cross_uid_paths`: paths one agent uid can write and the other can read or write, by permission bits (regular files, directories, FIFOs, sockets; device nodes skipped by type; symlinks not followed; ACLs not read).

## 11. Ruleset contract with C3 (`sw-ns.py contract` is authoritative)

The generator reads the contract from `sw-ns.py contract` at generation time; it does not keep its own copy. From it: veth names, link addresses (namespace address is the link host that is not the DNS listener), DNS listeners, the permit mark, and the conntrack set names. Policy rules (prefs 1 to 9, local lookup at 10) and the unbound instances are installed by C3 (`net-up`, `dns-up`); C1 only validates their inputs and hands them over in `plan.json` (`dns.sw_ns_dns_up_args`).

The ruleset C1 emits for `sw-ns.py load`:
- starts with `table X` / `delete table X` for each of its tables, so a re-apply replaces it;
- sets `meta mark set 0x00005357` on permitted packets at each veth's netdev ingress;
- carries the reply-mark restore at inet prerouting, priority mangle: `iifname {veths} meta mark 0x00005357 ct mark set meta mark` and `ct mark 0x00005357 meta mark set ct mark`;
- sets both marks on the inbound DNAT to exec;
- names its sets `allow4` and `deny4` (the loader's changed-verdict conntrack flush);
- carries `comp4` and the exec-only `infra4` / `infra4_swexec` sets.

A contract principal with no policy row in the generator is an apply FAIL, so a new namespace is never left unfiltered.

## 12. Self-test fixture hook (R14)

`sw-verify.py --selftest-emit DIR` writes the three built arm fixtures as `DIR/clean`, `DIR/spool`, `DIR/forged`, each with `log/`, `state/`, `spool/`, `ev/` and `facts.json` (the walk root inside `facts.json` is an absolute path under DIR, so do not move DIR). `--selftest-fixtures DIR` grades those three directories as the arms instead of building them; the expectations are unchanged (clean PASS; spool DEGRADED with `pending=1 spool_backlog=1 lost=0`; forged FAIL with `failed_by=forged` only). The per-FAIL-row sweep still runs on fixtures built from scratch, followed by: FAIL-row variants (other causes of a FAIL row), one mutated fixture per DEGRADED row added in s4e2 r4 (must grade DEGRADED naming that row, nothing failed), and value arms that show both directions of the non-row changes (whole-second ev timestamps, the MCP citation join, overlapping and sequential calls, the sink anchor without `--state-dir`, the empty chain, the missing ledger, a short write with and without its `sink_torn`, an fsync error with a dup resend and with a double line). The clean fixture carries an `mcp_action` citation and ev timestamps in the wrapper's own whole-second form. A clean fixture that does not grade PASS prints `SW-VERIFY verdict=FAIL selftest=clean` and nothing else is graded.

**What the self-test pins, and what it does not (GEIGER GF-4).** Before it grades anything the self-test compares the live grade table against `PINNED_ROWS`, `PINNED_PRESENCE` and `PINNED_COUNTS`, independent literals in `sw-verify.py`, and stops with `verdict=FAIL selftest=pinned:<disagreement>` on any difference. Pinned: **(1)** the exact set of row tokens, so a row added or removed without updating the pin is a failure; **(2)** each row's SEVERITY (FAIL, DEGRADED or INFO) and its kind (`int` or `status`), so moving one row between FAIL and DEGRADED cannot leave `selftest=ok` behind, which it could when only the firing of a row was tested; **(3)** each presence token's grade when ABSENT, which is what carries `runner_absent` and `sink_absent` as FAILs; **(4)** the four arm counts (`fail_rows`, `fail_variants`, `degraded_rows`, `value_arms`), each rendered on the verdict line as `actual/expected` so the number has a comparand beside it. A deliberate severity change means editing the table and the pin together, which is the point: a row's severity is a decision, not an implementation detail. **Not pinned:** the content of any arm, the verdict of a real grading, and the row VALUES, which are what the arms exercise.

**The pin cannot catch its own deletion, stated rather than papered over.** A check cannot witness its own removal, so the counts it renders are required a second time, in `main`, by `SELFTEST_DETAIL_RE`: a build that drops the pin check leaves a detail string this gate refuses (`selftest=pin_missing`). That raises the cost from one edit to two; it is not a proof. Measured residuals, both needing two edits: neutering the pin's RESPONSE while keeping its call changes no verdict on its own (it is latent, not a false PASS), and a severity change made behind it is still caught wherever a value arm asserts the verdict that row produces (verified: disabling the response AND moving `lost` to DEGRADED fails `value:hole_is_lost_without_spool`). What stays out of reach is a count-neutral severity change, behind a disabled pin, on a row no arm's verdict depends on. The witness for that is outside this file: the test lane's R14 arms read the `--selftest` line, and they are the right place to require these counts.

`argv_lost` (r3 section 5.9, kept): exec records whose `argv_bytes` is 0 and which are not already `argv_unread`. DEGRADED. `n/a` while the tracer is absent.

## 13. Verify output

One line, last on stdout, rendered from the grade table in `sw-verify.py` (one token per row, in order, then one presence token per input), plus `degraded_by=`, `failed_by=`, `selftest=`. A presence token whose absence is a FAIL (`runner`, `sink`) is named in `failed_by` as `<token>_absent`, exactly as a DEGRADED absence is named in `degraded_by`. Exit: PASS 0, FAIL 1, DEGRADED 2. `remote=none` in slice 1 (A5 replica is s4e3; informational, D10-A). The self-test runs before every grading; a deviation prints `SW-VERIFY verdict=FAIL selftest=<arm>` and nothing is graded.

# DNS leak contract (`inet swarnam_dns`)

This is the written contract for the DNS egress fence that `sw-ns.py` renders (`dns_egress_ruleset`) and loads. It exists so that the static checker, `dev/dns-invariant.py`, can stop encoding a leak definition. The checker's verdict becomes one question: is the live table the rendered one? This file says what that answer proves, what it does not, and what each claim rests on.

## 1. Trusted base, adversaries, contract

**Trusted.** Root on the host. The `sw-ns` and `sw-guard` code as installed. The kernel, and the `nft` binary root runs.

**Trusted by the checker as well.** Root's PATH, `/bin/sh`, `/proc`, and the `sw-ns.py` and `swwindow.py` beside the checker, which it imports for the render and the predicate. `unshare` is not trusted to isolate: section 4 makes the checker prove the scratch netns is a different, empty one before it loads anything. What stays trusted there is only that the kernel's `/proc/self/ns/net` and `nft list ruleset` answer truthfully.

**Adversaries.**
- The AI agent and everything it runs, in its own namespaces.
- Arbitrary code running as `swdns-agent` or `swdns-exec` in the host netns, holding `CAP_NET_BIND_SERVICE` only. This is the actor the uid split exists for.
- Competition-side actors who control resolver answers and traffic.

**Contract.** Under the rendered fence, a packet from a socket a swdns uid created reaches a competition address only when all of these hold: the uid is exec's, the destination is an element of `@exec_comp_dns4`, the packet is udp or tcp to port 53, and the set is filled. The agent instance has no such rule. Both uids also reach every declared upstream on udp and tcp 53, so all of this is true only while no upstream is a competition address (P7). This holds for any destination, port or protocol the uid chooses, IPv4 and IPv6.

**Hops, not sinks.** A loopback or link destination is a hop to whatever listens there. So on `lo` and on its own link each uid may only reply (`ct state established`). It opens a connection only through its upstream rule and, for exec, the comp-set rule.

## 2. Preconditions

The contract is false if any of these fails. No ruleset check can discharge them.

| # | precondition | status | control or owner |
|---|---|---|---|
| P1 | No socket is created before the uid drop. `meta skuid` reads the socket creator's uid, so a socket opened as root and used after the drop is unfenced. | **HOLDS** | The launcher, not the unit. Evidence below. |
| P2 | The uids the fence keys on are the uids the instances run as. | HOLDS by construction | `cmd_dns_up` feeds one `acct` object to both `apply_dns_egress` and `_start_unbound`. Nothing re-checks it at run time. |
| P3 | No swdns process holds `CAP_NET_ADMIN` or `CAP_NET_RAW`. | HOLDS | `setpriv --bounding-set=-all,+net_bind_service --no-new-privs`. |
| P4 | Set contents stay the rendered ones after a check. `exec_comp_dns4` is mutable by design (flush and refill is the window). | **OPEN** | Owner: `sw-guard` watchdog. Verify reads `dns_left` after a close. While the token is CLOSED the watchdog counts them each tick (`dns_left`; a refill is MISMATCH, s4e5 triage S4). Nothing reads them while the window is open. |
| P5 | The table stays the loaded one between checks. | **OPEN** | Owner: `sw-ns` `dns_fence_digest`. It hashes chain `out` only. Measured: a `dormant` table flag, a second chain and an added set element all leave the digest unchanged, so `dns_fence=ok` while the fence does nothing. |
| P6 | Nothing outside this table rewrites the packet after the fence judges it. | OUT OF MODEL | Root only. No control. |
| P7 | No declared upstream is a competition address. The fence accepts every upstream for both uids, the agent's included. | **OPEN** | Owner: apply and `dns-up` input validation. Evidence below. |

Any change root makes (set refill, table flags, foreign tables, the launcher, fd passing) is out of this contract. It belongs to the detection layer: digest, verify, watchdog. P4 and P5 are the places that layer is known to be blind.

**P7 evidence (read, and measured rootless).**
- Apply refuses it. `sw-guard-gen.py`, for each `dns_upstreams` entry: `if contains(comp, u): fail("dns upstream %s is in the competition set" % u)`. `dev/gen-smoke.sh` arm `upstream_in_comp` asserts the refusal.
- That is the only control. `sw-ns.py dns-up` takes `--upstream` as given and checks loopback only. Nothing compares the upstreams in the state file, which the fence is rendered from, with the competition set.
- Measured: with an upstream inside a competition prefix in the state file, the agent uid holds an accept to it, the live table equals the rendered one, and the checker reads PASS. Claim A is true there and the contract is false.
- So P7 holds only for a fence whose inputs came through apply. No ruleset check and no reach arm sees it.

**P1 evidence (read and measured rootless).**
- `units/sw-ns.service` has no `User=`. It runs `sw-guard ns-up` as root. It declares no socket unit, `Sockets=` or fd store.
- `sw-ns.py` `_start_unbound` execs `setpriv --reuid=<uid> --regid=<gid> --clear-groups ... --no-new-privs unbound -d -c <conf>`. The uid changes before unbound's image runs.
- `unbound_conf` writes `username: ""`, so unbound never starts as root and drops later.
- The child gets `/dev/null` and one log file. `spawn_into_cgroup` runs only `dup2` and `execve` in the child. Its cgroup fd is `O_CLOEXEC`.
- Measured with the same `setpriv` argv, from a launcher that held an open socket: the exec'd program saw `uid=2301 euid=2301 fds=[0, 1, 2]`. The launcher's socket was not inherited (`inheritable=False`).
- Not measured: the `clone3` cgroup path end to end (needs a writable cgroup), and an installed unit (none on the dev host).

So P1 holds through `setpriv`, not through `User=`. A change to the launcher or the unbound config can break it with no change to the ruleset. One smoke arm asserts it: `launcher.uid_drop_before_exec` in `dev/window-smoke.sh`, on the real `_start_unbound` with a stand-in `unbound`.

## 3. Division of labour

Two claims. The equality checker carries only the first.

**Claim A: the live table is the rendered table.** Carried by the equality checker. It needs no leak definition. It is true at the moment of a check and no longer. The checker is a gate-time instrument: only `dev/window-smoke.sh` and `dev/invariant-mutate.py` run it, and nothing on an installed host does. Between checks and at run time Claim A rests on `dns_fence_digest`, so P5 stays OPEN and a PASS here does not close it.

**Claim B: the rendered table satisfies the contract.** Carried by real-packet reach arms in `dev/window-smoke.sh`, against the table `sw-ns.py dns-egress` loads:
- `reach.fixture_path_unfenced`: capability control. With no fence, every probe answers.
- `reach_precise.*`, `reach_coarse.*`, `reach_fallback_gen.*`, `reach_fallback_ns.*`, `reach_expired_open.*` (`open_answered`, `after_close` or `after_reload`): exec reaches set members on udp and tcp 53 while filled and is DROPPED after every close shape. IPv6 is DROPPED. The agent uid is DROPPED open and shut. The upstream answers throughout.
- `reach_lo.*` and `reach_link.*` (`unfenced_control`, `open_new_dropped`, `shut_new_dropped`, `open_instance_answers`, `open_client_answers`, `no_lo_accept_control`, `no_link_accept_control`): replies only on `lo` and link.

**Unproven by any arm.** Claim B is sampled, not complete.
- Exec to a comp-set address on a port other than 53, or a protocol other than udp and tcp. Every probe is a DNS query to port 53.
- Either uid to a competition address that is not a set element.
- Raw IPv6 to anything but one resolver.
- P2, P3 and P7 (section 2). P1 has one arm.

A checker PASS plus these arms is evidence for the rendered shape at the sampled points. It is not a proof of the contract.

## 4. Canonicalization (the builder builds against this)

**The reference side.** Render with `dns_egress_ruleset` from the recorded state and the window predicate as evaluated at check time. Load that text with the same `nft` binary into an empty scratch netns and read it back with the same `nft -j list table`. Do not write a text-to-JSON translator: that is a second model, and it brings the old problem back. Never derive the reference from the live table or the recorded digest. If the reference cannot be produced, FAIL.

**The scratch netns is proven, not assumed.** The rendered text begins by deleting the table, so a load that lands in the caller's netns replaces the live fence and then reads PASS. Before loading, the checker verifies that the child's netns identity (`/proc/self/ns/net`) differs from the parent's and that the child's ruleset is empty. Otherwise FAIL, reason `reference_not_isolated`, with the live table untouched.

**MAY erase. This list is closed.**
- `handle`, on table, chain, set and rule objects.
- `metainfo.version` and `metainfo.release_name`. Keep `json_schema_version` and compare it.
- `packets` and `bytes` inside a rule's `counter` statement. Keep the statement and its position.
- Element order inside a set: the named set's `elem` and an anonymous `{"set": [...]}`. Compare as sets of exactly equal values.
- A missing `elem` key and an empty `elem` list are the same thing.
- The order of non-rule objects in the listing.

**MUST NOT erase.**
- Every other key on the table object. `flags` matters most: `["dormant"]` turns the whole fence off.
- Chain `name`, `type`, `hook`, `prio`, `policy`, and any key the reference lacks (`dev`, `flags`).
- Set `name`, `type`, `flags`, `timeout`, `gc-interval`, `size`, `policy`, `auto-merge`, and every element. Elements must match exactly. A prefix or range is not equal to the hosts it covers. An element that is an object (timeout, counter, comment) is not equal to its bare value.
- Rule order inside the chain. Rule `chain` and `family`. Rule `comment` and `index` if present.
- Every statement in `expr`, in order: count, `op`, `left`, `right`, the verdict. This covers `skuid`, `nfproto`, `l4proto`, `dport`, `daddr`, `oifname` and `ct state`. `==` is not `in`. A number is not a string.
- Object count and kind. An extra chain, set, map, flowtable, counter, quota, limit, ct helper or any kind the reference lacks is FAIL. So is a missing one.
- Duplicates. Compare rule lists and object multisets, never deduplicated sets.

**When in doubt, fail closed.** Unknown key, unknown object kind, parse error, empty or missing table, `nft` non-zero exit, a differing `json_schema_version`: all FAIL. The only PASS is full equality after the erasures above. Exit status and verdict line must agree. Erase by naming the key at a fixed path. Never erase by pattern, recursion or key name alone: a `handle` key anywhere but the top of an object, or `packets` outside a rule's `counter`, is unknown and FAILs.

**Things to look for.** These are named for the builder and the outsider to test, not settled here.
1. Both sides pass through one `nft`, so anything `nft -j` does not render is invisible to equality on both sides at once. Look for a live-table change that leaves `nft -j list table` byte-identical. Candidates: objects loaded by a raw netlink writer, and table owner state. Both are unmeasured. `persist` is measured on nft 1.1.7: it renders as `"flags": ["persist"]`, so equality sees it.
2. Whether `nft -j` shows `flags`, `comment` and a chain `dev` on every object kind where the kernel holds one. Measured here on nft 1.1.7: the table `dormant` flag, a second base chain, a standalone counter object, and set `flags` and `timeout` all appear.
3. Whether a scratch netns load is the same translation as the host load. Look for a kernel or `nft` feature that differs by namespace.
4. The fill bit. If the predicate flips between the render and the live read, the result must be FAIL, never a retry that reads PASS.

## 5. What this contract does not cover

It does not cover root, or anything root changes after a check. It does not cover other tables or other hooks, including a foreign table that rewrites a packet after the fence. It does not cover the correctness of `swwindow`'s predicate, which decides the fill. It does not cover what the upstream or competition resolvers do with a query they are allowed to receive, or what a legitimate upstream forwards. It does not cover data carried inside permitted DNS traffic. It does not cover the agent's and exec's own namespaces, which other tables fence. It does not cover IPv6 beyond "dropped for both uids". It does not cover the launcher (P1 to P3) or the choice of upstreams (P7), which no ruleset check can see. Where this file is silent, nothing is claimed.

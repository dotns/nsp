# Idempotent SS shaping

- **status**: in_progress
- **priority**: P1
- **createdAt**: 2026-10-01 18:13

## Description

Keep a dedicated SS listener at its configured rate when managed settings change the domain. Settings application must complete, traffic must continue, and accounting must remain independent.

## Investigation

Initial rated traffic succeeds. Reapplying shaping after a domain change repeatedly returns kernel ENOSPC and also prevents settings rollback. The live filters have handles `800::153` and `801::153` at priorities 16 and 17, while command generation derives numeric handle `0x1153` from listener port 4435. Root qdiscs are `1:`, with class `1:1153` at 256 kbit/s. A real kernel reproduction confirms that the incomplete selector handle is the rejection cause. SS class allocation depends on listener port and occupied class slots; domain is not an input.

## Proposal

### Confirmed kernel rejection

The managed traffic regression reproduced the failure after successful dedicated traffic and positive per-user accounting. The settings outcome is `runtime_failure` with code `runtime_revert_failure`.

The first rejecting device-setup command is:

```text
tc filter replace dev eth0 parent ffff: protocol ip prio 1 handle 0x1 u32 match u32 0 0 action mirred egress redirect dev nsp-ifb-eth0
```

The subsequent class replacement succeeds, but the shaping filter command also rejects the incomplete handle:

```text
tc filter replace dev eth0 parent 1: protocol ip prio 16 handle 0x1153 u32 match ip protocol 6 0xff match ip sport 4435 0xffff flowid 1:1153
```

Before and after the domain change, persisted shaping identities remain class `0x1153`, logical filter handle `0x1153`, priorities 16/17, and devices `eth0`/`nsp-ifb-eth0`. Live shaping filters remain `800::153`/`801::153`; HTB qdiscs remain `1:` and classes remain `1:1153` at the configured rate. No second class or filter is installed. The kernel attempts to allocate another selector for an incomplete handle that does not identify the existing selector, and rejects its colliding node identity. A single class remains present, and replacing that class succeeds: this is an identity/replacement defect rather than exhausted class capacity. The listener port and logical identities do not change with the domain.

The kernel handle contains hash-table, bucket and node fields. Parse it completely, identify shaping ownership through the reserved priority and flowid class, and keep the actual live kernel handle separate from the persisted logical class identity. Let the kernel allocate new selector handles; replace and delete existing selectors using their observed full handle. Apply the same algorithm to ingress redirects. No qdisc reset, retry or rate change is needed.

First reproduce rated traffic through a domain mutation, preserving initial traffic, rate and accounting controls and kernel snapshots. Pin the confirmed identity defect with a focused regression. Correct identity generation, replacement and deletion without removing qdiscs, changing rates, retrying failures or weakening outcomes.

A kernel identity check completed settings application but found a second ingress selector. Actual mirred JSON names its target `to_dev`, not `dev`. The before/after ingress handles were `800::800` and then `800::800` plus `800::801`, both at priority 1 and targeting the same IFB. Parsing the real target field is also required for replacement and deletion ownership. The live action must be an egress redirect to an owned IFB, not an unrelated mirror action.

## Acceptance

- Managed rated SS traffic survives a domain change with a completed settings outcome.
- Repeated shaping application preserves exact owned identities; changed shaping removes only obsolete identities.
- Focused traffic-control and SS tests, two independent managed end-to-end runs, and the complete workspace checks pass.

## Results

Initialization succeeded. Both handle and ingress-target regressions failed before their fixes. A shared-class deletion regression also failed before separating filter deletion from unused-class deletion.

The focused traffic-control and SS package command passed 131 tests, with one existing ignored test. The workspace formatting and strict Clippy checks passed. The final complete workspace command stopped in the existing DNS forwarding test with `AddrInUse` before reaching the remaining workspace suites and UI checks. Its UDP-port selection at `managed_policy.rs:1382` releases the selected socket before `DnsDriver::spawn` at `managed_policy.rs:1398`, leaving a bind race. This failure does not exercise traffic control. The DNS forwarding fixture and actual listener-address publication are included in the repair scope. An earlier complete command passed 839 Rust tests, with six existing ignored tests, and 84 UI tests, before the final ingress-target parsing correction; that earlier result does not replace the final failed complete command.

The preserved logs are `failing-first.log`, `managed-failing-first.log`, `managed-selector-identity-failure.json`, `focused-verified.log`, and `self-check-final.log`, each accompanied by actual command exit files. The final managed command ran 11 tests with zero skips: 10 passed and one failed. The rated SS regression passed with stable ingress and shaping selector handles, completed settings, unchanged 256 kbit/s classes and two increasing accounting observations. Moving the dedicated port replaced class `1:1153` with `1:1154` and left exactly the desired TCP/UDP filters on each shaping device; traffic continued on the new port. Its node executable and executed test source were hashed from the running process and tester source.

The existing managed WG packet test failed its initial direct ping with zero handshakes and zero received bytes despite completed grant outcomes and correct interface addressing and routes. Its cause, including any relationship to shaping cleanup, remains unestablished; traffic-control snapshots at that failure were not captured. No assertion or retry was added to hide it. The required two complete passing managed commands have not been achieved.

Completion remains blocked on the DNS fixture, diagnosis of the WG packet failure, a passing final complete workspace command and repeated full managed acceptance. The records remain in progress.

## Listener and packet-path verification

The DNS forwarding fixture releases its UDP probe before startup. A retained socket must exclude a competing owner; after releasing it, an independently retained competing socket exposes the fixture defect deterministically. Configure the real listener with port zero and publish its actual bound address while preserving configured addresses and startup failures. Address publication currently requires inspecting the socket-binding implementation.

Capture owned traffic-control state, persisted ownership, interface counters and WireGuard observations before rated SS traffic, after its domain and port changes, and at the first WireGuard packet result. The completed control-plane outcomes do not establish packet delivery. Preserve failed results until their causal explanation is established.

## Ownership and packet diagnosis results

The deterministic DNS ownership witness first proves that a retained UDP socket excludes a second owner. It then releases that address, retains a competing owner there, and starts the real DNS driver using the current fixture shape. Startup fails with `AddrInUse`, exposing the released-address defect without a timing-dependent race. The failing assertion and command exit are preserved in `dns-ownership-failing-first.log` and `dns-ownership-failing-first.exit`.

The listener spawner currently returns only UDP/TCP task handles, and configuration validation rejects port zero. Publishing the address actually bound requires reading and possibly extending the socket-binding implementation in `dns-driver/src/server.rs`. That path has not been inspected or modified; address publication and the forwarding fixture repair remain incomplete.

Managed packet diagnostics now capture kernel qdiscs, classes, filters, persisted owners, interface counters, WireGuard observations, running image identity, actual executable hash and executed test hash at three points: before the SS case, after it, and at the first WG packet result. The diagnostic command stopped before any node or tester started: the Docker build could not download Rust toolchain metadata because the connection was reset. Its actual exit is 1, with complete output in `managed-packet-diagnosis.log`. No new executed artifact or packet snapshots exist for this run, and no acceptance pass is claimed.

The earlier packet log records an idle peer removal before lazy installation on the first handshake. The userspace backend disables its tc apply path. Neither observation alone establishes the cause of the original packet failure; the required real packet comparison has not run. The deterministic DNS regression intentionally remains failing until the real listener fixture can be repaired. Earlier shaping results and failing evidence remain preserved. No retries, replaced addresses, relaxed outcomes or production behavior changes were added.

The complete workspace self-check ran to completion against committed executable source. Formatting and strict workspace Clippy passed. Workspace tests passed all 44 DNS driver tests, then stopped after 116 passing node tests and one failing deterministic DNS ownership witness. The final exit is 101, preserved in `self-check-continuation.exit` with full streamed output in `self-check-continuation.log`. Remaining workspace suites and UI checks were not reached. The focused traffic-control and SS package checks are recorded separately; no earlier-source full check is substituted for this result.

The same-class search preserves all traffic-control identity and cleanup matches. The database continues to store logical handles; no other production selector parser was found. The DNS driver's existing `pick_listener_port` helper also drops both reserved sockets before returning their port, at `dns-driver/src/lib.rs:586-596`. That fixture helper remains unchanged because the added permission covers actual-address publication and the managed forwarding fixture, not unrelated DNS tests. Other socket matches are recorded as candidates, not established defects. No completion status or shared index entry is written while listener-address publication, real WG diagnosis and two full managed acceptance passes remain missing.

## Independent DNS listener addresses

UDP and TCP each bind the configured address independently, including port zero. The spawn result publishes both actual endpoints before starting tasks; the lifecycle retains these endpoints separately from the configured bind used for upstream swaps. The managed forwarding fixture uses the published UDP and TCP endpoints and asserts stable endpoints and real replies from both upstream configurations. Its retained-owner exclusion witness keeps the occupied former probe address as a control while the real fixture uses port zero. Nonzero configured binds and startup errors are unchanged.

## Verified DNS repair and WireGuard packet control

Both DNS regressions now pass: the ownership witness uses the driver's owned port-zero endpoints while retaining the independently occupied former probe address, and real UDP/TCP forwarding observes each published endpoint before and after an upstream change. Both actual addresses stay stable through the settings apply. The existing availability-checking spawner only adapts its result to carry addresses; its reservation and startup-failure checks remain intact. The complete workspace self-check passes on the committed executable source: 841 Rust tests passed with six existing ignored tests, and all 84 UI tests passed. The focused traffic-control and SS command passes 131 tests with one existing ignored test. All full outputs and actual exits remain preserved.

A real managed run captures shaping identities and packet counters before the SS case, after its domain and port changes, and at the failed WG direct ping. There are no persisted or live WG-owned shaping selectors in any snapshot. SS class and filter deletion leaves the WG interface's ordinary qdisc untouched. The node installs a new peer, then evicts it less than a second later despite the documented 180-second idle interval. The userspace eviction predicate treats a missing handshake as immediately idle, without considering installation age. The first handshake triggers asynchronous lazy resolution after eviction; the receive wrapper forwards that same packet before resolution completes.

A second managed diagnosis retains the original failed-ping assertion and adds an independently granted, distinct peer on the same transport as its control. The original peer's first ping fails; the fresh peer's first ping succeeds, with an actual handshake and nonzero received/transmitted bytes. The original peer is never retried. The logs preserve the premature removal and subsequent lazy installation. This supports the userspace peer-lifetime defect rather than removal of WG-owned tc resources by SS cleanup. The backend lifetime implementation is outside the permitted edit paths; its repair remains pending. No tc apply change is justified by these observations. The records stay in progress until the peer-lifetime repair and two complete managed acceptance passes finish.

Both whole managed diagnosis commands finish with exit 1: 10 tests pass, one fails, zero are skipped. The first command makes 149 assertions; the second adds the fresh-peer control and makes 150. Both retain the original failed first-ping expectation, while the rated SS domain/port case passes. Their complete streamed outputs and actual exits are preserved as `managed-packet-diagnosis-bound-address.log` and `managed-wg-fresh-control.log`. The latest committed source passes the complete workspace command again, recorded in `self-check-fresh-control.log` and its zero exit file. There are no pending checks. Acceptance remains incomplete because the backend lifetime fix and two complete passing managed runs are still required.

## Successful peer installation lifetime

Record a monotonic installation instant only after installation succeeds. Preserve that instant on updates to an installed key; forget it on successful removal so a later installation receives its own interval. Expiry for a peer with a handshake continues to use its last-handshake age. A never-handshaken peer instead uses age since successful installation, with the same existing 180-second interval and boundary. The installed-key mirror carries this timestamp for both direct and lazy installation paths. Supplied monotonic instants calibrate the age and expiry checks without sleeping. Packet handling, tc ownership and wire behavior stay unchanged.

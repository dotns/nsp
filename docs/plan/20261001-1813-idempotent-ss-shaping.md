# Idempotent SS shaping

- **status**: implementing
- **createdAt**: 2026-10-01 18:13
- **approvedAt**: 2026-10-01 18:13
- **relatedTask**: [Idempotent SS shaping](../task/20261001-1813-idempotent-ss-shaping.md)

## Context

SS settings swaps reapply the full desired shaping set. Numeric filter handles differ from the kernel's structured u32 handles. Initial traffic succeeds but subsequent applications fail with ENOSPC. Real reproduction confirms that incomplete u32 handles reject both the ingress redirect and shaping filter, while replacing the HTB class succeeds. Persisted and live class identities remain unchanged by the domain mutation.

## Proposal

Separate logical owner/class identities from kernel-allocated u32 selector handles. Parse all table, bucket and node fields, identify shaping filters through reserved priorities and their flowid classes, and replace/delete using the observed full handle. Read live identities once per desired-rule batch. Recognize ingress redirects by reserved priority and their owned IFB target. Delete obsolete selectors before deleting each unused class once, preserving classes shared by retained TCP/UDP selectors. Preserve rates, ownership and failure outcomes. Managed coverage verifies a completed domain mutation, stable filter identities and rates, increasing accounting twice, and exact class/filter replacement after a dedicated-port change.

## Scope

Shared traffic-control implementation and its tests, managed traffic regression and its supporting diagnostics. Change SS driver or settings trigger only if reproduction establishes a need.

## Risks

Kernel u32 identities encode table, bucket and node fields. Identity conversion must preserve every supported class slot and avoid deleting another owner's rules or shared classes.

## Alternatives

Removing shaping or clearing qdiscs loses the configured behavior. Retrying the same invalid identity cannot establish idempotence.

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

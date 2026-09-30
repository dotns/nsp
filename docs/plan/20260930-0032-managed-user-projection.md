# Managed user projection

- **status**: completed
- **createdAt**: 2026-09-30 00:32
- **approvedAt**: 2026-09-30 00:32
- **relatedTask**: 20260930-0032-managed-user-projection

## Context

Rich users supply every protocol credential. Independent repository commits cannot make complete-user replacement atomic. Proxy authentication previously enforced generated-password length, authenticated sessions lacked user cancellation, and tunnel notifications had no completion acknowledgment.

## Proposal

Persist complete users in one supplied-value transaction. Validate IPv4 claims against the current subnet, reservations and node-wide uniqueness before changing grants. Acquire node and user guards before the WireGuard peer-state guard. Keep desired intent separate from expired usable state and produce failure identifiers only from a closed enum.

Managed SS revocation cancels the affected slot's accepted connections and awaits the existing whole-slot replacement. A retained shared-port user reconnects with unchanged credentials; a separately running dedicated listener preserves its established connections. Proxy revocation cancels only the affected user's sessions. WireGuard peer removal and QUIC tunnel reap require live confirmation. Failed removals remain durable and retryable after restart.

## Scope

Supplied-value repository transactions, managed projection and expiry, driver revocation, proxy opaque-password authentication, QUIC reap acknowledgments, enrolled startup registration and durable retries, and focused Rust acceptance. Standalone issuance and dependency versions stay unchanged.

## Risks and alternatives

Transaction serialization prevents duplicate address claims. A database removal alone cannot confirm live revocation. Expiry must not rewrite desired intent or allow replay to restore expired grants. Shared-slot replacement may disconnect retained users on that slot, who reconnect using the same credentials; separately running listeners remain unaffected. Independent protocol commits and generated replacement credentials do not satisfy the supplied-value contract.

## Implementation

Pending SS, proxy, WireGuard and tunnel removals are committed atomically with grant changes. Projection, expiry and driver mutations share fixed-order guards. Managed expiry reads current authoritative intent under these guards and persists an expiry latch; protocol repository reads exclude expired managed grants at startup.

SS application waits for the existing swap acknowledgment and maps application errors to a fixed failure without clearing pending removal. Proxy authentication and session registration are ordered with cancellation. Tunnel removal waits for channel capacity and an acknowledgment under a bounded deadline. The gateway acknowledges only after cancelling and removing the matching slot, including missing keys.

An enrolled startup call builds the projector from existing production drivers, registers it for expiry, and retains a handle for the serve lifetime. The handle owns a worker that retries durable removals immediately and every five seconds. Standalone expiry bypasses managed projection when no runtime is registered. The control client invocation is unchanged.

## Validation

Real protocol coverage verifies supplied values, whole-user replacement and deletion, replay, atomic invalid-address rejection, shared-slot credential revocation and reconnect, dedicated-listener session isolation, variable-length proxy credentials and per-user cancellation, live peer removal and confirmed reap, durable retry, expiry partition and restart, enrolled startup, and fixed-code serialized report replay. A retained corrupt SS credential forces the real apply loop to fail; repairing it allows pending removal to complete on retry.

The initial supplied-password regression failed because a 12-character password was rejected. Earlier shared-port coverage required an established retained-user connection to survive whole-slot replacement; the current contract instead requires successful reconnect with unchanged credentials. The replacement behavioral tests were written before adding the captured-credential connection helper. Final complete self-check results are recorded in the corresponding execution record.

## Completion

All planned functional acceptance passes. Focused Rust acceptance reports 22 passed, zero failures and zero ignored. Complete workspace testing repeats those cases and reports 793 Rust tests passed, zero failed and six existing ignored cases. The UI suite reports 84 passed across 16 files; formatting, workspace Clippy, UI typecheck and lint also pass. Shared-slot reconnect behavior and separate-listener isolation are verified over real encrypted traffic. Failed SS application retains pending removal and succeeds after repair and durable retry. Dependencies remain unchanged. Concurrent live-removal behavior still requires separate load validation.

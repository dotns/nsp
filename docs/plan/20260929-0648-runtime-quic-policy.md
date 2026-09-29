# Runtime QUIC gateway policy

- **status**: completed
- **createdAt**: 2026-09-29 06:48
- **approvedAt**: 2026-09-29 06:48
- **relatedTask**: 20260929-0648-runtime-quic-policy

## Context

The QUIC accept loop and connection handlers read startup-only limits. The API reports a startup-only state.

## Proposal

Expose a validated policy update command on the running server. Apply new transport settings for new connections, replace Hello accounting, and close or recreate the endpoint for enable transitions. Share the effective policy with the status handler.

## Risks

Enable can fail on bind; failed updates must preserve the previous policy and listener state.

## Scope

QUIC gateway runtime, node construction and validation, API state and status, and focused tests.

## Alternatives

Restarting the process would discard active connections and does not satisfy runtime updates.

## Annotations

The gateway keeps active connections during limits-only updates and closes them on disable. Existing Hello rate counters remain in place when an unrelated limit changes. Failed validation or binding leaves the effective policy unchanged. The runtime, node, API, and workspace checks pass.

The startup certificate metadata path now runs whenever QUIC TLS is available, and QUIC metrics are registered and refreshed for that capability. The regression test exercises the same publication function as startup before enabling the gateway, then checks the WireGuard tunnel status. The API roundtrip test checks the client-facing profile pin.

The final workspace and UI checks pass.

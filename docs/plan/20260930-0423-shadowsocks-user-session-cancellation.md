# Shadowsocks user session cancellation

- **status**: completed
- **createdAt**: 2026-09-30 04:23
- **approvedAt**: 2026-09-30 04:23

## Context

Managed revocation previously cancelled every TCP session on an affected listener and rebuilt that listener. An unrelated user's established connection therefore closed. The former regression accepted reconnecting, which did not enforce connection continuity.

## Proposal

Upgrade the Shadowsocks service to the authorized 1.25 release with defaults disabled and only server and required AEAD-2022 capabilities. Read the authenticated user's identity after the handshake and register the connection before opening its outbound stream. Order registration and key removal under the same synchronization boundary. Remove the revoked key and await cancellation of its registered sessions. Keep standalone mutation behavior intact. Update the applied listener fingerprint to avoid rebuilding TCP solely for managed removal.

Inspect the UDP implementation's authenticated identity and session lifecycle. Cancel attributed sessions where supported; otherwise restart only the UDP relay, preserving established TCP sessions. Propagate removal and cancellation errors to the managed runtime result.

## Scope and risks

Changes are limited to the Shadowsocks driver, managed revocation, the dependency lock, required build/license adjustments, and behavioral tests. Handshake races and UDP session ownership require explicit verification. A live authenticated key must never relay after its removal completes.

## Acceptance

Real encrypted shared-port connections establish for two users. Revocation closes the removed user's connection, rejects reuse of its credential, and preserves the other user's same connection and a separate listener's connection. Cover a racing handshake and runtime removal failure. Preserve driver tests, standalone mutation tests, and existing traffic round trips. Run the Rust and UI self-check and focused acceptance with durable output.

## Validation

The strengthened real shared-port regression failed before implementation with an EOF on the retained connection. The first TCP implementation passed that regression. UDP uses independent upstream replacement because private session state has no exposed cancellation API. Final focused acceptance passed: each new regression passed once, the driver package passed 81 tests with one existing ignored test, and managed revocation passed all eight tests. Formatting and workspace Clippy passed. The all-feature Rust workspace suite passed 799 tests with six existing ignored tests; UI typecheck and lint passed, and all 84 UI tests across 16 files passed. Every required command returned zero. Executed-test hashes and detailed acceptance are recorded in the accompanying task record. Completion changes only documentation; verified source remains unchanged.

## Authentication and public state

Preserve the original server-key or managed authentication mode independently of the current user count. Empty managed sets continue to reject root-key authentication. Keep stable database identifiers in internal fingerprints, while refreshing display names and traffic attribution whenever desired public state changes, including paths that preserve the listener. Verify these properties independently from credential stability and rollback.

## Limits

The UDP-only replacement clears all associations for its affected slot, while preserving other users' established TCP streams. Separate concurrency profiling and the Alpine musl image build remain outside this completed local verification.

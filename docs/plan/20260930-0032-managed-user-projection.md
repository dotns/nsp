# Managed user projection

- **status**: implementing
- **createdAt**: 2026-09-30 00:32
- **approvedAt**: 2026-09-30 00:32
- **relatedTask**: 20260930-0032-managed-user-projection

## Context

Rich users supply every protocol credential. Independent repository transactions cannot make complete-user replacement atomic. Proxy sessions lack a user cancellation lifetime, proxy auth currently enforces generated-password length, and tunnel reap is fire-and-forget.

## Proposal

Persist complete users atomically using supplied-value insert paths. Validate supplied IPv4 addresses against the current slice, reservations and node-wide uniqueness before changes. Share user guards across projection, expiry and driver mutations. Apply existing drivers and confirm removals before reporting completion. Add optional tunnel acknowledgments while preserving standalone notifications. Register proxy sessions atomically with authentication and remove auth before cancelling only the affected user's sessions. Keep desired intent separate from expired usable state. Produce failure identifiers solely from a closed enum.

## Scope

Managed-user projection, per-user repository transactions, expiry, protocol driver revocation, proxy authentication handlers, QUIC reap acknowledgment, and Rust regression coverage.

## Risks

User and driver locks require one acquisition order. Failed live removal must remain retryable after restart. A replay must not restore an expired grant. Revocation must not interrupt another user's sessions.

## Alternatives

Independent persistence commits permit partial grants and are unsuitable. Listener restarts interrupt unrelated users and cannot provide per-user revocation. Generated replacements discard supplied secrets and are unsuitable.

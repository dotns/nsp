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

## Implementation

A single supplied-value transaction validates address claims and ownership before replacing grants. Durable pending-removal markers survive failure and deletion. Node and user guards precede the WG peer-state guard; SS and proxy credential mutations share the user guard. Managed expiry re-reads authoritative intent inside these guards and never rewrites it. Runtime repository reads exclude expired managed grants before startup, while a persisted expiry latch prevents replay from restoring them.

Live revocation waits for SS and proxy session cancellation and confirmed tunnel reap. Auth-map rebuilding is ordered with managed removal, and retry rebuilds cancelled lifetimes even when credentials are unchanged. The projector emits only fixed enum failure identifiers and persists safe outcomes and report payloads for retry.

## Validation

The supplied-password regression failed before implementation because a 12-character value was rejected by the standalone length rule. Focused acceptance now passes supplied projection, invalid-address atomicity, concurrent address claims, live session closure, retained-user traffic, reap failures and retry, expiry partition and restart, and fixed-code durable report replay. Complete Rust and UI confirmation includes the same real protocol acceptance paths.

## Completion

The complete formatter, workspace Clippy with warnings denied, locked all-feature workspace tests, UI typecheck, lint and tests passed. Rust reported 786 passed, no failures and 6 existing ignored cases; the UI suite reported 84 passed across 16 files. Focused protocol acceptance reported 15 passed with zero failures or ignored cases, and the complete self-check repeated those acceptance paths successfully. No dependency or migration changes were needed.

Concurrency and live-removal behavior require additional load-profile validation before integration. Functional implementation and its acceptance checks are complete.

## Remaining identity requirement

Use the authenticated stream identity to register SS sessions under a user lifetime, then revoke that lifetime without cancelling the listener or another user. The locked stream API does not expose that identity, and the newer public getter requires a dependency update before the scoped driver can use it. WireGuard recovery-marker handling and failure-aggregating expiry are implemented; shared-port SS isolation remains pending.

## Current verification

The missing-runtime WG regression and failure-aggregating expiry regression each pass, and both pass again in workspace testing. Formatter and workspace Clippy with warnings denied pass. Locked all-feature workspace testing reports 121 passed and 1 failed in the node package, with the shared-port SS regression still failing because Bob's established connection closes. The preceding API package reports 44 passed. The self-check stops at that failure, so subsequent Rust packages and UI checks do not run. The task remains in progress until authenticated SS identity access and user-specific cancellation are implemented and the complete self-check passes.

## Startup integration

Expose one start function that owns the projector and a durable retry task. The enrolled startup branch calls it once, using existing drivers and descriptor reservations, while the control client remains unchanged. A runtime handle keeps registration alive and aborts the retry task on shutdown. Expiry runs managed projection only when a runtime is registered; standalone expiry retains its existing behavior.

## Startup verification

The enrolled startup path retains a runtime handle built from the existing drivers and starts durable removal retries. Three behavior tests pass: registered local expiry, automatic retry after a dropped acknowledgment on the existing reap sender, and standalone expiry without managed outcomes. Shared-listener SS isolation still requires authenticated user identity access from the protocol stream before the complete implementation can pass validation.

The latest complete self-check passes formatting and workspace Clippy, then stops at the known shared-port SS regression: the node package reports 124 passed and one failed. Startup acceptance repeats successfully in that run. The plan remains implementing until per-user SS cancellation can use an authenticated identity exposed by the protocol dependency.

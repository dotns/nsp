# Managed control state

- **status**: completed
- **createdAt**: 2026-09-29 16:28
- **approvedAt**: 2026-09-29 16:28
- **relatedTask**: 20260929-1628-managed-control-state

## Context

The database currently stores only the processed cursor in `server_config` and enrollment state separately. Processing progress, desired intent, outcomes, and reports need durable records before the control client consumes them.

## Proposal

Add a migration with work, item, desired state, outcome, and outbox tables. Provide transactional repository operations for receipt, progress, completion, reset, recovery, desired state, failure resolution, and report delivery. Seal secret-bearing content with `DataKey`, and derive semantic digests from validated plaintext content.

## Risks

Cursor advancement must check all expected items inside the same transaction. Outcome freshness must use a local sequence rather than transport arrival. Outbox payloads must be credential-free.

## Scope

One migration, one database module, its export, and focused integration tests.

## Alternatives

The existing `server_config` key remains the cursor store so current readers can use the new processed cursor without a separate migration of cursor state.

## Acceptance

The focused database integration suite passes for recovery, cursor completion, reset, sealed desired content, failure resolution, and outbox retries. Rust formatting, workspace Clippy, workspace tests, and UI typecheck, lint, and tests pass.

The cursor update now selects the latest completed work preceding the earliest incomplete work inside the completion transaction. The initial managed-control migration gives each outbox claim a generation so a reclaimed row cannot be changed by a prior claimant. Outcome validation enforces the wire code and digest grammar before item progress is written. Focused regressions for all three behaviors pass.

The complete Rust and UI self-check passes with these corrections.

Reset now stores the highest received work sequence as the acknowledgment floor before discarding incomplete work. This prevents completed work from the prior snapshot epoch from restoring a cursor after reset, while preserving the contiguous completion check for later work.

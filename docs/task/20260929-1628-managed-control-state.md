# Managed control state

- **status**: completed
- **priority**: P1
- **owner**: managed control storage
- **createdAt**: 2026-09-29 16:28

## Description

Persist managed config work, desired intent, item outcomes, and safe report delivery state with crash-safe cursor advancement.

## Investigation and proposal

The cursor currently lives in `server_config`. Enrollment state has no processing progress. The wire contract defines completed, rejected, and runtime failure outcomes and current unresolved managed failures. The storage module will seal content before writing and keep desired state separate from driver tables.

## Acceptance

The first focused test run failed on the unresolved `nsp_db::managed_control` import; its output was retained in the external evidence log. After implementation, the focused database suite passed all three tests, including reopen recovery, incomplete-work refusal, reset, sealed desired content, latest-outcome resolution, and report retry behavior. Rust formatting, workspace Clippy, workspace tests, and UI typecheck, lint, and tests passed. The UI suite reported 15 test files and 62 tests passed.

Further regression cases first showed that a later completed work could advance past an unfinished earlier work, an expired report claimant could delete a newer claim, and an invalid outcome code could enter the failure set. The original failing outputs were retained outside the repository. The tests now live together in the managed control state suite. Completion advances only over the contiguous prefix of completed received work; reset still clears the cursor and discards incomplete work. Report claims carry a durable generation, and delivery and rescheduling require that generation. Outcome codes and rejected digests are checked against the managed wire grammar before progress is committed. The focused suite passes all six tests after these changes.

The Rust formatting check, workspace Clippy, workspace tests, UI typecheck, UI lint, and UI tests pass with the corrections. The UI suite reported 15 files and 62 tests passed.

The claim generation column was folded into the initial managed-control migration while that migration remained unapplied. The follow-up migration was removed; the three behavioral regression tests remain in the focused suite.

After the migration consolidation, the focused database suite passed all six tests. The Rust formatting check, workspace Clippy, workspace tests, UI typecheck, UI lint, and UI tests passed; the UI suite reported 15 files and 62 tests passed.

A reset regression first showed that completed but unacknowledged work from before reset could restore its cursor while newer work remained incomplete. The failure output was retained outside the repository, and the assertion now lives in the focused suite. Reset records the highest received work sequence as a durable acknowledgment boundary in the same transaction that clears incomplete work and the cursor. Completion can then advance only across a contiguous prefix of work received after reset. The focused suite passes all seven tests, including a database reopen after reset.

The Rust formatting check, workspace Clippy, workspace tests, UI typecheck, UI lint, and UI tests pass with the reset boundary. The UI suite reported 15 files and 62 tests passed.

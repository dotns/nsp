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

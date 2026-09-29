# Clean test temporary directories

- **status**: completed
- **createdAt**: 2026-09-29 20:00
- **approvedAt**: 2026-09-29 20:00
- **relatedTask**: 20260929-2000-clean-test-temporary-directories

## Context

Tests in the specified API, database, network control, proxy driver, and Shadowsocks driver files create unique directories beneath the system temporary directory without retaining a cleanup owner. Database pools and application state may outlive the helper that constructs their paths.

## Proposal

Use `tempfile::TempDir` for each test directory. Return the directory owner alongside database pools or application state so the owner is dropped after users of the directory. Keep the existing unique per-call behavior. Add `tempfile` only to the three crates that need it as a development dependency.

## Risks

Tests with spawned background work must stop that work before their directory owner drops. SQLite pools must drop before the directory owner.

## Scope

The specified test modules, including the managed control state integration tests, the three development dependency sections, the narrow lockfile update, and this record change. Production behavior remains unchanged.

## Alternatives

Explicit directory removal at the end of each test would not run on panic and could run while a pool still uses the files.

## Verification

The focused cleanup assertion reproduced the directory leak. The source scan and formatting check pass. The approved Cargo-generated lockfile update adds only the existing `tempfile` entry to the three affected package dependency arrays; no package or version changed.

The focused test and the targeted five-package tests pass. An isolated marker run found no remaining directories from the changed helpers; excluded tests left 46 directories. Repository-wide zero residual directories depends on the separate cleanup of those excluded helpers.

The complete formatting, lint, Rust test, and UI test chain passes. The changed helpers leave zero directories in the isolated marker run. The broader temporary-directory cleanup depends on excluded helpers.

The managed control state integration tests entered scope after the initial cleanup. All five directory prefixes there now have `TempDir` owners. The final isolated marker run left zero directories with any prefix owned by this plan; remaining test directories belong to the separately assigned cleanup work.

The final full check passes after the added integration test cleanup. The five-package marker run confirms zero residual directories with any prefix owned here; the remaining prefixes and separate task ownership are recorded in the task file.

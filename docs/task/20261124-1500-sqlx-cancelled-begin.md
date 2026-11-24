# 20261124-1500-sqlx-cancelled-begin Stop cancelled transaction starts from leaving pooled connections inside a transaction

- **status**: completed
- **priority**: P1
- **owner**: main/2026-11-24
- **createdAt**: 2026-11-24 15:00

## Description

On hk-4 (43.239.85.4) instances 19918, 19919 and 19921 hit "database is
locked" during newv renewal bursts (2026-11-23 15:15 and 2026-11-24
13:15-13:24 UTC), then every `pool.begin_with("BEGIN IMMEDIATE")` failed
for minutes with sqlx "attempted to call begin_with at non-zero transaction
depth": newv `add_peer` failed (5 users not added), the WireGuard reconcile
failed and traffic samples were dropped.

sqlx-sqlite 0.8.6 `begin` with a custom statement runs the `BEGIN` on the
worker and then awaits `lock_handle()` to check that the connection is in a
transaction. A caller cancelled during that second await (an HTTP handler
dropped when newv closes a slow request, a timeout) never gets the
`Transaction`, so nothing rolls back: the connection returns to the pool
inside a `BEGIN IMMEDIATE`, holding the write lock ("database is locked" for
the others) and failing every later custom begin. sqlx 0.9 makes the check
part of the worker's `Begin` command, so a cancelled caller cannot leave the
transaction behind.

Upgrade sqlx to 0.9. Its query functions take only audited SQL strings:
mark the dynamic ones (placeholder lists, fixed table names, `VACUUM INTO`
path) with `AssertSqlSafe`. Migration checksums are unchanged (SHA-384 of the
SQL; all 25 match a production database), the bundled SQLite stays
libsqlite3-sys 0.30.1, and the pool and connection defaults are the same.

Acceptance: cancelling `begin_with` after any number of polls leaves the
pool able to begin a new `BEGIN IMMEDIATE` transaction; the workspace tests
pass on sqlx 0.9.

## ActiveForm

Stopping cancelled transaction starts from leaving pooled connections inside a transaction

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

- complete: sqlx 0.8 -> 0.9 (runtime-tokio + tls-rustls features); AssertSqlSafe on the audited dynamic SQL in crates/db/src/repo.rs, crates/nsp/src/backup.rs and test helpers. crates/db/tests/cancelled_begin.rs fails on sqlx 0.8.6 (database is locked after a cancelled begin) and passes on 0.9.1. Migration checksums equal those in hk-4 19921's database (25/25). Workspace tests (1049 passed), clippy -D warnings and fmt pass.

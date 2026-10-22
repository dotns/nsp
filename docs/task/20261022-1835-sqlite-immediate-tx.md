# 20261022-1835-sqlite-immediate-tx Take the SQLite write lock when a transaction begins

- **status**: completed
- **priority**: P0
- **owner**: main/2026-10-22-newv
- **createdAt**: 2026-10-22 18:35

## Description

Under a burst of newv pushes on a node with about 3600 peers, 11 of 1800
pushes failed with `database is locked` (SQLITE_BUSY 5 and
SQLITE_BUSY_SNAPSHOT 517). Repository transactions began deferred, read,
and then wrote. In WAL mode a deferred transaction that read cannot take
the write lock once another connection has written; SQLite fails it at
once instead of waiting out the busy timeout. The WireGuard traffic
sampler records each peer this way every minute, alongside the push path's
own transactions.

Acceptance:

- Concurrent read-then-write transactions on the pool all commit.
- Every repository transaction begins with `BEGIN IMMEDIATE`, so waiting
  for the write lock goes through the busy timeout.

Trivial fast path: one-line change at each call site plus a reproducer.

## ActiveForm

Taking the SQLite write lock when a transaction begins

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

- complete: `begin_with("BEGIN IMMEDIATE")` for every transaction in crates/db/src and crates/nsp/src/managed_users.rs; reproducer `concurrent_records_all_commit` in crates/db/src/traffic.rs failed with code 5 before and passes after; db, wg-driver, nsp, api suites and workspace clippy pass.

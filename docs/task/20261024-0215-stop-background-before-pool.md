# 20261024-0215-stop-background-before-pool Stop background tasks before the database pool closes

- **status**: completed
- **priority**: P3
- **owner**: main/2026-10-24
- **createdAt**: 2026-10-24 02:15

## Description

On shutdown `server::shutdown_runtime` stopped the drivers and closed the
database pool, and only after `serve` returned did `main` abort the
background tasks: the newv push and metrics listeners, the newv expiry
sweep and reports, backups, the expiry sweeper and the control client. In
between they kept serving against a closed pool. On 2026-10-23 a newv
backend push reached 84.17.34.104 port 19710 during a container restart
and was answered with "sqlx: attempted to acquire a connection on a closed
pool". tk #645.

Acceptance:

- Background tasks stop, and are awaited, before the drivers and the pool.
- No background task can reach the pool after it closes.

Trivial fast path: shutdown ordering plus a test.

## ActiveForm

Stopping background tasks before the database pool closes

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

- complete: `shutdown_runtime` takes the background task handles and aborts and awaits them first; `server::serve` and `wait_for_shutdown_signal` pass them in from `main`, which no longer aborts them after `serve` returns. Test `background_tasks_stop_before_the_pool_closes` (crates/nsp/src/server.rs) fails when the tasks are left out (checked) and passes; nsp suites and workspace clippy pass.

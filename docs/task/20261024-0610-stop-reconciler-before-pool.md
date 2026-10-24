# 20261024-0610-stop-reconciler-before-pool Stop the reconciler before the database pool closes

- **status**: completed
- **priority**: P3
- **owner**: main/2026-10-24
- **createdAt**: 2026-10-24 06:10

## Description

[20261024-0215-stop-background-before-pool](20261024-0215-stop-background-before-pool.md)
stops the background tasks before the drivers and the database pool on
shutdown, but the driver reconciler was not among them: `nsp_core::reconciler::spawn`
dropped the task handle, so nothing could stop it. On 2026-10-24 05:39 UTC a
config-triggered restart of 178.249.208.199 port 19763 logged "reconcile
failed ... attempted to acquire a connection on a closed pool" from
`nsp_core::reconciler`. tk #654.

Acceptance:

- The reconciler task stops, and is awaited, before the drivers and the pool.

Trivial fast path: return the task handle and add it to the shutdown list.

## ActiveForm

Stopping the reconciler before the database pool closes

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

- complete: `reconciler::spawn` returns the task `JoinHandle` with the handle; `main` puts it first in the background tasks that `shutdown_runtime` aborts and awaits before the drivers and the pool. Test `aborted_task_stops_syncing` (crates/core/src/reconciler.rs) fails when the task is only dropped (checked) and passes.

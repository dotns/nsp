# QUIC listener publication lifetime

- **status**: completed
- **priority**: P1
- **createdAt**: 2026-10-01 10:09 UTC

## Description

Clear the cached listener address whenever the gateway future ends, while preserving binding, readiness, policy changes, and reconnect behavior.

## Investigation

The cache is populated after initial endpoint binding and after successful policy application. Cooperative cancellation and acknowledged disabling clear it, but task abortion, unwinding, and propagated errors bypass those explicit stores. The accessor reads the shared cache directly.

## Approved design

Create a private drop guard owned by the gateway future before endpoint creation. Its destructor clears the shared cache on every exit. Preserve existing publication points and accessor behavior. No public structure, dependency, polling, timeout, binding, or transport behavior changes are needed.

## Acceptance

- The unchanged termination regression failed before the fix (exit 101), with the cancellation control passing first; after the fix it passed (exit 0).
- `for i in $(seq 1 20); do cargo test -p nsp-quic-tun --locked || exit 1; done`: all twenty iterations passed, 35 tests per iteration, 700 executions, with no skips and actual exit 0.
- Formatting and workspace Clippy with warnings denied passed (exit 0).
- `cargo test --workspace --all-features --locked` passed: 825 tests passed, six existing tests ignored, actual exit 0.
- `bun run typecheck`, `bun run lint`, and `bun run test` passed: the UI test run reported 16 files and 84 tests passed, actual exit 0 for each command.
- The complete self-check chain passed with actual exit 0; its streaming output is retained in `self-check.log` with separate exit records for every command.
- Complete before/after regression outputs are retained in `failing-first.log` and `fixed-regression.log`, with actual exits 101 and 0. Repeated package output is retained in `package-twenty.log` with actual exit 0. The executed test binaries and changed source files have SHA-256 identity records.
- The retained tests exercise configured and supplied-socket startup, policy re-enablement, continuously held address ownership, fixed-port startup errors, and real reconnect traffic. No shared test helper or fixture was changed.

## Exit-path audit

- Both spawn entrypoints share the same initially empty cache and call `run_inner`; direct `run` also uses `run_inner` with a private cache.
- The guard is created on entry before ALPN validation, policy validation, limiter construction, and endpoint configuration/binding. Each startup error returns with an empty cache, and readiness cleanup retains cancellation and abort behavior.
- Initial publication follows a successful bound endpoint address query. A failed query propagates an error and drops the guard.
- Cooperative cancellation clears the address before endpoint shutdown and reaper joining, retaining the original behavior; return also drops the guard.
- Successful policy application queries the current endpoint and publishes its address, or clears the cache when disabled. A query error propagates from the gateway and drops the guard. No policy failure itself exits the gateway: validation rejects before enqueueing, and configuration/bind failures are returned in the command reply while the loop continues. The only post-startup propagated error is an endpoint address query on an owned bound socket; the existing policy API cannot invalidate that socket to induce it. No artificial error injection was introduced.
- Closed command/reap channels disable their respective receive branches; an ended incoming stream continues the loop. Connection-handler failures occur in separate tasks and do not terminate the gateway.
- Unwinding and abort drop the gateway future, including its guard. Before first polling, the cache is still empty. Guard lifetime covers all publications, with no accessor changes.
- The guard precedes the endpoint local so normal scope destruction releases the endpoint before clearing any remaining publication. Existing acknowledged disable and cancellation stores remain in place.

## Regression evidence

The termination regression was copied unchanged into the existing runtime-policy suite. Its cancellation control completed before the abort assertion failed with two stale `Some` values versus `(None, None)`. The focused command exited 101 before the production change. Both address reads and the real socket-reclamation witness remain unchanged. The executed regression binary and source hashes were retained before rebuilding.

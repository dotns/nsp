# Test fixture ownership

- **status**: completed
- **priority**: P1
- **createdAt**: 2026-10-01 04:55

## Description

Remove the released UDP address gap in QUIC test listeners and tolerate the bounded inherited-writer ETXTBSY interval when spawning policy commands. Preserve fixed-port errors, real protocol behavior, command output, and nonzero command status handling.

## ActiveForm

Verified listener, client, and executable fixture ownership.

## Dependencies

None.

## Notes

The earlier setup result could not be recovered. A fresh frozen dependency install and UI build succeeded with exit zero, and the generated route file was restored. Investigation and the approved implementation are recorded in [the plan](../plan/20261001-0455-test-fixture-ownership.md).

## Acceptance

The listener ownership witness first failed with `Start(Io(Custom { kind: AddrInUse, error: "Address already in use (os error 98)" }))`. The concurrent fork witness first failed with `spawn must retry ETXTBSY: Ready(Err(Io(Os { code: 26, kind: ExecutableFileBusy, message: "Text file busy" })))` after independently proving the retained writer excluded exec. The initial fork test compilation required a narrowly scoped unsafe-code allowance for the standard pre-exec hook; the failing-first runtime trace was then recorded before changing command spawning.

The corrected policy suite passed seven tests, including live-address ownership and occupied fixed-port startup. The executable recovery and retry-exhaustion cases both passed. Twenty initial package-test iterations passed with exit zero: 31 QUIC tests and 119 split tests per iteration, with one existing split test ignored. The complete self-check then exposed a public-structure compatibility error during Clippy: adding a private field to `RunningServer` broke an existing complete destructuring pattern. The address storage now belongs to the already private internals of `GatewayPolicyHandle`, preserving the public `RunningServer` field set. Twenty fresh package-test iterations passed with exit zero on the corrected structure, again reporting 31 QUIC tests and 119 split tests per iteration. All forty per-package exit files contain zero. The complete self-check passed with exit zero: format and Clippy succeeded, Rust tests reported 820 passed and 6 existing ignored tests, and UI typecheck, lint, and all 84 tests passed. No full integration check or Docker suite was run.

## Client fixture migration

The client binds its local UDP socket once before its reconnect loop. The separate `run_with_ready` entry point now sends the actual bound address after startup while preserving the public argument structure and the original `run` entry point. All paired helper callers now use listener-owned and client-owned port-zero allocations, and the paired helper is deleted.

An additional failing-first client ownership witness used the real paired helper, retained a legal intervening allocation, and failed `client::run` with `Io(Os { code: 98, kind: AddrInUse, message: "Address already in use" })`, exit 101. The retained-socket exclusion control passed before the witness. The corrected witness passed with a published client-owned address and real loopback traffic. The fixed occupied client-address control confirms the original and readiness entry points return the same bind error and that failed startup publishes no address. Datagram and stream echo, reconnect traffic, ownership during server downtime and after reconnect, cancellation, and terminal authentication failure all passed focused tests. After the client fixture migration, twenty package iterations passed: 33 QUIC tests and 119 split-driver tests per iteration, totaling 660 and 2380 passed respectively. One existing split-driver test was ignored per iteration. All forty per-package exit files and the aggregate exit file contain zero. The complete self-check passed with exit zero: format and Clippy succeeded; Rust reported 822 passed, zero failed, and six existing ignored tests; UI typecheck and lint succeeded, and 84 tests passed in 16 files.

## Evidence

The complete setup output and exit status, failing-first runtime witnesses, focused regressions, all package iteration runs, the failed structure-compatibility check, and the final passing self-check after client fixture migration are retained as separate logs and exit files. The executed package and workspace test binaries are identified by their SHA-256 hashes. The original failing-first logs remain unchanged, and the additional client failing-first trace is retained separately.

## Outcome

Listener and client fixtures own their ephemeral addresses throughout their lifetimes, including listener re-enablement and client reconnection. The command runner recovers from transient inherited-writer exclusions and reports a persistent ETXTBSY after bounded retries. Existing fixed-address failures, cancellation, authentication failure, command output, and command status handling remain intact. The initial acceptance commands passed before the additional interleavings below were exercised. No reservation helper remains, and no new test file or dependency was added. The full integration check was not run.

## Additional ownership corrections

The ipset output and batch runners also execute writable-script fixtures and need the same bounded spawn retry as policy commands. Extract one shared spawn helper in the policy module and use it at all three process launch sites. Keep the five-retry, ten-millisecond limit and return immediately once a child starts; input, output, and status handling stay in their existing callers. Preserve the supplied driver cleanup witness and all its controls inside the existing test module.

The listener lifecycle fixture must not reclaim a released address. Use only the live address published after acknowledged re-enablement. A separate witness holds the original bound address before startup and for its entire lifetime, proving that configured port-zero re-enablement chooses a different owned address and completes a real handshake. For server restart, retain one caller-owned UDP socket across both instances and supply a clone to each instance, preserving the reconnect address without a probe or rebind. Keep public argument and handle structures unchanged and preserve the configured-address startup path.

The supplied driver cleanup witness failed with ETXTBSY before the shared helper was introduced. The Rust allocator witness passed its artifact and retained-socket controls, then failed with AddrInUse at the fixture's second bind before that prerequisite was removed. Both corrected witnesses passed focused tests. Policy recovery and retry exhaustion, occupied fixed-port startup, real reconnect traffic, client-local ownership, and terminal authentication failure also passed. All three production process launch sites use the shared helper; other process launches are intentional kernel-exclusion controls. The only server-restart fixture now keeps its bound socket owned across both instances. Connection-only reconnect fixtures keep a live listener throughout. On the final source, twenty package iterations passed with actual exit zero: 34 QUIC tests per iteration, totaling 680 passed, and 120 split-driver tests per iteration, totaling 2400 passed, with one existing split-driver test ignored per iteration. All forty per-package exit files contain zero. The complete self-check passed format, Clippy, 824 Rust tests with zero failed and six existing ignored, UI typecheck, lint, and 84 tests in 16 files. Complete streaming output, actual exit files, binary hashes, and checked-source hashes are retained separately from the unchanged original evidence. The supplied cleanup witness remains verbatim apart from enclosing-module indentation; its separate file and registration are removed. The allocator shell file was not added.

## Final outcome

All three production command launch sites use the same five-retry, ten-millisecond spawn helper. A successful spawn returns immediately to existing input, output and status handling, so started commands are never retried. Non-ETXTBSY errors preserve their existing classification. The ordinary policy lifecycle does not reclaim a released address; it uses the accessor after acknowledged re-enablement. The allocator witness deliberately retains the old address and proves exclusion, correct test artifact selection and a new real handshake. The reconnect fixture retains one original UDP socket and gives a clone to each server instance, asserting unchanged server address, real traffic, and client-local ownership before, during and after restart. Public structures and configured-address startup remain compatible. The complete process-spawn and tunnel-lifecycle audit found no additional affected site outside these files. All final acceptance commands passed, and the full integration check was not run.

## Continuous listener ownership

The earlier allocator witness claimed an unowned address after disabling, allowing an external allocator to win before that claim. The corrected witness must own its old address before startup and throughout the complete lifecycle. Bind one original loopback port-zero socket, start the actual listener from a clone while keeping its configured listen address at port zero, and prove that the held address excludes another bind before disabling. Disable and re-enable through actual acknowledged policy changes. Re-enablement uses the configured address rather than the initial socket, publishes its fresh live address after acknowledgement, and completes a real handshake. The external allocation demonstrated against the earlier witness cannot occur because the original socket never releases the old address. Keep the artifact-selection control and all existing fixed-address, connection, reconnect and executable-writer controls.

Verify this contract failing first against the existing supplied-socket lifecycle, then make the socket option apply only to initial startup. Complete the same-class lifecycle audit, twenty package iterations and the complete self-check, retaining command output, actual exit statuses and committed artifact identities. The corrected held-address witness first failed because acknowledged re-enablement published the same old address. Both held-address exclusion controls and artifact selection completed before that assertion. The supplied socket is now dropped from startup state after the actual endpoint is created, and policy re-enablement always binds the configured address. Focused tests passed the eight policy tests, two client reconnect/authentication tests, the independent ipset cleanup writer test, and both policy writer recovery/exhaustion controls. On the corrected final source, all twenty package iterations passed with actual exit zero. Each QUIC command passed 34 tests, totaling 680 passed; each split-driver command passed 120 tests, totaling 2400 passed, with one existing split-driver test ignored per iteration. All forty per-package exit files contain zero. The complete self-check passed format, Clippy, 824 Rust tests with zero failed and six existing ignored, UI typecheck, lint, and 84 tests in 16 files, with actual exit zero. Complete streaming logs, exit files, binary hashes, and checked source hashes are retained separately from the unchanged original evidence. The same-class lifecycle audit found no additional affected requirement outside the corrected files. All executable retry and independent writer controls, fixed-port errors, reconnection traffic and ownership assertions passed again. No separate reproduction file was added. A fresh isolated full integration check is required after the executable changes.

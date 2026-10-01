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

An additional failing-first client ownership witness used the real paired helper, retained a legal intervening allocation, and failed `client::run` with `Io(Os { code: 98, kind: AddrInUse, message: "Address already in use" })`, exit 101. The retained-socket exclusion control passed before the witness. The corrected witness passed with a published client-owned address and real loopback traffic. The fixed occupied client-address control confirms the original and readiness entry points return the same bind error and that failed startup publishes no address. Datagram and stream echo, reconnect traffic, ownership during server downtime and after reconnect, cancellation, and terminal authentication failure all passed focused tests. On the final source, twenty package iterations passed: 33 QUIC tests and 119 split-driver tests per iteration, totaling 660 and 2380 passed respectively. One existing split-driver test was ignored per iteration. All forty per-package exit files and the aggregate exit file contain zero. The complete self-check passed with exit zero: format and Clippy succeeded; Rust reported 822 passed, zero failed, and six existing ignored tests; UI typecheck and lint succeeded, and 84 tests passed in 16 files.

## Evidence

The complete setup output and exit status, failing-first runtime witnesses, focused regressions, all package iteration runs, the failed structure-compatibility check, and the final passing self-check after client fixture migration are retained as separate logs and exit files. The executed package and workspace test binaries are identified by their SHA-256 hashes. The original failing-first logs remain unchanged, and the additional client failing-first trace is retained separately.

## Outcome

Listener and client fixtures own their ephemeral addresses throughout their lifetimes, including listener re-enablement and client reconnection. The command runner recovers from transient inherited-writer exclusions and reports a persistent ETXTBSY after bounded retries. Existing fixed-address failures, cancellation, authentication failure, command output, and command status handling remain intact. All prescribed acceptance commands passed on the final source. No reservation helper remains, and no new test file or dependency was added. The full integration check was not run.

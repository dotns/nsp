# Test fixture ownership

- **status**: in_progress
- **priority**: P1
- **createdAt**: 2026-10-01 04:55

## Description

Remove the released UDP address gap in QUIC test listeners and tolerate the bounded inherited-writer ETXTBSY interval when spawning policy commands. Preserve fixed-port errors, real protocol behavior, command output, and nonzero command status handling.

## ActiveForm

Correcting listener and executable fixture ownership.

## Dependencies

None.

## Notes

The earlier setup result could not be recovered. A fresh frozen dependency install and UI build succeeded with exit zero, and the generated route file was restored. Investigation and the approved implementation are recorded in [the plan](../plan/20261001-0455-test-fixture-ownership.md).

## Acceptance

The listener ownership witness first failed with `Start(Io(Custom { kind: AddrInUse, error: "Address already in use (os error 98)" }))`. The concurrent fork witness first failed with `spawn must retry ETXTBSY: Ready(Err(Io(Os { code: 26, kind: ExecutableFileBusy, message: "Text file busy" })))` after independently proving the retained writer excluded exec. The initial fork test compilation required a narrowly scoped unsafe-code allowance for the standard pre-exec hook; the failing-first runtime trace was then recorded before changing command spawning.

The corrected policy suite passed seven tests, including live-address ownership and occupied fixed-port startup. The executable recovery and retry-exhaustion cases both passed. Twenty initial package-test iterations passed with exit zero: 31 QUIC tests and 119 split tests per iteration, with one existing split test ignored. The complete self-check then exposed a public-structure compatibility error during Clippy: adding a private field to `RunningServer` broke an existing complete destructuring pattern. The address storage now belongs to the already private internals of `GatewayPolicyHandle`, preserving the public `RunningServer` field set. Twenty fresh package-test iterations passed with exit zero on the corrected structure, again reporting 31 QUIC tests and 119 split tests per iteration. All forty per-package exit files contain zero. The complete self-check passed with exit zero: format and Clippy succeeded, Rust tests reported 820 passed and 6 existing ignored tests, and UI typecheck, lint, and all 84 tests passed. No full integration check or Docker suite was run.

## Remaining work

`reserve_udp_addr_pair` still serves the client loopback and reconnect fixtures. These tests need a discoverable client-local UDP address and verify its ownership across reconnects. `ClientArgs` supplies a bind address to `client::run`. These fixtures need a supported way to discover or supply the live bound client socket before the paired helper can be removed safely. Its listener callers remain unconverted, so this change is incomplete even if the current tests pass.

## Evidence

The complete setup output and exit status, failing-first runtime witnesses, focused regressions, both sets of twenty package iterations, the failed structure-compatibility check, and the final passing self-check are retained as separate logs and exit files. The corrected package executables are identified by their SHA-256 hashes.

## Outcome

Executable spawn recovery and the single-address listener fixtures are verified. The paired client fixtures still need a live socket/address contract, so the records remain in progress and the helper migration is not complete.

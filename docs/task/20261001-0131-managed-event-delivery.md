# Managed event delivery

- **status**: completed
- **priority**: P1
- **owner**: (assigned)
- **createdAt**: 2026-10-01 01:31

## Description

Deliver managed changes promptly through an authenticated bounded event stream while periodic pulls guarantee convergence during stream outages. Preserve cursor equality semantics, serialized application, and enrollment ownership.

## ActiveForm

Implementing and verifying managed event delivery.

## Dependencies

- **blocked by**: none
- **blocks**: none

## Notes

Investigation and proposal are recorded in the matching plan. Preparation completed successfully. Acceptance requires delivery/parser/recovery tests, managed stream and periodic scenarios, and the complete Rust and frontend self-check.

The initial delivery regression failed because the periodic-only loop never opened the event stream. A test-support mutex initially remained live across an await; limiting its lexical scope corrected that compilation failure before the runtime regression was observed. The mock regression independently observed 404 instead of the required authenticated endpoint response. The parser, coalesced notifications and reconnect loop now pass the focused tests. Review strengthened the live-stream regression to separate event delivery from startup convergence and the protocol rejection regression to prohibit reconnect convergence from hiding a spurious fetch.

## Acceptance results

- Preparation: frozen dependency installation and production frontend build passed.
- The initial live event delivery regression failed with `condition was not reached: Elapsed(())` and exit status 101 before the event loop was implemented. Its full execution output is retained separately from the repository. The mock endpoint regression returned 404 instead of 401 before implementation.
- `cargo test -p nsp node_sse_delivery --locked`: 5 passed, covering fragmented and multiline frames, exact frame bounds and closed data shapes, protocol disconnection without fetching, equal-cursor suppression, a 20-event burst bounded to two fetches, minimum 250-millisecond spacing, serialized processing and exactly one subsequent fetch for an in-flight notification.
- `cargo test -p nsp node_sse_recovery --locked`: 3 passed, covering reconnect convergence despite remembered equal cursors and no announcement, periodic delivery under stream authentication rejection, unchanged persisted enrollment columns, and refusal to contact a cross-origin redirect target. The managed HTTP scenario asserts that local business writes remain locked after stream authentication rejection.
- Mock stream tests: 4 passed with zero skips, repeated successfully. They cover authentication, initial announcement, emission, stalling, dropping and rejection.
- `cargo fmt --all -- --check`, workspace Clippy with warnings denied, and locked workspace tests with all features passed. Workspace tests reported 824 passed and 6 existing ignored tests; no new tests are ignored.
- Frontend typecheck and lint passed; frontend tests reported 84 passed across 16 files.
- Known request counts and duration values calibrate measurement assertions; moving request counts are settled and read twice. Executed test binaries and source files have retained SHA-256 identities.

## Remaining verification

Implementation and local verification are complete. The isolated managed Docker scenarios still need execution through `E2E_MODE=managed bun run tests/e2e/src/runner.ts`. They assert prompt delivery before the deliberately long periodic deadline and periodic delivery with the stream rejected, including the HTTP write lock. No Docker suite or real-center latency measurement was run locally.

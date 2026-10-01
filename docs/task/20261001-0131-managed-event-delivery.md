# Managed event delivery

- **status**: in_progress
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

The initial delivery regression failed because the periodic-only loop never opened the event stream. A test-support mutex initially remained live across an await; limiting its lexical scope corrected that compilation failure before the runtime regression was observed. The mock regression independently observed 404 instead of the required authenticated endpoint response. The parser, coalesced notifications and reconnect loop now pass the focused tests. The live-stream regression asserts delivery after startup convergence has settled. The protocol rejection regression asserts that malformed frames neither dispatch a cursor nor trigger a fetch while reconnect attempts are rejected.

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

Implementation is present; managed acceptance remains pending. The isolated managed Docker scenarios still need execution through `E2E_MODE=managed bun run tests/e2e/src/runner.ts`. They assert prompt delivery before the deliberately long periodic deadline and periodic delivery with the stream rejected, including the HTTP write lock. No Docker suite or real-center latency measurement was run locally.

## Failed managed measurement

The managed command `E2E_MODE=managed bun run tests/e2e/src/runner.ts` on source commit `48f1f0df848a0129f79fc1890f002e975c8d43e2` exited 1: 10 executed tests, 9 passed, 1 failed, 81 assertions and zero executed skips. The three traffic scenarios ran first and included node restarts. The prompt-delivery test then rejected its stale original-startup deadline before publishing a measured snapshot. Its expected timestamp was below 1790819901279 and the observed timestamp was 1790819948366. Timely event acceptance was not established. TLS initialization and periodic delivery under stream authentication rejection passed.

The retained complete measurement log has SHA-256 `f5fc61dfff50c80ff6d9b7440a6a3516fa33b508f8fccad4a9ea22d92363c58e`; its JUnit inventory has SHA-256 `94d9359afe2f7508c2f57dc8bf14ff010ecf01ae3b690e543e6f6bab00512e43`. The executed companion identified in that log has SHA-256 `544f126a103dfe84fed37894823b5bbeff3632aae46112844fc530db67109f33`. This failed measurement is not repository acceptance.

## Current observation design

Retain previous capture history and establish a new lifecycle explicitly after preceding managed work. Record the monotonic clock before starting the stopped node and verify its actual configured interval. That start-call time plus the interval is a conservative lower bound for the next periodic deadline, since the node cannot create its timer before being started. Reject streams during initial startup, then connect a stalled stream and acknowledge a unique cursor through the production configuration loop. Check stream generation, stable capture counts and unfinished-work count before publishing. During the measurement, require an unchanged stream generation, exactly one new fetch carrying the acknowledged cursor, two duration readings and completion before the independently bounded periodic deadline. A fresh isolated managed inventory is still required.

The desired change is first published with stream announcements stalled. The user must remain absent and the settled capture count must remain unchanged before the explicit notification is emitted. This negative control excludes delivery without the event within the independently verified periodic window. The delivery budget includes publication and the negative-control observation; the timely bound is unchanged.

## Current local verification

Executable source commit `fa761094f129d21d1a7c08b70dd8ec0e241abc92` passed the complete foreground self-check with exit status 0: formatting, workspace Clippy with warnings denied, locked all-feature workspace tests, frontend typecheck, lint and tests. Rust reported 824 passed, zero failed and 6 existing ignored tests. Frontend tests reported 84 passed across 16 files. Focused delivery and recovery commands reported 5 and 3 passed respectively, both with exit status 0.

The mock and observation helper checks passed repeatedly; the committed source reported 5 passed, zero failed and 33 assertions across two files. They cover an expired original timer phase, a current lifecycle after earlier captures and stream connections, rejection of unsettled captures or changed connections, and invalid observation metadata. The managed scenario bundle compiled successfully; compilation does not execute the node scenario or establish timely delivery.

The prompt-delivery source has SHA-256 `4e58eac4b414b2095c19cd43f336c75e1e49b16dc9561884c4df062a5326c3a6`. The focused Rust test executable has SHA-256 `64e07f5d66c05d8ac9c6aa6eb0834ad614dad4d1d9866c179d832b482f9c4529`; the all-feature executable has SHA-256 `a74f634299d59ae02c5c9d2053ddc6355391c2e816611dc1b91b54e924065eaf`. The executed Bun binary is version 1.4.2 with SHA-256 `a83d263767d839e4d2649ca8e35d07159c7afc99afdc96d731ced29e056dda0c`.

Changed paths for this correction are the matching plan and task records, `tests/e2e/mock-control/server.ts`, `tests/e2e/mock-control/server.test.ts`, `tests/e2e/src/14-control-center.test.ts`, `tests/e2e/src/lib/managed-event-window.ts` and `tests/e2e/src/lib/managed-event-window.test.ts`. Other managed scenarios retain their traffic, packet, authentication and ownership assertions. Publication, retry, restart and reset baselines use current capture counts or cursor acknowledgments; none uses an original startup timestamp as a future deadline.

Acceptance remains pending a fresh isolated managed run of `E2E_MODE=managed bun run tests/e2e/src/runner.ts`. The failed inventory is retained as initial evidence, and the records remain in progress until the corrected managed inventory passes. Shared index and changelog entries remain unchanged.

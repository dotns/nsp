# Managed event delivery

- **status**: completed
- **priority**: P1
- **owner**: (assigned)
- **createdAt**: 2026-10-01 01:31
- **completedAt**: 2026-10-01 03:50

## Description

Deliver managed changes promptly through an authenticated bounded event stream while periodic pulls guarantee convergence during stream outages. Preserve cursor equality semantics, serialized application, and enrollment ownership.

## ActiveForm

Implemented and verified preservation of pending managed notifications and isolated redirect recovery.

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

The isolated managed inventory passed through `E2E_MODE=managed bun run tests/e2e/src/runner.ts`, including prompt delivery before the deliberately long periodic deadline and periodic delivery with the stream rejected and the HTTP write lock preserved. Repository-wide full-check acceptance remains outstanding. No additional Docker suite or real-center latency measurement was run locally.

## Failed managed measurement

The managed command `E2E_MODE=managed bun run tests/e2e/src/runner.ts` on source commit `48f1f0df848a0129f79fc1890f002e975c8d43e2` exited 1: 10 executed tests, 9 passed, 1 failed, 81 assertions and zero executed skips. The three traffic scenarios ran first and included node restarts. The prompt-delivery test then rejected its stale original-startup deadline before publishing a measured snapshot. Its expected timestamp was below 1790819901279 and the observed timestamp was 1790819948366. Timely event acceptance was not established. TLS initialization and periodic delivery under stream authentication rejection passed.

The retained complete measurement log has SHA-256 `f5fc61dfff50c80ff6d9b7440a6a3516fa33b508f8fccad4a9ea22d92363c58e`; its JUnit inventory has SHA-256 `94d9359afe2f7508c2f57dc8bf14ff010ecf01ae3b690e543e6f6bab00512e43`. The executed companion identified in that log has SHA-256 `544f126a103dfe84fed37894823b5bbeff3632aae46112844fc530db67109f33`. This failed measurement is not repository acceptance.

## Current observation design

Retain previous capture history and establish a new lifecycle explicitly after preceding managed work. Record the monotonic clock before starting the stopped node and verify its actual configured interval. That start-call time plus the interval is a conservative lower bound for the next periodic deadline, since the node cannot create its timer before being started. Reject streams during initial startup, then connect a stalled stream and acknowledge a unique cursor through the production configuration loop. Check stream generation, stable capture counts and unfinished-work count before publishing. During the measurement, require an unchanged stream generation, exactly one new fetch carrying the acknowledged cursor, two duration readings and completion before the independently bounded periodic deadline. The successful isolated managed inventory verifies these properties.

The desired change is first published with stream announcements stalled. The user must remain absent and the settled capture count must remain unchanged before the explicit notification is emitted. This negative control excludes delivery without the event within the independently verified periodic window. The delivery budget includes publication and the negative-control observation; the timely bound is unchanged.

## Current local verification

Executable source commit `fa761094f129d21d1a7c08b70dd8ec0e241abc92` passed the complete foreground self-check with exit status 0: formatting, workspace Clippy with warnings denied, locked all-feature workspace tests, frontend typecheck, lint and tests. Rust reported 824 passed, zero failed and 6 existing ignored tests. Frontend tests reported 84 passed across 16 files. Focused delivery and recovery commands reported 5 and 3 passed respectively, both with exit status 0.

The mock and observation helper checks passed repeatedly; the committed source reported 5 passed, zero failed and 33 assertions across two files. They cover an expired original timer phase, a current lifecycle after earlier captures and stream connections, rejection of unsettled captures or changed connections, and invalid observation metadata. The managed scenario bundle compiled successfully; compilation does not execute the node scenario or establish timely delivery.

The prompt-delivery source has SHA-256 `4e58eac4b414b2095c19cd43f336c75e1e49b16dc9561884c4df062a5326c3a6`. The focused Rust test executable has SHA-256 `64e07f5d66c05d8ac9c6aa6eb0834ad614dad4d1d9866c179d832b482f9c4529`; the all-feature executable has SHA-256 `a74f634299d59ae02c5c9d2053ddc6355391c2e816611dc1b91b54e924065eaf`. The executed Bun binary is version 1.4.2 with SHA-256 `a83d263767d839e4d2649ca8e35d07159c7afc99afdc96d731ced29e056dda0c`.

Changed paths for this correction are the matching plan and task records, `tests/e2e/mock-control/server.ts`, `tests/e2e/mock-control/server.test.ts`, `tests/e2e/src/14-control-center.test.ts`, `tests/e2e/src/lib/managed-event-window.ts` and `tests/e2e/src/lib/managed-event-window.test.ts`. Other managed scenarios retain their traffic, packet, authentication and ownership assertions. Publication, retry, restart and reset baselines use current capture counts or cursor acknowledgments; none uses an original startup timestamp as a future deadline.

The earlier corrected isolated managed inventory passed on `d140cb096b78ab43c57b127a4825f5d3963faf7b`; it does not cover the subsequent notification correction. The failed inventory is retained as initial evidence. Shared index and changelog entries remain unchanged.

## Successful managed measurement

`E2E_MODE=managed bun run tests/e2e/src/runner.ts` on source commit `d140cb096b78ab43c57b127a4825f5d3963faf7b` exited 0. The preserved JUnit inventory reports 10 executed tests across two files, 89 assertions, zero failures and zero executed skips. All three managed traffic scenarios and all seven control scenarios passed.

With a 30,000-millisecond periodic interval, event delivery readings were 504.061571 and 504.403544 milliseconds. The stream generation remained 3 with one active connection; configuration captures advanced from 19 to 20. Completion at monotonic time 76507.920473 preceded the independently bounded periodic deadline 99277.571682. The negative control excluded delivery without notification, and the fetch used the acknowledged cursor. Periodic delivery under stream authentication rejection also passed while preserving enrollment ownership and refusal of local business writes.

The successful measurement log has SHA-256 `3d86a1cfc377a91ceed2b1bf5c1847e2166a302d13e6eee81222a7f718a27ff9`; its preserved JUnit inventory has SHA-256 `f938a5b7d2fd8d8c3da20993ec52468a7ca2dcc2d629c9dd5ae7f3a26e9f3046`. The initial failed measurement and failing-first regression evidence remain retained. This successful managed inventory completed acceptance records for the earlier implementation; it does not establish acceptance by the repository-wide full check, which has not yet accepted this candidate. That completion update changed only these two records; the subsequent notification correction below changes executable sources.

The completion update passed the prescribed complete local self-check with exit status 0: formatting, workspace Clippy with warnings denied, locked all-feature workspace tests, frontend typecheck, lint and tests. Rust reported 824 passed, zero failed and 6 existing ignored tests; frontend tests reported 84 passed across 16 files. This local result remains distinct from repository-wide full-check acceptance.

## Pending notification preservation and isolated redirect verification

A latest-cursor slot lost a differing pending announcement when a later duplicate equaled the processed cursor or the held response cursor. The idle regression stayed at `already-processed` with no additional fetch; the in-flight regression stayed at `fetch-result` after only one additional fetch. Both assertions failed with exit status 101 after being moved into the existing control test module. The original failing-first stream evidence and earlier failed and successful managed inventories remain retained.

Pending notifications now retain at most two distinct opaque cursor values. Two distinct values preserve evidence of a difference from any single authoritative cursor without ordering cursors or allocating an unbounded queue. Duplicate announcements cannot replace that evidence. Pending state and the watch version are consumed together immediately before a serialized fetch while holding the watch read guard, so a concurrent writer cannot slip between clearing the state and consuming its version. Notifications during a fetch remain available after the authoritative response. Minimum fetch spacing, periodic pulling and reconnect generation convergence are unchanged.

The in-flight regression observes exactly two parsed announcements through a monotonically incremented consumption counter before releasing the held response. Its positive control, processed-cursor checks, applied-user checks and exact additional fetch count remain intact. The idle case requires one additional fetch; the in-flight case requires two, including the held fetch. No timing sleep substitutes for the consumption witness.

The redirect receiving-endpoint control previously constructed its first reqwest client without initializing the required TLS provider. Its standalone witness failed with `No provider set` and exit status 101. The test now installs the provider before its first request, retaining the known unauthenticated receiving-endpoint control and assertions that a redirect forwards neither a request nor a bearer. This corrects test initialization; it does not establish any production credential-forwarding defect.

Notification audit covered the announcement writer, reconnect-generation writer, channel construction, duplicate comparisons, watch reads and pre-fetch consumption in `control.rs` and `control/events.rs`. The shared pending state fixes both idle and in-flight loss boundaries; generation changes remain independent of cursor equality. Other processed-cursor uses validate authoritative responses or persist/report acknowledged state and do not coalesce announcements. TLS audit covered both control client builders and the direct redirect request, enrollment's builder and test initialization, production startup, managed-policy setup and TLS builders. Only the direct redirect request required correction. Outside this change, the split source client receives provider initialization from startup or its explicit test helper; DNS TLS tests initialize explicitly, and QUIC and static-certificate code initialize or supply a provider. These sites remain unchanged.

This correction changes production notification state in `crates/nsp/src/control.rs` and `crates/nsp/src/control/events.rs`, in addition to regression tests and these two records. The successful managed inventory on `d140cb096b78ab43c57b127a4825f5d3963faf7b` covers the earlier executable sources. The corrected notification implementation passed its isolated managed measurement on `70b815b6d7716ad446af91dbef67f63667e7193d`; repository-wide full-check acceptance remains separate and outstanding.

## Notification correction validation

The committed executable sources at `f691bdf3715aa1e1fd0626c9f7f03b1451bd1272` passed the complete foreground self-check with exit status 0. Formatting and workspace Clippy with warnings denied passed; locked all-feature Rust tests reported 827 passed, zero failed and 6 existing ignored tests. Frontend typecheck and lint passed, and tests reported 84 passed across 16 files.

Both pending-change regressions passed twice, with exact additional fetch counts of one and two and durable applied state verified. The isolated redirect witness and the original cross-origin recovery test each passed twice in fresh processes selecting exactly one test. Delivery and recovery selections reported 5 and 3 passed respectively, both with exit status 0. An intermediate compilation failure from a remaining reference to the old cursor field was corrected by replacing that instrumentation with the direct parsed-announcement counter; its output remains retained separately from behavioral failures.

The notification correction source SHA-256 values are `2dcf3ab64c17c43900d87006a9862ba5f36383b3b109ee9155adbc15c5e41ea1` for `control.rs` and `6a507cbca43cfa8ea5abaa1e5a326869684ac09e63a831922f1bd31ea8e84ed2` for `control/events.rs`. The executed focused test binary has SHA-256 `4cd91feca6652cbbe933d638b76efaefc032c16f8658112eb70b10a30ceff033` and the all-feature binary has SHA-256 `7f579140d7189a1c48dfc19f19ff3bf952a94db9170def82aebb7d0dd03a0150`. All command logs and actual exits remain retained. The isolated managed run of `E2E_MODE=managed bun run tests/e2e/src/runner.ts` passed for this production correction on `70b815b6d7716ad446af91dbef67f63667e7193d`; no additional Docker suite was run locally.

## Corrected notification source measurement

`E2E_MODE=managed bun run tests/e2e/src/runner.ts` on source commit `70b815b6d7716ad446af91dbef67f63667e7193d` exited 0. The preserved JUnit inventory reports 10 executed tests across two files, 89 assertions, zero failures and zero executed skips. All three managed traffic scenarios and all seven control scenarios passed, including the negative publication control, prompt event delivery, periodic delivery under stream authentication rejection with ownership and local write refusal preserved, and durable recovery.

Under a 30,000-millisecond periodic interval, event delivery readings were 503.012118 and 503.395123 milliseconds. Stream generation remained 3 with one active stream; configuration captures advanced from 18 to 19. Completion at monotonic time 74396.427897 preceded the conservative periodic deadline 97313.290275. These results cover the corrected pending-notification implementation; older inventories remain associated with their original source commits.

The corrected-source measurement log has SHA-256 `3caa5854e9d9ad11127e80c5ab11075fcacfb7ef07207b2684b64dea59c989fb`; the preserved JUnit inventory has SHA-256 `341c56178a5a4a9b834532007ec9a6b163b90696536e77b9807fcc4b53e17de6`. Counts and hashes were independently verified from the durable copies. The implementation records are complete. Repository-wide full-check acceptance remains separate and outstanding. Original failing-first evidence, both corrections, regression passes and the notification/TLS audit remain retained. Executable sources are unchanged from the measured commit; only the two implementation records change, and the measurement does not require repetition.

The completed records passed a fresh complete local self-check with exit status 0: formatting, workspace Clippy with warnings denied, locked all-feature workspace tests, frontend typecheck, lint and tests. Rust reported 827 passed, zero failed and 6 existing ignored tests; frontend tests reported 84 passed across 16 files. The focused pending-notification and isolated redirect runs above are retained prior executions, not fresh focused runs. Repository-wide full-check acceptance remains outstanding.

# Managed event delivery

- **status**: in_progress
- **createdAt**: 2026-10-01 01:31
- **approvedAt**: 2026-10-01 01:31
- **relatedTask**: 20261001-0131-managed-event-delivery

## Context

Configuration fetch and application currently run on a periodic timer in `control.rs`. The HTTP client has a finite request timeout and refuses redirects. Durable processing exposes the last processed cursor.

## Proposal

Add a bounded incremental SSE parser and a separate long-lived authenticated HTTP client with the same transport rules. Coalesce notifications through a latest-value channel, retain reconnect generation independently of the cursor, and use one rate-limited fetch/apply loop with an independent periodic timer. Reconnect with capped exponential jitter and always request convergence after a successful connection. Extend the controllable center and managed acceptance scenarios.

## Risks

Notifications received during fetch must survive until the next serialized iteration. Stream authentication errors must never mutate enrollment or ownership. Stream frames must be rejected before dispatch when oversized or malformed.

## Scope

Control implementation and its tests, mock stream controls, managed end-to-end scenarios, control documentation, and dedicated tracking records.

## Alternatives

Polling alone cannot provide prompt delivery. Independent event-driven fetches would permit overlapping application and are excluded.

## Results

The authenticated incremental event client and serialized periodic/event loop are implemented without dependency changes. Fetches have a minimum 250-millisecond spacing. Reconnect delays grow exponentially with jitter and cap at 30 seconds; successful connections request convergence independently of cursor notifications. Stream errors cannot update enrollment.

Focused delivery and recovery tests, repeated mock tests, and the complete Rust/frontend self-check passed. Source and executable identities are retained with verification output. The isolated managed Docker acceptance remains required before integration; its scenarios are implemented with a 30-second periodic interval. The shared publication helper retains its processed-cursor assertion with a longer allowance covering the new periodic floor and status delivery.

## Failed managed measurement

The managed command `E2E_MODE=managed bun run tests/e2e/src/runner.ts` on source commit `48f1f0df848a0129f79fc1890f002e975c8d43e2` exited 1: 10 executed tests, 9 passed, 1 failed, 81 assertions and zero executed skips. The three traffic scenarios ran first and included node restarts. The prompt-delivery test then rejected its stale original-startup deadline before publishing a measured snapshot. Its expected timestamp was below 1790819901279 and the observed timestamp was 1790819948366. Timely event acceptance was not established. TLS initialization and periodic delivery under stream authentication rejection passed.

The retained complete measurement log has SHA-256 `f5fc61dfff50c80ff6d9b7440a6a3516fa33b508f8fccad4a9ea22d92363c58e`; its JUnit inventory has SHA-256 `94d9359afe2f7508c2f57dc8bf14ff010ecf01ae3b690e543e6f6bab00512e43`. The executed companion identified in that log has SHA-256 `544f126a103dfe84fed37894823b5bbeff3632aae46112844fc530db67109f33`. This failed measurement is not repository acceptance.

## Current observation design

Retain previous capture history and establish a new lifecycle explicitly after preceding managed work. Record the monotonic clock before starting the stopped node and verify its actual configured interval. That start-call time plus the interval is a conservative lower bound for the next periodic deadline, since the node cannot create its timer before being started. Reject streams during initial startup, then connect a stalled stream and acknowledge a unique cursor through the production configuration loop. Check stream generation, stable capture counts and unfinished-work count before publishing. During the measurement, require an unchanged stream generation, exactly one new fetch carrying the acknowledged cursor, two duration readings and completion before the independently bounded periodic deadline. A fresh isolated managed inventory is still required.

The desired change is first published with stream announcements stalled. The user must remain absent and the settled capture count must remain unchanged before the explicit notification is emitted. This negative control excludes delivery without the event within the independently verified periodic window. The delivery budget includes publication and the negative-control observation; the timely bound is unchanged.

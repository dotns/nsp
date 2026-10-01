# Managed event delivery

- **status**: completed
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

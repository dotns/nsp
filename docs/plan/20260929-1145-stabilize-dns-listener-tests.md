# Stabilize DNS listener tests

- **status**: completed
- **createdAt**: 2026-09-29 11:45
- **approvedAt**: 2026-09-29 11:45

## Context

The test port helper releases a UDP-only probe before the DNS driver binds UDP and TCP. Concurrent tests can claim that port, and TCP may already be occupied when the probe succeeds. A successful DNS request can therefore return a server error before its persistence assertions run.

## Proposal

Serialize tests that create real DNS listeners with a shared async mutex. Probe both protocols when choosing a port. Add a focused TCP-only occupancy test before changing the helper. Keep request assertions intact and retry successful listener startup only for a reported address-in-use bind error, with a fixed attempt limit.

## Risks

A port can still be claimed by another process after the probes release it. Successful listener setup therefore retries only a reported address-in-use bind error, up to ten choices. Other errors fail immediately.

## Scope

Only the DNS API test module and its tracking records change.

## Alternatives

Keeping probe sockets open until the driver binds would block the driver itself. Serializing the tests and retrying the narrow remaining race preserves real socket behavior.

## Verification

The TCP-only occupancy test failed before the chooser change and passed afterward. The DNS API suite passed 50 of 50 repeated runs after the change. Formatting, Clippy, Rust workspace tests, UI type checking, linting, and UI tests passed.

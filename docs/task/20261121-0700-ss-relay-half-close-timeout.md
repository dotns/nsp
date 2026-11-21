# 20261121-0700-ss-relay-half-close-timeout Time out the half-closed phase of the SS TCP relay

- **status**: completed
- **priority**: P2
- **owner**: main/2026-11-21
- **createdAt**: 2026-11-21 07:00

## Description

On the OL nodes nsp held thousands of relay sockets: 139.159.224.238 after
21 days had 12.2k, 5.8k TCP in FIN-WAIT-2 (5.7k to targets on :443) and as
many client sockets already closed. `MarkedTcpServerClient::relay` copies
with `copy_encrypted_bidirectional`: on EOF from one side it shuts down the
write half towards the other and reads from it until it closes. A target
that acknowledges the FIN but never closes keeps the relay task and both
sockets forever; the kernel times out FIN-WAIT-2 only for orphaned sockets.

Once a relay side has been shut down for writing, end the relay when that
side delivers nothing for 60 s (Linux's default for orphaned FIN-WAIT-2).
Relays with both halves open keep running however idle they are.

Acceptance: a target that never closes after the client left ends the relay
after the timeout; a half-closed relay keeps running while data flows; an
idle relay with both halves open is kept.

## ActiveForm

Timing out the half-closed phase of the SS TCP relay

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

- complete: New half_close::HalfCloseIdle wraps both relay sides in MarkedTcpServerClient::relay (60 s, HALF_CLOSED_IDLE_TIMEOUT). a_target_that_never_closes_after_the_client_left_ends_the_relay failed with a passthrough wrapper and passes now; the half-closed-with-data and both-halves-idle tests pass; ss-driver and nsp suites, clippy -D warnings and fmt pass.

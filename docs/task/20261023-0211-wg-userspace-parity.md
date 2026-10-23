# 20261023-0211-wg-userspace-parity Give the userspace WireGuard backend the newv node features

- **status**: in_progress
- **priority**: P1
- **owner**: main/2026-10-23-userspace
- **createdAt**: 2026-10-23 02:11

## Description

The userspace WireGuard backend cannot carry a newv port. It refuses
secondary interface addresses, so the DNS forwarder cannot bind 22.0.0.2,
and rate caps are switched off for it.

Acceptance:

- The userspace backend adds and removes secondary addresses, and the DNS
  forwarder starts on it with 22.0.0.1 and 22.0.0.2.
- Rate caps are installed on the TUN device and hold the peer rate in a
  live test.
- A newv port runs on the userspace backend without feature loss, and
  its load is compared with newv and kernel ports in the same daily window.

## ActiveForm

Giving the userspace WireGuard backend the newv node features

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

Plan: `docs/plan/20261023-0211-wg-userspace-parity.md`.

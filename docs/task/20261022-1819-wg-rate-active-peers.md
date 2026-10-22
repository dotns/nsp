# 20261022-1819-wg-rate-active-peers Rate-limit only active WireGuard peers in tc

- **status**: completed
- **priority**: P0
- **owner**: main/2026-10-22-newv
- **createdAt**: 2026-10-22 18:19

## Description

The WireGuard driver installs tc classes and u32 filters for every peer with
a rate, active or not. A newv port holds about 1800 peers with 85-185
online; 3600 linearly matched filters slow every packet, and every apply
handles the whole set. newv's `user_manage.py` only shaped peers online
(handshake within 120 s) and removed the shaping when they went offline.

Acceptance:

- tc holds classes only for rated peers with a handshake in the last 180 s.
- A peer that becomes active or idle gets or loses its classes within about
  10 s.
- Peers without a rate, and the stored rates, are unaffected.

## ActiveForm

Rate-limiting only active WireGuard peers

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

Plan: `docs/plan/20261022-1819-wg-rate-active-peers.md`.

- complete: Active-only shaping and 10 s refresher in crates/wg-driver/src/lib.rs with tests; wg-driver, nsp, api suites and workspace clippy pass.

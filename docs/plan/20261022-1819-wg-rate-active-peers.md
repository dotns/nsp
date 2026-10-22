# 20261022-1819-wg-rate-active-peers Rate-limit only active WireGuard peers in tc

- **status**: completed
- **createdAt**: 2026-10-22 18:19
- **approvedAt**: 2026-10-22 18:19
- **relatedTask**: 20261022-1819-wg-rate-active-peers

## Context

- `build_wg_tc_desired_set_locked` turns every row with `rate_kbps > 0`
  into an egress class on the WireGuard device and an ingress class on its
  ifb, each with a u32 filter. u32 filters are matched in order, so every
  packet walks up to one filter per rated peer.
- `apply_wg_tc_desired_locked` runs on peer add, removal and rate change;
  with changed-only tc it still handles the whole set in memory.
- On 156.146.56.201, newv ports hold about 1800 pushed peers each, 85-185
  online. newv shaped (when enabled) only peers with a handshake in the
  last 120 s, checking every 10 s.

## Proposal

1. Active peer: last handshake (backend stats) younger than 180 s.
2. The desired tc set holds only rated active peers. If the backend stats
   cannot be read, all rated peers are kept, as before.
3. A refresher task, started and stopped with the traffic sampler, checks
   every 10 s whether the rated active set changed since the last apply and
   applies when it did. It holds the driver weakly.
4. Stored rates, the API and the UI are unchanged; a rate shows effect once
   its peer is active.

Tests first: desired set excludes rated idle peers and includes active
ones; the refresher applies on a change and not otherwise; existing rate
tests give their peers a recent handshake.

## Risks

- A peer that just connected is unshaped until the next check (at most
  about 10 s), as with newv.
- Keepalives keep a peer active, as they kept it online for newv.

## Scope

`crates/wg-driver/src/lib.rs` and its tests (including
`tests/rate_tc_desired.rs`), docs.

## Annotations

- 2026-10-22 18:19: approved by the user, who proposed shaping only active peers.
- 2026-10-22: implemented; a driver that is not started (no live stats) shapes every rated peer, as before.

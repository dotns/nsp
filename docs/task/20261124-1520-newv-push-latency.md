# 20261124-1520-newv-push-latency Answer newv pushes without reading every peer

- **status**: completed
- **priority**: P1
- **owner**: main/2026-11-24
- **createdAt**: 2026-11-24 15:20

## Description

On hk-4 (userspace WireGuard, ~3000 newv users per instance) newv kept
reporting `add_peer` failures after 88fca1fc. A capture of the push port on
2026-11-24 15:07-15:10 UTC showed newv opening about 130 connections in a
few seconds per instance; nsp answered one push per ~1 s, serialized by the
push lock, and newv closed most connections after 5-10 s without an answer
(19922: 131 requests, 11 answers, no error responses). The requests left
waiting were dropped, so those users got no peer.

Each push read every peer (`list_peers`: all rows, backend stats and the
traffic totals), `add_user_peer` reread every peer for the tc desired set and
the traffic totals for the new peer's view, and `remove_user` listed every
peer again. Thousands of rows per read cost ~1 s on a runtime kept busy by
the userspace WireGuard workers (the same query takes 35 ms from sqlite3).

The push reads only the user's peers and the address's holder (indexed),
the tc desired set reads only rated peers (it only shapes those), and the
new peer's view skips the traffic totals (a new id has none).

Acceptance: push latency with 3000 users on a busy runtime drops by an
order of magnitude; behaviour and the existing tests are unchanged.

## ActiveForm

Answering newv pushes without reading every peer

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

- complete: push.rs apply_add/remove_user use WgRepo::list_by_user and the new get_by_allowed_ip; wg-driver apply_wg_tc_desired_locked and refresh_rate_caps read the new WgRepo::list_rated; add_user_peer builds the new peer's view without traffic totals. push_latency_with_thousands_of_peers_on_a_busy_runtime (ignored measurement): avg 46 ms -> 0.79 ms. A holder without a user is still refused as foreign (new tests for ownerless and other-module holders). nsp, nsp-db, nsp-wg-driver tests (396), workspace clippy -D warnings and fmt pass.

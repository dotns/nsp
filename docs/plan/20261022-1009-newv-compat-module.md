# 20261022-1009-newv-compat-module Serve the newv node contract from nsp as an optional module

- **status**: completed
- **createdAt**: 2026-10-22 10:09
- **approvedAt**: 2026-10-22 13:30
- **relatedTask**: 20261022-1009-newv-compat-module

## Context

newv WireGuard nodes are driven by a central backend that owns users,
client addresses and expiry, and calls each node by host and port. The
contract, read from a running container (deploy repository,
`docs/newv-migration.md`):

- Backend to node, `httpService` on container port 45996, plain HTTP,
  confirmed by capture and by probing an empty port on 2026-10-22:
  - `POST /api/add_peer`, JSON
    `{"public_key": "<base64>", "allow_ip": "22.x.x.x/32", "expire_time": <unix>}`.
  - `POST /api/del_peer`, JSON `{"public_key": "<base64>"}`; an unknown key
    still answers success.
  - The `Authorization` header carries the shared key verbatim (no JWT).
  - Every answer is HTTP 200 with `{"code", "msg", "data": {}}`: `200` with
    an empty `msg` on success; `1001` with the decoder's message for
    malformed JSON or a bad public key; `1003` "字段无效" for a missing or
    wrong `Authorization`; `1004` "时间已失效" when `expire_time` is not in
    the future.
  - `/api/verify_peer` answers 401 without a JWT and was never seen from
    the backend; it is not part of the contract nsp serves.
- Peers are short-lived: on one port 1804 stored peers against 140-215
  online users, each removed at `expire_time`. The server interface is
  `22.0.0.1/8`; peers carry no pre-shared key.
- Node to backend:
  - Online count: `POST REPORT_URL` every 60 s,
    `{"online": n, "route_id": "<ip>:<port>"}`, where `n` counts peers with
    a handshake in the last 120 s.
  - Line status: `PUT LINE_API_URL` every 10 s with header `APIKEY`,
    `{"endpoint": route_id, "check_status", "now_num": n, "bandwidth",
    "load"}`. `check_status` is a bitmask: 1 service down, 2 DNS failing,
    4 dedicated line down (relay lines only), 8 network unreachable.
    `bandwidth` is the WireGuard interface's transmit rate in Mbit/s,
    `load` the 15-minute load average. Recent values: `0` almost always,
    `2` and `8` occasionally.

nsp pieces this builds on:

- `WgDriver::add_user_peer` with an explicit address and no pre-shared key
  (`20261022-1000-wg-peer-explicit-address`).
- Users with `expires_at` and the expiry sweep (`crates/nsp/src/expiry.rs`),
  which removes an expired user's peers.
- Background tasks are spawned from `crates/nsp/src/main.rs` (expiry,
  backup, control); configuration sections live in
  `crates/core/src/config.rs` with `validate` checks and `NSP_*` overrides.
- Managed nodes own their users through nsp-center; local writes are
  refused there.

## Proposal

A module `crates/nsp/src/newv/`, off by default, kept as a supported
integration.

Configuration `[newv]`:

| Key | Meaning |
|---|---|
| `enabled` | default `false` |
| `listen` | listener address, default `0.0.0.0:45996` |
| `verify_key` | shared key compared with the `Authorization` header; required when enabled; env override |
| `allow_from` | source addresses or CIDRs allowed to call the listener; empty means any |
| `route_id` | reported line id, default `<domain>:<wireguard port>` |
| `report_url` | online-count URL; empty disables that report |
| `line_api_url`, `line_api_key` | line-status URL and `APIKEY`; empty URL disables that report |
| `dns_probe_name` | name resolved through the local DNS forwarder for the DNS bit, default `google.com` |
| `net_probes` | URLs probed for the network bit; set when none answers |
| `metrics_listen` | optional listener for the WireGuard exporter metrics |
| `metrics_allow_from` | source addresses or CIDRs allowed to scrape; empty means any |

Validation: enabling it with `control.enabled`, with WireGuard disabled, or
without a WireGuard subnet is an error.

Listener (its own axum listener, not the admin API):

- Check the source against `allow_from`, then compare `Authorization` with
  `verify_key` in constant time; a mismatch answers `1003`.
- `add_peer`: reject a malformed body or key with `1001` and an
  `expire_time` not in the future with `1004`. The user id is derived from
  the public key in a path-safe form. Create the user with
  `expires_at = expire_time` if absent, otherwise update `expires_at`;
  ensure one peer with that key, the given address and no pre-shared key,
  replacing it if the address changed.
- `del_peer`: delete the user if present; success either way.
- Answers keep the newv shape and codes, always with HTTP 200.
- Each request is applied under the driver's existing peer lock, so a
  push is all-or-nothing.

Reporters (one task):

- Online count every 60 s from the driver's peer handshakes.
- Line status every 10 s:
  - bit 1 when WireGuard is not running;
  - bit 2 when the DNS forwarder is enabled and failing;
  - bit 4 never (no relay);
  - bit 8 when none of `net_probes` answers.
  - `bandwidth` from the WireGuard interface's transmit counter.
  - `load` from `/proc/loadavg`.

Prometheus WireGuard exporter compatibility (optional, `metrics_listen`):
serve `GET /metrics` without authentication, gated by `metrics_allow_from`,
with the three families `prometheus_wireguard_exporter` 3.2.2 exposes and
the dashboards read: `wireguard_sent_bytes_total`,
`wireguard_received_bytes_total` (counters) and
`wireguard_latest_handshake_seconds` (gauge, the UNIX time of the last
handshake, `0` if none), each labelled `interface`, `public_key` (base64)
and `allowed_ips`. Values are read from the driver at scrape time. The
nsp `/metrics` endpoint is unchanged.

Cleanup: newv peers are short-lived, so users the module created
(`newv-` id prefix) are deleted once `expires_at` has passed; a sweep runs
every 10 minutes and wakes the reconciler.

Users created by the module are ordinary local users, so the admin UI
lists them and the existing expiry, rate and traffic features apply.

Tests first: configuration validation; key and allowlist rejection;
`add_peer` create, renew, address change, idempotent repeat and the
`1001`/`1003`/`1004` answers; `del_peer` of a known and an unknown key;
report bodies against a local HTTP stub.

Deployment (deploy repository, after this lands): role variables for the
section and publishing the listener on the host port the backend already
calls.

## Open questions

Resolved on 2026-10-22 by capture and probing (see Context). The production
keys stay in the deployment's vault.

## Risks

- Several thousand users per instance from short-lived peers: the user
  table, the expiry sweep and IPAM scans must stay cheap at that size;
  covered by a test at 5000 peers.
- The shared key travels in clear over plain HTTP, as in newv. Restrict
  the listener with `allow_from` to the backend's addresses; with an empty
  allowlist the key alone protects it.

## Scope

`crates/core/src/config.rs`, `crates/nsp/src/newv/` (listener, mapping,
reporters, exporter, cleanup), wiring in `crates/nsp/src/main.rs`, `nsp.example.toml`, a
`docs/newv.md` page, tests. No schema change.

## Alternatives

- A separate adapter program per instance: one more container per port and
  a two-call path through the admin API; rejected in favour of an
  in-process module.
- Accepting the pushes in nsp-center: rejected in the migration plan
  (address ownership, churn, backend retargeting).

## Annotations

- 2026-10-22: built into nsp as an optional module and kept long-term, by
  user decision.
- 2026-10-22: approved. Configuration (`enabled`, `route_id`, report URLs,
  `line_api_key`, probes; `NSP_NEWV`, `NSP_NEWV_LINE_API_KEY`), validation
  and both reporters are implemented (`crates/nsp/src/newv/`,
  `docs/newv.md`). `listen`, `verify_key` and `allow_from` arrive with the
  listener, which waits for the captured request format.
- 2026-10-22: scope extended, by user approval, with the WireGuard exporter
  compatibility listener and the cleanup of expired module users.
- 2026-10-22: completed. Listener, exporter metrics and sweep are in
  `crates/nsp/src/newv/{push,metrics}.rs`; `verify_peer` is not served.
  The deploy role variables are follow-up work in the deploy repository.
- 2026-10-22: the exporter lists only peers with a handshake in the last
  600 s, the set newv kept on its interface; with 100+ hosts the full set
  of pushed peers would multiply the series count about sevenfold.
- 2026-10-22: by user request, pushed peers get `newv.peer_rate_kbps`
  (default 30000 kbit/s, 0 unlimited) on push, and existing module peers are
  aligned to it at start. newv itself ran with `ENABLE_TC=False`.

# 20261022-1009-newv-compat-module Serve the newv node contract from nsp as an optional module

- **status**: implementing
- **createdAt**: 2026-10-22 10:09
- **approvedAt**: 2026-10-22 13:30
- **relatedTask**: 20261022-1009-newv-compat-module

## Context

newv WireGuard nodes are driven by a central backend that owns users,
client addresses and expiry, and calls each node by host and port. The
contract, read from a running container (deploy repository,
`docs/newv-migration.md`):

- Backend to node, `httpService` on container port 45996: `/api/add_peer`
  (`public_key`, `allow_ip`, `expire_time`), `/api/del_peer`,
  `/verify_peer`. Requests carry a JWT signed with a shared verify key
  (HMAC); responses use `{ code, msg, data }`. HTTP methods, the body
  encoding and the JWT claims are not confirmed.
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
| `verify_key` | shared JWT key; required when enabled; env override |
| `allow_from` | source addresses or CIDRs allowed to call the listener; empty means any |
| `route_id` | reported line id, default `<domain>:<wireguard port>` |
| `report_url` | online-count URL; empty disables that report |
| `line_api_url`, `line_api_key` | line-status URL and `APIKEY`; empty URL disables that report |
| `dns_probe_name` | name resolved through the local DNS forwarder for the DNS bit, default `google.com` |
| `net_probes` | URLs probed for the network bit; set when none answers |

Validation: enabling it with `control.enabled`, with WireGuard disabled, or
without a WireGuard subnet is an error.

Listener (its own axum listener, not the admin API):

- Check the source against `allow_from`, then verify the JWT with
  `verify_key`.
- `add_peer`: the user id is derived from the public key in a path-safe
  form. Create the user with `expires_at = expire_time` if absent,
  otherwise update `expires_at`; ensure one peer with that key, the given
  address and no pre-shared key, replacing it if the address changed.
- `del_peer`: delete the user.
- `verify_peer`: report whether an unexpired user exists for the key.
- Responses in the newv `{ code, msg, data }` shape with the newv codes.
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

Users created by the module are ordinary local users, so the admin UI
lists them and the existing expiry, rate and traffic features apply.

Tests first: configuration validation; JWT and allowlist rejection;
`add_peer` create, renew, address change and idempotent repeat;
`del_peer`; `verify_peer` before and after expiry; report bodies against a
local HTTP stub.

Deployment (deploy repository, after this lands): role variables for the
section and publishing the listener on the host port the backend already
calls.

## Open questions (block implementation of the listener)

1. Capture of real `add_peer` and `del_peer` requests, or the contract from
   the backend's owner: method, body encoding, where the JWT travels, its
   claims (`key` appears among the field names), and the response codes
   the backend checks. Capturing them means a short packet capture on the
   newv host port; it holds live keys and needs approval.
2. Whether `verify_peer` is still called, and with what.
3. The production verify key and line API key (not read from the host).

## Risks

- A wrong guess at the request format fails every push; hence the capture
  before the listener is built. The reporters and configuration do not
  depend on it.
- Several thousand users per instance from short-lived peers: the user
  table, the expiry sweep and IPAM scans must stay cheap at that size;
  covered by a test at 5000 peers.
- The listener is reachable from the backend's addresses only through
  `allow_from` and the JWT; with an empty allowlist the JWT alone
  protects it, as in newv.

## Scope

`crates/core/src/config.rs`, `crates/nsp/src/newv/` (listener, mapping,
reporters), wiring in `crates/nsp/src/main.rs`, `nsp.example.toml`, a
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

# 20261022-1000-wg-peer-explicit-address Add WireGuard user peers with a caller-supplied address and no pre-shared key

- **status**: completed
- **createdAt**: 2026-10-22 10:00
- **approvedAt**: 2026-10-22 10:20
- **relatedTask**: 20261022-1000-wg-peer-explicit-address

## Context

The newv compatibility module
(`20261022-1009-newv-compat-module`) keeps the existing central backend as
the source of truth for WireGuard peers. It receives the backend's pushes
(client public key, a `/32` from `22.0.0.0/8`, an expiry) and maps each to
one nsp user with one peer, the expiry as the user's `expires_at`. Clients
receive configs from the backend, which carry the backend's address and no
pre-shared key. This plan adds the driver capability the module needs.

Current nsp behaviour:

- `POST /api/users/:id/wg/peers` (`crates/api/src/users.rs`,
  `create_wg_peer`) accepts `{ public_key?, label? }` and calls
  `WgDriver::add_user_peer` with `UserPeerCreate`
  (`crates/wg-driver/src/model.rs`, `deny_unknown_fields`).
- `add_user_peer` always takes the address from
  `allocate_user_peer_ip_locked` (`Ipam::allocate`) and
  `add_user_peer_after_ip_locked` always generates and seals a pre-shared
  key (`crates/wg-driver/src/lib.rs`).
- The older `WgDriver::add_peer(PeerCreate { ip, preshared, .. })` already
  supports an explicit address and an optional pre-shared key, but it
  creates peers without a user, rejects addresses outside RFC1918
  (`acquire_peer_ip`), and no API route calls it any more.
- `Ipam` (`crates/wg-driver/src/ipam.rs`) pins the server at the first host
  and tracks the DNS secondary and used addresses. `mark_used` does not
  reject the server address.
- `wg_subnet` is only parsed, not restricted to private space, so
  `22.0.0.0/8` is accepted and gives the server `22.0.0.1`, as newv uses.
- User expiry (`crates/nsp/src/expiry.rs`, `UsersRepo::expire_due`) removes
  an expired user's WireGuard peers.
- Managed nodes reject local business writes with `409 managed_by_center`,
  so the change only affects standalone nodes.

## Proposal

1. `UserPeerCreate` gains two fields:
   - `allowed_ip: Option<Ipv4Addr>`
   - `without_preshared_key: bool`, default `false`
2. `Ipam::reserve(ip)`: reject an address outside the subnet, the server,
   the DNS secondary or an address already used; otherwise mark it used.
   Same error type as the other IPAM failures.
3. `add_user_peer` resolves the address with `Ipam::reserve` when
   `allowed_ip` is given and with `Ipam::allocate` otherwise, under the
   existing `peer_state` lock. It still requires a configured subnet.
   Rollback on a later failure releases the address as today.
4. `add_user_peer_after_ip_locked` generates the pre-shared key unless
   `without_preshared_key` is set; otherwise it stores none and returns
   `preshared_key: null` in the secrets.

Tests first:

- `ipam.rs`: `reserve` accepts a free address and rejects the server, the
  DNS secondary, a used address and an out-of-subnet address.
- `wg-driver`: an explicit address is used as given; a second peer with the
  same address fails without a database row; auto-allocation then skips
  the reserved address; `without_preshared_key` installs no pre-shared key
  in the backend and returns none.

## Risks

- Rotating a peer created without a pre-shared key: `rotate_peer` already
  keeps the peer's current choice; covered by a test.
- A large subnet such as `/8`: `Ipam::allocate` scans upward from the first
  host, which stays cheap for a few thousand peers.
- The legacy `add_peer` path keeps its RFC1918 rule; it is unused by the
  API and is not changed here.

## Scope

`crates/wg-driver/src/{model.rs,ipam.rs,lib.rs}` with tests. No schema
change: `wg_peers.allowed_ip` and the nullable pre-shared key column already
exist. The admin API, its docs and the UI are not changed; the module calls
the driver directly.

## Alternatives

- Expose the older `add_peer` again: no user, so no expiry, and its RFC1918
  rule rejects `22.x`.
- Also expose both fields on `POST /api/users/:id/wg/peers`: no caller
  needs them yet; add them when one does.
- Import addresses through nsp-center: covered and rejected in the
  migration plan (address ownership, churn).

## Annotations

- 2026-10-22: implemented as proposed, with the field named
  `without_preshared_key` so `UserPeerCreate::default()` keeps today's
  behaviour. A pre-existing duplicate-key rollback defect found on the way
  is tracked as `20261022-1259-duplicate-key-peer-rollback`.

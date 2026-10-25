# 20261025-0507-upstream-wg-tunnel Run an upstream WireGuard client tunnel owned by nsp

- **status**: implementing
- **createdAt**: 2026-10-25 05:07
- **approvedAt**: 2026-10-25 05:35
- **relatedTask**: 20261025-0454-upstream-wg-tunnel

## Context

Part of the newv OL migration series (see
`20261025-0507-ss-legacy-aead-keys`). The owner decided that nsp itself, not
deploy (wg-quick/systemd), creates and owns the upstream interface, as a
role separate from the server-side `[wireguard]` driver.

The OL node's tunnel (newv container, boringtun):

- `btun0`, address `23.123.123.2/30`, listen port 20387, one peer
  (`PEER_ENDPOINT=10.177.100.148:30387`, allowed-ips `0.0.0.0/0`, keepalive
  30). The path continues gzhkd12 -> hk-15 (10.66.61.15) ->
  156.146.53.88:30387, a BTUN SERVER container that SNATs to 156.146.53.88
  and roams to whatever source handshakes.
- CN destinations leave via eth0, everything else via
  `default via 23.123.123.1 dev btun0`; the endpoint route is pinned to eth0.
- Status bit 4 of the line report ("dedicated line") = ping 23.123.123.1.
- The pilot host (Ubuntu 24.04, kernel 6.8) ships the `wireguard` module
  (not loaded today); `rp_filter` is 2 on all/eth0.

nsp today:

- `WgBackend` (`crates/wg-driver/src/backend/mod.rs:139-223`) is shaped for
  the server: `BackendPeer.allowed_ip` is one /32 (`kernel.rs:332`,
  `lazy.rs:490`), the interface address is always the subnet's first host
  (`kernel.rs:503-512`), MTU is not set and fwmark is `None`
  (`kernel.rs:324-325`), kernel `up` deletes and recreates the device
  (`kernel.rs:91-108`), errors carry DB/IPAM variants.
- Reusable: `blocking`, `ip_addr_add`, `ip_link_set_up`, `has_cap_net_admin`
  (`kernel.rs:394-525`, `pub(super)`), and `defguard_wireguard_rs`'
  `configure_interface` (MTU, addresses, fwmark). Its
  `configure_peer_routing` must never be called: with `0.0.0.0/0` it would
  take over the main table.
- Split-driver installs `default dev <iface>` without a gateway when the
  main table has no default via that interface
  (`crates/split-driver/src/driver.rs:1052-1112`); its rules match exact
  marks at 30000/30001. The kernel WG socket is unmarked (fwmark 0), so
  encapsulated packets to the endpoint take the main table and eth0: no
  pinned endpoint route is needed.
- Startup: iptables probe (`crates/nsp/src/main.rs:178`), wireguard driver
  (194-238), split (242-262, a failure exits). Shutdown: split stop, then wg
  (`server.rs:302-311`). Reconcile targets tick every 30 s
  (`core/src/reconciler.rs:25`, wiring `main.rs:426-446`). Split settings can
  be overridden from the DB at startup (`main.rs:164-171`).

## Proposal

1. **Config** `[upstream]` (`crates/core/src/config.rs`, `nsp.example.toml`):

   ```toml
   [upstream]
   enabled = false
   interface = "btun0"
   backend = "auto"            # kernel | userspace | auto
   private_key = ""            # secret; env NSP_UPSTREAM_PRIVATE_KEY
   address = "23.123.123.2/30"
   listen_port = 20387         # 0 = random
   mtu = 1420
   [upstream.peer]
   public_key = "..."
   endpoint = "10.177.100.148:30387"
   persistent_keepalive = 30
   ```

   The peer always gets `allowed_ips = 0.0.0.0/0`; routing is left to
   split. Validation: 32-byte base64 keys; `address` a host address of its
   prefix; MTU 1280..=1500; interface name valid and different from
   `wireguard.interface` and `split_tunnel.interface_cn`; `listen_port`
   different from `wireguard.port`. Cross-check (also after env/CLI and DB
   split overrides): `split_tunnel.interface_default` naming the upstream
   interface while upstream is disabled refuses to start.
2. **`UpstreamTunnel`** (`crates/wg-driver/src/upstream.rs`, no DB, IPAM or
   tc), built from the shared helpers (raised to `pub(crate)`) and the
   gotatun builder for the userspace backend:
   - `ensure()`: adopt an existing WireGuard link of that name and
     reconfigure it in place (same key keeps the session), otherwise create
     it; set address, MTU, peer, link up, `rp_filter=2` on the interface.
     Reports whether it had to (re)create the link.
   - `status()`: up, last handshake age, rx/tx bytes, endpoint.
   - `shutdown()`: delete the device.
3. **Wiring**: start after the iptables probe and before split (between
   `main.rs:238` and `242`), fatal on failure; register as a reconcile target
   so the 30 s tick re-runs `ensure()`; when `ensure()` recreated the link it
   calls a new `SplitDriver::reapply_routes()` (the kernel drops
   `default dev btun0` with the link). Shut down after `split.stop()`.
4. **Fail closed**: split-driver adds `unreachable default metric
   4294967295` to `nsp_default` (and `nsp_cn`), so traffic marked for a
   missing interface is dropped instead of falling through to the main table
   and leaving from the wrong egress. Applies to every split node; today the
   same failure silently leaks.
5. **Metrics** (`crates/nsp/src/observability`): `nsp_upstream_up{iface}`
   (handshake younger than 180 s), `nsp_upstream_last_handshake_age_seconds`,
   `nsp_upstream_rx_bytes_total`, `nsp_upstream_tx_bytes_total`;
   `status()` is callable by the newv OL module for status bit 4.

Not in scope: MASQUERADE and MSS clamping for *forwarded* traffic through
the tunnel (WG clients routed upstream). SS/proxy traffic is locally
originated: the kernel picks the interface address as source and derives
the MSS from the interface MTU.

RED tests first:

- Config: bad key length, network/broadcast address, interface/port clash
  with `[wireguard]`, `interface_default = "btun0"` with upstream disabled.
- Pure builder: allowed-ips 0.0.0.0/0, address `.2/30`, MTU, keepalive 30,
  fwmark 0, no peer routing.
- Split: desired routes contain the unreachable fallbacks; `reapply_routes`
  reinstalls the default route.
- Collector emits the upstream metrics from a stubbed status.
- Ignored, CAP_NET_ADMIN-gated: create, `ensure()` again adopts without
  recreating, shutdown removes the link.

## Risks

- The fail-closed route changes behaviour on existing split nodes when
  their default interface disappears (drop instead of leak). Intended; call
  out in the changelog.
- Endpoint is a fixed `SocketAddr`; no DNS re-resolution (the OL endpoints
  are IPs).
- Userspace backend needs `/dev/net/tun` in the container; kernel is
  available on the pilot.
- nsp's DNS forwarder's own upstream queries use the main table; the OL
  resolvers are CN addresses and leave directly, as before.

## Scope

About 900 LOC: config ~200, upstream.rs ~400, split routes/reapply ~80,
main/server/cli wiring ~80, observability ~70, docs ~60.

## Alternatives

- A client flag on `[wireguard]`: `WgDriver` assumes one interface with DB
  peers, IPAM, WAN NAT, tc, lazy userspace and newv push; it would need two
  driver instances and branches through a ~4,900-line `lib.rs`. Rejected.
- wg-quick from deploy: adds its own fwmark/table 51820 unless `Table=off`,
  no ordering guarantee before split, no metrics or reconcile, ownership
  split between deploy and nsp. Rejected by the owner.

## Annotations

- 2026-10-25 owner: add the fail-closed `unreachable default` routes on every split node, not only on nodes with an upstream tunnel.

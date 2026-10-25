# 20261025-0507-ss-udp-split-marking Keep Shadowsocks UDP working under split-tunnel marking

- **status**: completed
- **createdAt**: 2026-10-25 05:07
- **approvedAt**: 2026-10-25 05:35
- **relatedTask**: 20261025-0454-ss-udp-split-marking

## Context

Part of the newv OL migration series (see
`20261025-0507-ss-legacy-aead-keys`). OL nodes send CN destinations out
directly and the rest through an upstream tunnel; their clients use UDP
(DNS, QUIC). In nsp that means `[split_tunnel]` with
`mark_outbound_proxies`, and today that turns SS UDP off.

- TCP: nsp's own SS TCP server marks each outbound socket before connect
  (`MarkedTcpServerClient::relay`, `crates/ss-driver/src/driver.rs:2867` ->
  `apply_ss_socket_mark_for_connect` 2977). The mark comes from
  `IpSetBackedMarker::mark_for` (`crates/split-driver/src/marker.rs` ~190-210):
  an in-process CN set lookup returning `mark_cn` or `mark_default`; IPv6
  gets no mark. proxy-driver does the same (`socks5.rs:355-380`, `http.rs:131`);
  SOCKS5 has no UDP ASSOCIATE, so nothing to fix there.
- Routing is by mark only: `fwmark mark_cn -> nsp_cn` (prio 30000) and
  `fwmark mark_default -> nsp_default` (30001), each table one `default dev`
  route (`split-driver/src/driver.rs:1021-1081`). A kernel ipset `nsp_cn` is
  maintained (`refresh_now_locked`, 578-600) but used only by the WG-ingress
  mangle rules.
- UDP: the upstream relay (`shadowsocks-service-1.25.0/src/server/udprelay.rs`
  441-442, 664-712) opens one unconnected outbound socket per association
  and address family and `send_to`s every destination through it. The only
  mark hook is the server-wide `ConnectOpts.fwmark`, applied at socket
  creation. No per-destination hook exists. So nsp disables UDP whenever the
  marker may mark (`driver.rs:114-115`, `3055-3060`, `disable_udp_for_marker`).

## Proposal

Route UDP by destination in the kernel instead of by per-socket mark:

1. Config: `split_tunnel.mark_udp_relay` (default `0x102`), non-zero and
   distinct from `mark_cn`/`mark_default` (`crates/core/src/config.rs`).
2. `split-driver/src/policy.rs`: new table `nsp_cn_dst` (id 202) and two
   rules, `fwmark mark_udp_relay lookup nsp_cn_dst` (30002) and
   `fwmark mark_udp_relay lookup nsp_default` (30003). `nsp_cn_dst` has no
   default route, so a non-CN lookup falls through to `nsp_default`.
3. New `split-driver/src/dst_routes.rs`: fill `nsp_cn_dst` with one route per
   CN prefix (`<prefix> [via gw] dev interface_cn`, gateway from
   `route_gateway_for_dev`) through `ip -batch -` (about 8-9k routes, one
   process). Rebuilt in `refresh_now_locked` next to the ipset, flushed on
   stop and on rollback (`AppliedSnapshot`). Kept out of `table_from_text`
   so the existing reconcile does not delete its routes.
4. `SplitMarker::udp_relay_mark() -> Option<u32>`. ss-driver passes it as
   `ConnectOpts { fwmark }` at both build points (3070, 2525) and drops the
   UDP-disable branch, its reason text (114-115, 1180-1185) and the
   `disable_udp_for_marker` plumbing; the UDP mode watcher (1462) rebuilds a
   slot when the mark changes.
5. No fallback: marking is only active after the marker's self-check has
   proven SO_MARK works, and a refused mark on UDP is a startup error, not a
   silent unmarked relay.

The kernel routes each `sendto` with the socket mark plus the destination
and picks the source address from the chosen route; no NAT, conntrack or
mangle rule is involved, and TCP/WG routing does not change. IPv6
destinations stay on the main table, as for TCP today.

RED tests first:

- Flip `marked_server_disables_udp_when_marker_can_mark` (driver.rs:5527)
  into `marked_server_keeps_udp_and_sets_relay_fwmark`.
- Desired rules include both relay rules in priority order.
- Golden `ip -batch` text, with and without a gateway.
- Mock-manager test: refresh rebuilds `nsp_cn_dst`, stop flushes it.
- Ignored, CAP_NET_ADMIN-gated: `ip route get <cn-ip> mark 0x102` resolves
  via `interface_cn`, a non-CN address via `interface_default`.

## Risks

- During a CN-set refresh the ipset, the in-process set and `nsp_cn_dst`
  can disagree briefly; unloaded prefixes take the default table for that
  moment.
- Strict `rp_filter` on `interface_cn` can drop replies; TCP has the same
  exposure today. The upstream plan sets `rp_filter=2` on its interface.
- Upgrade: the new rt_tables entry and rules show up as a one-time reconcile
  change.

## Scope

About 700 LOC: policy.rs + dst_routes.rs ~250, split driver.rs ~80,
marker.rs ~30, config ~30, ss-driver ~-60/+40, tests ~250.

## Alternatives

- Rewrite the mark in netfilter (mangle OUTPUT `--match-set nsp_cn dst`):
  the source address was already chosen from the base route, so it needs
  MASQUERADE on both interfaces and drags in conntrack/rp_filter. Rejected.
- Per-destination sockets: needs a fork of `udprelay.rs` (no hooks); a
  decrypt-and-split proxy in front would split one SS session across two
  server sessions. Rejected.
- Put the CN routes into `nsp_default` and reuse `mark_default`: changes
  routing for traffic already marked default, and the reconcile would delete
  the routes. Rejected.

## Annotations

- 2026-10-25 coordinator clarifications during implementation: the split
  driver owns a one-time UDP SO_MARK probe before it publishes an active
  marker (failure rejects the apply or reload, no fallback); the mark is
  persisted like the other marks (migration 0025, settings save/load, API
  status field).

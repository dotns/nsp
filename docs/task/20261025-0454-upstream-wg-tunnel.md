# 20261025-0454-upstream-wg-tunnel Run an upstream WireGuard client tunnel owned by nsp

- **status**: completed
- **priority**: P1
- **owner**: main/2026-10-25
- **createdAt**: 2026-10-25 04:54

## Description

Relay-line nodes send non-CN traffic through a WireGuard client tunnel to an upstream relay (today boringtun btun0 in the newv container). nsp should create and own that interface as a role separate from the server-side WireGuard driver, so split_tunnel.interface_default can point at it.

Acceptance:

- nsp brings the interface up from config (key, address, one peer with endpoint and keepalive), adopts it across restarts, and tears it down on shutdown.
- Encapsulated packets to the peer endpoint never route into the tunnel.
- Handshake age and transfer counters are exported.

## ActiveForm

Adding an nsp-owned upstream WireGuard tunnel

## Dependencies

- **blocked by**: (none)
- **blocks**: (see plan)

## Notes

Part of the newv outline (Shadowsocks) node migration; pilot host 124.71.35.6.

Plan: [docs/plan/20261025-0507-upstream-wg-tunnel.md](../plan/20261025-0507-upstream-wg-tunnel.md).

- complete: Implemented in d6bcd6c2 (BKD 18onm43v): [upstream] config, UpstreamTunnel with in-place adopt, fail-closed unreachable routes, reapply_routes, metrics; core/wg/split/nsp suites and clippy passed.

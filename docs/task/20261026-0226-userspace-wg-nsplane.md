# 20261026-0226-userspace-wg-nsplane Run the userspace WireGuard backend on nsplane instead of gotatun

- **status**: in_progress
- **priority**: P1
- **owner**: main/2026-10-26-perf
- **createdAt**: 2026-10-26 02:26

## Description

The userspace backend (`crates/wg-driver/src/backend/userspace.rs`) runs on
gotatun, which reads and writes the TUN device one packet per system call and
has no UDP GSO; upstream gotatun (0.8.0, 2026-10-23) has neither. On the HK
VMware hosts every inner packet then crosses the container netns, the host
bridge, netfilter and NAT on its own: 20-28 busy cores per Gbit/s against
3.6-5.2 on kernel-backend hosts (2026-10-25). nsplane
(`/workspace/nsiod2/nsplane`, 0.19.1) opens the TUN with `IFF_VNET_HDR`
and TSO/USO, coalesces writes and splits reads, and sends with
`UDP_SEGMENT` and `sendmmsg`. Move the userspace backend onto nsplane.

Acceptance: see plan
[20261026-0226-userspace-wg-nsplane](../plan/20261026-0226-userspace-wg-nsplane.md).

## ActiveForm

Moving the userspace WireGuard backend onto nsplane

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

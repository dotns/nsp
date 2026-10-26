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

## Notes

- 2026-10-26 03:30: steps 1-5 and 7 implemented. nsplane is not on
  crates.io; the workspace pins the v0.19.1 release commit afae107e (the
  tag object is 00fc0e29). gotatun, the `tun` dev-dependency, its
  `deny.toml` exception and the unused `zerocopy` dependency are gone; the
  lockfile takes the versions nsplane needs (bytes 1.12, tokio 1.54,
  socket2 0.6.5, rustls 0.23.46, ...). `backend/userspace.rs` runs a
  `Device` (engine + lazy context + eviction task) on TUN + UDP with
  offloads; `LazyTransport` wraps any nsplane `Transport`; the UAPI socket
  answers `get` through `nsplane_uapi::Uapi`; `upstream.rs` runs its
  userspace path on the same `Device`. `WgError::Gotatun` is now
  `WgError::Userspace`; the `gotatun` config alias still parses.
- Verification: `cargo test --workspace` 1038 passed; clippy
  `--workspace --all-targets -D warnings` and fmt clean; `cargo deny`
  licences, bans and sources ok, advisories down to three already present
  before the change (basic-toml, a mask-generation advisory, emSign roots).
  Root tests in a private network namespace: `tests/netns.rs` (spawn and
  add peer, rapid stop/start, secondary address, new kernel-peer test:
  lazy install on the retried handshake, 1392-byte pings both ways), the
  lib's UAPI test, and the upstream tests (new: userspace upstream against
  a kernel server). `rate_caps_on_tun` fails identically on the gotatun
  baseline in this container (tc reconcile reinstalls 2 rules), so it is
  environmental here.
- Local bench (kernel peer in a netns, iperf3 through the TUN, CPU of the
  nsp process; two rounds each): gotatun 4.2-4.7 Gbit/s at 0.49-0.52
  cores/Gbit; nsplane TCP 7.8-8.6 Gbit/s upload and 5.7 download at
  0.15-0.17 cores/Gbit, UDP 1200 B 6.3-6.7 Gbit/s at 0.24-0.25.
- 2026-10-26 03:31: trial (step 6) started. The working tree on 68f81ef0
  was built as `nsp:68f81ef07c23-nsplane1` (63.5 MB, previous 58.5 MB) and
  deployed to hk-19384 only (`nsp_image_tag` in the inventory); hk-19389
  stays on `nsp:cca23c42350d` (gotatun) as control; rollback is that tag.
  Healthy after 85 s, 104 peers reinstalled lazily, no warnings. Off-peak
  (03:32-03:35 UTC, ~100 Mbit/s each): container CPU per 100 Mbit/s 93-105%
  vs 139-155% on the control (136-146% on hk-19384 before), context
  switches 4.7-5.9k/s vs 8.8-9.3k/s. A peak comparison is pending.
- 2026-10-26 07:00: rolled out to hk77 (6 instances), hk84 (15) and all
  of hk-79 (25). hk-79 (3.4-3.7 Gbit/s): host CPU per 100 Mbit/s 1.28-1.32%
  on nsplane (14:00-14:30 HKT) vs 1.60-1.75% on gotatun (12:00-13:20),
  softirq -26%, user+system -20%, load 37-39 -> ~19, CPU PSI 17-21% -> ~6%;
  active peers unchanged (~2550). hk77/hk84, whose instances carry many
  slow flows, show no change at host level (packets rarely coalesce).
  nsplane logged its per-peer timer events at warn/error (~7600 lines per
  10 min on hk-79); fixed upstream in v0.19.2 (debug), now pinned.

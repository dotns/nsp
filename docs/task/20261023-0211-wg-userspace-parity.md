# 20261023-0211-wg-userspace-parity Give the userspace WireGuard backend the newv node features

- **status**: in_progress
- **priority**: P1
- **owner**: main/2026-10-23-userspace
- **createdAt**: 2026-10-23 02:11

## Description

The userspace WireGuard backend cannot carry a newv port. It refuses
secondary interface addresses, so the DNS forwarder cannot bind 22.0.0.2,
and rate caps are switched off for it.

Acceptance:

- The userspace backend adds and removes secondary addresses, and the DNS
  forwarder starts on it with 22.0.0.1 and 22.0.0.2.
- Rate caps are installed on the TUN device and hold the peer rate in a
  live test.
- A newv port runs on the userspace backend without feature loss, and
  its load is compared with newv and kernel ports in the same daily window.

## ActiveForm

Giving the userspace WireGuard backend the newv node features

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

Plan: `docs/plan/20261023-0211-wg-userspace-parity.md`.
- implemented (66f9a8b4): userspace `add/remove_secondary_address` via the shared `ip addr` helpers, `supports_secondary_address` true, the userspace gate in `install_baseline_tc` removed. Unit tests rewritten for the new behaviour; netns tests `secondary_address_on_tun` and `rate_caps_on_tun` pass in a NET_ADMIN container (debian:trixie, kernel 6.12).
- validated 2026-10-23 02:25-02:45 on 156.146.56.201, nsp-newv-19731 on userspace against nsp-newv-19730 on kernel, with a WireGuard client container and a sink on the egress204 bridge:
  - handshake; egress 156.146.56.204; DNS through 22.0.0.1 and 22.0.0.2, `k.cloud.com` -> 22.0.0.1, port 53 to 9.9.9.9 redirected.
  - 30 Mbit cap: download 27 Mbit/s, upload 28.8 Mbit/s on both backends; egress HTB and ifb classes count the traffic.
  - Ping under a saturating download: userspace avg 481 ms / max 882 ms, kernel avg 299 ms / max 634 ms (idle 0.2-0.3 ms); under upload both about 5 ms. The queue is the HTB leaf's default FIFO, on both backends.
  - Server CPU at about 28 Mbit/s: userspace 14-16 % of a core in the container, memory 31-34 MB.

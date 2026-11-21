# 20261121-0730-ss-udp-relay-fragmentation Let the SS UDP relay fragment oversized datagrams

- **status**: completed
- **priority**: P2
- **owner**: main/2026-11-21
- **createdAt**: 2026-11-21 07:30

## Description

The OL nodes log `udp relay ... with 1402 bytes, error: Message too large`
for QUIC initial packets to foreign :443 targets: btun0 (WireGuard, MTU 1420)
carries at most 1392 bytes of UDP payload. The relay's `ConnectOpts` keep
shadowsocks-service's default `allow_fragmentation: false`, which sets
IP_PMTUDISC_DO on the outbound socket, so the send fails instead of the
kernel fragmenting it. The old outline container used the kernel default
and fragmented. The relay cannot pass "packet too big" back to the client,
so the client never learns a smaller size and QUIC falls back to TCP.

Allow fragmentation on the UDP relay's outbound sockets.

Acceptance: the UDP relay's connect options allow fragmentation.

## ActiveForm

Letting the SS UDP relay fragment oversized datagrams

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

- complete: UDP relay ConnectOpts set udp.allow_fragmentation = true in the MarkedServer UDP builder. udp_relay_lets_the_kernel_fragment_outbound_datagrams failed before and passes now; ss-driver suite, clippy -D warnings and fmt pass.

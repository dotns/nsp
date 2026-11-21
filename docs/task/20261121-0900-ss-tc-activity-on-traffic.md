# 20261121-0900-ss-tc-activity-on-traffic Keep long-lived SS TCP connections active for lazy tc shaping

- **status**: completed
- **priority**: P2
- **owner**: main/2026-11-21
- **createdAt**: 2026-11-21 09:00

## Description

With `shadowsocks.tc_active_only` (the OL nodes, window 120 s) a port keeps
its tc class only while the client activity has seen it within the window,
and a TCP connection recorded activity only at its authenticated handshake.
A connection downloading for longer than the window without a new handshake
lost its class at the next 15 s refresh and ran unshaped: on 2026-11-19 a
2 Mbit/s key on 124.71.35.6 moved 1.25 GB in 2 minutes (about 83 Mbit/s) and
an 8 Mbit/s key on 139.159.224.238 about 38 Mbit/s. The old outline loop
kept tc for keys with traffic in the window. The same gap left such clients
out of the online count and `online_client_ip`.

Record a TCP connection's activity while it relays data in either
direction, at most once per 15 s (the tc refresh period).

Acceptance: data relayed on an established connection after its handshake
activity aged out makes the client active again.

## ActiveForm

Keeping long-lived SS TCP connections active for lazy tc shaping

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

- complete: MarkedTcpServerClient::relay wraps the client stream in ActiveStream, which records the user's activity when data passes, at most once per SlotRuntime::activity_refresh (TCP_ACTIVITY_REFRESH, 15 s). tcp_data_after_the_handshake_keeps_the_client_active failed before and passes now; ss-driver and nsp suites, clippy -D warnings and fmt pass. docs/newv.md updated.

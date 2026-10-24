# 20261024-1604-userspace-wg-uapi Let wg show read the userspace WireGuard device

- **status**: completed
- **priority**: P2
- **owner**: main/2026-10-24
- **createdAt**: 2026-10-24 16:04

## Description

With the userspace (gotatun) backend, `wg show` inside an instance prints
nothing: wg0 is a TUN device and nsp serves no WireGuard UAPI socket at
/var/run/wireguard/wg0.sock, which wireguard-go (newv) did. Operators lose the
usual way to inspect peers, handshakes and transfer counters.

Serve a read-only UAPI socket for the userspace device: `get` is answered by
the device and `set` is refused, so peers keep coming only from the
database and the reconciler.

Acceptance:

- `wg show wg0` in a userspace instance lists the device and its installed
  peers (in lazy mode, the peers installed so far).
- `wg set wg0 ...` is refused and changes nothing.
- The socket goes away when the device goes down; the kernel backend is
  unchanged.

## ActiveForm

Serving a read-only WireGuard UAPI socket

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

- complete: `backend/uapi.rs` serves the socket (`get` forwarded through gotatun's `UapiClient`, `set` answered `errno=1`, other requests `errno=22`; directory 0700, socket 0600, removed when the backend goes down). Unit tests `get_is_answered_by_the_device`, `set_is_refused_without_reaching_the_device`, `the_socket_serves_until_dropped_and_then_goes_away`; root test `wg_show_reads_the_device_through_its_uapi_socket` (feature `netns`) passed in a container with NET_ADMIN and /dev/net/tun. In lazy mode only installed peers are listed.

- complete: wg-driver suite (137), root netns tests, workspace clippy -D warnings and fmt pass.

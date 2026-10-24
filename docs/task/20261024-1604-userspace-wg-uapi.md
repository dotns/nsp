# 20261024-1604-userspace-wg-uapi Let wg show read the userspace WireGuard device

- **status**: in_progress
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


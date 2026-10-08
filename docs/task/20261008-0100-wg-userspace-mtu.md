# Set the userspace WireGuard interface MTU

- **status**: completed
- **priority**: P2
- **owner**: agent-operator/2026-10-08
- **createdAt**: 2026-10-08 01:00

## Description

The userspace WireGuard backend leaves its TUN interface at the system default MTU of 1500, where the kernel backend gets the kernel WireGuard default of 1420. Inner packets above 1440 bytes then leave the node as encrypted UDP packets larger than the path MTU and are IP-fragmented after encryption. Fragmented UDP is often dropped on real paths, and a sender never receives a "fragmentation needed" answer from the node, so path MTU discovery cannot shrink the packets.

## Investigation

Nothing in the node sets an interface MTU. The kernel backend passes no MTU and receives the kernel default. The userspace backend opens the TUN device, and since the previous change assigns its address and raises the link, without touching the MTU. The WireGuard implementation watches the TUN MTU, so a change after creation is picked up.

Measured on a real node with a direct client whose MTU is 1420 and a node uplink MTU of 1500, using echo requests of growing size and the node's IP fragmentation counter:

| Reply inner size | Encrypted size | Kernel backend, MTU 1420 | Userspace backend, MTU 1500 |
|---|---|---|---|
| 1420 | 1480 | whole | whole |
| 1440 | 1500 | fragmented before encryption | whole |
| 1441 | 1501 | fragmented before encryption | encrypted packet fragmented |
| 1488 | 1548 | fragmented before encryption | encrypted packet fragmented |

## Proposal

- The userspace backend sets the interface MTU to 1420 in the same step that raises the link.
- End-to-end phases 21 and 27 assert the MTU next to the address and link state they already check.

No MTU setting is added; the kernel backend has none either.

## Acceptance

- A userspace-backend node shows MTU 1420 on its WireGuard interface.
- Its fragmentation pattern for large replies matches the kernel backend.
- `E2E_MODE=managed` and `E2E_MODE=wg-userspace` pass with the MTU assertions.

## Result

`crates/wg-driver/src/backend/userspace.rs` sets the interface MTU to 1420 through the link helper in `kernel.rs` when it raises the link. On a real userspace-backend node the interface showed MTU 1420, and replies with an inner size of 1440, 1441 and 1488 bytes were fragmented before encryption, the same pattern as the kernel backend; before the change the first fragmentation appeared at 1441 and was of the encrypted packet. Direct and QUIC WireGuard traffic carried on as before.

`E2E_MODE=managed` passed 11 of 11 and `E2E_MODE=wg-userspace` passed 115 with 0 failed, both with the MTU assertions. The workspace reports 863 passed, 0 failed and 6 ignored; workspace clippy with `-D warnings` and `cargo fmt --check` pass.

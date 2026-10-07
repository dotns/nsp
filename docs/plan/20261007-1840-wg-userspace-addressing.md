# Address the userspace WireGuard interface

- **status**: completed
- **createdAt**: 2026-10-07 18:40
- **relatedTask**: 20261007-1840-wg-userspace-addressing

## Context

The userspace backend opens a TUN device and hands it to the WireGuard implementation. It never assigns the gateway address and never brings the link up; `BackendBringUp::subnet` is documented as ignored there. A userspace-backend node therefore completes handshakes and carries no traffic until someone addresses the interface by hand. Observed on a managed node on 2026-10-02: the interface was down with no address.

Two suites carry real traffic through the userspace backend and both work around it. End-to-end phase 27 runs `ip address replace` and `ip link set up` inside the node container, and phase 21 does the same in its packet cases; the comment in phase 21 calls it a gap in the node. The kernel backend assigns the address itself, at start and, since the previous change, on a subnet change.

## Proposal

- Userspace backend `up`: after the device is built, add the gateway address for the subnet when one is set and bring the link up. A failure tears the device down and fails the bring-up, as in the kernel backend.
- Userspace backend `set_interface_subnet`: move the gateway address exactly as the kernel backend does, through the same helpers.
- End-to-end phases 21 and 27: remove the address and link fixtures and assert that the node interface already carries the gateway address and is up.

The backend keeps reporting that it cannot add a secondary address, and rate caps stay unavailable there.

## Scope

`crates/wg-driver/src/backend/userspace.rs`, shared address helpers in `crates/wg-driver/src/backend/kernel.rs`, the `BackendBringUp::subnet` comment in `crates/wg-driver/src/backend/mod.rs`, and the two end-to-end phase files. The nsp-center interoperability harness follows in its own change.

## Validation

- Failing first on a real managed node with the userspace backend and no manual addressing: handshakes complete and no traffic passes.
- After the change the same node carries direct and QUIC WireGuard traffic, and the interface shows the allocated gateway address and is up, including after the center allocates the slice.
- `E2E_MODE=managed` and `E2E_MODE=wg-userspace` pass without the fixtures.
- `cargo test -p nsp-wg-driver`, workspace clippy with `-D warnings`, `cargo fmt --check`, workspace tests.

## Results

Before the change, a managed userspace-backend node enrolled from scratch showed its interface down with no address; a direct client and a client through the QUIC gateway completed handshakes and carried no traffic.

After the change the same sequence, with no manual addressing, showed the interface up with the allocated gateway address `10.44.0.1/24` and its connected route, moved there from the start-up subnet when the center allocated the slice. Both clients carried traffic.

`E2E_MODE=managed` passed 11 of 11 without the fixture, including the case that sends WireGuard packets and tunneled WireGuard over QUIC through the userspace backend. `E2E_MODE=wg-userspace` passed 115 with 0 failed; phase 21 now asserts on the node's own address and link state. The crate reports 115 passed, the workspace 863 passed, 0 failed and 6 ignored, and workspace clippy with `-D warnings` and `cargo fmt --check` pass. The suite typecheck reports the same 168 pre-existing errors before and after.

The userspace interface keeps the TUN default MTU of 1500, where the kernel backend uses 1420. That is unchanged here.

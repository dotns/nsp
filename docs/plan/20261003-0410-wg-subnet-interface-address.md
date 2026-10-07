# Re-address the WireGuard interface on a subnet change

- **status**: completed
- **createdAt**: 2026-10-03 04:10
- **relatedTask**: 20261003-0410-wg-subnet-interface-address

## Context

`WgDriver::set_subnet` rebuilds IPAM, moves the DNS secondary address and refreshes the MASQUERADE rule, but never changes the interface gateway address. The kernel backend assigns that address only in `up`, from `BackendBringUp::subnet`. After a subnet change the interface keeps its start-up address until the process restarts.

A managed node starts with its local default subnet, and the center assigns the node slice when the first peer is issued, so every freshly enrolled kernel-backend node is affected. Observed on 2026-10-03: settings, the MASQUERADE rule and the reported reserved address all showed `10.44.0.0/24` and the settings outcome was completed, while the interface kept `10.255.0.1/16`. Peers completed handshakes and carried no traffic until the node restarted. A standalone `PATCH /api/settings` that changes `wg_subnet` goes through the same function.

The userspace backend creates a bare TUN device and documents that it ignores the subnet; host addressing is left to the operator there. That contract is unchanged by this plan.

## Proposal

- Add `WgBackend::set_interface_subnet(old, new)` with a default that does nothing, for backends that do not own interface addressing.
- Kernel backend: add the new gateway address and prefix, then remove the old one. An address that already exists or is already absent is not an error. The gateway address is derived exactly as in `up`.
- `WgDriver::set_subnet`: when the driver is started and the subnet changes, call the backend after the old DNS secondary address is removed and before the new subnet is committed, so the DNS secondary address is added under the new primary and a backend failure leaves the recorded subnet unchanged and reaches the caller.

A backend failure already maps to a failed settings outcome in managed mode and to an error response from the standalone settings route.

## Scope

`crates/wg-driver/src/backend/mod.rs`, `crates/wg-driver/src/backend/kernel.rs`, `crates/wg-driver/src/lib.rs` and their tests. Not included: userspace TUN addressing, and the nsp-center interoperability harness, which assigns the node address itself because it runs the userspace backend.

## Validation

- Failing first: a driver test with a recording backend shows that a subnet change on a started driver reaches the backend with the old and new subnets, that an unchanged or stopped driver makes no call, and that a backend failure returns an error and keeps the previous subnet.
- A unit test for the kernel address pair derived from each subnet.
- `cargo test -p nsp-wg-driver`, clippy for the crate with `-D warnings`, `cargo fmt --check`, `cargo check --workspace --all-targets`.
- Real node: a freshly enrolled kernel-backend node carries WireGuard traffic after its first peer is issued, without a restart, and the interface shows the allocated gateway address.

## Results

The driver tests failed first: a subnet change on a started driver reached no backend call, and a failing backend still recorded the new subnet. After the change the crate reports 115 passed and 0 failed, including the kernel address-pair test. Workspace clippy with `-D warnings`, `cargo fmt --check` and the workspace tests (861 passed, 0 failed, 6 ignored) pass.

On a real kernel-backend node enrolled from scratch, the interface came up as `10.255.0.1/16`, and after the center issued the first peer it showed `10.44.0.1/24` with the matching connected route, with no restart. A direct WireGuard client and a client through the QUIC gateway both completed handshakes and carried traffic. Before the change the same sequence carried no traffic until the node restarted.

The userspace backend and the nsp-center interoperability harness are unchanged.

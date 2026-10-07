# Re-address the WireGuard interface on a subnet change

- **status**: completed
- **priority**: P1
- **owner**: agent-operator/2026-10-03
- **createdAt**: 2026-10-03 04:10

## Description

A WireGuard subnet change leaves the kernel interface on its start-up gateway address until the node restarts. A freshly enrolled managed node therefore completes handshakes but carries no WireGuard traffic after the center allocates its slice.

## Proposal

See [the plan](../plan/20261003-0410-wg-subnet-interface-address.md).

## Acceptance

- A subnet change on a started driver replaces the interface gateway address through the backend.
- A backend failure fails the change and keeps the previous subnet.
- A freshly enrolled kernel-backend node carries WireGuard traffic without a restart.

## Result

Implemented as planned in `crates/wg-driver`: `WgBackend::set_interface_subnet`, the kernel address swap, and the call from `WgDriver::set_subnet`. See the plan for the verification record.

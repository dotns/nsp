# Address the userspace WireGuard interface

- **status**: completed
- **priority**: P2
- **owner**: agent-operator/2026-10-07
- **createdAt**: 2026-10-07 18:40

## Description

The userspace WireGuard backend leaves its TUN interface down and without a gateway address, so a userspace-backend node carries no traffic until the interface is addressed by hand. Two end-to-end phases hide this with a fixture.

## Proposal

See [the plan](../plan/20261007-1840-wg-userspace-addressing.md).

## Acceptance

- The userspace backend assigns the gateway address and brings the link up at start, and moves the address on a subnet change.
- End-to-end phases 21 and 27 assert on the address the node set, with no fixture.
- A real managed userspace-backend node carries WireGuard traffic without manual addressing.

## Result

Implemented in `crates/wg-driver/src/backend/userspace.rs` with shared helpers in `kernel.rs`; the fixtures in end-to-end phases 21 and 27 became assertions. See the plan for the verification record.

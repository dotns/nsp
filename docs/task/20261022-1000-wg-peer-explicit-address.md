# 20261022-1000-wg-peer-explicit-address Add WireGuard user peers with a caller-supplied address and no pre-shared key

- **status**: completed
- **priority**: P1
- **owner**: main/2026-10-22-newv
- **createdAt**: 2026-10-22 10:00

## Description

Let `WgDriver::add_user_peer` take an optional address and an option to
skip the pre-shared key, for the newv compatibility module
(`20261022-1009-newv-compat-module`), whose backend assigns client addresses
and issues configs without a pre-shared key.

Acceptance:

- An address inside the configured subnet that is free is used as given.
- Out of subnet, the server address, the DNS secondary, an address in use,
  or no subnet configured: rejected with `WgError::Invalid` and nothing
  persisted.
- Without the new fields the driver and the admin API behave exactly as
  today.
- A peer created without a pre-shared key has none in the data plane and in
  the returned secrets.

## ActiveForm

Adding explicit-address WireGuard user peers

## Dependencies

- **blocked by**: (none)
- **blocks**: 20261022-1009-newv-compat-module

## Notes

Plan: `docs/plan/20261022-1000-wg-peer-explicit-address.md`.

- complete: Driver, IPAM and rotation covered by crates/wg-driver/tests/user_peer_explicit_address.rs and IPAM unit tests; wg-driver, api and nsp suites, fmt and workspace clippy pass.

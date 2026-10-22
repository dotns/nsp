# 20261022-1259-duplicate-key-peer-rollback Keep the live peer when adding a duplicate public key fails

- **status**: pending
- **priority**: P2
- **owner**: (unassigned)
- **createdAt**: 2026-10-22 12:59

## Description

`WgDriver::add_user_peer` installs the new peer in the running backend
before inserting its row. When the caller supplies a public key that
another peer already uses, `add_or_update_peer` overwrites that peer's
live entry, the insert then fails on `wg_peers.public_key UNIQUE`, and the
rollback removes the key from the backend. The existing peer stays in the
database but is gone from the data plane until the next reconcile.

Reproducer: add a user peer with key K, then add another peer with key K
for a different user; the first peer is no longer live. Seen while adding
`crates/wg-driver/tests/user_peer_explicit_address.rs`.

Acceptance: a failed add leaves every existing live peer unchanged; the
duplicate is rejected before the backend is touched.

## ActiveForm

Keeping live peers intact on a duplicate-key add

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

(none)

# 20261111-0420-newv-renewal-address-leased Converge IPAM before refusing a requested address

- **status**: completed
- **priority**: P1
- **owner**: main/2026-11-11
- **createdAt**: 2026-11-11 04:20

## Description

On the newv fleet `add_peer` pushes failed with `ipam: address X is already
leased to a peer` for addresses no peer row and no live peer held (43.239.85.4
port 19419: up to 170 a day; other ports a few). The expiry (core
`expire_due`, the newv sweep) deletes `wg_peers` rows in the database; the
driver's in-memory IPAM keeps their addresses until the next reconcile. A
renewal pushed in that window, for the same key and address or a new key on
the expired address, is refused by `Ipam::reserve`, and the backend does not
retry: the user has no peer on that node.

IPAM is a cache of the addresses of DB rows and live peers. When a requested
address is leased in it, converge the driver with the database (the
reconcile, under the peer-state lock already held) and ask again; refuse only
if the address is still held.

Acceptance: a renewal right after the expiry, before any reconcile, gets its
address back; a new key takes an expired user's address the same way; an
address held by a peer row is still refused.

## ActiveForm

Converging IPAM before refusing a requested address

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

- complete: allocate_user_peer_ip_locked runs sync_managed_from_db_locked and retries once when IPAM reports the requested address leased. Regression tests a_renewal_after_expiry_gets_its_address_back_before_any_reconcile and a_new_key_takes_an_expired_address_before_any_reconcile failed with code 1001 before and pass now; a_requested_address_held_by_a_peer_is_still_refused covers a genuinely held address; nsp and wg-driver suites, clippy -D warnings and fmt pass.

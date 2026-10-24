# 20261024-1630-dns-apply-readd-secondary Let a DNS config apply re-add the secondary address

- **status**: completed
- **priority**: P1
- **owner**: main/2026-10-24
- **createdAt**: 2026-10-24 16:30

## Description

Every `PUT /api/dns` re-adds the WG-derived secondary DNS address (22.0.0.2)
before binding its listener. `ip_addr_add` treated only "File exists" as an
address already present, but kernel 6.x reports "Error: ipv4: Address already
assigned.", so on the newv hosts every DNS apply failed and rolled back. Found
on 2026-10-24 while adding fallback upstreams to 43.239.85.79 port 19390.

Trivial fast path: one source file, `ip addr add` becomes `ip addr replace`,
which keeps a present address, plus a root test.

## ActiveForm

Making the secondary address add idempotent

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

- complete: `backend/kernel.rs` `ip_addr_add` runs `ip addr replace` and no longer matches error text. Root test `adding_a_present_address_succeeds` failed with the old command ("Address already assigned", checked) and passes; wg-driver, dns-driver and nsp suites, clippy and fmt pass.

- complete: ip addr replace; root test and suites pass.

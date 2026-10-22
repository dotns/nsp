# 20261022-1533-dns-newv-parity Resolve like newv: DoT client certificates, private CAs and static hosts

- **status**: completed
- **priority**: P0
- **owner**: main/2026-10-22-newv
- **createdAt**: 2026-10-22 15:33

## Description

newv clients resolve through the node at 22.0.0.1 and 22.0.0.2. newv's
coredns forwards those to DoT resolvers (43.239.85.8/.9 and .2/.5) that
demand a client certificate, verifies them with a private CA under the name
`www.example.net`, and answers `k.cloud.com` with 22.0.0.1 locally. nsp
cannot do any of the three, so a newv client on nsp has no DNS (seen on
port 19731).

Acceptance:

- A `tls://` upstream can carry a CA bundle and a client certificate and
  key (PEM paths); with a CA only that CA verifies the server.
- `dns.hosts` answers A queries for its names locally and other types
  with an empty NOERROR; other names are forwarded as before.
- The settings persist and round-trip through the admin API and the UI
  without losing the new fields.

## ActiveForm

Bringing the DNS forwarder to newv parity

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

Plan: `docs/plan/20261022-1533-dns-newv-parity.md`.

- complete: DoT client certs and private CA, dns.hosts, migration 0023, API/UI round trip; Rust suites (core, db, dns-driver, api, nsp, wg-driver), workspace clippy, UI test/typecheck/lint pass.

# 20261022-1533-dns-newv-parity Resolve like newv: DoT client certificates, private CAs and static hosts

- **status**: completed
- **createdAt**: 2026-10-22 15:33
- **approvedAt**: 2026-10-22 15:33
- **relatedTask**: 20261022-1533-dns-newv-parity

## Context

- newv (`start_coredns.sh`, `CUSTOM_TLS_DNS=TRUE` on every port checked):
  group A binds 22.0.0.1, 8.8.8.128, 8.8.8.192 and forwards to
  `tls://DNS_SERVER1/2`; group B binds 22.0.0.2 and forwards to
  `tls://DNS_SERVER3/4`; both with `tls <client cert> <client key> <ca>`
  and `tls_servername www.example.net`, and a `hosts` entry
  `22.0.0.1 k.cloud.com` with fallthrough. Clients on 19724 sent DNS only to
  22.0.0.2 and 22.0.0.1. The upstreams refuse a handshake without a client
  certificate (TLS 1.3 `certificate required`).
- nsp's forwarder has a primary and a secondary bind, each with an upstream
  group (udp, tcp, `tls://` with SNI override or `tls_insecure`); DoT
  verifies against webpki roots and sends no client certificate
  (`crates/dns-driver/src/upstream/tls.rs`). No local answers.
- `dns_settings` (DB) is authoritative; `nsp.toml` [dns] seeds it once on
  an uninitialized node. Upstreams are stored as JSON, other fields as
  columns. `PUT /api/dns` takes the whole `DnsConfig`. The UI rebuilds the
  payload from its own fields. Managed policy builds upstreams from the
  center's wire type, which has none of the new fields.

## Proposal

1. `DnsUpstream` gains optional `tls_ca`, `tls_client_cert`,
   `tls_client_key` (PEM paths), omitted from JSON when unset. Validation:
   only on `tls://`, cert and key together, files must load.
2. DoT builds its client config from them per query: the CA alone as root
   store when set (webpki roots otherwise), client auth when set. Reading
   per query keeps rotated files effective and costs little next to the
   per-query handshake.
3. `DnsConfig.hosts` (name -> IPv4), names validated and normalised
   (lowercase, no trailing dot). Both groups answer them first: A gets the
   address (TTL 3600, as coredns hosts), other types an empty NOERROR.
4. Migration `0023`: `dns_settings.hosts` JSON, default `{}`; load/save.
   Seed equality and the managed projection account for the new fields.
5. UI: carry `hosts` and the three TLS fields through load and save
   unchanged (no editing).
6. Docs: `nsp.example.toml`, `docs/newv.md`.

Tests first: URL/upstream validation, DoT with a local mTLS server (private
CA, required client cert) with and without the cert, hosts answers and
fallthrough, DB round trip, API round trip, UI payload keeps the fields.

## Risks

- A wrong path or key fails validation, so `PUT /api/dns` answers 400 and
  startup keeps the forwarder disabled, as with other invalid DNS settings.
- Paths are read with the forwarder's privileges; TLS never sends the
  private key, so naming a file cannot leak it to an upstream.

## Scope

`crates/core/src/config.rs`, `crates/dns-driver/src/{lib,forwarder}.rs`,
`crates/dns-driver/src/upstream/{tls,url}.rs`, `crates/db/src/dns.rs`,
`migrations/0023_*.sql`, `crates/nsp/src/{main,managed_policy}.rs`,
`crates/api/src/dns.rs` tests, `ui/src/shared/types.ts`,
`ui/src/features/dns/dns-page.tsx` and its test, docs. Deploy repository:
mount the certificate files.

## Alternatives

- Inline PEM in the settings: puts a private key into the DB and the
  `GET /api/dns` answer.
- Extra binds for 8.8.8.128/192: no client used them on 19724; left out.

## Annotations

- 2026-10-22 15:33: approved by the user ("完全对齐 newv").
- 2026-10-22: implemented as proposed. The validation and hosts tests were
  written together with the code; the DoT, DB and UI tests failed first.
  Deployment with the newv certificates follows in the deploy repository.

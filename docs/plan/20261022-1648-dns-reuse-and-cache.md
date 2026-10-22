# 20261022-1648-dns-reuse-and-cache Reuse DoT connections and cache DNS answers

- **status**: completed
- **createdAt**: 2026-10-22 16:48
- **approvedAt**: 2026-10-22 16:48
- **relatedTask**: 20261022-1648-dns-reuse-and-cache

## Context

- `upstream::tls::query_dot` connects, handshakes, sends one query and
  drops the connection. `forwarder::forward` races every upstream of the
  group for each query and has no cache.
- Measured on 19731: 327 queries in 10 s, 12 established and 2668
  TIME-WAIT connections to port 853; the nsp process used about 7 % CPU.
- newv's coredns: `forward` with persistent connections (`expire 60s`) and
  `cache 120`.

## Proposal

1. DoT pool: idle TLS streams keyed by upstream (address, SNI, insecure,
   files). A query takes the newest idle stream or connects; after one
   exchange (response ID must match) the stream goes back. A failure on a
   reused stream retries once on a new connection. Idle streams older than
   20 s are dropped; at most 8 kept per upstream. RFC 7858 allows several
   queries per connection; one at a time per stream keeps responses in
   order.
2. Cache per `UpstreamSet` (so a configuration change starts empty): key
   lowercase name, type, class. Store NOERROR and NXDOMAIN, not truncated,
   for the lowest TTL of the answer, authority and additional records
   (OPT excluded), capped at 120 s; no records or TTL 0 is not stored. A
   hit is the stored message with the query's ID and question and TTLs
   lowered by the time held. At most 10000 entries per group; when full,
   expired entries are dropped first, otherwise the new answer is not
   stored.
3. Local `hosts` answers stay ahead of the cache.

Tests first: two queries to a local DoT server use one connection; a
server that closes after each answer still serves both; repeated query is
answered from cache with the asker's ID; TTL cap and remaining TTL;
NXDOMAIN cached; SERVFAIL and TTL 0 not cached; bounded size.

## Risks

- A reused stream the server half-closed fails once and is retried, adding
  one round trip.
- Cached answers can be up to 120 s stale, as with newv.

## Scope

`crates/dns-driver/src/{forwarder,lib}.rs`,
`crates/dns-driver/src/upstream/tls.rs`, a new
`crates/dns-driver/src/cache.rs`, tests, docs.

## Alternatives

- Send each query to one upstream instead of racing the group: halves the
  upstream load but changes the forwarder's failover design; not done here.

## Annotations

- 2026-10-22 16:48: approved by the user ("修复下").
- 2026-10-22: implemented as proposed; served TTLs are capped at 120 s too.
- 2026-10-22: on 19731 the pool still opened about 10 connections/s: the
  forwarder aborted the slower upstream of each race, dropping its pooled
  connection. Losers now run to completion (bounded by their timeout) and
  return their connection.

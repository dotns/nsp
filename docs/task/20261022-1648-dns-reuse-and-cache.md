# 20261022-1648-dns-reuse-and-cache Reuse DoT connections and cache DNS answers

- **status**: completed
- **priority**: P0
- **owner**: main/2026-10-22-newv
- **createdAt**: 2026-10-22 16:48

## Description

On port 19731 (34 online clients, about 33 queries/s) nsp opened a new
mutual-TLS connection per query and per upstream: about 65 handshakes/s and
2668 sockets in TIME-WAIT towards the DoT resolvers, with no cache. newv's
coredns reuses its connections and caches for 120 s. Rolled out to every
port of 100+ hosts this would multiply the load on the resolvers.

Acceptance:

- Consecutive DoT queries to one upstream share a connection; a connection
  the server closed is replaced transparently.
- Answers (NOERROR, NXDOMAIN) are cached per upstream group for their
  lowest TTL, at most 120 s, and served with the asker's ID and question and
  the remaining TTL; failures are not cached; the cache is bounded.

## ActiveForm

Reusing DoT connections and caching DNS answers

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

Plan: `docs/plan/20261022-1648-dns-reuse-and-cache.md`.

- complete: DoT pool and answer cache with tests; dns-driver, api and nsp suites and workspace clippy pass.

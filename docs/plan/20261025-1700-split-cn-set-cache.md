# 20261025-1700-split-cn-set-cache Start the split driver from a cached CN set

- **status**: implementing
- **createdAt**: 2026-10-25 17:00
- **approvedAt**: 2026-10-25 17:03
- **relatedTask**: 20261025-1700-split-cn-set-cache

## Context

- `refresh_now_locked` (`crates/split-driver/src/driver.rs` ~621) fetches the
  source, rebuilds the `nsp_cn` ipset and `nsp_cn_dst` routes, reloads the
  marker and records `last_refresh_at`/`content_hash` in `split_tunnel_state`
  (`persist_state`, ~1542). The CIDR list itself is not stored anywhere.
- At start, `apply_config_locked` calls it synchronously; any fetch error
  propagates and `main.rs` exits ("start split driver: source: ..."). Docker
  restarts the process, which fetches again.
- `DefaultSourceFetcher` (`source.rs`) uses a 15 s connect and 60 s request
  timeout. The delegated file is about 6.8 MB; from Huawei Guangzhou it
  downloads at about 40 KB/s (2.6 MB in 60 s measured on 124.71.35.6), so a
  start there fails whenever the link is slow. The 11:08 UTC start happened to
  succeed; the 15:53 UTC redeploy looped for about 9.5 minutes.
- The periodic refresh task already exists (`ensure_refresh_task`,
  `refresh_interval_secs`) and the state table has `degraded` /
  `degraded_reason`.
- File source detection (`parse_file_source`, `source.rs:165`) treats a file as
  APNIC only when its first non-comment line starts with `apnic|CN|ipv4|`.
  The real file starts with the version line `2|apnic|...` and summary lines,
  so it is parsed as a CIDR list and fails. The APNIC parser itself already
  skips those lines (`should_skip_apnic_line`, fixed in ac80ddaa).
- The fetch itself bypasses split routing. `DefaultSourceFetcher`'s HTTP
  socket carries no fwmark, so it takes the main table and leaves a CN node
  directly over the international link, although APNIC is a non-CN
  destination that split sends through `interface_default` (the upstream
  tunnel). Measured on 124.71.35.6: the full file (4.3 MB) took 38.3 s
  unmarked (111 KB/s; about 40 KB/s earlier that day) and 4.9 s with the
  socket marked `mark_default` (864 KB/s via btun0).
- At start, `apply_enabled_config_once_locked` (~748) reconciles the policy
  rules and routes before `refresh_now_locked` fetches, and `main.rs` starts
  the upstream tunnel before split, so a marked fetch can already use the
  tunnel at start.
- `storage.work_dir` (`/work` in the image, a host bind mount in deploy)
  persists across restarts and image changes.

## Proposal

0. **Route the fetch by split policy (root cause).** When split is enabled,
   the source fetcher's HTTP socket carries the split mark for its
   destination, chosen by the marker (`mark_cn` for a CN address, otherwise
   `mark_default`; with no CN set loaded yet, everything is non-CN). reqwest
   has no SO_MARK option, so set it on the connector's socket (a custom
   connector / socket hook); if that is not possible with the pinned reqwest,
   stop and report a QUESTION rather than binding to a device. With split
   disabled the fetch is unchanged.
1. **Cache file.** After every successful fetch (any source), write the
   parsed CIDRs to `<work_dir>/split/cn-ipv4.cidr` atomically (temp file,
   fsync, rename): a header comment with `fetched_at` and `content_hash`, then
   one CIDR per line. `SplitDriver::new` takes the cache path from `main.rs`.
2. **Cache-first start.** When the driver applies its config at start and a
   valid cache exists, apply the cached set immediately (ipset, routes,
   marker) without fetching, record `degraded=false` only after a real fetch,
   and trigger an immediate background refresh. A cache that fails to parse is
   ignored with a warning and treated as absent.
3. **No cache.** Behaviour as today: fetch synchronously and fail the start on
   error. First boot is explicit rather than silently routing everything one
   way; deploy can seed the cache file for nodes that need it.
4. **Background failures.** A failed refresh keeps the applied set, sets
   `degraded=true` with the reason, and retries every 5 minutes until it
   succeeds, then returns to `refresh_interval_secs`.
5. **APNIC detection.** Detect APNIC when the first line that is not a
   comment, blank, version or summary line starts with `apnic|`, reusing
   `should_skip_apnic_line`.

RED tests first (`crates/split-driver`):
- with split enabled, the fetcher's socket gets `mark_default` for a non-CN
  destination and `mark_cn` for a CN one (injectable socket hook); with split
  disabled it gets no mark.
- a successful refresh writes the cache; a restart with a failing fetcher and
  a cache applies the cached CIDRs and succeeds; without a cache it fails.
- background refresh failure keeps the set, marks degraded and schedules the
  short retry; the next success clears degraded.
- a corrupt cache is ignored.
- `parse_file_source` on the head of the real delegated file (version +
  summary + records) returns the CN records.

## Risks

- A cached set can be stale by up to the outage length; CN allocations change
  slowly, so a day-old set routes correctly for practically all traffic.
- The cache path must live on the persistent work dir; deploy already mounts
  it (`/var/lib/<name>:/work`).
- After this lands, the pilot's hand-set file source should go back to `auto`
  (tk #687); the file stays as the initial cache seed.

## Scope

About 450 LOC: source.rs (~120 incl. the marked connector), driver.rs
(~150), main.rs wiring (~10), tests (~180).

## Alternatives

- Store the CIDR list in the database: works, but a 5k-row blob in SQLite for
  a file-shaped artefact adds migration and write cost for no gain.
- Keep the fatal start and only raise the timeout: treats the symptom (the
  slow direct path) and still fails on a down tunnel or unreachable APNIC.
- Route only the fetch, without a cache: fixes the slow path, but a start
  still depends on one download succeeding.
- Ship a fixed CN list in the image: goes stale between releases and still
  needs refreshing.

## Annotations

- 2026-10-25 owner: asked why the download was slow when it could leave
  through the upstream; measured 8x faster via the tunnel, so routing the
  fetch by split policy became item 0 and the timeout change was dropped.
- 2026-10-25 coordinator, during implementation: reqwest 0.12.28 exposes no
  socket hook (connector_layer cannot reach the socket before connect), so the
  source fetch uses a direct hyper http1 client over a tokio TcpSocket marked
  with the existing marker.rs helper, TLS via tokio-rustls + webpki-roots as in
  dns-driver. Only crates already in Cargo.lock become direct dependencies; no
  new packages.

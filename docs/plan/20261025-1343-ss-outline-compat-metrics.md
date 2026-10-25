# 20261025-1343-ss-outline-compat-metrics Export outline-compatible shadowsocks_data_bytes metrics

- **status**: completed
- **createdAt**: 2026-10-25 13:43
- **approvedAt**: 2026-10-25 13:50
- **relatedTask**: 20261025-1343-ss-outline-compat-metrics

## Context

Follow-up from the newv outline migration. The owner confirmed a central
Prometheus scrapes the outline fleet and its dashboards depend on
`shadowsocks_data_bytes`.

- Scrape targets are hard-coded `<internal-ip>:<port>` entries, one per node,
  e.g. `10.27.31.121:40413`; the pilot's port was `PROM_EPORT=40387`. Default
  path `/metrics`, plain HTTP. No service discovery, so matching the node's
  ip/port/path means the central config needs no change.
- The old node served outline-ss-server's `/metrics` on container 9092,
  published on the host `PROM_EPORT`, gated to `PROM_HOST` (the 10.27/10.177/
  10.155 management ranges). The metric the dashboards use is
  `shadowsocks_data_bytes` labelled `access_key` (the user id) and `dir`, with
  the client-side pair `c<p` / `c>p`; the app's own queries use exactly
  `dir=~"c<p|c>p"` (`report_line_status.py`).
- nsp exports `nsp_ss_rx_bytes_total` / `nsp_ss_tx_bytes_total` /
  `nsp_ss_active_users` (`crates/ss-driver/src/lib.rs:35-43`) via
  `metrics_exporter_prometheus` on the auth-gated `/metrics`
  (`crates/nsp/src/observability/`). Names and labels differ, and OL nodes run
  with `NSP_METRICS=false`.
- nsp already has an allowlist-gated standalone metrics listener for the WG
  newv compat case (`crates/nsp/src/newv/metrics.rs`, bound to its own
  host:port with `allow_from`), which mimics the WG exporter. This plan is the
  Shadowsocks equivalent.
- nsp holds per-user cumulative bytes in-process (the flush task,
  `driver.rs:3184-3206`, credited per user on single-user ports) and in
  `SsTrafficRepo`; those are the same totals the newv-ol module reports to the
  line API.

## Proposal

1. ss-driver: register a counter `shadowsocks_data_bytes` with labels
   `access_key` and `dir`, updated from the same per-user byte deltas the
   driver already computes. Emit the client-side directions the dashboards
   use: `c<p` and `c>p`. Pin the exact rx/tx <-> dir mapping against a live
   outline-ss-server scrape during implementation so values match the old node
   (the app treats `transmit=c<p`, `receive=c>p`). Gate the registration
   behind a config flag so standalone nodes are unaffected.
2. Config (`[shadowsocks]` or a dedicated `[shadowsocks.metrics]`):
   `outline_compat` (bool), `metrics_listen` (host:port, e.g.
   `0.0.0.0:40387`), `metrics_allow_from` (CIDR list). When set, nsp serves a
   second, text-format Prometheus endpoint carrying `shadowsocks_data_bytes`
   on that listener with the allowlist — reusing the `newv/metrics.rs`
   allowlist-listener pattern, not the auth-gated admin `/metrics`.
3. deploy (migration plan's role): `newv-ol-survey` already reads the
   container env; capture `PROM_EPORT` and `PROM_HOST`. Render
   `nsp_ss_metrics_port` and `nsp_ss_metrics_allow_from` per node, and publish
   nothing extra in host mode (nsp binds the port directly). The central
   Prometheus keeps scraping `<node-ip>:<PROM_EPORT>/metrics` unchanged.
4. Validation: `metrics_listen` must not collide with the SS ports, the admin
   listener or the upstream/wg ports.

RED tests first:
- a scrape of the compat endpoint lists `shadowsocks_data_bytes{access_key=...,dir="c<p"}`
  and `dir="c>p"` for a user with traffic, with the recorded byte totals.
- the allowlist rejects a non-listed source and accepts a listed one
  (mirror `newv/metrics/tests.rs`).
- with the flag off, the endpoint is absent and the admin `/metrics` is
  unchanged.
- config validation rejects a port collision.

## Risks

- Direction semantics: outline-ss-server also emits proxy<->target dirs
  (`p>t` / `p<t`). If a dashboard panel uses those, the compat metric must
  emit them too. **Open question for the owner: which `dir` values do the
  dashboards use?** Default to the client pair `c<p`/`c>p` that the node's own
  queries use; add the proxy-target pair only if a panel needs it.
- `access_key` cardinality equals the user count; same as the old node, so no
  new scale concern.
- Shared-port 2022 users are not individually attributed (nsp only credits
  single-user ports); OL nodes are one key per port, so every key is
  attributed. Note in docs for non-OL use.

## Scope

ss-driver (~150 LOC incl. the listener wire-up or reuse), config.rs (~40),
deploy role + survey (~40), tests (~200).

## Alternatives

- Rename on the monitoring side (nsp's own metrics + new dashboards): touches
  every node's scrape target and all dashboards. Rejected by the owner's
  requirement to keep `shadowsocks_data_bytes`.
- A sidecar exporter translating nsp metrics to the outline names: extra
  moving part per node, and it would need nsp's per-user data anyway.
  Rejected.

## Annotations

- 2026-10-25 verified on the central monitor prom-postgres--01 (34.92.97.196):
  the outline job `dynamic-http-for-otnode` discovers targets via http_sd from
  the newv backend (`10.170.0.13:58080/v3/api/ot/promnode`, Bearer), keeps only
  `shadowsocks_data_bytes`, and the only recording rule is
  `outline_hourly_traffic_mb = increase(shadowsocks_data_bytes{dir=~"c<p|c>p"}[1h])`.
  So: targets are service-discovered (no central change needed if the backend
  keeps returning `<ip>:<PROM_EPORT>`), only `c<p`/`c>p` are used (drop the
  proxy-target open question), and the migrated pilot `10.27.30.237:40387` is
  currently the one DOWN target in that job.
- 2026-10-25 coordinator fix after preflight: `access_key` is the user name,
  not the nsp user id. On newv OL nodes the name is the backend key id
  (`liangzi-211234`), the value the old outline exported; the id carries the
  internal `newvol-` prefix and would have split every key's series at the
  migration.

# 20261025-1343-ss-outline-compat-metrics Export outline-compatible shadowsocks_data_bytes metrics

- **status**: completed
- **priority**: P1
- **owner**: main/2026-10-25
- **createdAt**: 2026-10-25 13:43

## Description

A central Prometheus scrapes the outline nodes at a fixed per-node <internal-ip>:<port> (e.g. 10.27.31.121:40413; the pilot used 40387) and its dashboards query shadowsocks_data_bytes{access_key,dir=~"c<p|c>p"}. nsp exports nsp_ss_rx/tx_bytes_total with different names and, on OL nodes, metrics are off, so the dashboards break after migration.

nsp should expose an outline-compatible metrics endpoint: the counter shadowsocks_data_bytes labelled by access_key (the user id) and dir, on a configurable host:port with a source allowlist, so the central Prometheus config needs no change.

Acceptance:
- GET /metrics on the configured port returns shadowsocks_data_bytes{access_key,dir} counters matching the old node's names, labels and direction semantics.
- Per-key byte totals match what the node reports to the line API.
- The port and allowlist come from the migrated node's PROM_EPORT / PROM_HOST.
- Hosts without this enabled are unaffected; nsp's own nsp_ss_* metrics are unchanged.

## ActiveForm

Adding outline-compatible Prometheus metrics

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

Follow-up from the newv outline migration ([[project-newv-outline-nodes]]).

Plan: [docs/plan/20261025-1343-ss-outline-compat-metrics.md](../plan/20261025-1343-ss-outline-compat-metrics.md).

- complete: Implemented in 67cfbb11 (BKD sbgz9u7s): shadowsocks_data_bytes{access_key,dir=c<p/c>p} on an allowlist-gated listener, c<p=tx c>p=rx per the old app; nsp-core/ss-driver/nsp suites pass. Dir semantics to confirm on the live central Prometheus after pilot redeploy.

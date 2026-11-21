# 20261121-0530-outline-metric-status-label Label outline traffic counters status="OK"

- **status**: completed
- **priority**: P1
- **owner**: main/2026-11-21
- **createdAt**: 2026-11-21 05:30

## Description

The newv line system reads the central outline Prometheus: its active-key and
online-ratio queries select `shadowsocks_data_bytes{project=..., dir=~"c<p|c>p",
status="OK"}`. The old outline containers export `access_key`, `dir`, `proto`
and `status="OK"`; nsp's outline-compatible counter carries only `access_key`
and `dir`, so since their migration the users of the three nsp OL nodes never
count as active or online there. The hourly traffic rule has no `status`
filter and already includes them.

Add `status="OK"` to the counter: nsp counts only authenticated user traffic.
Do not add `proto`: the upstream flow statistics count TCP and UDP together.

Acceptance: the outline endpoint renders
`shadowsocks_data_bytes{access_key,dir,status="OK"}`; the admin registry is
unchanged.

## ActiveForm

Labelling outline traffic counters status="OK"

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

- complete: OutlineMetrics::record adds status="OK". outline_scrape_exports_only_client_directions_and_user_ids now expects the label and failed before the change; outline_metrics_follow_single_user_flush_deltas expects three labels including status. nsp and ss-driver suites, clippy -D warnings and fmt pass.

# 20261025-0454-outline-node-migration Migrate newv outline nodes to nsp

- **status**: in_progress
- **priority**: P2
- **owner**: main/2026-10-25
- **createdAt**: 2026-10-25 04:54

## Description

Deploy support and a migration script for newv OL nodes: render [shadowsocks], [split_tunnel], [upstream] and [newv] outline settings from the container's env and config, publish the dedicated port range, import the keys, stop the container with restart=no, verify with a legacy-AEAD client, and roll back by restarting the container. Pilot on 124.71.35.6, then the rest of the fleet.

Acceptance:

- Pilot host serves all its keys from nsp with no client change, reports reach the line server, and CN/non-CN egress matches the old node.
- Rollback restores the old container within a minute.

## ActiveForm

Migrating newv outline nodes

## Dependencies

- **blocked by**: 20261025-0454-ss-legacy-aead-keys, 20261025-0454-ss-udp-split-marking, 20261025-0454-upstream-wg-tunnel, 20261025-0454-newv-outline-mode
- **blocks**: (see plan)

## Notes

Part of the newv outline (Shadowsocks) node migration; pilot host 124.71.35.6.

Plan: [docs/plan/20261025-0507-outline-node-migration.md](../plan/20261025-0507-outline-node-migration.md).

2026-10-25 pilot on 124.71.35.6: first cutover (09:22 UTC) failed at start
(read-only /proc/sys for rp_filter) and was rolled back after ~3.5 min.
Local preflight in a sibling container then found and fixed three more
start-up defects (APNIC summary lines, ipset missing from the image,
tunnel health ignoring the handshake). Second cutover 11:07 UTC succeeded:
100 keys active, foreign egress 156.146.53.88, CN egress 124.71.35.6, clean
DNS via the DoT resolvers, no report warnings. The upstream tunnel needed
~90 s for its first handshake (tk follow-up).

2026-10-25 16:03 UTC pilot redeploy with tc_active_only and outline_compat
(nsp 1b7d9818, deploy c06fc98): down ~9.5 min because the split driver's
APNIC download from Guangzhou timed out and is fatal at start; restored by
switching the split source to a local CIDR file (tk #685, #686, #687). The
central outline Prometheus target 10.27.30.237:40387 is up again with
access_key = backend key id. migrate-ol's conntrack cleanup was a no-op
(port ranges are not matched by conntrack 1.4.8) and caused the ~90 s
tunnel handshake delay of the first cutover; fixed in deploy a7452ea.

2026-10-25 19:41 UTC pilot redeploy (nsp cb26502e): split source back to
auto, cache seeded under /var/lib/nsp-ol/split; nsp started from the cache
and refreshed APNIC through the tunnel about 5 s later (no degraded state).
Restart took seconds instead of the 9.5 min of the 15:53 redeploy. Central
Prometheus target up at 19:42:24.

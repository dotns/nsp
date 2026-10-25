# 20261025-0454-newv-outline-mode Serve newv outline nodes from the Shadowsocks driver

- **status**: completed
- **priority**: P1
- **owner**: main/2026-10-25
- **createdAt**: 2026-10-25 04:54

## Description

Add an outline mode to the newv module: pull users from the line server (/v3/api/ol/node_info), derive their passwords, keep their keys on dedicated ports with rate and expiry, and report line_info, traffic_info and online_client_ip exactly as the newv outline container does.

Acceptance:

- With the same env-derived settings, the line server sees the same endpoint, users and report shapes as from the old container.
- Users appear within one pull interval and expire at their expire_time.

## ActiveForm

Adding the newv outline mode

## Dependencies

- **blocked by**: 20261025-0454-ss-legacy-aead-keys
- **blocks**: (see plan)

## Notes

Part of the newv outline (Shadowsocks) node migration; pilot host 124.71.35.6.

Plan: [docs/plan/20261025-0507-newv-outline-mode.md](../plan/20261025-0507-newv-outline-mode.md).

- complete: Implemented in the feat(newv) commit (BKD nwxfz2y8) plus a fix skipping already-expired users; split now starts without WireGuard; combined suites (834 tests) and clippy passed.

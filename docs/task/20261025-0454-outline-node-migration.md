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

# 20261025-0454-ss-udp-split-marking Keep Shadowsocks UDP working under split-tunnel marking

- **status**: completed
- **priority**: P1
- **owner**: main/2026-10-25
- **createdAt**: 2026-10-25 04:54

## Description

While split-tunnel outbound marking is available, the Shadowsocks driver turns UDP off entirely, because the embedded UDP relay cannot mark per destination. Outline clients need UDP (DNS, QUIC) on split nodes.

Acceptance:

- With split marking active, SS UDP to a CN destination leaves through interface_cn and to other destinations through interface_default.
- TCP marking behaviour is unchanged.

## ActiveForm

Restoring Shadowsocks UDP under split marking

## Dependencies

- **blocked by**: (none)
- **blocks**: (see plan)

## Notes

Part of the newv outline (Shadowsocks) node migration; pilot host 124.71.35.6.

Plan: [docs/plan/20261025-0507-ss-udp-split-marking.md](../plan/20261025-0507-ss-udp-split-marking.md).

- complete: Implemented in e5262573 (BKD 9wm13naz): mark_udp_relay (migration 0025), nsp_cn_dst batch routes, split-owned SO_MARK preflight, SS UDP kept under marking; combined suites passed after merging with the upstream tunnel.

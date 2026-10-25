# 20261025-1343-ss-lazy-tc-shaping Install Shadowsocks tc shaping lazily for active ports only

- **status**: completed
- **priority**: P1
- **owner**: main/2026-10-25
- **createdAt**: 2026-10-25 13:43

## Description

nsp installs a tc class and filters for every rated Shadowsocks key at once (build_ss_tc_desired_set_for_rates, crates/ss-driver/src/driver.rs:2349, all slots with rate_kbps>0). A node with thousands of keys but ~100 active clients still gets thousands of classes, and the tc owner range caps at 4096 ports (crates/netctl), so a large node fails to start. The old outline node shaped lazily: every 15 s it kept tc only for keys with traffic in the last 120 s and removed idle ones.

Acceptance:
- Only ports active within a configurable window get tc shaping; idle ports hold none.
- A newly active port gets its class within one refresh; a port idle past the window loses it.
- A node with more rated keys than the tc port cap still runs, as long as active ports stay under the cap.
- Download-only shaping and the in-process backend fallback keep working.

## ActiveForm

Making Shadowsocks tc shaping lazy

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

Follow-up from the newv outline migration ([[project-newv-outline-nodes]]).

Plan: [docs/plan/20261025-1343-ss-lazy-tc-shaping.md](../plan/20261025-1343-ss-lazy-tc-shaping.md).

- complete: Implemented in cd96563b (BKD dhfllqzl): tc_active_only + tc_active_window_secs (1..=300), active-port filtering in the tc desired set, 15s refresh reusing the existing reconcile; in-process limiter unchanged; suites pass.

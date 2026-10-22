# 20261022-1725-tc-apply-changed-only Apply only changed tc rules

- **status**: completed
- **priority**: P0
- **owner**: main/2026-10-22-newv
- **createdAt**: 2026-10-22 17:25

## Description

`ShellTcManager::apply` runs `tc` for every desired rule on every call.
The WireGuard driver applies its whole rate set on each peer add and each
rate change, so with rate-limited peers every newv push cost grows with the
peer count: on an empty test node, 100 pushes took 63 s and 223 took 300 s
(rate limit on), against 300 in 4.8 s with the limit off. Moving a newv port
(about 1800 peers) to nsp would leave its users offline for most of an hour.

Acceptance: `apply` runs `tc` only for rules that are new, differ from
the persisted rule, or are missing from the kernel; removals as before.

## ActiveForm

Applying only changed tc rules

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

Approved with the newv rollout ("逐步更新"); measured on 156.146.56.201
port 19730.

- complete: ShellTcManager::apply ensures only new, changed or missing rules (crates/netctl/src/tc.rs); netctl, wg-driver, ss-driver, api, nsp suites and workspace clippy pass.

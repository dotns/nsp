# 20261026-1321-drop-gotatun-remnants Drop the gotatun remnants

- **status**: completed
- **priority**: P3
- **owner**: main/2026-10-26
- **createdAt**: 2026-10-26 13:21

## Description

The userspace WireGuard backend moved from gotatun to nsplane in
bfd8ad02, but two places still name gotatun:

- `BackendKind::parse` (`crates/wg-driver/src/backend/mod.rs`) accepts
  `"gotatun"` as an alias of `userspace`. No deployment uses it.
- Phase 26 (`tests/e2e/src/26-wg-multi-peer.test.ts`) explains its
  userspace skip with "`wg show` cannot read a gotatun-managed TUN". The
  userspace device serves a UAPI socket now; the skip still holds because
  the lazy backend installs a peer only on its client's handshake.

Acceptance: `"gotatun"` is rejected like any unknown backend; the phase 26
comment gives the current reason. History records (changelog, plans,
tasks, code review) stay as they are.

## ActiveForm

Dropping the gotatun remnants

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

- complete: `BackendKind::parse` no longer maps `gotatun` (assertion added to `parse_kind_accepts_known_aliases`, failed before the change); phase 26 comment updated. wg-driver and nsp suites, workspace clippy and fmt pass; the e2e tsc errors (168) predate the change.

- complete: Alias removed, comment updated, suites pass.

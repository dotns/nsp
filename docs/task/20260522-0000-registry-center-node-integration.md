# 20260522-0000-registry-center-node-integration Registry-center protocol + node-side integration

- **status**: closed
- **priority**: P1
- **owner**: coordinator-6qew
- **createdAt**: 2026-05-22 (pending exact time)

## Description

Umbrella task for [20260522-0000-registry-center](../plan/20260522-0000-registry-center.md). Delivers the node
side of the registry-center protocol: explicit `/register` handshake,
center-issued `node_id` / token, a `peers` section in `/config` with
`source=control` enforcement, centralized IPAM via pushed subnet
slice, PSK rotation window, and removal of operator-supplied
`NSP_CONTROL_NODE_ID`.

Backwards compatibility with the current operator-ID control-center
protocol is **explicitly not required** (user instruction). Affected
deployments must redeploy.

Acceptance criteria:

- A node configured only with `NSP_REGISTRY_BOOTSTRAP_TOKEN` can
  register, persist `(node_id, token)`, and run a full
  `/config` → `/status` → `/report` cycle.
- `source=local` peers created via `/api/users/:id/peers` are never
  modified or deleted by a control reconcile (Full or Delta, `merge`
  or `replace`).
- `source=control` peers are applied to the WG data plane and
  reflected in `/api/wg/peers` as read-only.
- A PSK rotation with `psk_valid_from` in the future does not break
  any existing client session before the cutover.
- `docs/control-center.md` describes the v2 protocol end-to-end with
  examples; running the integration suite (REG-010) against the doc's
  example exchanges passes.

This task is split into REG-002 … REG-010 once [20260522-0000-registry-center](../plan/20260522-0000-registry-center.md)
is approved. Until then, the umbrella stays `pending`.

## ActiveForm

Designing and implementing the registry-center protocol

## Dependencies

- **blocked by**: 20260522-0000-registry-center approval
- **blocks**: (none)

## Notes

- Plan: [20260522-0000-registry-center](../plan/20260522-0000-registry-center.md)
- Existing protocol doc to rewrite: [docs/control-center.md](../control-center.md)
- Node-side client to extend: `crates/nsp/src/control.rs`
- WG peer model: `crates/wg-driver/src/model.rs`
- Codex second-opinion summary is captured in 20260522-0000-registry-center §Context (D2–D12).

- close: Superseded by 20260928-1331-managed-node-mode, which covers enrollment and WireGuard peers together with every other grant.

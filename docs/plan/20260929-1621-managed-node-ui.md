# Managed node UI

- **status**: completed
- **createdAt**: 2026-09-29 16:21
- **approvedAt**: 2026-09-29 16:21
- **relatedTask**: 20260929-1621-managed-node-ui

## Context

The local status response now includes `deployment_mode`, but the UI still offers business editing controls in managed mode. The server rejects those writes with `managed_by_center`.

## Proposal

Use the cached status response to provide a managed-mode value to the authenticated layout and its pages. Show an ownership banner in that layout. Disable business editing at each control while retaining read interactions and authentication maintenance. Surface ownership conflicts through the shared HTTP client and refresh status after a conflict.

## Risks

Controls are spread across several pages and dialogs. Tests must cover the affected entries and standalone behavior. The server remains authoritative for stale UI state.

## Scope

The authenticated UI, its HTTP client, affected feature pages, and focused UI tests.

## Alternatives

A blanket disabled form would also block read interactions and password maintenance. Each business control is gated using the same status mode instead.

## Verification

The UI component suite verifies managed and standalone behavior across the affected pages, peer controls, and ownership conflicts. Rust formatting, Clippy, workspace tests, UI type checking, lint, tests, and production build passed.

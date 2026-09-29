# Managed node UI

- **status**: completed
- **priority**: P1
- **owner**: active implementation
- **createdAt**: 2026-09-29 16:21

## Description

Display managed ownership and disable local business mutations across the node UI while keeping standalone behavior and authentication maintenance available.

## ActiveForm

Managed ownership is implemented across the authenticated UI.

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

The local mutation classification and status response were inspected before editing. The initial managed UI test failed to resolve the absent ownership component; the failing output is retained outside the repository. The managed UI suite covers both deployment modes, mutation controls, password access, the ownership banner, and a conflict-triggered status refetch. The existing standalone test fixture now supplies the status mode it depends on. Rust formatting, Clippy, workspace tests, UI type checking, lint, tests, and production build passed. The UI suite reported 84 passing tests.

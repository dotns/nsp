# Accept the current cursor on a managed no-op response

- **status**: completed
- **priority**: P1
- **owner**: agent-operator/2026-10-07
- **createdAt**: 2026-10-07 09:00

## Description

A managed node rejects a no-op response whose cursor differs from its processed cursor, so a center write that changes no content leaves the node failing every pull and shown as out of sync.

## Proposal

See [the plan](../plan/20261007-0900-managed-noop-cursor.md).

## Acceptance

- A no-op with a new cursor advances the processed cursor without applying anything.
- A no-op with a cursor before any processed cursor is rejected.
- On a real node, an unchanged write in the center leaves the node in sync.

## Result

Implemented in `crates/nsp/src/control.rs` with the specification sentence in `docs/control-center.md`. See the plan for the verification record.

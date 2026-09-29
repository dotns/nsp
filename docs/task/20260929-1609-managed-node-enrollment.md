# Managed node enrollment

- **status**: completed
- **priority**: P1
- **owner**: managed-node-enrollment
- **createdAt**: 2026-09-29 16:09

## Description

Enroll empty nodes with a single-use bootstrap token, seal the durable identity, and enforce managed ownership across restarts.

## ActiveForm

Implemented and verified enrollment, transport, and managed end-to-end behavior.

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

Investigation found a static control credential client, a durable ownership record, and an exclusive enrollment guard shared with local business writes. The proposal is recorded in the matching plan file.

The transport test first failed with `plain HTTP must require explicit opt-in` and then passed after adding the explicit option and disabling redirects. A settings provenance test first failed with `no such column: business_override_written` and passed after the new migration and transactional marker update. Registration tests cover durable sealed identity, empty-state checks, failed writes, lost and rejected responses, master-key enforcement, and a repeated race through the local API router. The focused enrollment run passed twelve tests, including the ownership race; descriptor tests passed three tests. Formatting, workspace lint, workspace tests, UI typecheck, UI lint, UI tests, and end-to-end TypeScript typecheck passed. The managed Docker fixture now issues one token per node before startup; the container scenarios await an isolated Docker run.

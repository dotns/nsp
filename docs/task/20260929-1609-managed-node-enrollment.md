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

The transport test first failed with `plain HTTP must require explicit opt-in` and then passed after adding the explicit option and disabling redirects. A settings provenance test first failed with `no such column: business_override_written` and passed after the new migration and transactional marker update. Registration tests cover durable sealed identity, empty-state checks, failed writes, lost and rejected responses, master-key enforcement, and a repeated race through the local API router. The focused enrollment run passed thirteen tests, including the ownership race; descriptor tests passed three tests. Formatting, workspace lint, workspace tests, UI typecheck, UI lint, UI tests, and end-to-end TypeScript typecheck passed.

First-boot host settings seeding used the local business patch path and set the override marker before enrollment. A startup regression test first found marker value 1 where 0 was required. Host seeding now persists the effective domain and WG subnet without marking a local business edit; explicit local patches still set the marker even when values match defaults. The managed container scenarios passed twice with four tests and no skips. The disabled API scenarios passed twice with four tests; eight unrelated cases are conditionally skipped in that mode. The full workspace check passed after the correction.

The WG descriptor lists the gateway and the live DNS secondary address in stable, distinct order. The control URL paths use the center-assigned node identifier directly after the registration response passes the shared path-safe grammar. An invalid response with a slash in its node identifier first became durable, then remained pending without an identity after switching to the validated response type. Control-path tests cover the valid punctuation in the grammar. Fourteen focused enrollment tests, formatting, workspace lint, workspace tests, UI typecheck, UI lint, and UI tests pass.

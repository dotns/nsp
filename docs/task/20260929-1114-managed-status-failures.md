# Managed status failures

- **status**: completed
- **priority**: P1
- **owner**: managed contract implementation
- **createdAt**: 2026-09-29 11:14 UTC

## Description

Expose the current unresolved managed failure set in status, with report-compatible identities and failure details. Validate the new shape with contract fixtures.

## ActiveForm

Adding unresolved managed failures to the status contract.

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

The status request currently has only service state and host capability issues. `/report` already carries outcomes and is the delivery path. Add the required array, one valid vector, four invalid vectors, and a focused verification run before the workspace checks.

The focused test first failed with `unknown field runtime.managed_failures` when given a valid failure set. The finished contract requires the array and documents report-compatible identities, failure details, and resolution. A second valid vector covers the optional firewall rule identity. Each invalid vector is rejected for its stated reason. The focused contract suite passed all five tests. Rust formatting, Clippy, workspace tests, UI typecheck, lint, and UI tests passed; the UI suite reported 15 files and 62 tests.

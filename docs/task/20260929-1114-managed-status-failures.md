# Managed status failures

- **status**: in_progress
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

A later focused test showed that status accepted a bearer credential as a failure code. The status rule now requires a fixed non-secret identifier matching `^[a-z][a-z0-9_]{0,63}$`, and the contract vectors retain a valid safe-code control alongside a bearer-credential rejection. Replacing only the invalid fixture's code with the valid control restores the same valid body. The merged focused suite passed all five tests. Report outcome codes and runtime issue codes have separate contract scope and remain unchanged.

The latest complete check passed formatting and Clippy, then stopped at `dns::tests::put_dns_success_marks_initialized` in the API crate: the response was 500 rather than 200. That test is outside the status contract scope. The remaining workspace tests and UI checks did not run, so this revision awaits a clean complete check.

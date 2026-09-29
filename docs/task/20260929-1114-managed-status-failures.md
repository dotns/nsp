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

A focused test showed that status accepted a bearer credential as a failure code. The shared `code` wire type now applies to status managed failures, report outcomes, and runtime issues. It accepts 1 to 64 characters matching `^[a-z][a-z0-9_]*$`; the error response retains its closed enum. Six invalid fixtures cover bearer-shaped and sentence-shaped values for the three fields. Replacing only an invalid code with a valid control restores each valid body. The focused contract suite passes all six tests.

The new test first failed because a report outcome accepted a bearer credential as its code. The finished contract suite passed all six tests. Formatting, Clippy, all Rust workspace tests, UI typecheck, lint, and UI tests passed; the UI suite passed 15 files and 62 tests. An earlier complete check stopped at `dns::tests::put_dns_success_marks_initialized` in the API crate when the response was 500 rather than 200; it passed in the complete check for this revision without any change to that API code.

The wire specification also needs a producer rule: fixed code strings come from closed enums in source, never from request or credential content or diagnostics. Syntax validation remains the receiver rule and cannot prove secrecy. Per-field fixture coverage for length boundaries and unfamiliar well-formed identifiers is being added.

The producer rule is documented. The focused test first failed because the wire specification lacked that rule, then passed after it was added. Each of the three code fields has invalid vectors for a mixed-case Base64 credential, a sentence, an empty value, and a 65-character value, plus valid vectors for one character, 64 characters, and an unfamiliar identifier. The focused contract suite passed seven tests. Formatting, Clippy, all Rust workspace tests, UI typecheck, lint, and UI tests passed; the API unit suite passed 114 tests and the UI suite passed 62 tests. The earlier DNS API failure did not recur; no DNS code changed.

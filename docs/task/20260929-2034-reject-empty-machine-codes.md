# Reject empty machine codes

- **status**: completed
- **priority**: P1
- **owner**: (assigned)
- **createdAt**: 2026-09-29 20:34

## Description

Make machine-code validation total for status managed failures, report outcomes, and runtime issues. Empty and malformed codes must return a validation error at the field path. Keep syntactically valid unknown codes accepted.

## ActiveForm

Adding a regression test and replacing the unsafe first-byte access.

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Investigation

The shared `code` validator indexes byte zero after checking only the upper length bound. An empty string therefore panics. All three relevant fields call this validator.

## Proposal

Test empty values in all three fields and exhaustively test strings of length zero to two over a small alphabet with non-ASCII input. Replace byte indexing with a checked first-byte read while retaining the existing ASCII grammar and length bound.

## Notes

The first regression run failed before reaching the validator because the selected status fixture had no issue entry. The corrected failing-first run recorded an assertion failure: the shared string helper returned `expected nonempty string` for an empty code; the public entry point did not panic. The validator now reports `invalid machine code` at the field path without indexing. The focused core contract suite passes all 12 tests, including the three field paths and 31 short strings per path. Formatting, Clippy, Rust workspace tests, TypeScript typecheck, lint, and UI tests passed.

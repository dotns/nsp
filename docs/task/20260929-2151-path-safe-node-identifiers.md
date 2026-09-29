# Path-safe node identifiers

- **status**: completed
- **priority**: P1
- **owner**: managed-contract
- **createdAt**: 2026-09-29 21:51

## Description

Define and validate a single path-safe grammar for center-assigned node IDs in registration responses and node URLs.

## ActiveForm

Validating registration response node IDs against the path-safe grammar.

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

The existing registration response check accepts any nonempty string. The response ID is also a variable URL path segment.

## Acceptance

The reference validator and core validator accept `node-001.eu_west`, a one-character ID, and a 64-character ID. Both reject `.`, `..`, a slash, a space, an empty ID, and a 65-character ID with an error naming `node_id`. The focused suites passed: 9 reference tests and 13 core tests.

The initial reference test failed on `invalid-register-node-dot.json`: `invalid-register-node-dot.json: ()`. The captured output is held outside the repository in the work evidence directory.

## Checks

`cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --all-features --locked`, and the UI typecheck, lint, and test commands passed. The UI test suite reported 16 files and 84 tests passed.

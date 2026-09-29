# Path-safe node identifiers

- **status**: completed
- **createdAt**: 2026-09-29 21:51
- **approvedAt**: 2026-09-29 21:51
- **relatedTask**: 20260929-2151-path-safe-node-identifiers

## Context

The registration response currently accepts any nonempty string for `node_id`. The same value occupies a URL path segment, where dot segments are normalized and other characters require an encoding agreement.

## Proposal

Specify a 1 to 64 character ASCII grammar starting with a letter or digit, followed by letters, digits, dots, underscores, or hyphens. Apply it to the registration response in the contract vector validator and core managed validator. Add valid and invalid fixtures and boundary tests.

## Risks

Previously accepted center-assigned IDs outside the grammar will be rejected during enrollment. This is intentional for path safety.

## Scope

The wire specification, registration fixtures, reference validation, core validation, and focused tests.

## Alternatives

Encoding arbitrary UTF-8 IDs would require a coordinated, unambiguous path representation. The restricted grammar avoids that complexity.

## Annotations

The requested contract change authorizes implementation.

## Verification

The initial registration response grammar test failed on the dot-segment fixture. The reference and core focused suites pass after validation was added. The Rust formatting, Clippy, workspace tests, and UI typecheck, lint, and tests all pass.

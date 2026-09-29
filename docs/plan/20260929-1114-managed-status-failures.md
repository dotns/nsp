# Managed status failures

- **status**: implementing
- **createdAt**: 2026-09-29 11:14 UTC
- **approvedAt**: 2026-09-29 11:14 UTC
- **relatedTask**: 20260929-1114-managed-status-failures

## Context

The status request reports runtime state but has no unresolved managed failure list. Report outcomes already define sections, identities, results, and error details. Contract vectors validate documented fields and fixture semantics.

## Proposal

Require `runtime.managed_failures` in status. Reuse report identities and failure details, with each entry carrying its own processed cursor. Keep `/report` as the outcome delivery path. Add valid and invalid status vectors and validate identities, allowed results, and digest presence.

Failure codes use fixed non-secret identifiers matching `^[a-z][a-z0-9_]{0,63}$`. Validate this syntax in the status contract vectors and reject credential-bearing text. This rule applies only to status managed failures.

## Risks

The array changes the required status shape. Existing status fixtures and consumers must include an empty array when there is no unresolved failure.

## Scope

Only the status contract, status fixtures, and contract vector test change.

## Alternatives

Reusing `/report` alone cannot recover the current failure set after lost reports.

## Verification

The focused contract vector suite passed all five tests. The full Rust formatting, Clippy, workspace test, UI typecheck, lint, and UI test sequence passed. The UI suite passed 15 files and 62 tests.

A further contract vector pairs a valid safe code with an invalid bearer credential. The latter is rejected by the code rule after the other status properties pass. The standalone reproducer's behavioral assertion is retained in the contract vector suite.

The latest complete check passed formatting and Clippy, then stopped in an unrelated DNS API unit test: a successful update returned 500 where 200 was expected. The remaining workspace and UI checks did not run.

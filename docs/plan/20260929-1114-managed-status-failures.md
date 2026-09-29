# Managed status failures

- **status**: completed
- **createdAt**: 2026-09-29 11:14 UTC
- **approvedAt**: 2026-09-29 11:14 UTC
- **relatedTask**: 20260929-1114-managed-status-failures

## Context

The status request reports runtime state but has no unresolved managed failure list. Report outcomes already define sections, identities, results, and error details. Contract vectors validate documented fields and fixture semantics.

## Proposal

Require `runtime.managed_failures` in status. Reuse report identities and failure details, with each entry carrying its own processed cursor. Keep `/report` as the outcome delivery path. Add valid and invalid status vectors and validate identities, allowed results, and digest presence.

Every node-sent machine code uses the named `code` wire type: status managed failure codes, report outcome codes, and status issue elements. The type accepts 1 to 64 lowercase ASCII letters, digits, and underscores, starting with a letter. Validate credential-shaped and message-shaped rejections for each field while keeping the error response code as its closed enum.

## Risks

The array changes the required status shape. Existing status fixtures and consumers must include an empty array when there is no unresolved failure. The shared code type narrows report and status telemetry values to fixed non-secret identifiers.

## Scope

The status and report tables, the shared wire type definition, their fixtures, and the contract vector test change.

## Alternatives

Reusing `/report` alone cannot recover the current failure set after lost reports.

## Verification

The focused contract vector suite passes six tests. Valid safe codes cover the lower and upper length bounds. For each node-sent code field, both bearer-shaped and sentence-shaped values are rejected, and restoring the code alone makes the same body valid. The complete formatting, Clippy, Rust workspace, UI typecheck, lint, and UI test sequence passed. The UI suite passed 15 files and 62 tests. An earlier complete check stopped in an unrelated DNS API unit test, where a successful update returned 500 instead of 200; that failure did not recur in the complete check.

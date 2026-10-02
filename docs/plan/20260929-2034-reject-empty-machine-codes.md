# Reject empty machine codes

- **status**: completed
- **createdAt**: 2026-09-29 20:34
- **approvedAt**: 2026-09-29 20:34
- **relatedTask**: 20260929-2034-reject-empty-machine-codes

## Context

The shared machine-code validator indexed the first byte, although its string helper already rejected empty input before that access. Public parsing returned a path-bearing error rather than panicking. Status failure codes, report outcome codes, and runtime issues use the validator.

## Proposal

Add regression coverage for the three field paths and all short strings over an alphabet including non-ASCII. Read the first byte through `next()` and reject absence or any grammar mismatch. Preserve acceptance of unfamiliar but grammatical identifiers.

## Risks

A test fixture could fail a surrounding field rule before reaching the code validator; use known valid message bodies and change only the code value.

## Scope

The core validator and its contract test.

## Alternatives

A separate emptiness check would retain the unchecked indexing expression. A checked first-byte read makes the validator total directly.

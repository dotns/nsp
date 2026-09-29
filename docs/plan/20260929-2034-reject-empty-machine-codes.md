# Reject empty machine codes

- **status**: completed
- **createdAt**: 2026-09-29 20:34
- **approvedAt**: 2026-09-29 20:34
- **relatedTask**: 20260929-2034-reject-empty-machine-codes

## Context

The shared machine-code validator indexes the first byte even for empty input. Status failure codes, report outcome codes, and runtime issues use that validator.

## Proposal

Add regression coverage for the three field paths and all short strings over an alphabet including non-ASCII. Read the first byte through `first()` and reject absence or any grammar mismatch. Preserve acceptance of unfamiliar but grammatical identifiers.

## Risks

A test fixture could fail a surrounding field rule before reaching the code validator; use known valid message bodies and change only the code value.

## Scope

The core validator and its contract test.

## Alternatives

A separate emptiness check would fix the immediate panic but leave the indexing expression in place. A checked first-byte read makes the validator total directly.

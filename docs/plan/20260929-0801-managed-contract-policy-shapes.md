# Managed contract policy shapes

- **status**: completed
- **createdAt**: 2026-09-29 08:01
- **approvedAt**: 2026-09-29 08:01
- **relatedTask**: 20260929-0801-managed-contract-policy-shapes

## Context

The managed contract uses a flattened DNS upstream list, a single split tunnel mark, and mandatory descriptor fields for optional services. Report outcomes cannot describe settings, firewall, or whole-user rejection. Existing vector tests derive validation from the contract tables.

## Proposal

Represent the complete managed DNS and split tunnel business policy with node field names and defaults. Make descriptor fields conditional on capabilities. Define section-specific report outcome identities and required keys. Clarify bootstrap input, rate-limited SS grants, and registration cache behavior. Update fixtures and vector validation to exercise these invariants.

## Risks

The canonical settings digest changes because its semantic fields change. Every fixture carrying settings must be updated together. Descriptor and report validation must reject both missing and extra fields.

## Scope

The managed contract, its fixtures and vector test, and obsolete duplicate test only.

## Alternatives

A compatibility mapping would preserve obsolete fields but would conflict with the unreleased closed v1 shape.

## Acceptance

The managed contract vectors and local API route classification tests pass. The workspace format, Clippy, all-features Rust tests, UI typecheck, lint, and UI tests pass. The changed settings digest and all valid and invalid vectors are verified against the amended field tables.

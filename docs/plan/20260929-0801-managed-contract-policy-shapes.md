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

## Policy validation

The vector validator accepts unsigned integers without enforcing the node's split tunnel mark width, nonzero and distinct marks, or refresh bounds. The same predicate admits QUIC values outside the node's u32 fields and enabled-service limits. The contract tables need explicit ranges and the vector validator must enforce the node's policy conditions. Invalid fixtures should cover each rejected boundary.

## Policy validation result

The split tunnel validator enforces nonzero distinct u32 marks and a refresh interval of 60..31536000 seconds after applying nullable defaults. QUIC policy fields use u32 wire ranges; enabled QUIC enforces nonzero connection, idle, stream, and per-IP Hello limits, plus a global Hello limit at least as large as the per-IP limit. Disabled QUIC may carry zero limits. Invalid and boundary fixtures exercise these conditions.

## Current verification

The contract vectors and route classification pass. Workspace formatting and Clippy pass. The first workspace Rust run encountered the known intermittent SQLite migration uniqueness conflict in an unrelated DNS database test. The complete self-check rerun passed formatting, Clippy, all-features Rust tests, UI typecheck, lint, and UI tests. The first and passing logs are `rework-self-check.log` and `self-check-rerun.log` in the external evidence directory.

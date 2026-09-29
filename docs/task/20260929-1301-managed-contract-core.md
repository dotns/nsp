# Managed contract core

- **status**: completed
- **priority**: P1
- **owner**: managed contract implementation
- **createdAt**: 2026-09-29 13:01

## Description

Provide strict wire types, path-specific validation, secret handling, and canonical hashes for managed control messages.

## Investigation and proposal

The wire tables and canonical encoding are specified in docs/control-center.md. The fixture suite covers valid and invalid shapes and supplies golden section digests. Implement a pure core module with typed messages, validate source JSON against fixed schemas and cross-field rules, then hash validated semantic values. The principal risk is a mismatch between JSON presence and optional null semantics; validate before serde conversion.

## Acceptance

The focused test covers the complete fixture inventory, golden hashes, ordering, IPv4 rejection, cursor preservation, redacted Debug output, and code grammar. The first run failed with unresolved import `nsp_core::managed`; evidence is stored outside the repository. Rust format, clippy, workspace tests, and UI typecheck, lint, and tests passed.

The firewall comment digest and all full-response section digests match their golden values and the config-request state hashes. Every invalid fixture now asserts a specific offending path, with valid fixtures checked independently. The focused core test and the complete Rust/UI self-check passed after these additions.

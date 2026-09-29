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

The focused test covers the complete fixture inventory, golden hashes, ordering, IP syntax validation, cursor preservation, redacted Debug output, and code grammar. The first run failed with unresolved import `nsp_core::managed`; evidence is stored outside the repository. Rust format, clippy, workspace tests, and UI typecheck, lint, and tests passed.

The firewall comment digest and all full-response section digests match their golden values and the config-request state hashes. Every invalid fixture now asserts a specific offending path, with valid fixtures checked independently. The focused core test and the complete Rust/UI self-check passed after these additions.

Event data validation now checks that its compact serialized `config_changed` frame fits the protocol byte limit and identifies `cursor` when it does not. A focused regression covers a valid event, the exact byte boundary, an oversized cursor, and JSON escaping that expands the frame. The focused core tests and the prescribed Rust and UI checks passed. A transport reader must measure actual raw frame bytes, including framing and whitespace, when implemented.

Every public managed wire type now deserializes through a private raw serde type and a validating conversion. Fields are private, with read-only accessors; `TryFrom<Value>` is the validated construction path. Direct deserialization tests cover each public subtree, and event tests cover the serialized byte boundary. Validation that depends on the node's effective address slice or descriptor reservations belongs to the state projector, where that context is available. The focused core suite and the prescribed Rust and UI checks passed.

The wire layer accepts syntactically valid IPv4 and IPv6 addresses and CIDRs, while rejecting malformed addresses and out-of-range prefixes. Address allocation and the runtime IPv4 limit are validated when projecting a user or settings outcome with node context. The focused test first failed on a valid IPv6 peer; the corrected IP parser and focused suite pass.

The complete Rust and UI self-check passed after the address syntax change. The focused core suite passed with all fixture, hash, wire-type, event-frame, and address-syntax cases.

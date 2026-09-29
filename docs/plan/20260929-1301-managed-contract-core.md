# Managed contract core

- **status**: completed
- **createdAt**: 2026-09-29 13:01
- **approvedAt**: 2026-09-29 13:01

## Context

The managed protocol has closed field tables, cross-field constraints, and typed canonical section hashing. Existing code has no reusable core implementation.

## Proposal

Add a pure managed module with strict typed messages and path-specific validation. Encode section values from validated semantic JSON with declared integer tags, stable identity ordering, and exact UTF-8. Zeroize secret fields and redact their Debug output.

## Risks

Nullable settings require explicit presence checks. Cross-field rules must remain aligned with the wire specification.

## Scope

Core module, public module export, and focused fixture tests.

## Alternatives

A node-local implementation would duplicate policy in each runtime consumer.

## Verification

The focused fixture test and the prescribed workspace checks passed.

Golden hash comparisons include the firewall comment case and config-request state. The invalid fixture suite pins each expected error path and verifies valid controls. Focused and workspace checks passed.

## Construction and validation

Public wire types use private raw serde inputs and fallible conversion so direct deserialization enforces subtree rules. Private fields and read-only accessors prevent Rust callers from constructing invalid serializable values. Contextual address checks use node state in the later projection layer; the wire layer accepts syntactically valid IPv4 and IPv6 addresses. Focused and workspace checks passed.

## Address syntax

Wire parsing validates IP and CIDR syntax for either address family. Slice membership, peer-address uniqueness, service-address collisions, and runtime address-family support require node context in the projection layer.

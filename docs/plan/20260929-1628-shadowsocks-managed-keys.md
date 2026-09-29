# Shadowsocks managed keys

- **status**: completed
- **createdAt**: 2026-09-29 16:28
- **approvedAt**: 2026-09-29 16:28

## Context

The managed wire table declares both Shadowsocks credentials as `key32`, while the AES-128-GCM driver uses 16-byte user and server keys. The reference and core validators follow the incorrect table, and the fixtures encode 32-byte values.

## Proposal

Define `key16` as canonical standard base64 of exactly 16 bytes. Apply it to the Shadowsocks user PSK and descriptor identity key only. Update validators, affected fixtures, and the users digest. Add positive and negative checks for both paths.

## Risks

Changing a credential alters the canonical users digest. All fixtures containing a Shadowsocks credential must be updated without changing WireGuard or tunnel keys.

## Scope

The wire document, fixture corpus, reference validator, core validator, and focused contract tests.

## Alternatives

Retaining 32-byte Shadowsocks keys would conflict with the driver's cipher requirement.

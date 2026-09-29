# Shadowsocks managed keys

- **status**: completed
- **priority**: P1
- **owner**: managed contract implementation
- **createdAt**: 2026-09-29 16:28

## Description

Make the managed Shadowsocks credential fields use canonical standard base64 of exactly 16 bytes. Preserve 32-byte WireGuard and tunnel keys.

## Investigation and proposal

The Shadowsocks driver uses a 16-byte key for its AES-128-GCM cipher. The managed wire table and both validators currently require 32 bytes for the user PSK and server identity key. Add a `key16` wire type, update the two fields, fixtures, digest, and focused contract tests.

## Acceptance

The new reference and core tests first rejected valid 16-byte keys under the old `key32` rules. Both focused contract suites now pass. The fixture inventory includes explicit 32-byte Shadowsocks user and identity key failures with path-specific errors. The users digest and config request hash match the revised user fixture.

Rust format checking, Clippy, workspace tests, and UI typecheck, lint, and tests passed. The first failing tests are recorded in external evidence.

The desired-user persistence test now uses a valid 16-byte Shadowsocks key and checks the same key is absent from the database file. Its focused test passed. The complete Rust and UI check passed after this fixture correction.

# Shadowsocks user session cancellation

- **status**: in_progress
- **priority**: P1
- **createdAt**: 2026-09-30 04:23

## Description

Revoke one user's authenticated Shadowsocks sessions without interrupting other established sessions sharing the listener. Use the authorized 1.25 dependency update to identify the authenticated user.

## Investigation and implementation

The live session tracker currently belongs to an entire listener. Managed removal cancels that tracker and then synchronizes all listeners from storage. Strengthen the real encrypted regression to retain the other user's original TCP stream after removal. The plan requires key removal and session registration to share an ordering boundary, followed by awaited per-user cancellation. Standalone enable, disable, rotation, and removal retain their behavior.

## Acceptance results

Pending. UI initialization completed successfully and the generated route tree has no diff. The strengthened real shared-port regression failed before implementation: Bob's original connection returned UnexpectedEof after revocation (one failed test, zero passed). Dependency feature selection, lockfile changes, UDP attribution, and focused/full validation results will be recorded after verification.

## Dependency changes

The authorized release is pinned to the 1.25 series. The required AEAD-2022 feature directly enables the cryptographic backend; disabling it would remove required cipher support. Default features remain off, with server and AEAD-2022 enabled.

Added lock entries: aead 0.6.1, aes 0.9.3, aes-gcm 0.11.1, aws-lc-rs 1.18.1, aws-lc-sys 0.45.0, base64 0.23.1, block-buffer 0.12.1, chacha20poly1305 0.11.0, cipher 0.5.2, cmake 0.1.58, cmov 0.5.4, cpubits 0.1.1, crypto-common 0.2.2, ctr 0.10.1, ctutils 0.4.2, dunce 1.0.5, fs_extra 1.3.0, ghash 0.6.0, hybrid-array 0.4.15, inout 0.2.2, jobserver 0.1.35, poly1305 0.9.1, polyval 0.7.3, sealed 0.7.0, shadowsocks 1.25.0, shadowsocks-crypto 0.8.0, shadowsocks-service 1.25.0, spin 0.12.3, syn 3.0.6, universal-hash 0.6.1, untrusted 0.7.1.

Removed lock entries: aes 0.8.4, aes-gcm 0.10.3, ctr 0.9.2, ed25519 2.2.3, ghash 0.5.1, nix 0.30.1, polyval 0.6.2, ring-compat 0.8.0, sealed 0.6.0, shadowsocks 1.24.0, shadowsocks-crypto 0.6.2, shadowsocks-service 1.24.0, spin 0.10.1.

## Progress

TCP connections now use a snapshot of the live authentication set on acceptance. After authentication, registration reads the returned user key and acquires a tracked lifetime under the same lock used to remove access. Cancellation covers outbound establishment and relay, and removal waits for registered lifetimes to end. The applied TCP user fingerprint is updated to preserve the listener during subsequent convergence. Cancellation/removal errors propagate to the managed failure result.

UDP revocation is not implemented yet. The upstream UDP relay records authenticated users internally, but its association map and session context are private. A safe implementation must resolve session cancellation through the exposed API or isolate UDP restart before acceptance can pass. The focused TCP check is running; there is no passing candidate yet.

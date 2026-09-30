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

The authorized release is pinned to the 1.25 series. The AEAD-2022 feature directly enables aws-lc in the Shadowsocks crate; disabling it would remove required cipher support. Default features remain off, with server and AEAD-2022 enabled. CMake is added to the Alpine build-stage packages for the native cryptographic backend.

Added crates: aws-lc-rs 1.18.1, aws-lc-sys 0.45.0, cmake 0.1.58, cmov 0.5.4, cpubits 0.1.1, ctutils 0.4.2, dunce 1.0.5, fs_extra 1.3.0, hybrid-array 0.4.15, jobserver 0.1.35.

Removed crates: ed25519 2.2.3, ring-compat 0.8.0.

Updated lock entries: aead: 0.5.2 -> 0.5.2/0.6.1; aes: 0.8.4 -> 0.9.3; aes-gcm: 0.10.3 -> 0.11.1; base64: 0.22.1 -> 0.22.1/0.23.1; block-buffer: 0.10.4 -> 0.10.4/0.12.1; chacha20poly1305: 0.10.1 -> 0.10.1/0.11.0; cipher: 0.4.4 -> 0.4.4/0.5.2; crypto-common: 0.1.7 -> 0.1.7/0.2.2; ctr: 0.9.2 -> 0.10.1; ghash: 0.5.1 -> 0.6.0; inout: 0.1.4 -> 0.1.4/0.2.2; nix: 0.30.1/0.31.2 -> 0.31.2; poly1305: 0.8.0 -> 0.8.0/0.9.1; polyval: 0.6.2 -> 0.7.3; sealed: 0.6.0 -> 0.7.0; shadowsocks: 1.24.0 -> 1.25.0; shadowsocks-crypto: 0.6.2 -> 0.8.0; shadowsocks-service: 1.24.0 -> 1.25.0; spin: 0.10.1/0.9.9 -> 0.12.3/0.9.9; syn: 2.0.117 -> 2.0.117/3.0.6; universal-hash: 0.5.1 -> 0.5.1/0.6.1; untrusted: 0.9.0 -> 0.7.1/0.9.0.

## Implementation

Each accepted connection uses a snapshot of the live authentication set. After authentication, registration reads the returned user key and acquires a tracked lifetime under the same lock used to remove access. Cancellation covers outbound establishment and relay, and removal awaits registered lifetimes. Server-side user identities use stable storage identifiers, keeping display names separate. Removed user fingerprints and gauges are updated without rebuilding TCP. Weak references retain discoverability of established sessions across standalone listener rebuilds without extending their lifetimes. The desired-state snapshot is serialized with live removal so an outdated snapshot cannot restore removed access.

The upstream UDP relay records authenticated users in private session state, but exposes no per-user session cancellation API: its private ClientSessionContext.client_user is set from control.user and used for replies. Therefore only UDP is rebuilt. A fresh encrypted UDP upstream uses the remaining authentication set. All old encrypted forwarding associations are aborted and awaited before completion is acknowledged, and the public UDP socket is reused. TCP listeners and established sessions are unaffected. UDP flow totals preserve the retired upstream's counters while observing the new upstream. Missing runtime channels, dropped acknowledgements, and rebuild errors propagate to the managed failure result. Failed operations remain retryable.

## Validation progress

The dependency update and fetch completed successfully. The focused real TCP continuity regression passed after the first TCP change. Additional tests exercise authenticated-user registration, a real UDP session rejected after revocation, another user's same TCP stream after UDP rebuilding, a late authentication on a preaccepted connection, and cancellation failure after loss of the UDP runtime. The shared-port regression additionally retains established sessions across a listener rebuild before revocation. Focused acceptance and the complete self-check are running with durable output; final results are pending. Since source changes continued after launching those checks, final validation must cover the committed source before completion is recorded.

## Authentication and display state

The internal applied fingerprint uses stable database identifiers and key bytes. Public slot names and traffic attribution retain the desired display names, refreshed on both unchanged-runtime paths without rebinding. Internal rollback assertions verify identifiers and keys separately from the display view. The name-only regression previously retained the old public name even though credential rendering used the renamed value.

Authentication mode is captured from the original server configuration's manager presence. Managed connections use the current authentication snapshot and locked per-user registration. Standalone server-key connections retain the original absence of a manager and may relay after successful authentication without a user key. Emptying a managed set leaves its authentication mode intact; revoking the last managed user does not enable root-key access. The standalone regression confirms the same upstream cipher and key first succeed without a user key, then exercises the driver.

Both behavior regressions failed on the earlier implementation. The corrected source includes their assertions, a no-rebuild check for rename, checks for unchanged and rate-only display refresh, and a real last-managed-user root-key rejection. Final verification is pending on the committed corrected source.

## Verification progress

Both display-name and standalone-authentication regressions passed individually. The driver package passed 81 tests with one existing ignored test. Managed revocation initially passed seven tests and failed the last-user check because the removed shared listener refused transport establishment. That refusal correctly denies root-key access. The assertion now accepts specifically connection refusal; if transport establishes, the encrypted client must still fail to relay. The earlier valid-user controls, shared-port stream continuity, and dedicated user's final exchange remain required. Final focused and full validation is pending after this assertion correction.

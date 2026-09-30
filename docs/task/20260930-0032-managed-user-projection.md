# Managed user projection

- **status**: in_progress
- **priority**: P1
- **createdAt**: 2026-09-30 00:32

## Description

Project complete rich users with supplied secrets and addresses. Preserve standalone issuance. Reject invalid addresses before persistence. Persist each user's metadata and grants atomically. Await live revocation and confirmed tunnel reap. Keep expired desired grants unusable over replay and restart.

## Investigation

Protocol repositories currently commit independently. Proxy auth requires the standalone generated password length, and authenticated sessions retain only a listener cancellation token. Tunnel reap notifications have no acknowledgment. Expiry removes protocol state but leaves desired intent untouched.

## Proposal

Add a supplied-value per-user repository transaction and a projector with fixed failure-code variants. Validate node-wide addresses inside the transaction before writes. Serialize user projection, expiry and driver mutation under a shared user guard with a fixed acquisition order. Retain unconfirmed tunnel removals durably for retries. Apply existing driver synchronization paths, then await per-user proxy session closure and tunnel reap confirmation. Supplied passwords use opaque bytes; standalone generators retain their existing lengths.

## Acceptance

Verify supplied secrets, rates, ports and addresses; replacement, deletion, replay and invalid-address atomic rejection; live revocation with other proxy users unaffected; tunnel acknowledgment errors; expiry replay, restart and extension; fixed-code durable retry and restart.

## Validation

The first regression exercises real SOCKS5 and HTTP CONNECT authentication with supplied 12- and 40-character passwords and verifies wrong-password rejection. The initial run failed because the stored 12-character password was rejected as the wrong length. After variable-length auth and per-user cancellation were added, the proxy suite passed: 39 tests, no failures or skips. New real-connection coverage verifies both supplied lengths, wrong credentials, closure of a removed user's SOCKS5 and HTTP sessions, and retained-user traffic. QUIC, WireGuard, repository and expiry checks are running. Full Rust and UI self-checks remain pending.

## Risks

Authentication and revocation must order registration with removal. Database completion does not imply live revocation completion. Concurrent address validation needs transaction serialization across users. Expiry must not rewrite desired intent.

## Progress

Proxy auth now matches opaque supplied bytes in constant time. Authenticated sessions register against a revocable user lifetime; registration cannot succeed on a removed lifetime. Managed revocation removes auth, cancels the lifetime, and waits for registered sessions to finish. Standalone credential mutation does not invoke this cancellation.

Tunnel reap messages optionally carry an acknowledgment. The consumer answers after slot removal and cancellation, including missing slots. The managed driver operation uses the existing gateway channel, waits for capacity and confirmation under one bounded deadline, and fails on closure, dropped answers or timeout. Standalone notification behavior remains fire-and-forget.

Temporary database helpers retain a temporary-directory owner in the repository, expiry and WireGuard tests. The complete-user transaction, projector, expiry integration, shared user serialization and durable failure-code acceptance remain unfinished.

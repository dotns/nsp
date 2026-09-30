# Shadowsocks user session cancellation

- **status**: in_progress
- **priority**: P1
- **createdAt**: 2026-09-30 04:23

## Description

Revoke one user's authenticated Shadowsocks sessions without interrupting other established sessions sharing the listener. Use the authorized 1.25 dependency update to identify the authenticated user.

## Investigation and implementation

The live session tracker currently belongs to an entire listener. Managed removal cancels that tracker and then synchronizes all listeners from storage. Strengthen the real encrypted regression to retain the other user's original TCP stream after removal. The plan requires key removal and session registration to share an ordering boundary, followed by awaited per-user cancellation. Standalone enable, disable, rotation, and removal retain their behavior.

## Acceptance results

Pending. UI initialization completed successfully and the generated route tree has no diff. The failing behavioral check is started before implementation. Dependency feature selection, lockfile changes, UDP attribution, and focused/full validation results will be recorded after verification.

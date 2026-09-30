# Shadowsocks access isolation

- **status**: implementing
- **createdAt**: 2026-09-30 07:23
- **approvedAt**: 2026-09-30 07:23

## Context

Empty listener configuration authenticates the server identity alone. Equal supplied keys collapse to one protocol identity. UDP attribution is public but selective teardown is unavailable in the embedded relay.

## Proposal

Install an empty manager for empty users, enforce node-wide supplied credential uniqueness within the managed transaction, retain per-user TCP cancellation, and reset the shared UDP relay on key removal.

## Risks

Empty-manager rejection needs real traffic validation for both protocols. Credential conflicts must leave prior intent and runtime intact. UDP resets affect all users' associations but preserve credentials and established TCP sessions.

## Scope

Shadowsocks driver configuration and traffic tests, managed Shadowsocks validation tests, transactional credential validation, and the supplied-key rule in the control-center contract.

## Alternatives

If an empty manager accepts identity-only traffic, suppress the empty listener. Distinct user labels cannot disambiguate equal cryptographic credentials. Selective UDP teardown is unavailable through the current embedded service API.

## Results

The common configuration builder retains an empty user manager. Real TCP and UDP tests reject identity-only traffic at startup, after final shared and dedicated removal, after restart and with fresh drivers over the same database. Managed validation rejects node-wide duplicate credentials and the identity key before persistence. Existing per-user TCP cancellation preserves other users' established streams; UDP revocation resets the shared associations and retained users resume with unchanged credentials.

Two focused acceptance runs each passed 83 driver tests, 13 managed revocation tests and four managed reconciliation tests. The driver retains one existing ignored unit test; all new protocol tests ran without skips. Format and Clippy passed. Workspace tests passed 807 tests with six existing ignored tests and no failures. UI typecheck and lint passed; all 84 UI tests across 16 files passed. The complete validation exited zero and recorded source and executable SHA-256 identities.

## Concurrent validation

Concurrent validation exposed a positive UDP echo timeout before revocation. Completion is withdrawn pending transport diagnosis, a correction supported by evidence, and new validation of the corrected source. Existing positive controls and denial assertions remain required.

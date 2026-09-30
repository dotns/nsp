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

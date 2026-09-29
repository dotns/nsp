# Managed node enrollment

- **status**: implementing
- **createdAt**: 2026-09-29 16:09
- **approvedAt**: 2026-09-29 16:09
- **relatedTask**: 20260929-1609-managed-node-enrollment

## Context

The node currently reads a static node ID and bearer from configuration. Durable ownership state and the local business write lock already exist, but startup does not enroll or recover an identity.

## Proposal

Replace static credentials with a single-use bootstrap input. Check local emptiness while holding the ownership lock, persist pending state before registration, seal the returned identity, and resume from durable identity on restart. Build a service descriptor from effective host settings. Require validated HTTPS except for an explicit plain HTTP development option. Update the mock center and end-to-end scenarios to exercise registration and durable ownership.

## Risks

An interrupted registration may consume a token without returning credentials. The node remains pending and requires a replacement token. Enrollment must reject local business state before contacting the center.

## Scope

Control configuration, startup, enrollment, descriptor, durable identity, related documentation, and managed end-to-end fixtures.

## Alternatives

Reusing static credentials would leave bootstrap tokens replayable and does not establish durable node ownership.

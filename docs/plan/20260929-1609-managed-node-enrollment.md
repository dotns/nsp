# Managed node enrollment

- **status**: implementing
- **createdAt**: 2026-09-29 16:09
- **approvedAt**: 2026-09-29 16:09
- **relatedTask**: 20260929-1609-managed-node-enrollment

## Context

The node currently reads a static node ID and bearer from configuration. Durable ownership state and the local business write lock already exist, but startup does not enroll or recover an identity.

## Proposal

Replace static credentials with a single-use bootstrap input. Check local emptiness while holding the ownership lock, persist pending state before registration, seal the returned identity, and resume from durable identity on restart. Build a service descriptor from effective host settings. Require validated HTTPS except for an explicit plain HTTP development option. Update the mock center and end-to-end scenarios to exercise registration and durable ownership.

Record business settings writes in the same database transaction as the write, including writes that leave the value equal to its default. Keep hashes of submitted bootstrap tokens while pending so no previously submitted token is replayed. A failed response leaves durable pending ownership intact.

## Risks

An interrupted registration may consume a token without returning credentials. The node remains pending and requires a replacement token. Enrollment must reject local business state before contacting the center.

The control client rejects redirects so credentials cannot move to another origin. The service descriptor contains public endpoints and node-generated public identities; private keys remain local.

## Scope

Control configuration, startup, enrollment, descriptor, durable identity, related documentation, and managed end-to-end fixtures.

## Alternatives

Reusing static credentials would leave bootstrap tokens replayable and does not establish durable node ownership.

# 20260928-1331-managed-node-mode Managed node mode: center-authoritative users, credentials and settings

- **status**: in_progress
- **priority**: P1
- **owner**: coordinator-6qew
- **createdAt**: 2026-09-28 13:31

## Description

Redesign how an nsp node is managed by nsp-center so a managed node is
fully operable from the center. Today the control protocol only carries
user shells (`id`, `name`, `note`), iptables rules and four settings
fields; protocol grants (Shadowsocks, WireGuard, proxy), their
credentials, rate limits, expiry, IPAM, DNS and split-tunnel settings
can only be set through the node's local API. In the recommended fleet
posture (`security.api = readonly|disabled` + control enabled) center
users therefore never receive usable credentials.

Supersedes 20260522-0000-registry-center-node-integration.

Acceptance criteria:

- A managed node's business state (users, protocol grants and
  credentials, rates, expiry, IPAM, iptables, product settings) is set
  only by the center; the local API cannot mutate it.
- A standalone node behaves exactly as today.
- An operator can issue a working SS, proxy, WireGuard and QUIC-tunnel
  client configuration for a user on a managed node entirely from
  nsp-center, without touching the node.
- The approved plan's protocol changes are specified in
  `docs/control-center.md` and covered by an nsp + nsp-center interop
  e2e suite.

## ActiveForm

Designing managed node mode

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

- Plan: [20260928-1331-managed-node-mode](../plan/20260928-1331-managed-node-mode.md)

- unclaim: handed off to a new BKD session in project nsp-suite after the repos moved to /workspace/nsp-suite

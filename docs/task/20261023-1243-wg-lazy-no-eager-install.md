# 20261023-1243-wg-lazy-no-eager-install Keep the lazy userspace backend lazy

- **status**: in_progress
- **priority**: P2
- **owner**: main/2026-10-23-lazy
- **createdAt**: 2026-10-23 12:43

## Description

In lazy mode the reconciler installs every offline database peer each
30 s, and eviction removes them each minute. On a newv port that is about
900 peers per tick without endpoints, which costs CPU and floods the log
with gotatun "No endpoint" errors. An update without an endpoint also
clears a live peer's endpoint on userspace, unlike the kernel.

Acceptance:

- In lazy mode, endpoint-less peers are installed only by their handshake.
- Updating an installed peer without an endpoint keeps its endpoint.
- On 19225, "No endpoint" lines drop to about zero; online peers are
  unaffected.

## ActiveForm

Keeping the lazy userspace backend lazy

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

Plan: `docs/plan/20261023-1243-wg-lazy-no-eager-install.md`.

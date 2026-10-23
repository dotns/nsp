# 20261023-1243-wg-lazy-no-eager-install Keep the lazy userspace backend lazy

- **status**: completed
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

- implemented (e2a86851): `LazyContext::note_known`; `upsert_peer` in `backend/userspace.rs` (modify in place keeping the endpoint when none is given, else install when allowed), used by eager and lazy `add_or_update_peer` and the lazy handshake installer; lazy installs only peers with an endpoint and notes the rest as known. Tests: `a_peer_known_after_an_unknown_handshake_resolves_on_the_next_one` (unit), `lazy_mode_installs_only_peers_it_can_reach` and `an_update_without_an_endpoint_keeps_the_endpoint` (netns, real gotatun device, run in a NET_ADMIN container; written before the change but not run against the old code). wg-driver, nsp, api suites, the netns suite and workspace clippy pass.
- verified 2026-10-23 13:05-13:16 on 156.146.56.201 after deploying to 19225 and 19731: 19225 logged 22 "No endpoint" lines in 11 minutes (about 100 an hour, against about 1700 before); the rest come from handshakes whose peer is installed from the database but whose handshake does not complete, until eviction. 87 active peers, DNS answers, no other warnings; memory 63 MB (84-110 MB before). The CPU effect is left to the same-window comparison (tk #623).

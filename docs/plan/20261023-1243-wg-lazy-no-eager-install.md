# 20261023-1243-wg-lazy-no-eager-install Keep the lazy userspace backend lazy

- **status**: completed
- **createdAt**: 2026-10-23 12:43
- **approvedAt**: 2026-10-23 12:46
- **relatedTask**: 20261023-1243-wg-lazy-no-eager-install

## Context

- The userspace backend runs gotatun in lazy mode: a peer is installed
  when its handshake arrives (resolved from the database), and the
  eviction task removes peers idle for three minutes every 60 s.
- `WgDriver::sync_managed_from_db_locked`, run by the reconciler every 30 s,
  installs every database peer missing from the device. In lazy mode that
  is every offline peer: on newv port 19225 (about 1000 users, 70-90
  online) it installs about 900 peers each tick, and eviction removes them
  again.
  - newv peers carry no endpoint, so while installed they have none.
    gotatun logs `error!("No endpoint")` for every packet routed to such a
    peer (mostly late return traffic for clients that went away): about
    1600-1800 lines an hour on 19225.
  - The churn costs CPU: a fit of container CPU against tunnel traffic gives
    19225 a fixed cost of 8.1 % of a core on userspace against 3.6 % on newv.
- New peers (`add_user_peer_after_ip_locked`, `add_peer_after_ip`) are
  installed directly too and marked installed (`note_installed`).
- gotatun's `update_peer` overwrites every field, endpoint included, so an
  update without an endpoint clears the one the peer roamed to. The kernel
  keeps the current endpoint when none is given. Today the driver only
  updates peers that are not live, so this is a latent difference.

## Proposal

1. **Lazy `add_or_update_peer`**:
   - A peer without an endpoint that is not installed is not installed. Its
     negative-cache entry is cleared, so its next handshake resolves it
     from the database at once.
   - A peer with an endpoint (the server may have to start the handshake)
     is installed as now.
   - An installed peer is updated in place.

   This keeps the driver's reconcile, peer creation and rollback paths
   unchanged: in lazy mode they no longer install offline peers.
2. **Endpoint parity, both userspace modes.** Updating an installed peer
   without an endpoint keeps the endpoint it has, as the kernel does: the
   other fields go through `modify_peer`.
3. Removing a peer that is not installed stays a no-op success (gotatun
   returns `false`, mapped to `Ok`), so deletes and rollbacks of
   never-installed peers keep working.

Tests first:
- `LazyContext` and backend unit tests: an endpoint-less add of an
  uninstalled peer installs nothing and clears its negative entry; an add
  with an endpoint installs.
- netns tests on a real TUN:
  - a lazy driver with database peers and no handshakes has no live peers
    after `sync_from_db`;
  - a peer with an endpoint is installed;
  - updating an installed peer without an endpoint keeps its endpoint.
- Existing lazy and netns tests stay green.

Verification on 156.146.56.201, port 19225 (userspace):
- "No endpoint" lines drop to about zero;
- online peers handshake and pass traffic as before;
- the fitted fixed CPU cost drops.

## Risks

- A peer created without an endpoint now waits for its client's handshake
  to be installed, which is what lazy mode intends. The handshake goes
  through the resolver, which reads the database the push wrote.
- A peer whose client never connects is never in the device. Stats and
  the newv exporter list installed peers only, as for evicted peers today.

## Scope

- `crates/wg-driver/src/backend/{userspace.rs,lazy.rs}` and their tests.
- `crates/wg-driver/tests/netns.rs`.
- Changelog.
- Rollout to 19225 and 19731, the userspace ports; kernel ports are
  unaffected.

## Annotations

- 2026-10-23 12:43: drafted after tracing 19225's "No endpoint" log flood to reconcile/eviction churn.
- 2026-10-23 12:46: approved by the user.
- 2026-10-23 13:20: implemented as proposed, rolled out to the two userspace ports.

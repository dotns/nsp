# User Lifecycle

`users` is the single identity row that every protocol joins against
(`ss_credentials`, `wg_peers`, `proxy_credentials`). Two attributes
on the row drive automatic behavior beyond plain create / patch /
delete:

## `source` — who owns the row

* `local` — created via `/api/users`. The admin API is the sole
  writer; the reverse-API control reconciler refuses to adopt or
  mutate these rows.
* `control` — created / maintained by the reverse-API control
  center. Local admin PATCH / DELETE on these rows returns `403`,
  including when only the otherwise-permissive `expires_at` field
  is touched.

## `expires_at` — soft-disable deadline (USR-001)

Optional epoch second. `NULL` means "no expiry" — the default and
the value every pre-existing row keeps after migration `0006`.

When a tick of the periodic expiry reconciler
(`crates/nsp/src/expiry.rs`, configurable via `NSP_EXPIRY` /
`NSP_EXPIRY_INTERVAL_SECS`, default 60 s) observes a row whose
`expires_at` has elapsed and at least one protocol flag or leftover
`wg_peers` / `proxy_credentials` row is still present, in a per-chunk
SQLite transaction it:

1. Clears every protocol enable flag with one `UPDATE users`.
2. Deletes the user's row from `wg_peers` and `proxy_credentials`.
   The WireGuard and proxy drivers build their active set by
   scanning those tables directly (no join on `users.*_enabled`),
   so the flag flip alone would leave traffic flowing.
   `ss_credentials` is intentionally left in place — Shadowsocks
   gets the active set from a JOIN on `users.ss_enabled = 1`, so
   the flag flip is sufficient there.
3. Appends one `audit_log` row per affected user
   (`actor='system'`, `action='user.expired'`, `target=<user.id>`).

After the sweep the reconciler is notified once. The proxy driver
re-reads `proxy_credentials` and flushes its credential map. The WG
driver removes any live peer whose `allowed_ip` no longer appears in
`wg_peers`, then releases that IPAM slot in the same driver critical
section. If the peer is already absent from the live backend (for
example after a stop/start boundary or lazy-userspace idle eviction),
the same reconcile pass still releases the orphaned IPAM slot by
diffing allocated IPAM entries against `wg_peers`. The expiry path
itself never dispatches into a driver, so a slow driver swap cannot
block subsequent chunks.

The action is idempotent: rows whose flags are already all zero
are skipped, so an expired user accumulates exactly one audit row
regardless of how long the deadline has been in the past.

### Re-enabling an expired user

`expires_at` does not delete the user — the user row itself, the
`audit_log` history, and the proxy traffic samples all survive. To
re-activate, either clear the deadline (`PATCH /api/users/:id` with
`{"expires_at": null}`) or push it into the future, and then
re-enable the protocols the user needs.

**Re-enabling rotates the WireGuard keypair and the proxy
password.** Because expiry drops the user's `wg_peers` and
`proxy_credentials` rows, calling `POST /api/users/:id/wg` after
re-activation generates a fresh peer (new public key / preshared
key, new allowed IP) and `POST /api/users/:id/proxy` issues a new
username + password. The old material is not recoverable. This
matches the behavior of admin-driven disable-then-enable cycles,
which already rotate credentials for every protocol; soft-delete
columns that would preserve keys across an expiry/re-enable cycle
are deferred to a future change. Immediately after expiry, WG
re-enable may wait for the notified reconciler if the old live peer
is still present; until then the allocator fails closed rather than
handing out an address still present on the backend. If the live peer
is already absent, reconcile releases the orphaned IPAM slot without
waiting for a backend remove. The admin
UI surfaces both the expiry controls and the per-protocol enable
toggles on the user-detail page; the expiry field is rendered
read-only for `source = control` rows because the control center is
the authoritative writer there.

### What expiry drops, what it keeps

Per-row impact of one sweep tick:

* `users` — kept (flags zeroed, `expires_at` preserved as-is).
* `ss_credentials` — kept (re-enable rotates the PSK in place).
* `wg_peers` — **deleted**. `wg_peer_traffic` and
  `wg_peer_traffic_samples` reference `wg_peers(id)` with
  `ON DELETE CASCADE` (see `migrations/0002_traffic_stats.sql`),
  so the per-peer traffic history goes with it. Operators who need
  WireGuard byte counts across an expiry/re-enable cycle must
  export them before the deadline or scrape Prometheus.
* `proxy_credentials` — **deleted**.
* `proxy_user_traffic` / `proxy_user_traffic_samples` — kept. The
  cascade FK is on `users(id)` (see
  `migrations/0004_proxy_user_traffic_samples.sql`), not on the
  credential row, so proxy traffic history survives soft-disable
  and is reattached cleanly to the next `proxy_credentials` row.
* `audit_log` — kept; one `user.expired` row appended per affected
  user.

The pre-NSP-005 sweeper only flipped the flags. Deployments that
ran USR-001 (`3cdf370`) without NSP-005 (`7517d5e`) carry orphan
`wg_peers` / `proxy_credentials` rows for every user that expired
in that window: the WG and proxy data planes kept serving them
because they scan those tables directly. NSP-007 widens the
candidate SELECT to reach those orphans, so the next sweep tick on
an upgraded process self-heals the state — no migration or backfill
is required. The orphan path still routes through the audit guard,
so a user already reduced to flags=0 with no per-protocol rows
attached generates no audit entry on subsequent ticks.

### Why soft-disable instead of delete

Three reasons:

* The operator usually wants to renew an expiring user rather than
  re-issue credentials from scratch.
* The user row stays around so the `audit_log` history and the
  proxy traffic samples (cascaded off `users(id)`, not the
  credential row) stay attached to a real identity. The WireGuard
  traffic history is the one exception — see the table above.
* The behavior is symmetric with how the admin toggles work today
  — flipping a protocol off doesn't drop the user row either.

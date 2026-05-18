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
`expires_at` has elapsed and at least one of
`ss_enabled` / `wg_enabled` / `proxy_enabled` is still set, in a
single SQLite transaction it:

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

After the commit the sweeper pokes the reconciler so the WG and
proxy drivers re-read DB state in the same loop iteration and tear
down the in-process data plane (peer removal, credential map flush)
without waiting for their next periodic tick. The expiry path itself
never dispatches into a driver, so a slow driver swap cannot block
subsequent ticks.

The action is idempotent: rows whose flags are already all zero
are skipped, so an expired user accumulates exactly one audit row
regardless of how long the deadline has been in the past.

### Re-enabling an expired user

`expires_at` does not delete the user — the user row itself, audit
history, and traffic samples all survive. To re-activate, either
clear the deadline (`PATCH /api/users/:id` with `{"expires_at":
null}`) or push it into the future, and then re-enable the protocols
the user needs.

**Re-enabling rotates the WireGuard keypair and the proxy
password.** Because expiry drops the user's `wg_peers` and
`proxy_credentials` rows, calling `POST /api/users/:id/wg` after
re-activation generates a fresh peer (new public key / preshared
key, new allowed IP) and `POST /api/users/:id/proxy` issues a new
username + password. The old material is not recoverable. This
matches the behavior of admin-driven disable-then-enable cycles,
which already rotate credentials for every protocol; soft-delete
columns that would preserve keys across an expiry/re-enable cycle
are deferred to a future change. The admin UI surfaces both the
expiry controls and the per-protocol enable toggles on the
user-detail page; the expiry field is rendered read-only for
`source = control` rows because the control center is the
authoritative writer there.

### Why soft-disable instead of delete

Three reasons:

* The operator usually wants to renew an expiring user rather than
  re-issue credentials from scratch.
* Audit history (`audit_log`, traffic samples) survives because the
  user row is still there.
* The behavior is symmetric with how the admin toggles work today
  — flipping a protocol off doesn't drop the user row either.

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
`ss_enabled` / `wg_enabled` / `proxy_enabled` is still set:

1. A single `UPDATE users` clears every protocol enable flag.
2. One `audit_log` row is appended per affected user
   (`actor='system'`, `action='user.expired'`, `target=<user.id>`).
3. The per-protocol Shadowsocks / WireGuard / SOCKS5 reconcilers
   observe the flag transition on their own next pass and tear down
   the in-process data plane (peer removal, credential map flush,
   etc.). The expiry tick never dispatches into drivers directly,
   so a slow driver swap cannot block subsequent ticks.

The action is idempotent: rows whose flags are already all zero
are skipped, so an expired user accumulates exactly one audit row
regardless of how long the deadline has been in the past.

### Re-enabling an expired user

`expires_at` does not delete the user — the credential rows and
WireGuard peer state stay intact. To re-activate, either clear the
deadline (`PATCH /api/users/:id` with `{"expires_at": null}`) or
push it into the future, and then re-enable the protocols the user
needs. The admin UI exposes both actions on the user-detail page;
the field is rendered read-only for `source = control` rows because
the control center is the authoritative writer there.

### Why soft-disable instead of delete

Three reasons:

* The operator usually wants to renew an expiring user rather than
  re-issue credentials from scratch.
* Audit history (`audit_log`, traffic samples) survives because the
  row is still there.
* The behavior is symmetric with how the admin toggles work today
  — flipping a protocol off doesn't drop the user row either.

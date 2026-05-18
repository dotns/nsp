-- Lightweight expiry on user rows. When `expires_at` is non-null and the
-- current epoch second has passed it, the periodic expiry reconciler in
-- `crates/nsp/src/expiry.rs` clears the `ss_enabled` / `wg_enabled` /
-- `proxy_enabled` flags via a single UPDATE. The existing SS / WG / proxy
-- reconcilers then pick up the flag change on their next pass and tear
-- the data-plane state down — there is no direct driver dispatch from
-- the expiry tick.
--
-- Additive: NULL means "no expiry", so every pre-existing row is
-- unaffected. The column is plain epoch seconds; the admin UI accepts a
-- date input and resolves it to end-of-day local time before sending.
ALTER TABLE users ADD COLUMN expires_at INTEGER;

-- The expiry tick scans every row whose `expires_at` has elapsed and at
-- least one protocol flag is still set. A partial index keyed by
-- `expires_at` lets that scan touch only the rows that actually carry a
-- deadline, regardless of how many never-expiring rows the table holds.
CREATE INDEX IF NOT EXISTS idx_users_expires_at
  ON users(expires_at)
  WHERE expires_at IS NOT NULL;

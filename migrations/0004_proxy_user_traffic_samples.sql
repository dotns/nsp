-- Per-user SOCKS5 + HTTP CONNECT proxy traffic statistics, persisted across
-- driver and process restarts.
--
-- Unlike WireGuard, the proxy data plane is in-process: every accepted
-- connection has its byte counts observed at the chunk boundary, so the
-- driver feeds deltas straight into this repo rather than re-deriving them
-- from cumulative kernel counters. Shape mirrors `wg_peer_traffic_samples`
-- so dashboards and time-range queries reuse the same structure.

-- Cumulative totals per proxy-enabled user. One row per `users.id`; the row
-- is created lazily on the first sample. Cascades on user deletion so
-- disabling a user clears stale rows.
CREATE TABLE IF NOT EXISTS proxy_user_traffic (
  user_id        TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  total_rx_bytes INTEGER NOT NULL DEFAULT 0,
  total_tx_bytes INTEGER NOT NULL DEFAULT 0,
  updated_at     INTEGER NOT NULL
);

-- Hour-bucketed proxy traffic deltas. Keyed by `(user_id, bucket_ts)`
-- where `bucket_ts` is the start of the UTC hour as epoch seconds. The
-- driver upserts each chunk-flush, so a single row accumulates the deltas
-- observed within that hour.
CREATE TABLE IF NOT EXISTS proxy_user_traffic_samples (
  user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  bucket_ts  INTEGER NOT NULL,
  rx_bytes   INTEGER NOT NULL DEFAULT 0,
  tx_bytes   INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (user_id, bucket_ts)
);

CREATE INDEX IF NOT EXISTS idx_proxy_traffic_samples_bucket
  ON proxy_user_traffic_samples(bucket_ts);

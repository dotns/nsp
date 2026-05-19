-- DNS forwarder runtime configuration. Mirrors the `settings`
-- singleton table: a single row pinned to id=1 via a CHECK constraint
-- and seeded by the migration so the application layer never has to
-- branch on a missing row. The scalar columns hold the simple knobs
-- (enable flag, port, bind addresses, per-query timeout). The two
-- upstream resolver arrays are stored as JSON-encoded TEXT columns:
-- the resolver list rarely numbers more than a handful of entries,
-- and a JSON column lets the application layer ser/de via serde
-- without needing a child table just to render the settings page.
--
-- Wiring into the data plane happens later — P6 will read this row
-- into `ProxyConfig.dns`, and P8 adds hot-reload. P7 owns the table
-- and the repo only.
CREATE TABLE IF NOT EXISTS dns_settings (
  id                  INTEGER PRIMARY KEY CHECK (id = 1),
  enabled             INTEGER NOT NULL DEFAULT 0,
  port                INTEGER,
  primary_bind        TEXT,
  secondary_bind      TEXT,
  query_timeout_ms    INTEGER,
  primary_upstreams   TEXT NOT NULL DEFAULT '[]',
  secondary_upstreams TEXT NOT NULL DEFAULT '[]',
  updated_at          INTEGER NOT NULL DEFAULT (strftime('%s','now'))
);

INSERT OR IGNORE INTO dns_settings (id) VALUES (1);

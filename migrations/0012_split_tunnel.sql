-- Singleton row carrying operator-visible split-tunnel configuration.
-- Mirrors `nsp_core::config::SplitTunnelConfig` (SPLIT-001 P2). The
-- runtime is the source of truth at process-start; subsequent mutations
-- via PUT /api/split-tunnel write here and trigger reconciliation.
CREATE TABLE IF NOT EXISTS split_tunnel_settings (
  id                     INTEGER PRIMARY KEY CHECK (id = 1),
  enabled                INTEGER NOT NULL DEFAULT 0,
  interface_cn           TEXT    NOT NULL DEFAULT '',
  interface_default      TEXT    NOT NULL DEFAULT '',
  -- source_kind ∈ {'auto', 'file'}; source_value carries the file path
  -- when kind = 'file', or NULL when kind = 'auto'.
  source_kind            TEXT    NOT NULL DEFAULT 'auto'
                                  CHECK (source_kind IN ('auto', 'file')),
  source_value           TEXT,
  refresh_interval_secs  INTEGER NOT NULL DEFAULT 86400
                                  CHECK (refresh_interval_secs >= 60),
  mark_outbound_proxies  INTEGER NOT NULL DEFAULT 1,
  mark_cn                INTEGER NOT NULL DEFAULT 256  CHECK (mark_cn > 0),
  mark_default           INTEGER NOT NULL DEFAULT 257  CHECK (mark_default > 0),
  updated_at             INTEGER NOT NULL,
  CHECK (mark_cn != mark_default)
);

-- Singleton row carrying runtime refresh state for the CN ipset and the
-- last reconcile pass. Driver writes here after every ipset rebuild and
-- every reconcile attempt; the value survives restart so the SPA can show
-- staleness without re-fetching.
CREATE TABLE IF NOT EXISTS split_tunnel_state (
  id              INTEGER PRIMARY KEY CHECK (id = 1),
  last_refresh_at INTEGER,                    -- epoch seconds; NULL = never
  content_hash    TEXT,                       -- 'blake3:<hex>' or NULL
  degraded        INTEGER NOT NULL DEFAULT 0,
  degraded_reason TEXT,
  updated_at      INTEGER NOT NULL
);

-- Per-row `ip rule` and `ip route table N` entries owned by split-driver.
-- Reconciler is the sole writer (no operator API touches this table).
-- Rule rows carry (rule_priority, rule_fwmark, rule_table); route rows
-- carry (route_table, route_dst, route_gw, route_dev). Discriminator
-- column `kind` is enforced by CHECK.
CREATE TABLE IF NOT EXISTS split_tunnel_rules (
  id              TEXT PRIMARY KEY,
  kind            TEXT NOT NULL CHECK (kind IN ('rule', 'route')),
  -- Rule columns (NULL for route rows):
  rule_priority   INTEGER,
  rule_fwmark     INTEGER,
  rule_table      TEXT,
  -- Route columns (NULL for rule rows):
  route_table     TEXT,
  route_dst       TEXT,
  route_gw        TEXT,
  route_dev       TEXT,
  created_at      INTEGER NOT NULL,
  updated_at      INTEGER NOT NULL,
  CHECK (
    (kind = 'rule'
      AND rule_priority IS NOT NULL
      AND rule_fwmark   IS NOT NULL
      AND rule_table    IS NOT NULL
      AND route_table IS NULL AND route_dst IS NULL
      AND route_gw    IS NULL AND route_dev IS NULL)
    OR
    (kind = 'route'
      AND route_table IS NOT NULL
      AND route_dst   IS NOT NULL
      AND route_dev   IS NOT NULL
      AND rule_priority IS NULL AND rule_fwmark IS NULL AND rule_table IS NULL)
  )
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_split_tunnel_rules_rule
  ON split_tunnel_rules(rule_priority)
  WHERE kind = 'rule';

CREATE INDEX IF NOT EXISTS idx_split_tunnel_rules_route
  ON split_tunnel_rules(route_table);

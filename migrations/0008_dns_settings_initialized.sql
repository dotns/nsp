-- Tracks whether dns_settings has been initialized from an operator action.
-- The [dns] TOML block may seed this row only while initialized = 0; API
-- writes and successful TOML seeds set it to 1 so later restarts keep the
-- persisted runtime row authoritative even when the row matches defaults.
ALTER TABLE dns_settings
  ADD COLUMN initialized INTEGER NOT NULL DEFAULT 0;

UPDATE dns_settings
   SET initialized = 1
 WHERE id = 1
   AND NOT (
     enabled = 0
     AND port IS NULL
     AND primary_bind IS NULL
     AND secondary_bind IS NULL
     AND query_timeout_ms IS NULL
     AND primary_upstreams = '[]'
     AND secondary_upstreams = '[]'
   );

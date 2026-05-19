-- Per-user Shadowsocks port override.
--
-- NULL means the user stays on the server-wide default SS listener
-- (`settings.ss_listen_port` / `shadowsocks.port`). A non-NULL value is an
-- explicit per-user listener port. The partial unique index lets multiple
-- users share the default slot while preventing two explicit overrides from
-- claiming the same port.
ALTER TABLE ss_credentials
  ADD COLUMN port INTEGER NULL CHECK (port IS NULL OR (port BETWEEN 1 AND 65535));

CREATE UNIQUE INDEX IF NOT EXISTS idx_ss_credentials_port
  ON ss_credentials(port)
  WHERE port IS NOT NULL;

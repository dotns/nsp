-- Enforce: a non-zero rate requires an explicit per-user port.
-- Validates the invariant uniformly across every code path that mutates
-- ss_credentials (API, direct SQL, future migrations).
CREATE TABLE ss_credentials_new (
  user_id     TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  psk_enc     BLOB NOT NULL,
  port        INTEGER NULL CHECK (port IS NULL OR (port BETWEEN 1 AND 65535)),
  rate_kbps   INTEGER NOT NULL DEFAULT 0 CHECK (rate_kbps BETWEEN 0 AND 1000000),
  updated_at  INTEGER NOT NULL,
  CHECK (rate_kbps = 0 OR port IS NOT NULL)
);
INSERT INTO ss_credentials_new (user_id, psk_enc, port, rate_kbps, updated_at)
  SELECT user_id, psk_enc, port,
         CASE WHEN port IS NULL THEN 0 ELSE rate_kbps END,
         updated_at
  FROM ss_credentials;
DROP TABLE ss_credentials;
ALTER TABLE ss_credentials_new RENAME TO ss_credentials;
-- Re-create the unique partial index from 0009.
CREATE UNIQUE INDEX idx_ss_credentials_port
  ON ss_credentials(port) WHERE port IS NOT NULL;

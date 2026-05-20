-- Tracks whether split_tunnel_settings has been written by the operator API.
-- TOML may seed the row only when it is absent; initialized API rows must not
-- be overwritten by boot-time config write-back.
ALTER TABLE split_tunnel_settings
  ADD COLUMN initialized INTEGER NOT NULL DEFAULT 0
  CHECK (initialized IN (0, 1));

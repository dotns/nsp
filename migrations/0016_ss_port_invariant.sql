-- Keep the global Shadowsocks default listener distinct from every explicit
-- per-user override. NULL credentials still share the default listener.

CREATE TRIGGER IF NOT EXISTS trg_settings_ss_listen_port_not_explicit_insert
BEFORE INSERT ON settings
WHEN EXISTS (
  SELECT 1 FROM ss_credentials WHERE port = NEW.ss_listen_port
)
BEGIN
  SELECT RAISE(ABORT, 'ss_port_invariant: ss_listen_port conflicts with explicit ss_credentials.port');
END;

CREATE TRIGGER IF NOT EXISTS trg_settings_ss_listen_port_not_explicit_update
BEFORE UPDATE OF ss_listen_port ON settings
WHEN EXISTS (
  SELECT 1 FROM ss_credentials WHERE port = NEW.ss_listen_port
)
BEGIN
  SELECT RAISE(ABORT, 'ss_port_invariant: ss_listen_port conflicts with explicit ss_credentials.port');
END;

CREATE TRIGGER IF NOT EXISTS trg_ss_credentials_port_not_default_insert
BEFORE INSERT ON ss_credentials
WHEN NEW.port IS NOT NULL
  AND EXISTS (
    SELECT 1 FROM settings WHERE id = 1 AND ss_listen_port = NEW.port
  )
BEGIN
  SELECT RAISE(ABORT, 'ss_port_invariant: ss_credentials.port conflicts with settings.ss_listen_port');
END;

CREATE TRIGGER IF NOT EXISTS trg_ss_credentials_port_not_default_update
BEFORE UPDATE OF port ON ss_credentials
WHEN NEW.port IS NOT NULL
  AND EXISTS (
    SELECT 1 FROM settings WHERE id = 1 AND ss_listen_port = NEW.port
  )
BEGIN
  SELECT RAISE(ABORT, 'ss_port_invariant: ss_credentials.port conflicts with settings.ss_listen_port');
END;

-- Re-check existing data during migration so a database that already violates
-- the invariant does not silently install the triggers over inconsistent rows.
UPDATE settings SET ss_listen_port = ss_listen_port WHERE id = 1;

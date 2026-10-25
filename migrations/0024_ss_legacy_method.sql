ALTER TABLE ss_credentials ADD COLUMN method TEXT NOT NULL
  DEFAULT '2022-blake3-aes-128-gcm'
  CHECK (method IN ('2022-blake3-aes-128-gcm',
    'chacha20-ietf-poly1305', 'aes-128-gcm', 'aes-256-gcm'));

CREATE TRIGGER trg_ss_credentials_legacy_port_insert
BEFORE INSERT ON ss_credentials
WHEN NEW.method != '2022-blake3-aes-128-gcm' AND NEW.port IS NULL
BEGIN
  SELECT RAISE(ABORT, 'ss legacy method requires a dedicated port');
END;

CREATE TRIGGER trg_ss_credentials_legacy_port_update
BEFORE UPDATE OF method, port ON ss_credentials
WHEN NEW.method != '2022-blake3-aes-128-gcm' AND NEW.port IS NULL
BEGIN
  SELECT RAISE(ABORT, 'ss legacy method requires a dedicated port');
END;

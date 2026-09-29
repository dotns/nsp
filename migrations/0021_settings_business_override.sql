ALTER TABLE settings
  ADD COLUMN business_override_written INTEGER NOT NULL DEFAULT 0
  CHECK (business_override_written IN (0, 1));

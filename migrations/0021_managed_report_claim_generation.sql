ALTER TABLE managed_report_outbox
ADD COLUMN claim_generation INTEGER NOT NULL DEFAULT 0;

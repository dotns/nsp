CREATE TABLE tc_rules (
  id              TEXT PRIMARY KEY,
  owner           TEXT NOT NULL,
  class_dev       TEXT NOT NULL,
  redirect_from   TEXT,
  parent          TEXT NOT NULL,        -- e.g. "1:" for root htb
  direction       TEXT NOT NULL,
  class_id        INTEGER NOT NULL,
  rate_kbps       INTEGER NOT NULL,
  filter_kind     TEXT NOT NULL,        -- "u32"
  filter_protocol TEXT NOT NULL,        -- "ip" | "ipv6"
  filter_prio     INTEGER NOT NULL,
  filter_handle   INTEGER NOT NULL,
  filter_spec     TEXT NOT NULL,        -- json-encoded FilterSpec
  comment_tag     TEXT NOT NULL,        -- nsp:<owner>:<id>
  created_at      INTEGER NOT NULL,
  updated_at      INTEGER NOT NULL
);
CREATE UNIQUE INDEX idx_tc_rules_id
  ON tc_rules(owner, class_dev, parent, filter_prio, filter_handle, filter_kind, filter_protocol);

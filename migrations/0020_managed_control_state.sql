CREATE TABLE managed_control_state (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    processed_sequence INTEGER NOT NULL DEFAULT 0,
    outcome_sequence INTEGER NOT NULL DEFAULT 0
);
INSERT INTO managed_control_state (singleton) VALUES (1);

CREATE TABLE managed_config_work (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cursor TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('full', 'delta', 'noop')),
    sealed_payload BLOB NOT NULL,
    completed INTEGER NOT NULL DEFAULT 0 CHECK (completed IN (0, 1))
);

CREATE TABLE managed_work_items (
    work_id INTEGER NOT NULL REFERENCES managed_config_work(id) ON DELETE CASCADE,
    section TEXT NOT NULL,
    user_id TEXT NOT NULL DEFAULT '',
    rule_id TEXT NOT NULL DEFAULT '',
    attempted INTEGER NOT NULL DEFAULT 0 CHECK (attempted IN (0, 1)),
    result TEXT CHECK (result IN ('completed', 'rejected', 'runtime_failure')),
    PRIMARY KEY (work_id, section, user_id, rule_id),
    CHECK ((attempted = 0 AND result IS NULL) OR (attempted = 1 AND result IS NOT NULL))
);

CREATE TABLE managed_desired_users (
    user_id TEXT PRIMARY KEY,
    sealed_content BLOB NOT NULL,
    semantic_digest TEXT NOT NULL
);

CREATE TABLE managed_desired_policy (
    section TEXT PRIMARY KEY CHECK (section IN ('settings', 'firewall')),
    sealed_content BLOB NOT NULL,
    semantic_digest TEXT NOT NULL
);

CREATE TABLE managed_outcomes (
    section TEXT NOT NULL,
    user_id TEXT NOT NULL DEFAULT '',
    rule_id TEXT NOT NULL DEFAULT '',
    result TEXT NOT NULL CHECK (result IN ('completed', 'rejected', 'runtime_failure')),
    code TEXT,
    content_digest TEXT,
    cursor TEXT NOT NULL,
    sequence INTEGER NOT NULL,
    resolved INTEGER NOT NULL CHECK (resolved IN (0, 1)),
    PRIMARY KEY (section, user_id, rule_id)
);

CREATE TABLE managed_report_outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    payload BLOB NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at INTEGER NOT NULL,
    claimed_until INTEGER NOT NULL DEFAULT 0,
    claim_generation INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX managed_report_due ON managed_report_outbox(next_attempt_at, id);

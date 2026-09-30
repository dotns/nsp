ALTER TABLE settings ADD COLUMN managed_domain_set INTEGER NOT NULL DEFAULT 0;
ALTER TABLE settings ADD COLUMN managed_subnet_set INTEGER NOT NULL DEFAULT 0;

CREATE TABLE managed_effective_policy (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    settings_json TEXT NOT NULL
);

ALTER TABLE iptables_rules ADD COLUMN managed_rule_id TEXT;
CREATE UNIQUE INDEX iptables_managed_rule_id ON iptables_rules(managed_rule_id)
    WHERE managed_rule_id IS NOT NULL;

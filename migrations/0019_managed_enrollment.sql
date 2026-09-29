CREATE TABLE managed_enrollment (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    state TEXT NOT NULL CHECK (state IN ('none', 'pending', 'enrolled')),
    node_id TEXT,
    center_url TEXT,
    sealed_bearer BLOB,
    CHECK (state != 'none' OR (node_id IS NULL AND center_url IS NULL AND sealed_bearer IS NULL)),
    CHECK (state != 'enrolled' OR (node_id IS NOT NULL AND center_url IS NOT NULL AND sealed_bearer IS NOT NULL))
);

INSERT INTO managed_enrollment (singleton, state) VALUES (1, 'none');

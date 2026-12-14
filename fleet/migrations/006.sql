ALTER TABLE endpoints ADD COLUMN managed INTEGER NOT NULL DEFAULT 0;
ALTER TABLE endpoints ADD COLUMN observed_policy TEXT;
ALTER TABLE endpoints ADD COLUMN discovery TEXT;
ALTER TABLE endpoints ADD COLUMN sequence_gap INTEGER NOT NULL DEFAULT 0;
CREATE TABLE case_state (
    endpoint_id TEXT NOT NULL,
    finding_key TEXT NOT NULL,
    evidence_id TEXT NOT NULL,
    details TEXT NOT NULL,
    PRIMARY KEY (endpoint_id, finding_key),
    FOREIGN KEY (endpoint_id, finding_key) REFERENCES findings(endpoint_id, key) ON DELETE CASCADE
);

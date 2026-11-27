CREATE TABLE IF NOT EXISTS effective_reviews (
    endpoint_id TEXT NOT NULL, finding_key TEXT NOT NULL, evidence_hash TEXT NOT NULL,
    verdict TEXT NOT NULL, note TEXT NOT NULL, actor TEXT NOT NULL, reviewed_at BIGINT NOT NULL,
    PRIMARY KEY (endpoint_id, finding_key),
    FOREIGN KEY (endpoint_id, finding_key) REFERENCES findings(endpoint_id,key) ON DELETE CASCADE
);

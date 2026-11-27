ALTER TABLE endpoints ADD COLUMN last_sampled BIGINT;
ALTER TABLE scans ADD COLUMN sampled_at BIGINT;
ALTER TABLE endpoints ADD COLUMN expected_count INTEGER;
UPDATE endpoints SET last_success=NULL, scan_status='unverified' WHERE last_received IS NOT NULL;
CREATE TABLE IF NOT EXISTS expected_sources (
    endpoint_id TEXT NOT NULL REFERENCES endpoints(id),
    source_key TEXT NOT NULL, descriptor TEXT NOT NULL,
    PRIMARY KEY (endpoint_id, source_key)
);
CREATE TABLE IF NOT EXISTS rotations (
    token_hash TEXT PRIMARY KEY, endpoint_id TEXT NOT NULL REFERENCES endpoints(id),
    expires_at BIGINT NOT NULL, replacement_hash TEXT
);
CREATE INDEX IF NOT EXISTS rotations_endpoint ON rotations(endpoint_id);

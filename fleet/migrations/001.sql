CREATE TABLE IF NOT EXISTS enrollments (
    token_hash TEXT PRIMARY KEY, label TEXT NOT NULL, expires_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS endpoints (
    id TEXT PRIMARY KEY, label TEXT NOT NULL, token_hash TEXT UNIQUE NOT NULL,
    enrolled_at BIGINT NOT NULL, revoked_at BIGINT, last_sequence INTEGER NOT NULL DEFAULT 0,
    last_received BIGINT, last_success BIGINT, scan_status TEXT, coverage INTEGER
);
CREATE TABLE IF NOT EXISTS scans (
    endpoint_id TEXT NOT NULL REFERENCES endpoints(id),
    scan_id TEXT NOT NULL, sequence INTEGER NOT NULL, digest TEXT NOT NULL,
    received_at BIGINT NOT NULL, status TEXT NOT NULL,
    PRIMARY KEY (endpoint_id, scan_id), UNIQUE (endpoint_id, sequence)
);
CREATE INDEX IF NOT EXISTS scans_received ON scans(received_at);
CREATE TABLE IF NOT EXISTS findings (
    endpoint_id TEXT NOT NULL REFERENCES endpoints(id),
    key TEXT NOT NULL, source TEXT NOT NULL, policy TEXT NOT NULL,
    severity TEXT NOT NULL, evidence TEXT NOT NULL, first_seen BIGINT NOT NULL,
    last_seen BIGINT NOT NULL, resolved_at BIGINT,
    PRIMARY KEY (endpoint_id, key)
);
CREATE INDEX IF NOT EXISTS findings_resolved ON findings(resolved_at);
CREATE TABLE IF NOT EXISTS audit_events (
    id TEXT PRIMARY KEY, actor TEXT NOT NULL, action TEXT NOT NULL,
    target TEXT NOT NULL, occurred_at BIGINT NOT NULL
);

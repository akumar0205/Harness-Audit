ALTER TABLE endpoints ADD COLUMN report_version INTEGER NOT NULL DEFAULT 1;
UPDATE endpoints SET last_success=NULL, scan_status='unverified' WHERE last_received IS NOT NULL;
ALTER TABLE findings ADD COLUMN key_version INTEGER NOT NULL DEFAULT 1;
ALTER TABLE findings ADD COLUMN superseded_at BIGINT;
DELETE FROM effective_reviews;
CREATE TABLE finding_event_cursor (
    slot INTEGER PRIMARY KEY CHECK (slot = 1),
    position BIGINT NOT NULL
);
INSERT INTO finding_event_cursor VALUES (1, 0);
CREATE TABLE finding_events (
    position BIGINT PRIMARY KEY,
    endpoint_id TEXT NOT NULL REFERENCES endpoints(id),
    finding_key TEXT NOT NULL,
    scan_id TEXT NOT NULL,
    sampled_at BIGINT NOT NULL,
    recorded_at BIGINT NOT NULL,
    transition TEXT NOT NULL,
    evidence TEXT NOT NULL
);
CREATE INDEX finding_events_recorded ON finding_events(recorded_at);

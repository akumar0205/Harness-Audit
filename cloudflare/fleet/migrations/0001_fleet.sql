CREATE TABLE endpoints (
  id TEXT PRIMARY KEY, label TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE,
  enrolled_at INTEGER NOT NULL, revoked_at INTEGER, last_sequence INTEGER NOT NULL DEFAULT 0,
  last_received INTEGER, last_sampled INTEGER, last_success INTEGER, scan_status TEXT,
  coverage INTEGER, expected_count INTEGER, collector_version TEXT, inventory TEXT NOT NULL DEFAULT '[]',
  report_version INTEGER NOT NULL DEFAULT 1, mutation TEXT
);
CREATE TABLE enrollments (
  token_hash TEXT PRIMARY KEY, label TEXT NOT NULL, expires_at INTEGER NOT NULL
);
CREATE TABLE rotations (
  token_hash TEXT PRIMARY KEY, endpoint_id TEXT NOT NULL UNIQUE REFERENCES endpoints(id),
  expires_at INTEGER NOT NULL, replacement_hash TEXT
);
CREATE TABLE scans (
  endpoint_id TEXT NOT NULL REFERENCES endpoints(id), scan_id TEXT NOT NULL,
  digest TEXT NOT NULL, received_at INTEGER NOT NULL,
  PRIMARY KEY(endpoint_id, scan_id)
);
CREATE INDEX scans_retention ON scans(received_at);
CREATE TABLE findings (
  endpoint_id TEXT NOT NULL REFERENCES endpoints(id), key TEXT NOT NULL,
  source TEXT NOT NULL, policy TEXT NOT NULL, severity TEXT NOT NULL,
  evidence TEXT NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
  resolved_at INTEGER, superseded_at INTEGER, key_version INTEGER NOT NULL,
  PRIMARY KEY(endpoint_id, key)
);
CREATE INDEX open_findings ON findings(endpoint_id, severity)
  WHERE resolved_at IS NULL AND superseded_at IS NULL;
CREATE TABLE finding_events (
  position INTEGER PRIMARY KEY AUTOINCREMENT, endpoint_id TEXT NOT NULL REFERENCES endpoints(id),
  finding_key TEXT NOT NULL, scan_id TEXT NOT NULL, sampled_at INTEGER NOT NULL,
  recorded_at INTEGER NOT NULL, transition TEXT NOT NULL, evidence TEXT NOT NULL
);
CREATE INDEX finding_event_retention ON finding_events(recorded_at);
CREATE TABLE effective_reviews (
  endpoint_id TEXT NOT NULL, finding_key TEXT NOT NULL, evidence TEXT NOT NULL,
  verdict TEXT NOT NULL, note TEXT NOT NULL, actor TEXT NOT NULL, reviewed_at INTEGER NOT NULL,
  PRIMARY KEY(endpoint_id, finding_key),
  FOREIGN KEY(endpoint_id, finding_key) REFERENCES findings(endpoint_id,key) ON DELETE CASCADE
);
CREATE TABLE audit_events (
  id TEXT PRIMARY KEY, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL, occurred_at INTEGER NOT NULL
);
CREATE INDEX audit_retention ON audit_events(occurred_at);

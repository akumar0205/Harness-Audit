CREATE INDEX investigation_history ON finding_events(endpoint_id,finding_key,position);
CREATE INDEX investigation_source ON findings(endpoint_id,source);

import plays from "../../fleet/static/playbooks.json" with {type:"json"};
import { Problem, canonical, hash, now, token } from "./protocol.mjs";

const OPEN = "resolved_at IS NULL AND superseded_at IS NULL";
const ACTIVE = "SELECT 1 FROM endpoints WHERE id=? AND revoked_at IS NULL";
const MUTATION = "SELECT 1 FROM endpoints WHERE id=? AND mutation=?";
const unauthorized = () => new Problem(401, "Invalid or expired collector credential");

function evidenceFor(finding, source, report, contexts) {
  const basis = ["CODE-001", "DATA-001", "DATA-002", "DATA-003", "DATA-004"].includes(finding.rule)
    ? "filesystem_observation" : "configuration_file";
  const evidence = { ...finding, harness: source.harness, scope: source.scope, file: source.file,
    evidence_basis: basis, rule_policy: report.policy,
    controls: source.controls.filter(control => control.field === finding.field) };
  if (contexts.has(source.harness)) evidence.review_context = contexts.get(source.harness);
  return JSON.stringify(evidence);
}

function groupsOfEvidence(findings) {
  const groups = [];
  let records = [], length = 0;
  for (const finding of findings) {
    const record = JSON.stringify(finding);
    // Bound the size of each D1 JSON parameter, including escaped evidence.
    if (length + record.length > 300000) {
      groups.push("[" + records.join(",") + "]");
      records = [];
      length = 0;
    }
    records.push(record);
    length += record.length;
  }
  if (records.length) groups.push("[" + records.join(",") + "]");
  return groups;
}

export class FleetStore {
  constructor(db, registry = {}) {
    this.registry = registry;
    if (!registry || typeof registry !== "object" || Array.isArray(registry)) throw new Error("Invalid baselines");
    for (const [id, item] of Object.entries(registry)) {
      if (!/^(default|[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12})$/.test(id) ||
          !/^[a-f0-9]{64}$/.test(item.policy) || !this.version(item.minimum ?? "0.0.0") ||
          ![item.group ?? "default", item.owner ?? "unassigned"].every(x => typeof x === "string" && x.length && x.length <= 100))
        throw new Error("Invalid policy assignment");
    }
    this.db = db;
  }

  version(value) {
    return /^([0-9]{1,6}[.]){2}[0-9]{1,6}$/.test(value) ?
      value.split(".").map(x => x.padStart(6, "0")).join("") : "";
  }

  policyState(id, policy, version) {
    const assignment = this.registry[id] || this.registry.default;
    if (!assignment) return Object.keys(this.registry).length ? "unassigned" : "unmanaged";
    if (assignment.policy !== policy) return "drift";
    return this.version(version) < this.version(assignment.minimum ?? "0.0.0") ? "upgrade_required" : "matched";
  }

  sql(query, ...values) {
    const statement = this.db.prepare(query);
    return values.length ? statement.bind(...values) : statement;
  }

  async rows(query, ...values) {
    return (await this.sql(query, ...values).all()).results;
  }

  audit(actor, action, target, clock, condition = "1", ...params) {
    return this.sql(`INSERT INTO audit_events SELECT ?,?,?,?,? WHERE ${condition}`,
      crypto.randomUUID(), actor, action, target, clock, ...params);
  }

  async createEnrollment(actor, label) {
    const clock = now(), value = token(), expires = clock + 900;
    await this.db.batch([
      this.sql("INSERT INTO enrollments VALUES (?,?,?)", await hash(value), label, expires),
      this.audit(actor, "enrollment_created", label, clock)
    ]);
    return { token: value, expires_at: expires };
  }

  async enroll(grant) {
    const clock = now(), id = crypto.randomUUID(), credential = token(), grantHash = await hash(grant);
    const [insert] = await this.db.batch([
      this.sql(`INSERT INTO endpoints(id,label,token_hash,enrolled_at)
        SELECT ?,label,?,? FROM enrollments WHERE token_hash=? AND expires_at>?`,
        id, await hash(credential), clock, grantHash, clock),
      this.sql(`DELETE FROM enrollments WHERE token_hash=? AND EXISTS (${ACTIVE})`, grantHash, id),
      this.audit(id, "endpoint_enrolled", id, clock, `EXISTS (${ACTIVE})`, id)
    ]);
    if (!insert.meta.changes) throw unauthorized();
    return { endpoint_id: id, credential };
  }

  async createRotation(actor, id) {
    const clock = now(), value = token(), expires = clock + 900;
    const [insert] = await this.db.batch([
      this.sql(`INSERT INTO rotations(endpoint_id,token_hash,expires_at) SELECT id,?,? FROM endpoints
        WHERE id=? AND revoked_at IS NULL ON CONFLICT(endpoint_id) DO UPDATE SET
        token_hash=excluded.token_hash,expires_at=excluded.expires_at,replacement_hash=NULL`,
        await hash(value), expires, id),
      this.audit(actor, "rotation_issued", id, clock, `EXISTS (${ACTIVE})`, id)
    ]);
    if (!insert.meta.changes) throw new Problem(400, "Active collector not found");
    return { token: value, expires_at: expires };
  }

  async rotate(grant, replacement) {
    const clock = now(), grantHash = await hash(grant), next = await hash(replacement);
    const mutation = crypto.randomUUID();
    const [, , , result] = await this.db.batch([
      this.sql(`UPDATE endpoints SET token_hash=?,mutation=? WHERE revoked_at IS NULL AND id=(
        SELECT endpoint_id FROM rotations WHERE token_hash=? AND expires_at>? AND replacement_hash IS NULL)`,
        next, mutation, grantHash, clock),
      this.sql(`UPDATE rotations SET replacement_hash=? WHERE token_hash=? AND expires_at>? AND replacement_hash IS NULL
        AND EXISTS (SELECT 1 FROM endpoints WHERE id=rotations.endpoint_id AND revoked_at IS NULL AND token_hash=?)`,
        next, grantHash, clock, next),
      this.sql(`INSERT INTO audit_events SELECT ?,id,'credential_rotated',id,? FROM endpoints WHERE mutation=?`,
        crypto.randomUUID(), clock, mutation),
      this.sql(`SELECT e.id FROM rotations r JOIN endpoints e ON r.endpoint_id=e.id
        WHERE r.token_hash=? AND r.expires_at>? AND r.replacement_hash=? AND e.token_hash=? AND e.revoked_at IS NULL`,
        grantHash, clock, next, next)
    ]);
    const endpoint = result.results[0];
    if (!endpoint) throw unauthorized();
    return { status: "rotated" };
  }

  async revoke(actor, id) {
    const clock = now(), mutation = crypto.randomUUID();
    const [updated] = await this.db.batch([
      this.sql("UPDATE endpoints SET revoked_at=?,mutation=? WHERE id=? AND revoked_at IS NULL", clock, mutation, id),
      this.audit(actor, "endpoint_revoked", id, clock, `EXISTS (${MUTATION})`, id, mutation)
    ]);
    return { revoked: Boolean(updated.meta.changes) };
  }

  async accept(credential, report, sampled) {
    const tokenHash = await hash(credential), bodyHash = await hash(canonical(report)), clock = now();
    for (let attempt = 0; attempt < 3; attempt++) {
      const endpoint = await this.sql(`SELECT e.*,s.digest FROM endpoints e LEFT JOIN scans s
        ON s.endpoint_id=e.id AND s.scan_id=? WHERE e.token_hash=? AND e.revoked_at IS NULL`,
        report.scan_id, tokenHash).first();
      if (!endpoint) throw unauthorized();
      if (endpoint.digest) {
        if (endpoint.digest !== bodyHash) throw new Problem(409, "Scan ID already used with different data");
        return { status: "duplicate" };
      }
      if (report.schema_version < endpoint.report_version) return { status: "collector_upgrade_required" };
      if (report.sequence <= endpoint.last_sequence ||
          (endpoint.last_sampled !== null && sampled < endpoint.last_sampled)) return { status: "superseded" };
      if (await this.applyReport(endpoint, report, sampled, clock, bodyHash)) return { status: "accepted" };
    }
    throw new Problem(503, "Collector state changed during upload. Retry the report.");
  }

  async applyReport(endpoint, report, sampled, clock, bodyHash) {
    const sources = new Map(report.sources.map(source => [source.key, source]));
    const inventory = new Map(JSON.parse(endpoint.inventory).map(source =>
      [source.key, { ...source, status: "Not observed", controls: [] }]));
    for (const [key, source] of sources) inventory.set(key, source);
    const scanned = report.sources.filter(source => source.status === "Scanned");
    const modern = report.schema_version === 2;
    let status = report.status;
    if (status !== "failed" && status !== "partial") {
      status = sources.size === 0 ? "empty" : scanned.length < inventory.size ? "partial" : modern ? "complete" : "unverified";
    }
    const trusted = ["matched", "unmanaged"].includes(this.policyState(endpoint.id, report.policy, report.collector_version));
    if (!trusted && status === "complete") status = "unverified";
    const contexts = new Map(), files = new Map();
    if (status === "complete") {
      for (const source of scanned) {
        if (!files.has(source.harness)) files.set(source.harness, []);
        files.get(source.harness).push([source.key, source.scope, source.revision]);
      }
      await Promise.all([...files].map(async ([harness, entries]) => {
        contexts.set(harness, await hash(JSON.stringify(entries.sort())));
      }));
    }
    const incoming = report.findings.map(finding => ({
      key: finding.key, source: finding.source, severity: finding.severity,
      evidence: evidenceFor(finding, sources.get(finding.source), report, contexts)
    }));
    const endpointId = endpoint.id, guard = crypto.randomUUID(), guardParams = [endpointId, guard];
    const snapshot = JSON.stringify([...inventory.values()]);
    if (new TextEncoder().encode(snapshot).length > 1900000) {
      throw new Problem(413, "Collector source inventory exceeds the fleet limit");
    }
    const groups = groupsOfEvidence(incoming);
    const observed = JSON.stringify(incoming.map(finding => finding.key));
    const command = [
      this.sql(`UPDATE endpoints SET mutation=?,last_sequence=?,last_received=?,last_sampled=?,
        last_success=COALESCE(?,last_success),scan_status=?,coverage=?,expected_count=?,collector_version=?,
        inventory=?,report_version=?,observed_policy=?,discovery=?,sequence_gap=? WHERE id=? AND token_hash=? AND revoked_at IS NULL AND mutation IS ?`,
        guard, report.sequence, clock, sampled, status === "complete" ? sampled : null, status,
        scanned.length, inventory.size, report.collector_version, snapshot, report.schema_version, report.policy, JSON.stringify(report.discovery ?? null),
        Math.max(0, report.sequence - endpoint.last_sequence - 1),
        endpointId, endpoint.token_hash, endpoint.mutation),
      this.sql(`INSERT INTO scans SELECT ?,?,?,? WHERE EXISTS (${MUTATION})`,
        endpointId, report.scan_id, bodyHash, clock, ...guardParams)
    ];
    if (modern && trusted && scanned.length) {
      const reassessed = `endpoint_id=? AND ${OPEN} AND policy=?
        AND source IN (SELECT value FROM json_each(?)) AND key NOT IN (SELECT value FROM json_each(?))
        AND EXISTS (${MUTATION})`;
      const args = [endpointId, report.policy, JSON.stringify(scanned.map(source => source.key)), observed, ...guardParams];
      command.push(
        this.sql(`INSERT INTO finding_events(endpoint_id,finding_key,scan_id,sampled_at,recorded_at,transition,evidence)
          SELECT endpoint_id,key,?,?,?,CASE key_version WHEN 2 THEN 'resolved' ELSE 'superseded' END,evidence
          FROM findings WHERE ${reassessed}`, report.scan_id, sampled, clock, ...args),
        this.sql(`UPDATE findings SET resolved_at=CASE key_version WHEN 2 THEN ? END,
          superseded_at=CASE WHEN key_version<>2 THEN ? END WHERE ${reassessed}`, sampled, sampled, ...args)
      );
    }
    for (const group of groups) {
      command.push(
        this.sql(`INSERT INTO finding_events(endpoint_id,finding_key,scan_id,sampled_at,recorded_at,transition,evidence)
          SELECT ?,json_extract(j.value,'$.key'),?,?,?,
            CASE WHEN f.key IS NULL THEN 'opened' WHEN f.resolved_at IS NOT NULL OR f.superseded_at IS NOT NULL
                 THEN 'reopened' WHEN f.severity<>json_extract(j.value,'$.severity')
                 THEN 'severity_changed' ELSE 'evidence_changed' END,json_extract(j.value,'$.evidence')
          FROM json_each(?) j LEFT JOIN findings f ON f.endpoint_id=? AND f.key=json_extract(j.value,'$.key')
          WHERE (f.key IS NULL OR f.resolved_at IS NOT NULL OR f.superseded_at IS NOT NULL OR
                 f.evidence<>json_extract(j.value,'$.evidence')) AND EXISTS (${MUTATION})`,
          endpointId, report.scan_id, sampled, clock, group, endpointId, ...guardParams),
        this.sql(`INSERT INTO findings(endpoint_id,key,source,policy,severity,evidence,first_seen,last_seen,key_version)
          SELECT ?,json_extract(value,'$.key'),json_extract(value,'$.source'),?,
            json_extract(value,'$.severity'),json_extract(value,'$.evidence'),?,?,? FROM json_each(?)
          WHERE EXISTS (${MUTATION}) ON CONFLICT(endpoint_id,key) DO UPDATE SET
            policy=excluded.policy,severity=excluded.severity,evidence=excluded.evidence,last_seen=excluded.last_seen,
            key_version=excluded.key_version,resolved_at=NULL,superseded_at=NULL`,
          endpointId, report.policy, sampled, sampled, report.schema_version, group, ...guardParams)
      );
    }
    command.push(
      this.sql(`UPDATE findings SET evidence=json_remove(evidence,'$.review_context')
        WHERE endpoint_id=? AND ${OPEN} AND key NOT IN (SELECT value FROM json_each(?))
          AND json_type(evidence,'$.review_context') IS NOT NULL AND EXISTS (${MUTATION})`,
        endpointId, observed, ...guardParams),
      this.sql(`DELETE FROM case_state AS c WHERE c.endpoint_id=? AND EXISTS (${MUTATION})
        AND NOT EXISTS (SELECT 1 FROM findings f WHERE f.endpoint_id=c.endpoint_id AND f.key=c.finding_key
          AND ${OPEN} AND f.evidence=c.evidence_id)`, endpointId, ...guardParams),
      this.sql(`DELETE FROM effective_reviews AS r WHERE r.endpoint_id=? AND EXISTS (${MUTATION})
        AND NOT EXISTS (SELECT 1 FROM findings f WHERE f.endpoint_id=r.endpoint_id AND f.key=r.finding_key
          AND ${OPEN} AND f.evidence=r.evidence)`, endpointId, ...guardParams)
    );
    const [updated] = await this.db.batch(command);
    return Boolean(updated.meta.changes);
  }

  async saveCase(actor, data) {
    const {endpoint_id: id, finding_key: key, evidence_id, state, owner, ticket, reason, due} = data;
    const row = await this.sql(`SELECT evidence FROM findings WHERE endpoint_id=? AND key=? AND ${OPEN}`, id, key).first();
    if (!row || await hash(row.evidence) !== evidence_id ||
        (state === "accepted_risk" && !JSON.parse(row.evidence).review_context))
      throw new Problem(409, "Refresh the finding and verify coverage before accepting risk");
    const updated = now(), details = {state, owner, ticket, reason, due, actor, updated};
    const condition = `EXISTS (SELECT 1 FROM findings WHERE endpoint_id=? AND key=?
      AND ${OPEN} AND evidence=?) AND EXISTS (${ACTIVE})`;
    const params = [id, key, row.evidence, id];
    const [result] = await this.db.batch([
      this.sql(`INSERT INTO case_state SELECT ?,?,?,? WHERE ${condition}
        ON CONFLICT(endpoint_id,finding_key) DO UPDATE SET evidence_id=excluded.evidence_id,details=excluded.details`,
        id, key, row.evidence, JSON.stringify(details), ...params),
      this.audit(actor, "case_" + state, id + ":" + key, updated, condition, ...params)
    ]);
    if (!result.meta.changes) throw new Problem(409, "Refresh the finding");
    return details;
  }

  async review(actor, data) {
    const { endpoint_id: id, finding_key: key, evidence_id: evidenceId, verdict, note } = data;
    const row = await this.sql(`SELECT evidence FROM findings WHERE endpoint_id=? AND key=?
      AND ${OPEN} AND EXISTS (${ACTIVE})`, id, key, id).first();
    if (!row || !JSON.parse(row.evidence).review_context || await hash(row.evidence) !== evidenceId) {
      throw new Problem(409, "Finding changed, closed, or lacks complete scan context");
    }
    const clock = now();
    const condition = `EXISTS (SELECT 1 FROM findings WHERE endpoint_id=? AND key=?
      AND ${OPEN} AND evidence=?) AND EXISTS (${ACTIVE})`;
    const params = [id, key, row.evidence, id];
    const [updated] = await this.db.batch([
      this.sql(`INSERT INTO effective_reviews SELECT ?,?,?,?,?,?,? WHERE ${condition}
        ON CONFLICT(endpoint_id,finding_key) DO UPDATE SET evidence=excluded.evidence,
        verdict=excluded.verdict,note=excluded.note,actor=excluded.actor,reviewed_at=excluded.reviewed_at`,
        id, key, row.evidence, verdict, note, actor, clock, ...params),
      this.audit(actor, "effective_setting_reviewed", id + ":" + key, clock, condition, ...params)
    ]);
    if (!updated.meta.changes) throw new Problem(409, "Finding changed before the review was saved");
    return { status: verdict };
  }

  async retire(actor, id, sourceKey) {
    const endpoint = await this.sql("SELECT inventory,mutation FROM endpoints WHERE id=? AND revoked_at IS NULL", id).first();
    const sources = JSON.parse(endpoint?.inventory || "[]");
    if (!sources.some(source => source.key === sourceKey && source.status === "Not observed")) {
      throw new Problem(409, "Only a source missing from the latest report can be retired");
    }
    const remaining = sources.filter(source => source.key !== sourceKey);
    const mutation = crypto.randomUUID();
    const [updated] = await this.db.batch([
      this.sql("UPDATE endpoints SET inventory=?,expected_count=?,mutation=? WHERE id=? AND mutation IS ? AND revoked_at IS NULL",
        JSON.stringify(remaining), remaining.length, mutation, id, endpoint.mutation),
      this.audit(actor, "expected_source_retired", id + ":" + sourceKey, now(), `EXISTS (${MUTATION})`, id, mutation)
    ]);
    if (!updated.meta.changes) throw new Problem(409, "Collector changed. Refresh and try again.");
    return { status: "retired" };
  }

  async inventory(id) {
    const row = await this.sql("SELECT label,last_received,last_sampled,inventory FROM endpoints WHERE id=?", id).first();
    if (!row) throw new Problem(404, "Collector not found");
    const sources = JSON.parse(row.inventory);
    for (const source of sources) delete source.revision;
    return { label: row.label, last_received: row.last_received, last_sampled: row.last_sampled, sources };
  }

  endpointQuery() {
    return this.sql(`SELECT id,label,enrolled_at,revoked_at,last_received,last_sampled,last_success,
      scan_status,coverage,expected_count,collector_version,discovery,observed_policy,sequence_gap FROM endpoints ORDER BY label,id`);
  }

  decorateEndpoints(endpoints, staleAfter) {
    const clock = now();
    return endpoints.map(endpoint => {
      endpoint.discovery = JSON.parse(endpoint.discovery || "null");
      endpoint.assignment = this.registry[endpoint.id] || this.registry.default || {};
      endpoint.policy_state = this.policyState(endpoint.id, endpoint.observed_policy, endpoint.collector_version);
      if (!["matched","unmanaged"].includes(endpoint.policy_state) && endpoint.scan_status === "complete")
        endpoint.scan_status = "unverified";
      return ({
      ...endpoint, stale: endpoint.revoked_at === null && clock -
        (endpoint.last_success ?? Math.min(endpoint.enrolled_at, endpoint.last_sampled ?? endpoint.enrolled_at)) > staleAfter
    }); });
  }

  async describeFinding(row, includeId = true) {
    const evidence = JSON.parse(row.evidence);
    const open = row.resolved_at === null && row.superseded_at === null;
    const canReview = Boolean(evidence.review_context) && open;
    delete evidence.review_context;
    evidence.effective_status = "unverified";
    if (canReview && row.reviewed_at !== null && now() - row.reviewed_at <= 604800 && row.review_evidence === row.evidence) {
      evidence.effective_status = row.verdict;
      evidence.review = { by: row.actor, at: row.reviewed_at, note: row.note };
    }
    if (row.details && row.case_evidence === row.evidence) {
      evidence.case = JSON.parse(row.details);
      evidence.case.overdue = evidence.case.due <= now();
    }
    if (includeId) evidence.evidence_id = await hash(row.evidence);
    return { ...evidence, endpoint_id: row.endpoint_id, endpoint: row.label, first_seen: row.first_seen,
      last_seen: row.last_seen, resolved_at: row.resolved_at, superseded_at: row.superseded_at, can_review: canReview };
  }

  findingsQuery() {
    return `SELECT f.*,e.label,c.details,c.evidence_id AS case_evidence,r.evidence AS review_evidence,r.verdict,r.note,r.actor,r.reviewed_at
      FROM findings f JOIN endpoints e ON f.endpoint_id=e.id
      LEFT JOIN case_state c ON c.endpoint_id=f.endpoint_id AND c.finding_key=f.key
      LEFT JOIN effective_reviews r ON r.endpoint_id=f.endpoint_id AND r.finding_key=f.key`;
  }

  async overview(staleAfter, filters, admin) {
    const where = ["e.revoked_at IS NULL"], params = [];
    if (filters.severity) {
      where.push("f.severity=?");
      params.push(filters.severity);
    }
    if (filters.state === "open") where.push("f.resolved_at IS NULL AND f.superseded_at IS NULL");
    if (filters.state === "resolved") where.push("f.resolved_at IS NOT NULL");
    if (filters.state === "superseded") where.push("f.superseded_at IS NOT NULL");
    if (filters.query) {
      where.push("(instr(lower(f.evidence), lower(?))>0 OR instr(lower(e.label), lower(?))>0)");
      params.push(filters.query, filters.query);
    }
    const predicate = " WHERE " + where.join(" AND ");
    const relation = " FROM findings f JOIN endpoints e ON e.id=f.endpoint_id";
    const [endpoints, high, total, findings] = await this.db.batch([
      this.endpointQuery(),
      this.sql("SELECT COUNT(*) AS count" + relation +
        " WHERE e.revoked_at IS NULL AND f.resolved_at IS NULL AND f.superseded_at IS NULL AND f.severity='high'"),
      this.sql("SELECT COUNT(*) AS count" + relation + predicate, ...params),
      this.sql(this.findingsQuery() + predicate + `
        ORDER BY (f.resolved_at IS NOT NULL OR f.superseded_at IS NOT NULL),
          CASE f.severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 WHEN 'low' THEN 2 ELSE 3 END,
          f.last_seen DESC,f.endpoint_id,f.key LIMIT ? OFFSET ?`, ...params, filters.size,
        (filters.page - 1) * filters.size)
    ]);
    return { endpoints: this.decorateEndpoints(endpoints.results, staleAfter), open_high: high.results[0].count,
      total: total.results[0].count, findings: await Promise.all(findings.results.map(row => this.describeFinding(row))),
      page: filters.page, page_size: filters.size, admin, demo: false };
  }

  contextFor(item, includeActivity = false) {
    const input = this.contexts?.[item.endpoint_id] || {}, out = {};
    const copy = (key, value, max) => {
      if (typeof value === "string" && value.length && value.length <= max && !/[\x00-\x1f\x7f]/.test(value))
        out[key] = value;
    };
    for (const key of ["asset","account","owner","group","environment","criticality"]) copy(key,input[key],100);
    copy("repository",input.repositories?.[item.source],180);
    copy("version",input.versions?.[item.harness],180);
    copy("target",input.targets?.[item.rule],180);
    copy("control",input.controls?.[item.rule],180);
    const record = input.activity?.[item.key];
    if (includeActivity && record && record.evidence_id === item.evidence_id &&
        Number.isInteger(record.observed) && Number.isInteger(record.expires) &&
        record.observed <= now() && now() < record.expires && record.expires <= record.observed + 604800 &&
        typeof record.reference === "string" && record.reference.length && record.reference.length <= 100 &&
        ["process_seen","activity_under_review","no_match"].includes(record.signal)) {
      const {reference, observed, expires, signal} = record;
      out.activity = {reference, observed, expires, signal};
    }
    return out;
  }

  async investigation(id, key) {
    const row = await this.sql(this.findingsQuery() +
      " WHERE f.endpoint_id=? AND f.key=? AND e.revoked_at IS NULL", id, key).first();
    if (!row) throw new Problem(404, "Finding unavailable");
    const item = await this.describeFinding(row);
    const [peers, affected, history] = await this.db.batch([
      this.sql(`SELECT evidence FROM findings WHERE endpoint_id=? AND source=? AND key<>?
        AND ${OPEN} ORDER BY key LIMIT 25`,id,item.source,key),
      this.sql(this.findingsQuery() + `
        WHERE e.revoked_at IS NULL AND f.resolved_at IS NULL AND f.superseded_at IS NULL
        AND json_extract(f.evidence,'$.rule')=?`,item.rule),
      this.sql(`SELECT transition,sampled_at,evidence FROM finding_events WHERE endpoint_id=? AND finding_key=?
        ORDER BY position DESC LIMIT 12`,id,key)
    ]);
    const counts = {"Open findings":affected.results.length,"Confirmed active":0,"Confirmed inactive":0,
      "Unverified":0,"Accepted risk":0,"Overdue":0};
    for (const record of affected.results) {
      const observation = await this.describeFinding(record,false);
      const status = observation.effective_status;
      counts[status === "confirmed_active" ? "Confirmed active" : status === "confirmed_inactive" ? "Confirmed inactive" : "Unverified"]++;
      if (observation.case?.overdue) counts.Overdue++;
      else if (observation.case?.state === "accepted_risk") counts["Accepted risk"]++;
    }
    return {item, counts, context:this.contextFor(item,true), play:plays[item.rule] || {},
      related: peers.results.map(r => {
        const {key, title, rule, field, severity} = JSON.parse(r.evidence);
        return {key, title, rule, field, severity};
      }),
      affected: [...new Set(affected.results.map(r => r.endpoint_id))],
      history: history.results.map(r => ({transition:r.transition,at:r.sampled_at,
        values:(JSON.parse(r.evidence).controls || []).map(c=>c.value)}))};
  }

  async alerts(staleAfter) {
    const [endpoints, high, missing] = await this.db.batch([
      this.endpointQuery(),
      this.sql(this.findingsQuery() + ` WHERE e.revoked_at IS NULL AND f.resolved_at IS NULL
        AND f.superseded_at IS NULL AND (f.severity='high' OR c.details IS NOT NULL) ORDER BY f.endpoint_id,f.key`),
      this.sql(`SELECT id FROM endpoints WHERE revoked_at IS NULL AND scan_status IN ('partial','empty')
        AND EXISTS (SELECT 1 FROM json_each(inventory) WHERE json_extract(value,'$.status')='Not observed')`)
    ]);
    const absent = new Set(missing.results.map(row => row.id));
    const alerts = [], fleet = this.decorateEndpoints(endpoints.results, staleAfter);
    const index = new Map(fleet.map(e => [e.id, e]));
    for (const row of high.results) {
      const f = await this.describeFinding(row, false), e = index.get(row.endpoint_id);
      const healthy = !e.stale && e.scan_status === "complete";
      const kind = f.case?.overdue ? "overdue" : "high";
      if (kind === "high" && (f.severity !== "high" || (healthy &&
          (f.effective_status === "confirmed_inactive" || f.case?.state === "accepted_risk")))) continue;
      const context = this.contextFor(f), play = plays[f.rule] || {};
      alerts.push({title:f.title,harness:f.harness,file:f.file,scope:f.scope,field:f.field,why:f.why,fix:f.fix,
        observed:f.controls.map(c=>c.value),target:context.target || play.target || "Review local policy",
        baseline:context.target ? "Assigned" : "Suggested",due:f.case?.due ?? null,
        validation:play.verify || "Verify the effective setting and rescan the source.",
        link:"/#finding/" + e.id + "/" + row.key, type: kind + "_finding", id: kind + ":" + e.id + ":" + row.key, endpoint_id:e.id,
        label:e.label, rule:f.rule, severity:f.severity, effective_status:f.effective_status,
        owner:f.case?.owner ?? e.assignment.owner ?? null, ticket:f.case?.ticket ?? null,
        first_seen:f.first_seen, last_seen:f.last_seen});
    }
    for (const row of fleet) {
      if (row.revoked_at) continue;
      const add = type => alerts.push({type, id:type + ":" + row.id, endpoint_id:row.id, label:row.label,
        status:row.scan_status, policy_state:row.policy_state, sequence_gap:row.sequence_gap, last_complete_scan:row.last_success});
      if (["failed","partial","empty","unverified"].includes(row.scan_status))
        add(row.scan_status === "failed" ? "scan_failed" : "coverage_degraded");
      if (!["matched","unmanaged"].includes(row.policy_state)) add("policy_drift");
      if (absent.has(row.id)) add("source_missing");
      if (row.sequence_gap) add("sequence_gap");
      if (row.stale) alerts.push({ type: "stale_collector", id: "stale:" + row.id, endpoint_id: row.id,
        label: row.label, last_complete_scan: row.last_success });
    }
    return { alerts };
  }

  async events(after, limit) {
    const [bounds, page] = await this.db.batch([
      this.sql(`SELECT (SELECT MIN(position) FROM finding_events) AS oldest,
        COALESCE((SELECT seq FROM sqlite_sequence WHERE name='finding_events'),0) AS latest`),
      this.sql(`SELECT f.*,e.label FROM finding_events f JOIN endpoints e ON e.id=f.endpoint_id
        WHERE f.position>? ORDER BY f.position LIMIT ?`, after, limit)
    ]);
    const { oldest, latest } = bounds.results[0];
    const events = page.results.map(row => {
      const evidence = JSON.parse(row.evidence);
      delete evidence.review_context;
      return { ...row, evidence };
    });
    return { events, next_after: events.at(-1)?.position ?? after, oldest_cursor: oldest ?? latest + 1, latest_cursor: latest };
  }

  async export(actor, staleAfter) {
    // Keep the dashboard download within bounded D1 response and Worker memory limits.
    const [endpoints, count, findings] = await this.db.batch([
      this.endpointQuery(),
      this.sql("SELECT COUNT(*) AS count FROM findings"),
      this.sql(this.findingsQuery() + " ORDER BY f.endpoint_id,f.key LIMIT 2001")
    ]);
    if (count.results[0].count > 2000) throw new Problem(413, "Fleet export exceeds 2000 findings on Workers. Export the D1 database for a full archive.");
    await this.audit(actor, "report_exported", "fleet", now()).run();
    return { endpoints: this.decorateEndpoints(endpoints.results, staleAfter),
      findings: await Promise.all(findings.results.map(row => this.describeFinding(row, false))) };
  }

  async prune(retentionDays) {
    const clock = now(), cutoff = clock - retentionDays * 86400;
    const items = [
      ["enrollments", "expires_at<=?", clock], ["rotations", "expires_at<=?", clock],
      ["scans", "received_at<?", cutoff], ["audit_events", "occurred_at<?", cutoff],
      ["findings", "COALESCE(resolved_at,superseded_at)<?", cutoff]
    ];
    await this.db.batch(items.map(([table, clause, value]) =>
      this.sql(`DELETE FROM ${table} WHERE rowid IN (SELECT rowid FROM ${table} WHERE ${clause} LIMIT 500)`, value)));
    await this.sql(`DELETE FROM finding_events WHERE position IN
      (SELECT position FROM finding_events WHERE position < COALESCE(
        (SELECT MIN(position) FROM finding_events WHERE recorded_at>=?), 9007199254740991)
        ORDER BY position LIMIT 500)`, cutoff).run();
  }
}

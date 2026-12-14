import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import worker from "./worker.mjs";

const ui = "https://audit.example.test", ingest = "https://ingest.example.test";
const team = "https://soc-fixture.cloudflareaccess.com", audience = "a".repeat(64);
const fixture = JSON.parse(execFileSync("python3", ["-c", `
import json
from pathlib import Path
from types import SimpleNamespace
from collector import fleet_report
args = SimpleNamespace(workspace=[Path("examples/workspace")], workspace_only=True, config=[], rules=[])
print(json.dumps(fleet_report(args, "13"*32, 1)))
`], { cwd: new URL("../../", import.meta.url), encoding: "utf8" }));

function sqliteBinding(t) {
  const db = new DatabaseSync(":memory:");
  t.after(() => db.close());
  db.exec(readFileSync(new URL("./migrations/0001_fleet.sql", import.meta.url), "utf8"));
  db.exec(readFileSync(new URL("./migrations/0002_operations.sql", import.meta.url), "utf8"));
  db.exec(readFileSync(new URL("./migrations/0003_investigation.sql", import.meta.url), "utf8"));
  return {
    prepare(query) {
      const exec = args => {
        const stmt = db.prepare(query);
        if (query.startsWith("SELECT")) return { results: stmt.all(...args) };
        return { results: [], meta: { changes: stmt.run(...args).changes } };
      };
      function statement(args) {
        return { bind: (...params) => statement(params), one: () => exec(args),
          async first() { return exec(args).results[0] ?? null; },
          async all() { return exec(args); },
          async run() { return exec(args); } };
      }
      return statement([]);
    },
    async batch(commands) {
      db.exec("BEGIN");
      try {
        const result = commands.map(command => command.one());
        db.exec("COMMIT");
        return result;
      } catch (error) {
        db.exec("ROLLBACK");
        throw error;
      }
    }
  };
}

async function signedAccess(t) {
  const key = await crypto.subtle.generateKey({
    name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: Uint8Array.of(1, 0, 1), hash: "SHA-256"
  }, true, ["sign", "verify"]);
  const publicKey = await crypto.subtle.exportKey("jwk", key.publicKey);
  t.mock.method(globalThis, "fetch", url => {
    assert.equal(url, team + "/cdn-cgi/access/certs");
    return Response.json({ keys: [{ ...publicKey, kid: "test-key" }] });
  });
  const encode = value => Buffer.from(JSON.stringify(value)).toString("base64url");
  return async (email, claims = {}) => {
    const header = encode({ alg: "RS256", kid: "test-key" });
    const payload = encode({ email, iss: team, aud: [audience], exp: Date.now() / 1000 + 300, ...claims });
    const data = header + "." + payload;
    const signed = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key.privateKey, Buffer.from(data));
    return data + "." + Buffer.from(signed).toString("base64url");
  };
}

test("deployable fleet accepts the Python collector report and enforces host and Access boundaries", async t => {
  const env = { DB: sqliteBinding(t), DASHBOARD_ORIGIN: ui, COLLECTOR_ORIGIN: ingest, ACCESS_TEAM_ORIGIN: team,
    ACCESS_AUDIENCE: audience, FLEET_ADMINS: "admin@example.test", ASSETS: { fetch: () => new Response("dashboard") } };
  const signed = await signedAccess(t);
  const admin = await signed("admin@example.test"), viewer = await signed("viewer@example.test");
  async function call(origin, path, { jwt, bearer, data, requestOrigin = ui } = {}) {
    const headers = { Origin: requestOrigin, "X-Audit-Action": "1", "content-type": "application/json" };
    if (jwt) headers["Cf-Access-Jwt-Assertion"] = jwt;
    if (bearer) headers.Authorization = "Bearer " + bearer;
    return worker.fetch(new Request(origin + path,
      { headers, method: data === undefined ? "GET" : "POST", body: JSON.stringify(data) }), env);
  }
  assert.equal((await call(ui, "/")).status, 401);
  assert.equal((await call(ui, "/fleet.js")).status, 401);
  assert.equal((await call(ingest, "/", { jwt: admin })).status, 404);
  assert.equal((await call(ui, "/api/v1/reports", { jwt: admin, data: {} })).status, 404);
  assert.equal((await call(ui, "/", { jwt: await signed("admin@example.test", { aud: ["wrong"] }) })).status, 401);
  assert.equal((await call(ui, "/", { jwt: admin.replace(/\.[^.]+$/, ".YQ") })).status, 401);
  assert.equal(await (await call(ui, "/", { jwt: viewer })).text(), "dashboard");
  const grantPath = "/api/v1/admin/enrollments", grantInput = { label: "Pilot workstation" };
  assert.equal((await call(ui, grantPath, { jwt: viewer, data: grantInput })).status, 403);
  assert.equal((await call(ui, grantPath, { jwt: admin, data: grantInput, requestOrigin: ingest })).status, 403);
  const grant = await (await call(ui, grantPath, { jwt: admin, data: grantInput })).json();
  const enroll = () => call(ingest, "/api/v1/enroll", { bearer: grant.token, data: {} });
  const enrollments = await Promise.all([enroll(), enroll()]);
  assert.deepEqual(enrollments.map(item => item.status).sort(), [200, 401]);
  const identity = await enrollments.find(item => item.status === 200).json();
  const upload = (data, bearer = identity.credential) => call(ingest, "/api/v1/reports", { bearer, data });
  const first = await upload(fixture);
  assert.deepEqual(await first.json(), { status: "accepted" });
  assert.deepEqual(await (await upload(fixture)).json(), { status: "duplicate" });
  assert.equal((await upload({ ...fixture, policy: "f".repeat(64) })).status, 409);
  const overview = async (query = "", jwt = viewer) => (await call(ui, "/api/v1/overview" + query, { jwt })).json();
  const initial = await overview();
  assert.equal(initial.admin, false);
  assert.equal(initial.endpoints[0].scan_status, "complete");
  assert.equal(initial.findings.length, fixture.findings.length);
  assert.equal((await overview("?q=Pilot&severity=high&state=open&limit=1")).findings.length, 1);
  const finding = initial.findings[0];
  const investigation = "/api/v1/investigations/" + identity.endpoint_id + "/" + finding.key;
  assert.equal((await call(ui,investigation)).status,401);
  env.HARNESS_CONTEXT = JSON.stringify({[identity.endpoint_id]:{account:"dev-2",targets:{[finding.rule]:"restricted"},
    repositories:{[finding.source]:"example-project",other:"omit-this"}}});
  const detail = await (await call(ui,investigation,{jwt:viewer})).json();
  assert.equal(detail.context.repository,"example-project");
  assert.ok(!JSON.stringify(detail).includes("omit-this"));
  assert.equal(detail.counts.Unverified,1);
  assert.ok(detail.play.verify && detail.related.length);
  assert.equal(detail.history[0].transition,"opened");
  assert.deepEqual(detail.affected,[identity.endpoint_id]);
  const review = { endpoint_id: identity.endpoint_id, finding_key: finding.key, evidence_id: finding.evidence_id,
    verdict: "confirmed_active", note: "SOC-1" };
  const reviewPath = "/api/v1/admin/review";
  assert.equal((await call(ui, reviewPath, { jwt: admin, data: review })).status, 200);
  assert.equal((await overview()).findings.find(item => item.key === finding.key).effective_status, "confirmed_active");
  const activeAlerts = async () => (await (await call(ui, "/api/v1/alerts", {jwt:viewer})).json()).alerts;
  const caseData = { endpoint_id:identity.endpoint_id, finding_key:finding.key, evidence_id:finding.evidence_id,
    state:"accepted_risk", owner:"SOC", ticket:"T-1", reason:"Temporary waiver", due:Math.floor(Date.now()/1000)+600 };
  env.HARNESS_ANALYSTS = "viewer@example.test";
  assert.equal((await call(ui, "/api/v1/admin/case", {jwt:viewer,data:caseData})).status,403);
  assert.equal((await call(ui, reviewPath, {jwt:viewer,data:{...review,verdict:"confirmed_inactive"}})).status,200);
  assert.ok(!(await activeAlerts()).some(x=>x.id.endsWith(finding.key)));
  assert.equal((await call(ui, reviewPath, {jwt:viewer,data:review})).status,200);
  assert.ok((await activeAlerts()).some(x=>x.id.endsWith(finding.key)));
  env.HARNESS_ENGINEERS = "viewer@example.test";
  assert.equal((await call(ui, "/api/v1/admin/case", {jwt:viewer,data:caseData})).status,200);
  assert.ok(!(await activeAlerts()).some(x=>x.id.endsWith(finding.key)));
  env.HARNESS_BASELINES = JSON.stringify({default:{policy:"f".repeat(64)}});
  assert.ok((await activeAlerts()).some(x=>x.type==="policy_drift"));
  assert.equal((await overview()).endpoints[0].scan_status,"unverified");
  delete env.HARNESS_BASELINES;
  const reviewedSource = fixture.findings.find(item => item.key === finding.key).source;
  const report2 = { ...fixture, sequence: 2, scan_id: crypto.randomUUID(), sources: fixture.sources.map(source =>
    source.key === reviewedSource ? { ...source, revision: "b".repeat(64) } : source) };
  assert.equal((await upload(report2)).status, 200);
  assert.equal((await call(ui, reviewPath, { jwt: admin, data: review })).status, 409);
  const partial = { ...fixture, sequence: 3, scan_id: crypto.randomUUID(), sources: fixture.sources.slice(1), findings: [] };
  assert.equal((await upload(partial)).status, 200);
  assert.ok((await activeAlerts()).some(x=>x.type==="coverage_degraded"));
  assert.ok((await activeAlerts()).some(x=>x.type==="source_missing"));
  const missing = (await (await call(ui, "/api/v1/collectors/" + identity.endpoint_id, { jwt: viewer })).json())
    .sources.find(source => source.status === "Not observed");
  assert.ok(missing);
  assert.equal(missing.revision, undefined);
  assert.equal((await call(ui, "/api/v1/admin/retire-source", { jwt: admin,
    data: { endpoint_id: identity.endpoint_id, source_key: missing.key } })).status, 200);
  const clean = { ...fixture, sequence: 4, scan_id: crypto.randomUUID(), findings: [] };
  const outcomes = await Promise.all([upload(clean), upload(clean)]);
  assert.deepEqual((await Promise.all(outcomes.map(item => item.json()))).map(item => item.status).sort(), ["accepted", "duplicate"]);
  assert.equal((await overview("?state=open")).total, 0);
  assert.deepEqual((await (await call(ui, "/api/v1/alerts", { jwt: viewer })).json()).alerts, []);
  const { events } = await (await call(ui, "/api/v1/finding-events", { jwt: viewer })).json();
  assert.equal(events.filter(item => item.transition === "opened").length, fixture.findings.length);
  assert.equal(events.filter(item => item.transition === "resolved").length, fixture.findings.length);
  assert.equal((await call(ui, "/api/v1/admin/export", { jwt: admin, data: {} })).status, 200);
  const rotation = await (await call(ui, "/api/v1/admin/rotation", { jwt: admin, data: { endpoint_id: identity.endpoint_id } })).json();
  const replacement = "z".repeat(43);
  for (let i = 0; i < 2; i++) {
    assert.equal((await call(ingest, "/api/v1/rotate", { bearer: rotation.token, data: { credential: replacement } })).status, 200);
  }
  assert.equal((await upload(clean)).status, 401);
  assert.equal((await upload(clean, replacement)).status, 200);
  assert.equal((await call(ui, "/api/v1/admin/revoke", { jwt: admin, data: { endpoint_id: identity.endpoint_id } })).status, 200);
  assert.equal((await upload(clean, replacement)).status, 401);
  await worker.scheduled({}, env);
});

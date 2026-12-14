import { browserUser } from "./access.mjs";
import { FleetStore } from "./store.mjs";
import { Problem, HEX, SEVERITIES, TOKEN, UUID, authorization, body, fields, match, reportTime, text } from "./protocol.mjs";

const collectorRoutes = new Set(["/api/v1/enroll", "/api/v1/reports", "/api/v1/rotate"]);
const assetRoutes = new Set(["/", "/fleet.css", "/fleet.js", "/actions.js", "/actions.css"]);
const security = {
  "cache-control": "no-store",
  "content-security-policy": "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer"
};

function response(value, status = 200, headers = {}) {
  return Response.json(value, { status, headers: { ...security, ...headers } });
}

function positive(value, fallback, min, max) {
  const source = value ?? String(fallback);
  const integer = Number(source);
  if (!/^\d+$/.test(source) || !Number.isSafeInteger(integer) || integer < min || integer > max) {
    throw new Problem(400, "Invalid numeric option");
  }
  return integer;
}

function params(url, names) {
  const result = url.searchParams;
  const keys = [...result.keys()];
  if (keys.some(key => !names.includes(key)) || new Set(keys).size !== keys.length) {
    throw new Problem(400, "Invalid query parameters");
  }
  return result;
}

function filters(url) {
  const options = params(url, ["page", "limit", "q", "severity", "state"]);
  const query = (options.get("q") ?? "").trim();
  const severity = options.get("severity") ?? "", state = options.get("state") ?? "";
  if (query.length > 200 || !["", ...SEVERITIES].includes(severity) ||
      !["", "open", "resolved", "superseded"].includes(state)) throw new Problem(400, "Invalid findings filters");
  return { query, severity, state, page: positive(options.get("page"), 1, 1, 1000000),
    size: positive(options.get("limit"), 50, 1, 100) };
}

function requireFields(data, names) {
  if (!fields(data, names)) throw new Problem(400, "Invalid request fields");
}

async function collect(request, path, store) {
  if (request.method !== "POST" || !collectorRoutes.has(path)) throw new Problem(404, "Page not found");
  const credential = authorization(request);
  if (path === "/api/v1/enroll") {
    requireFields(await body(request, 64), "");
    return response(await store.enroll(credential));
  }
  if (path === "/api/v1/rotate") {
    const data = await body(request, 128);
    requireFields(data, "credential");
    if (!match(data.credential, TOKEN)) throw new Problem(400, "Invalid replacement credential");
    return response(await store.rotate(credential, data.credential));
  }
  const report = await body(request, 2 * 1024 * 1024);
  return response(await store.accept(credential, report, reportTime(report)));
}

async function adminAction(request, path, store, actor, staleAfter, env, engineer) {
  if (request.headers.get("Origin") !== env.DASHBOARD_ORIGIN || request.headers.get("X-Audit-Action") !== "1") {
    throw new Problem(403, "Invalid request origin");
  }
  const data = await body(request, 4096);
  switch (path) {
    case "/api/v1/admin/enrollments":
      requireFields(data, "label");
      if (!text(data.label, 100)) throw new Problem(400, "Invalid collector label");
      return response(await store.createEnrollment(actor, data.label));
    case "/api/v1/admin/export":
      requireFields(data, "");
      return response(await store.export(actor, staleAfter), 200,
        { "content-disposition": 'attachment; filename="harness-audit-fleet.json"' });
    case "/api/v1/admin/case": {
      requireFields(data, "endpoint_id finding_key evidence_id state owner ticket reason due");
      const clock = Math.floor(Date.now() / 1000);
      if (!match(data.endpoint_id, UUID) || !match(data.finding_key, HEX) || !match(data.evidence_id, HEX) ||
          !["investigating","assigned","pending_verification","accepted_risk"].includes(data.state) ||
          !text(data.owner,100) || !text(data.ticket,100) || !text(data.reason,300) ||
          !Number.isInteger(data.due) || data.due <= clock || data.due > clock + 31536000)
        throw new Problem(400, "Invalid case or deadline");
      if (data.state === "accepted_risk" && !engineer) throw new Problem(403, "Security engineer access required");
      return response(await store.saveCase(actor, data));
    }
    case "/api/v1/admin/review":
      requireFields(data, "endpoint_id finding_key evidence_id verdict note");
      if (!match(data.endpoint_id, UUID) || !match(data.finding_key, HEX) || !match(data.evidence_id, HEX) ||
          !["confirmed_active", "confirmed_inactive"].includes(data.verdict) || !text(data.note, 300)) {
        throw new Problem(400, "Invalid review details");
      }
      return response(await store.review(actor, data));
    case "/api/v1/admin/retire-source":
      requireFields(data, "endpoint_id source_key");
      if (!match(data.endpoint_id, UUID) || !match(data.source_key, HEX)) throw new Problem(400, "Invalid source identity");
      return response(await store.retire(actor, data.endpoint_id, data.source_key));
    case "/api/v1/admin/revoke":
    case "/api/v1/admin/rotation":
      requireFields(data, "endpoint_id");
      if (!match(data.endpoint_id, UUID)) throw new Problem(400, "Invalid collector identity");
      return response(path.endsWith("/rotation") ? await store.createRotation(actor, data.endpoint_id) :
        await store.revoke(actor, data.endpoint_id));
    default:
      throw new Problem(404, "Page not found");
  }
}

export default {
  async fetch(request, env) {
    try {
      const url = new URL(request.url), path = url.pathname;
      const store = new FleetStore(env.DB, JSON.parse(env.HARNESS_BASELINES || "{}"));
      if (!env.DASHBOARD_ORIGIN || !env.COLLECTOR_ORIGIN || env.DASHBOARD_ORIGIN === env.COLLECTOR_ORIGIN) {
        throw new Problem(503, "Separate dashboard and collector origins are required");
      }
      if (url.origin === env.COLLECTOR_ORIGIN) return await collect(request, path, store);
      if (url.origin !== env.DASHBOARD_ORIGIN || collectorRoutes.has(path)) throw new Problem(404, "Page not found");
      const { actor, admin } = await browserUser(request, env);
      const member = list => (list || "").toLowerCase().split(",").some(x => x.trim() === actor);
      const engineer = admin || member(env.HARNESS_ENGINEERS);
      const analyst = engineer || member(env.HARNESS_ANALYSTS);
      store.contexts = JSON.parse(env.HARNESS_CONTEXT || "{}");
      const staleAfter = positive(env.STALE_SECONDS, 86400, 60, 31536000);
      if (request.method === "POST" && path.startsWith("/api/v1/admin/")) {
        if (!admin && !(analyst && ["/api/v1/admin/review","/api/v1/admin/case"].includes(path))) throw new Problem(403, "Administrator access required");
        return await adminAction(request, path, store, actor, staleAfter, env, engineer);
      }
      if (request.method === "GET" || request.method === "HEAD") {
        if (assetRoutes.has(path)) {
          const asset = await env.ASSETS.fetch(request);
          const headers = new Headers(asset.headers);
          for (const [key, value] of Object.entries(security)) headers.set(key, value);
          return new Response(asset.body, { status: asset.status, headers });
        }
        if (request.method === "GET") {
          if (path.startsWith("/api/v1/investigations/")) {
            const parts = path.split("/");
            if (parts.length === 6 && match(parts[4], UUID) && match(parts[5], HEX))
              return response(await store.investigation(parts[4], parts[5]));
            throw new Problem(404,"Finding unavailable");
          }
          if (path === "/api/v1/overview") return response({...await store.overview(staleAfter, filters(url), admin), analyst, engineer});
          if (path === "/api/v1/alerts") return response(await store.alerts(staleAfter));
          if (path === "/api/v1/finding-events") {
            const options = params(url, ["after", "limit"]);
            return response(await store.events(positive(options.get("after"), 0, 0, Number.MAX_SAFE_INTEGER),
              positive(options.get("limit"), 100, 1, 500)));
          }
          if (path.startsWith("/api/v1/collectors/")) {
            const id = path.slice("/api/v1/collectors/".length);
            if (match(id, UUID)) return response(await store.inventory(id));
          }
        }
      }
      throw new Problem(404, "Page not found");
    } catch (error) {
      if (error instanceof Problem) return response({ error: error.message }, error.status);
      console.error("Fleet request failed", error?.name || "Error");
      return response({ error: "Fleet service is temporarily unavailable" }, 503);
    }
  },

  async scheduled(_controller, env) {
    await new FleetStore(env.DB).prune(positive(env.RETENTION_DAYS, 90, 1, 3650));
  }
};

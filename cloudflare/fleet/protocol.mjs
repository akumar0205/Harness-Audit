export class Problem extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

export const HEX = /^[a-f0-9]{64}$/;
export const TOKEN = /^[A-Za-z0-9_-]{43}$/;
export const UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
export const SEVERITIES = ["high", "medium", "low", "review"];
const encoder = new TextEncoder();

export const now = () => Math.floor(Date.now() / 1000);

export function text(value, limit) {
  return typeof value === "string" && value.length > 0 && value.length <= limit &&
    !/[\p{C}\p{Zl}\p{Zp}]/u.test(value);
}

export function fields(value, allowed) {
  const keys = allowed ? allowed.split(" ") : [];
  return value !== null && typeof value === "object" && !Array.isArray(value) &&
    Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
}

export function match(value, pattern) {
  return typeof value === "string" && pattern.test(value);
}

export function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value && typeof value === "object") {
    return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonical(value[key])}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

export async function hash(value) {
  const bytes = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return Array.from(new Uint8Array(bytes), byte => byte.toString(16).padStart(2, "0")).join("");
}

export function token() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

export function authorization(request) {
  const match = /^Bearer ([A-Za-z0-9_-]{43})$/i.exec(request.headers.get("Authorization") || "");
  if (!match) throw new Problem(401, "Expected a collector bearer credential");
  return match[1];
}

export async function body(request, limit) {
  if (request.headers.get("content-type")?.split(";")[0].trim().toLowerCase() !== "application/json") {
    throw new Problem(415, "Expected JSON");
  }
  if (Number(request.headers.get("content-length")) > limit) throw new Problem(413, "Request too large");
  const reader = request.body?.getReader();
  if (!reader) throw new Problem(400, "Expected a JSON body");
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let decoded = "";
  let length = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      length += value.length;
      if (length > limit) {
        await reader.cancel();
        throw new Problem(413, "Request too large");
      }
      decoded += decoder.decode(value, { stream: true });
    }
    return JSON.parse(decoded + decoder.decode());
  } catch (error) {
    if (error instanceof Problem) throw error;
    throw new Problem(400, "Invalid JSON request");
  } finally {
    reader.releaseLock();
  }
}

export function reportTime(report) {
  const invalid = message => { throw new Problem(400, message); };
  if (!fields(report, "schema_version scan_id sequence sampled_at collector_version policy status sources findings" + (report?.discovery !== undefined ? " discovery" : "")) ||
      ![1, 2].includes(report.schema_version) || !match(report.scan_id, UUID) ||
      !Number.isInteger(report.sequence) || report.sequence < 1 || report.sequence > 2147483647 ||
      !text(report.collector_version, 40) || !match(report.policy, HEX) ||
      !match(report.sampled_at, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:\d\d)$/)) {
    invalid("Invalid report identity, version, or timestamp");
  }
  const sampled = Math.floor(Date.parse(report.sampled_at) / 1000);
  if (!Number.isFinite(sampled) || sampled > now() + 300) invalid("Invalid scan timestamp");
  const { sources, findings, status } = report;
  if (!Array.isArray(sources) || sources.length > 500 || !Array.isArray(findings) || findings.length > 3000 ||
      !["complete", "partial", "empty", "failed"].includes(status) ||
      (["empty", "failed"].includes(status) && (sources.length || findings.length))) {
    invalid("Invalid scan coverage");
  }
  const sourceKeys = new Set();
  const d = report.discovery;
  if (d !== undefined && (!fields(d, "roots discovered excluded inaccessible truncated") ||
      Object.values(d).some(n => !Number.isInteger(n) || n < 0 || n > 100000) || d.truncated > 1)) {
    invalid("Invalid discovery summary");
  }
  let incomplete = Boolean(d?.truncated || d?.inaccessible);
  for (const source of sources) {
    const revised = report.schema_version === 2 && source?.status === "Scanned";
    const keys = "key harness scope file status controls" + (revised ? " revision" : "");
    if (!fields(source, keys) || !match(source.key, HEX) || sourceKeys.has(source.key) ||
        !text(source.harness, 100) || !text(source.scope, 100) || !text(source.file, 200) ||
        !["Scanned", "Unreadable"].includes(source.status) || (revised && !match(source.revision, HEX)) ||
        !Array.isArray(source.controls) || source.controls.length > 200 ||
        (source.status === "Unreadable" && source.controls.length)) invalid("Invalid configuration source");
    for (const control of source.controls) {
      if (!fields(control, "field value") || !text(control.field, 300) || !text(control.value, 300)) invalid("Invalid control");
    }
    sourceKeys.add(source.key);
    incomplete ||= source.status === "Unreadable";
  }
  if ((status === "complete" && (incomplete || !sources.length)) || (status === "partial" && !incomplete)) {
    invalid("Scan status conflicts with source coverage");
  }
  const seen = new Set();
  for (const finding of findings) {
    if (!fields(finding, "key source rule severity title field why fix") || !match(finding.key, HEX) ||
        seen.has(finding.key) || !sourceKeys.has(finding.source) || !SEVERITIES.includes(finding.severity) ||
        !text(finding.rule, 100) || !text(finding.field, 300) || !text(finding.title, 300) ||
        !text(finding.why, 1000) || !text(finding.fix, 1000)) invalid("Invalid finding");
    seen.add(finding.key);
  }
  return sampled;
}

import { Problem, text } from "./protocol.mjs";

let cachedKeys;
const decoder = new TextDecoder();

function bytes(value) {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) throw new Error("Invalid JWT encoding");
  return Uint8Array.from(atob(value.replaceAll("-", "+").replaceAll("_", "/")), c => c.charCodeAt(0));
}

async function publicKey(issuer, kid) {
  if (!cachedKeys || cachedKeys.issuer !== issuer || cachedKeys.until < Date.now()) {
    const response = await fetch(issuer + "/cdn-cgi/access/certs", { redirect: "error" });
    if (!response.ok) throw new Error("Could not load Access signing keys");
    const { keys } = await response.json();
    if (!Array.isArray(keys)) throw new Error("Invalid Access signing keys");
    cachedKeys = { issuer, keys: keys.slice(0, 16), until: Date.now() + 300000 };
  }
  const jwk = cachedKeys.keys.find(key => key.kid === kid && key.kty === "RSA");
  if (!jwk) throw new Error("Unknown Access signing key");
  return crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
}

export async function browserUser(request, env) {
  const assertion = request.headers.get("Cf-Access-Jwt-Assertion") || "";
  const issuer = env.ACCESS_TEAM_ORIGIN || "";
  const audience = env.ACCESS_AUDIENCE || "";
  if (!/^https:\/\/[a-z0-9-]+\.cloudflareaccess\.com$/.test(issuer) ||
      !/^[a-f0-9]{64}$/.test(audience) || !env.FLEET_ADMINS) {
    throw new Problem(503, "Dashboard access is not configured");
  }
  try {
    const parts = assertion.split(".");
    if (parts.length !== 3 || assertion.length > 16000) throw new Error("Invalid Access assertion");
    const [headerPart, payloadPart, signature] = parts;
    const header = JSON.parse(decoder.decode(bytes(headerPart)));
    const payload = JSON.parse(decoder.decode(bytes(payloadPart)));
    const seconds = Date.now() / 1000;
    if (header.alg !== "RS256" || !text(header.kid, 128) || payload.iss !== issuer ||
        !Array.isArray(payload.aud) || !payload.aud.includes(audience) ||
        !Number.isFinite(payload.exp) || seconds >= payload.exp ||
        (payload.nbf !== undefined && (!Number.isFinite(payload.nbf) || seconds < payload.nbf)) ||
        !text(payload.email, 254) || !/^[^\s@]+@[^\s@]+$/.test(payload.email)) {
      throw new Error("Invalid Access claims");
    }
    const key = await publicKey(issuer, header.kid);
    const signed = new TextEncoder().encode(headerPart + "." + payloadPart);
    if (!await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, bytes(signature), signed)) {
      throw new Error("Invalid Access signature");
    }
    const actor = payload.email.toLowerCase();
    return { actor, admin: env.FLEET_ADMINS.split(",").some(email => email.trim().toLowerCase() === actor) };
  } catch {
    throw new Problem(401, "A valid Cloudflare Access session is required");
  }
}

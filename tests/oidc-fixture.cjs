// Synthetic identity provider for the isolated Docker acceptance test.
const http = require("node:http");
const crypto = require("node:crypto");

const issuer = "http://oidc.test:8080";
const audience = "harness-audit-test";
const signingKey = crypto.generateKeyPairSync("rsa", {modulusLength: 2048});
const key = {...signingKey.publicKey.export({format: "jwk"}), kid: "fixture", alg: "RS256", use: "sig"};
const grants = new Map();
const allowed = new Set(["admin", "viewer"]);
const accounts = new Set([...allowed, "outsider"]);
const encode = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");

function idToken(account, nonce) {
  const now = Math.floor(Date.now() / 1000);
  const input = [encode({alg: "RS256", kid: key.kid}), encode({
    iss: issuer, sub: account, aud: audience, iat: now, exp: now + 900, nonce,
    email: account + "@example.test", email_verified: true,
    groups: allowed.has(account) ? ["harness-soc"] : ["engineering"]
  })].join(".");
  return input + "." + crypto.sign("RSA-SHA256", Buffer.from(input), signingKey.privateKey).toString("base64url");
}

function json(response, data, status = 200) {
  response.writeHead(status, {"Content-Type": "application/json"});
  response.end(JSON.stringify(data));
}

http.createServer(async (request, response) => {
  const url = new URL(request.url, issuer);
  if (url.pathname === "/.well-known/openid-configuration") {
    return json(response, {
      issuer, authorization_endpoint: issuer + "/authorize", token_endpoint: issuer + "/token",
      jwks_uri: issuer + "/keys", response_types_supported: ["code"], subject_types_supported: ["public"],
      scopes_supported: ["openid", "profile", "email", "groups"], id_token_signing_alg_values_supported: ["RS256"],
      code_challenge_methods_supported: ["S256"], token_endpoint_auth_methods_supported: ["client_secret_basic"]
    });
  }
  if (url.pathname === "/keys") return json(response, {keys: [key]});
  if (url.pathname === "/authorize") {
    const account = request.headers["x-fixture-account"];
    const parameters = url.searchParams;
    if (!accounts.has(account) || parameters.get("redirect_uri") !== "https://audit.test/oauth2/callback" ||
        parameters.get("client_id") !== audience || parameters.get("code_challenge_method") !== "S256") {
      return json(response, {error: "unauthorized fixture login"}, 400);
    }
    const code = crypto.randomUUID();
    grants.set(code, {account, nonce: parameters.get("nonce"), challenge: parameters.get("code_challenge")});
    const callback = new URL(parameters.get("redirect_uri"));
    callback.searchParams.set("code", code);
    callback.searchParams.set("state", parameters.get("state"));
    response.writeHead(302, {Location: callback.href});
    return response.end();
  }
  if (url.pathname === "/token" && request.method === "POST") {
    let body = "";
    for await (const chunk of request) body += chunk;
    const fields = new URLSearchParams(body);
    const code = fields.get("code");
    const grant = grants.get(code);
    grants.delete(code);
    if (!grant || request.headers.authorization !== "Basic " + Buffer.from(audience + ":fixture-secret").toString("base64")
        || crypto.createHash("sha256").update(fields.get("code_verifier") || "").digest("base64url") !== grant.challenge) {
      return json(response, {error: "invalid_grant"}, 400);
    }
    return json(response, {id_token: idToken(grant.account, grant.nonce),
      access_token: "fixture-only", token_type: "Bearer", expires_in: 900});
  }
  return json(response, {error: "fixture route missing"}, 404);
}).listen(8080, "0.0.0.0");

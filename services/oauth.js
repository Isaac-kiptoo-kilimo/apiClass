/**
 * OAuth 2.1 authorization server.
 *
 * Grants:
 *   authorization_code  + PKCE (S256 only, REQUIRED for every client)
 *   client_credentials  confidential clients only; the token acts as the client's owner
 *   refresh_token       rotated on every use; re-using an old one revokes the whole chain
 *   urn:ietf:params:oauth:grant-type:jwt-bearer  (RFC 7523) swap a client-signed JWT for a token
 * Not in OAuth 2.1 (so not supported): implicit grant, password grant, PKCE "plain".
 *
 * Scopes: read, write, payments
 */
const crypto = require("crypto");
const OAuthClient = require("../models/OAuthClient");
const OAuthCode = require("../models/OAuthCode");
const OAuthRefreshToken = require("../models/OAuthRefreshToken");
const User = require("../models/User");
const { signAccessToken } = require("./auth");
const { verifyClientJwt } = require("./jwtBearer");
const { SCOPES } = require("./products");

const ACCESS_TOKEN_SECONDS = Number(process.env.OAUTH_ACCESS_TOKEN_SECONDS || 900); // 15 min
const REFRESH_TOKEN_DAYS = Number(process.env.OAUTH_REFRESH_TOKEN_DAYS || 30);
const CODE_SECONDS = 300; // OAuth 2.1 recommends a short code lifetime
const JWT_BEARER_GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer";

const sha256 = (v) => crypto.createHash("sha256").update(String(v)).digest("hex");
const randomToken = (prefix, bytes = 32) => `${prefix}${crypto.randomBytes(bytes).toString("hex")}`;
const safeEqual = (a, b) =>
  typeof a === "string" &&
  typeof b === "string" &&
  a.length === b.length &&
  crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));

// OAuth errors use the RFC 6749 "error" codes, not our AppError codes
class OAuthError extends Error {
  constructor(error, description, status = 400) {
    super(description);
    this.error = error;
    this.status = status;
  }
}

// ---------------------------------------------------------------- scopes
function normalizeScope(requested, fallback = SCOPES.join(" ")) {
  if (requested === undefined || requested === null || String(requested).trim() === "") return fallback;
  const scopes = [...new Set(String(requested).split(" ").filter(Boolean))];
  const unknown = scopes.filter((s) => !SCOPES.includes(s));
  if (unknown.length) throw new OAuthError("invalid_scope", `Unknown scope(s): ${unknown.join(", ")}`);
  return scopes.join(" ");
}

// A refreshed token may only keep or narrow its scope
function narrowScope(requested, granted) {
  if (!requested) return granted;
  const grantedList = granted.split(" ");
  const asked = normalizeScope(requested).split(" ");
  if (asked.some((s) => !grantedList.includes(s))) {
    throw new OAuthError("invalid_scope", "Requested scope is wider than originally granted");
  }
  return asked.join(" ");
}

// ---------------------------------------------------------------- client registration
function validateRedirectUri(uri) {
  let url;
  try {
    url = new URL(uri);
  } catch {
    throw new OAuthError("invalid_request", `Invalid redirect URI: ${uri}`);
  }
  const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  if (url.protocol !== "https:" && !(url.protocol === "http:" && loopback)) {
    throw new OAuthError("invalid_request", `Redirect URIs must use https (http allowed only for localhost): ${uri}`);
  }
  if (url.hash) throw new OAuthError("invalid_request", "Redirect URIs must not contain a #fragment");
  return url.toString();
}

function jwtKeyFields({ jwtAlgorithm, jwtPublicKey }) {
  if (!jwtAlgorithm) return { fields: {}, jwtSecret: undefined };
  if (jwtAlgorithm === "HS256") {
    const jwtSecret = randomToken("js_");
    return { fields: { jwtAlgorithm, jwtSecret, jwtPublicKey: undefined }, jwtSecret };
  }
  if (!["RS256", "ES256"].includes(jwtAlgorithm)) {
    throw new OAuthError("invalid_request", "jwtAlgorithm must be HS256, RS256 or ES256");
  }
  let key;
  try {
    key = crypto.createPublicKey(String(jwtPublicKey || ""));
  } catch {
    throw new OAuthError("invalid_request", `${jwtAlgorithm} needs jwtPublicKey as a PEM public key`);
  }
  const expectedType = jwtAlgorithm === "RS256" ? "rsa" : "ec";
  if (key.asymmetricKeyType !== expectedType) {
    throw new OAuthError("invalid_request", `${jwtAlgorithm} needs an ${expectedType.toUpperCase()} public key`);
  }
  const pem = key.export({ type: "spki", format: "pem" }).toString();
  return { fields: { jwtAlgorithm, jwtPublicKey: pem, jwtSecret: undefined }, jwtSecret: undefined };
}

async function registerClient(ownerId, body = {}) {
  const { name, redirectUris = [], type = "confidential" } = body;
  if (!name || typeof name !== "string") throw new OAuthError("invalid_request", "name is required");
  if (!["confidential", "public"].includes(type)) {
    throw new OAuthError("invalid_request", "type must be 'confidential' or 'public'");
  }
  if (!Array.isArray(redirectUris)) throw new OAuthError("invalid_request", "redirectUris must be an array");
  if (type === "public" && redirectUris.length === 0) {
    throw new OAuthError("invalid_request", "public clients need at least one redirect URI");
  }
  if (type === "public" && body.jwtAlgorithm) {
    throw new OAuthError("invalid_request", "public clients cannot use JWT Bearer (they cannot keep a key secret)");
  }

  const clientId = randomToken("client_", 12);
  const clientSecret = type === "confidential" ? randomToken("cs_") : undefined;
  const { fields, jwtSecret } = jwtKeyFields(body);

  const client = await OAuthClient.create({
    clientId,
    clientSecretHash: clientSecret ? sha256(clientSecret) : undefined,
    name,
    type,
    redirectUris: redirectUris.map(validateRedirectUri),
    owner: ownerId,
    ...fields,
  });

  return {
    client: client.toJSON(),
    clientSecret, // shown ONCE
    jwtSecret, // shown ONCE (HS256 only)
  };
}

async function rotateJwtKey(ownerId, clientId, body = {}) {
  const client = await OAuthClient.findOne({ clientId, owner: ownerId });
  if (!client) throw new OAuthError("invalid_client", "Client not found", 404);
  if (client.type === "public") throw new OAuthError("invalid_request", "public clients cannot use JWT Bearer");
  const { fields, jwtSecret } = jwtKeyFields(body);
  if (!fields.jwtAlgorithm) throw new OAuthError("invalid_request", "jwtAlgorithm is required");
  Object.assign(client, fields);
  await client.save();
  return { client: client.toJSON(), jwtSecret };
}

// ---------------------------------------------------------------- client authentication (token endpoint)
// Supports client_secret_basic (Authorization: Basic), client_secret_post (body) and none (public + PKCE)
async function authenticateClient(req) {
  let clientId = req.body.client_id;
  let clientSecret = req.body.client_secret;
  const header = req.headers.authorization || "";

  if (/^Basic /i.test(header)) {
    const decoded = Buffer.from(header.slice(6), "base64").toString("utf8");
    const sep = decoded.indexOf(":");
    if (sep === -1) throw new OAuthError("invalid_client", "Malformed Basic credentials", 401);
    // RFC 6749 2.3.1: id and secret are form-urlencoded inside Basic
    clientId = decodeURIComponent(decoded.slice(0, sep));
    clientSecret = decodeURIComponent(decoded.slice(sep + 1));
  }

  const client = clientId ? await OAuthClient.findOne({ clientId: String(clientId) }) : null;
  if (!client) throw new OAuthError("invalid_client", "Unknown client", 401);

  if (client.type === "confidential") {
    if (!clientSecret || !safeEqual(client.clientSecretHash, sha256(clientSecret))) {
      throw new OAuthError("invalid_client", "Client authentication failed", 401);
    }
  } else if (clientSecret) {
    throw new OAuthError("invalid_client", "Public clients have no secret", 401);
  }
  return client;
}

// ---------------------------------------------------------------- authorization endpoint
/**
 * Checks /oauth/authorize parameters.
 * Errors about client_id / redirect_uri must NOT redirect (shown as a page): `redirect` is null.
 * Any other error is sent back to the client's redirect URI.
 */
async function validateAuthorizeRequest(params) {
  const client = params.client_id ? await OAuthClient.findOne({ clientId: String(params.client_id) }) : null;
  if (!client) throw Object.assign(new OAuthError("invalid_client", "Unknown client_id"), { redirect: null });

  let redirectUri = params.redirect_uri;
  if (!redirectUri) {
    if (client.redirectUris.length !== 1) {
      throw Object.assign(new OAuthError("invalid_request", "redirect_uri is required"), { redirect: null });
    }
    redirectUri = client.redirectUris[0];
  }
  // OAuth 2.1: exact string match, no wildcards or prefix matching
  if (!client.redirectUris.includes(redirectUri)) {
    throw Object.assign(new OAuthError("invalid_request", "redirect_uri is not registered for this client"), {
      redirect: null,
    });
  }

  const withRedirect = (err) => Object.assign(err, { redirect: redirectUri, state: params.state });
  if (params.response_type !== "code") {
    throw withRedirect(new OAuthError("unsupported_response_type", "Only response_type=code is supported (OAuth 2.1)"));
  }
  if (!params.code_challenge) {
    throw withRedirect(new OAuthError("invalid_request", "code_challenge is required (PKCE)"));
  }
  if (params.code_challenge_method !== "S256") {
    throw withRedirect(new OAuthError("invalid_request", "code_challenge_method must be S256"));
  }
  if (!/^[A-Za-z0-9_-]{43}$/.test(params.code_challenge)) {
    throw withRedirect(new OAuthError("invalid_request", "code_challenge must be a base64url SHA-256 (43 chars)"));
  }
  let scope;
  try {
    scope = normalizeScope(params.scope);
  } catch (err) {
    throw withRedirect(err);
  }

  return {
    client,
    redirectUri,
    scope,
    state: params.state,
    codeChallenge: params.code_challenge,
  };
}

async function createAuthorizationCode({ client, user, redirectUri, scope, codeChallenge }) {
  const code = randomToken("ac_");
  await OAuthCode.create({
    codeHash: sha256(code),
    clientId: client.clientId,
    user: user._id,
    redirectUri,
    codeChallenge,
    scope,
    familyId: crypto.randomUUID(),
    expiresAt: new Date(Date.now() + CODE_SECONDS * 1000),
  });
  return code;
}

// ---------------------------------------------------------------- token issuing
async function issueTokens(user, client, scope, { familyId, withRefresh }) {
  const response = {
    access_token: signAccessToken(user, { client_id: client.clientId, scope }, ACCESS_TOKEN_SECONDS),
    token_type: "Bearer",
    expires_in: ACCESS_TOKEN_SECONDS,
    scope,
  };
  if (withRefresh) {
    const refreshToken = randomToken("rt_");
    await OAuthRefreshToken.create({
      tokenHash: sha256(refreshToken),
      clientId: client.clientId,
      user: user._id,
      scope,
      familyId: familyId || crypto.randomUUID(),
      expiresAt: new Date(Date.now() + REFRESH_TOKEN_DAYS * 24 * 60 * 60 * 1000),
    });
    response.refresh_token = refreshToken;
  }
  return response;
}

async function authorizationCodeGrant(client, body) {
  const { code, redirect_uri: redirectUri, code_verifier: verifier } = body;
  if (!code || !verifier) throw new OAuthError("invalid_request", "code and code_verifier are required");
  if (!/^[A-Za-z0-9\-._~]{43,128}$/.test(verifier)) {
    throw new OAuthError("invalid_request", "code_verifier must be 43-128 unreserved characters");
  }

  // Mark the code used atomically: a code can be redeemed only once
  const record = await OAuthCode.findOneAndUpdate(
    { codeHash: sha256(code), usedAt: { $exists: false } },
    { usedAt: new Date() },
    { new: false }
  );
  if (!record) {
    // Re-used code: revoke whatever was issued from it (OAuth 2.1 recommendation)
    const used = await OAuthCode.findOne({ codeHash: sha256(code) });
    if (used) await OAuthRefreshToken.deleteMany({ familyId: used.familyId });
    throw new OAuthError("invalid_grant", "Authorization code is invalid, expired or already used");
  }
  if (record.expiresAt < new Date()) throw new OAuthError("invalid_grant", "Authorization code expired");
  if (record.clientId !== client.clientId) throw new OAuthError("invalid_grant", "Code was issued to another client");
  if ((redirectUri || record.redirectUri) !== record.redirectUri) {
    throw new OAuthError("invalid_grant", "redirect_uri does not match the authorization request");
  }
  const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
  if (!safeEqual(challenge, record.codeChallenge)) {
    throw new OAuthError("invalid_grant", "PKCE verification failed (code_verifier does not match)");
  }

  const user = await User.findById(record.user);
  if (!user) throw new OAuthError("invalid_grant", "User no longer exists");
  return issueTokens(user, client, record.scope, { familyId: record.familyId, withRefresh: true });
}

async function clientCredentialsGrant(client, body) {
  if (client.type !== "confidential") {
    throw new OAuthError("unauthorized_client", "client_credentials needs a confidential client");
  }
  const owner = await User.findById(client.owner);
  if (!owner) throw new OAuthError("invalid_client", "Client owner no longer exists", 401);
  // No refresh token for client_credentials: the client can simply ask again
  return issueTokens(owner, client, normalizeScope(body.scope), { withRefresh: false });
}

async function refreshTokenGrant(client, body) {
  if (!body.refresh_token) throw new OAuthError("invalid_request", "refresh_token is required");
  const tokenHash = sha256(body.refresh_token);
  const record = await OAuthRefreshToken.findOneAndUpdate(
    { tokenHash, usedAt: { $exists: false } },
    { usedAt: new Date() },
    { new: false }
  );
  if (!record) {
    const reused = await OAuthRefreshToken.findOne({ tokenHash });
    if (reused) {
      // Someone replayed a rotated token: assume theft and kill the whole family
      await OAuthRefreshToken.deleteMany({ familyId: reused.familyId });
    }
    throw new OAuthError("invalid_grant", "Refresh token is invalid, expired or already used");
  }
  if (record.expiresAt < new Date()) throw new OAuthError("invalid_grant", "Refresh token expired");
  if (record.clientId !== client.clientId) throw new OAuthError("invalid_grant", "Token was issued to another client");

  const user = await User.findById(record.user);
  if (!user) throw new OAuthError("invalid_grant", "User no longer exists");
  const scope = narrowScope(body.scope, record.scope);
  return issueTokens(user, client, scope, { familyId: record.familyId, withRefresh: true });
}

// RFC 7523: the client authenticates by the JWT itself (no client_secret needed)
async function jwtBearerGrant(body, host) {
  if (!body.assertion) throw new OAuthError("invalid_request", "assertion is required");
  let result;
  try {
    result = await verifyClientJwt(body.assertion, { host });
  } catch (err) {
    throw new OAuthError("invalid_grant", err.message);
  }
  const { user, client, payload } = result;
  const allowed = payload.scope ? normalizeScope(payload.scope) : SCOPES.join(" ");
  const scope = narrowScope(body.scope, allowed);
  return issueTokens(user, client, scope, { withRefresh: false });
}

async function token(req) {
  const body = req.body || {};
  const grantType = body.grant_type;
  if (!grantType) throw new OAuthError("invalid_request", "grant_type is required");

  if (grantType === JWT_BEARER_GRANT) return jwtBearerGrant(body, req.headers.host);

  const client = await authenticateClient(req);
  switch (grantType) {
    case "authorization_code":
      return authorizationCodeGrant(client, body);
    case "client_credentials":
      return clientCredentialsGrant(client, body);
    case "refresh_token":
      return refreshTokenGrant(client, body);
    case "password":
    case "implicit":
      throw new OAuthError("unsupported_grant_type", `${grantType} was removed in OAuth 2.1`);
    default:
      throw new OAuthError("unsupported_grant_type", `Unsupported grant_type: ${grantType}`);
  }
}

// RFC 7009: always answers 200, even for unknown tokens
async function revoke(req) {
  const client = await authenticateClient(req);
  const value = (req.body || {}).token;
  if (!value) throw new OAuthError("invalid_request", "token is required");
  const record = await OAuthRefreshToken.findOne({ tokenHash: sha256(value), clientId: client.clientId });
  if (record) await OAuthRefreshToken.deleteMany({ familyId: record.familyId });
  // Access tokens are short-lived JWTs; they expire on their own (max OAUTH_ACCESS_TOKEN_SECONDS)
}

function metadata(issuer) {
  return {
    issuer,
    authorization_endpoint: `${issuer}/oauth/authorize`,
    token_endpoint: `${issuer}/oauth/token`,
    revocation_endpoint: `${issuer}/oauth/revoke`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "client_credentials", "refresh_token", JWT_BEARER_GRANT],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post", "none"],
    revocation_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post", "none"],
    scopes_supported: SCOPES,
    authorization_response_iss_parameter_supported: true,
  };
}

module.exports = {
  OAuthError,
  registerClient,
  rotateJwtKey,
  validateAuthorizeRequest,
  createAuthorizationCode,
  token,
  revoke,
  metadata,
  SCOPES,
};

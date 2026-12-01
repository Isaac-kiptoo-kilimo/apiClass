// All authentication logic lives here so REST, SOAP and GraphQL behave the same.
const crypto = require("crypto");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const User = require("../models/User");
const { AppError, isValidId } = require("../utils/errors");
const { verifyClientJwt, looksLikeClientJwt } = require("./jwtBearer");

const REFRESH_DAYS = Number(process.env.REFRESH_TOKEN_DAYS || 7);
const sha256 = (value) => crypto.createHash("sha256").update(value).digest("hex");

const publicUser = (u) => ({ id: String(u._id), name: u.name, email: u.email, role: u.role });

// extra = { client_id, scope } for OAuth tokens; expiresIn overrides the default lifetime
function signAccessToken(user, extra = {}, expiresIn = process.env.JWT_EXPIRES_IN || "1d") {
  return jwt.sign({ id: String(user._id), role: user.role, ...extra }, process.env.JWT_SECRET, {
    algorithm: "HS256",
    expiresIn,
  });
}

const parseScopes = (scope) => (scope ? String(scope).split(" ").filter(Boolean) : null);

// Refresh token format: "<userId>.<random secret>" (the userId lets us find the user quickly)
async function issueRefreshToken(user) {
  const token = `${user._id}.${crypto.randomBytes(32).toString("hex")}`;
  user.refreshTokenHash = sha256(token);
  user.refreshTokenExpires = new Date(Date.now() + REFRESH_DAYS * 24 * 60 * 60 * 1000);
  await user.save();
  return token;
}

async function register({ name, email, password }) {
  if (!name || !email || !password || String(password).length < 6) {
    throw new AppError("BAD_REQUEST", "name, email and password (min 6 chars) are required");
  }
  if (await User.findOne({ email: String(email).toLowerCase() })) {
    throw new AppError("BAD_REQUEST", "Email already registered");
  }
  const user = await User.create({
    name,
    email,
    password: await bcrypt.hash(String(password), 10),
    role: "user",
  });
  return publicUser(user);
}

async function checkPassword(email, password) {
  const user = await User.findOne({ email: String(email || "").toLowerCase() });
  if (!user || !(await bcrypt.compare(String(password || ""), user.password))) {
    throw new AppError("UNAUTHENTICATED", "Invalid email or password");
  }
  return user;
}

async function login({ email, password }) {
  const user = await checkPassword(email, password);
  return {
    token: signAccessToken(user),
    refreshToken: await issueRefreshToken(user),
    user: publicUser(user),
  };
}

// Swap a valid refresh token for a new access token + a NEW refresh token (rotation)
async function refresh(refreshToken) {
  const [userId] = String(refreshToken || "").split(".");
  const user = isValidId(userId) ? await User.findById(userId) : null;
  const valid =
    user &&
    user.refreshTokenHash &&
    user.refreshTokenExpires > new Date() &&
    crypto.timingSafeEqual(Buffer.from(user.refreshTokenHash), Buffer.from(sha256(refreshToken)));
  if (!valid) throw new AppError("UNAUTHENTICATED", "Invalid or expired refresh token");
  return {
    token: signAccessToken(user),
    refreshToken: await issueRefreshToken(user),
    user: publicUser(user),
  };
}

async function logout(userId) {
  await User.findByIdAndUpdate(userId, { $unset: { refreshTokenHash: 1, refreshTokenExpires: 1 } });
}

// API key format: "ck_<prefix>_<secret>". Shown to the user ONCE; we store only the hash.
async function createApiKey(userId) {
  const prefix = crypto.randomBytes(4).toString("hex");
  const apiKey = `ck_${prefix}_${crypto.randomBytes(24).toString("hex")}`;
  await User.findByIdAndUpdate(userId, {
    apiKeyPrefix: prefix,
    apiKeyHash: sha256(apiKey),
    apiKeyCreatedAt: new Date(),
  });
  return { apiKey, prefix };
}

async function revokeApiKey(userId) {
  await User.findByIdAndUpdate(userId, {
    $unset: { apiKeyPrefix: 1, apiKeyHash: 1, apiKeyCreatedAt: 1 },
  });
}

/**
 * Works out who is calling from request headers, for every transport.
 * Supported:
 *   Authorization: Bearer <jwt>    - from login (method "bearer") or OAuth 2.1 (method "oauth2")
 *   Authorization: Bearer <jwt>    - signed by a registered client itself (method "jwtBearer")
 *   Authorization: Basic base64(email:password)
 *   X-API-Key: ck_xxx_yyy
 * Returns { id, role, method, scopes, clientId } or null (no credentials). Throws on BAD credentials.
 * scopes === null means "not limited" (login, Basic, API key); otherwise an array like ["read"].
 */
async function resolveUser(headers = {}) {
  const authHeader = String(headers.authorization || "");
  const apiKey = headers["x-api-key"];

  if (/^Bearer /i.test(authHeader)) {
    const token = authHeader.slice(7).trim();

    // A JWT signed by one of our OAuth clients (Postman "JWT Bearer")
    if (looksLikeClientJwt(token)) {
      const { user, client, payload } = await verifyClientJwt(token, { host: headers.host });
      return {
        id: String(user._id),
        role: user.role,
        method: "jwtBearer",
        scopes: parseScopes(payload.scope),
        clientId: client.clientId,
      };
    }

    // A token issued by this server (login or OAuth 2.1)
    try {
      const payload = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ["HS256"] });
      return {
        id: payload.id,
        role: payload.role,
        method: payload.client_id ? "oauth2" : "bearer",
        scopes: payload.client_id ? parseScopes(payload.scope) || [] : null,
        clientId: payload.client_id,
      };
    } catch {
      throw new AppError("UNAUTHENTICATED", "Invalid or expired token");
    }
  }

  if (authHeader.startsWith("Basic ")) {
    const decoded = Buffer.from(authHeader.slice(6), "base64").toString("utf8");
    const sep = decoded.indexOf(":");
    if (sep === -1) throw new AppError("UNAUTHENTICATED", "Malformed Basic credentials");
    const user = await checkPassword(decoded.slice(0, sep), decoded.slice(sep + 1));
    return { id: String(user._id), role: user.role, method: "basic", scopes: null };
  }

  if (apiKey) {
    const match = /^ck_([a-f\d]{8})_[a-f\d]{48}$/.exec(String(apiKey));
    const user = match ? await User.findOne({ apiKeyPrefix: match[1] }) : null;
    const valid =
      user &&
      user.apiKeyHash &&
      crypto.timingSafeEqual(Buffer.from(user.apiKeyHash), Buffer.from(sha256(String(apiKey))));
    if (!valid) throw new AppError("UNAUTHENTICATED", "Invalid API key");
    return { id: String(user._id), role: user.role, method: "apiKey", scopes: null };
  }

  return null;
}

// Delegated credentials (OAuth access tokens, client-signed JWTs) must not mint
// API keys: an API key has no scopes, so that would escape the token's limits.
function assertNotDelegated(user) {
  if (!user) throw new AppError("UNAUTHENTICATED", "Login required");
  if (user.method === "oauth2" || user.method === "jwtBearer") {
    throw new AppError("FORBIDDEN", "API keys cannot be managed with an OAuth or JWT Bearer token");
  }
}

async function getUser(id) {
  const user = isValidId(id) ? await User.findById(id) : null;
  if (!user) throw new AppError("NOT_FOUND", "User not found");
  return user;
}

module.exports = {
  publicUser,
  signAccessToken,
  checkPassword,
  parseScopes,
  assertNotDelegated,
  register,
  login,
  refresh,
  logout,
  createApiKey,
  revokeApiKey,
  resolveUser,
  getUser,
};

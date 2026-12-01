/**
 * JWT Bearer: a registered OAuth client signs its OWN JWT (e.g. Postman's "JWT Bearer" auth type)
 * and sends it as "Authorization: Bearer <jwt>", or swaps it for an access token with the
 * RFC 7523 grant (grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer).
 *
 * Rules for the JWT:
 *   iss  REQUIRED  the client_id
 *   alg            must be the algorithm registered for the client (HS256 | RS256 | ES256)
 *   exp or iat     at least one; max lifetime 1 hour; without exp, iat must be < 5 minutes old
 *   sub  optional  if present, the client owner's user id or email
 *   aud  optional  if present, must be this server (issuer URL or its /oauth/token URL)
 *   scope optional space separated; limits what the token may do
 * The JWT acts as the client's owner (with the owner's current role).
 */
const jwt = require("jsonwebtoken");
const OAuthClient = require("../models/OAuthClient");
const User = require("../models/User");
const { AppError } = require("../utils/errors");

const MAX_LIFETIME_SECONDS = 60 * 60;
const MAX_AGE_WITHOUT_EXP_SECONDS = 5 * 60;
const CLOCK_SKEW_SECONDS = 30;

// The values "aud" may take for this server
function audiencesFor(host) {
  const bases = new Set();
  if (process.env.PUBLIC_URL) bases.add(process.env.PUBLIC_URL.replace(/\/$/, ""));
  if (host) {
    bases.add(`http://${host}`);
    bases.add(`https://${host}`);
  }
  return [...bases].flatMap((b) => [b, `${b}/`, `${b}/oauth/token`]);
}

// Cheap check used by resolveUser: does this token claim to come from one of our clients?
function looksLikeClientJwt(token) {
  const decoded = jwt.decode(token);
  return Boolean(decoded && typeof decoded === "object" && /^client_/.test(String(decoded.iss || "")));
}

async function verifyClientJwt(token, { host } = {}) {
  const fail = (msg) => new AppError("UNAUTHENTICATED", `Invalid JWT: ${msg}`);

  const decoded = jwt.decode(token);
  if (!decoded || typeof decoded !== "object") throw fail("not a JWT");

  const client = decoded.iss ? await OAuthClient.findOne({ clientId: String(decoded.iss) }) : null;
  if (!client) throw fail("iss must be a registered client_id");
  if (!client.jwtAlgorithm) throw fail("this client has no JWT signing key registered");

  const key = client.jwtAlgorithm === "HS256" ? client.jwtSecret : client.jwtPublicKey;
  let payload;
  try {
    // algorithms is pinned to the registered one: blocks "alg: none" and algorithm-confusion attacks
    payload = jwt.verify(token, key, {
      algorithms: [client.jwtAlgorithm],
      issuer: client.clientId,
      clockTolerance: CLOCK_SKEW_SECONDS,
    });
  } catch (err) {
    throw fail(err.message);
  }

  const now = Math.floor(Date.now() / 1000);
  if (payload.exp === undefined && payload.iat === undefined) throw fail("exp or iat is required");
  if (payload.iat !== undefined && payload.iat > now + CLOCK_SKEW_SECONDS) throw fail("iat is in the future");
  if (payload.exp === undefined && now - payload.iat > MAX_AGE_WITHOUT_EXP_SECONDS) {
    throw fail("token too old (no exp, and iat is more than 5 minutes ago)");
  }
  if (payload.exp !== undefined && payload.exp - (payload.iat ?? now) > MAX_LIFETIME_SECONDS) {
    throw fail("lifetime longer than 1 hour");
  }
  if (payload.aud !== undefined) {
    const allowed = audiencesFor(host);
    if (![].concat(payload.aud).some((a) => allowed.includes(a))) throw fail("aud is not this server");
  }

  const owner = await User.findById(client.owner);
  if (!owner) throw fail("client owner no longer exists");
  if (payload.sub !== undefined && ![String(owner._id), owner.email].includes(String(payload.sub))) {
    throw fail("sub must be the client owner's user id or email");
  }

  return { user: owner, client, payload };
}

module.exports = { verifyClientJwt, looksLikeClientJwt, audiencesFor };

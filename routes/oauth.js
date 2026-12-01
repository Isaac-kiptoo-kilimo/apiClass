const express = require("express");
const oauth = require("../services/oauth");
const auth = require("../services/auth");
const OAuthClient = require("../models/OAuthClient");
const { authenticate } = require("../middleware/auth");
const { httpStatus } = require("../utils/errors");

const router = express.Router();
router.use(express.urlencoded({ extended: false })); // OAuth uses form posts

const issuerFor = (req) => (process.env.PUBLIC_URL || `${req.protocol}://${req.get("host")}`).replace(/\/$/, "");

const escapeHtml = (v) =>
  String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

// Errors from the OAuth endpoints use the standard { error, error_description } shape
function sendOAuthError(res, err) {
  if (err instanceof oauth.OAuthError) {
    if (err.error === "invalid_client" && err.status === 401) {
      res.set("WWW-Authenticate", 'Basic realm="oauth"');
    }
    return res.status(err.status).json({ error: err.error, error_description: err.message });
  }
  if (err.code) return res.status(httpStatus(err)).json({ error: "invalid_request", error_description: err.message });
  console.error("OAuth error:", err);
  res.status(500).json({ error: "server_error", error_description: "Internal server error" });
}

/**
 * @openapi
 * tags:
 *   - name: OAuth 2.1
 *     description: |
 *       Authorization server. Register a client, then use any OAuth 2.1 tool (e.g. Postman's
 *       OAuth 2.0 tab with "Authorization Code (With PKCE)" or "Client Credentials").
 *       Discovery: `/.well-known/oauth-authorization-server`
 */

/**
 * @openapi
 * /oauth/clients:
 *   post:
 *     tags: [OAuth 2.1]
 *     summary: Register an OAuth client (secrets are shown ONCE)
 *     security: [{ bearerAuth: [] }, { basicAuth: [] }, { apiKeyAuth: [] }]
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             required: [name]
 *             properties:
 *               name: { type: string, example: Postman }
 *               type: { type: string, enum: [confidential, public], default: confidential }
 *               redirectUris:
 *                 type: array
 *                 items: { type: string }
 *                 example: ["https://oauth.pstmn.io/v1/callback", "https://oauth.pstmn.io/v1/browser-callback"]
 *               jwtAlgorithm:
 *                 type: string
 *                 enum: [HS256, RS256, ES256]
 *                 description: Enables JWT Bearer. HS256 returns a jwtSecret; RS256/ES256 need jwtPublicKey.
 *               jwtPublicKey: { type: string, description: PEM public key (RS256/ES256 only) }
 *     responses:
 *       201: { description: client, clientSecret (confidential) and jwtSecret (HS256) }
 *   get:
 *     tags: [OAuth 2.1]
 *     summary: List your OAuth clients
 *     security: [{ bearerAuth: [] }, { basicAuth: [] }, { apiKeyAuth: [] }]
 *     responses:
 *       200: { description: Your clients (no secrets) }
 */
router.post("/clients", authenticate, async (req, res) => {
  try {
    auth.assertNotDelegated(req.user);
    const result = await oauth.registerClient(req.user.id, req.body || {});
    res.status(201).json({
      ...result,
      message: "Store clientSecret/jwtSecret now; they will not be shown again.",
    });
  } catch (err) {
    sendOAuthError(res, err);
  }
});

router.get("/clients", authenticate, async (req, res) => {
  res.json(await OAuthClient.find({ owner: req.user.id }).sort({ createdAt: -1 }));
});

/**
 * @openapi
 * /oauth/clients/{clientId}:
 *   delete:
 *     tags: [OAuth 2.1]
 *     summary: Delete one of your OAuth clients
 *     security: [{ bearerAuth: [] }, { basicAuth: [] }, { apiKeyAuth: [] }]
 *     parameters:
 *       - { in: path, name: clientId, required: true, schema: { type: string } }
 *     responses:
 *       200: { description: Deleted }
 *       404: { description: Not found }
 * /oauth/clients/{clientId}/jwt-key:
 *   post:
 *     tags: [OAuth 2.1]
 *     summary: Set or rotate a client's JWT Bearer signing key
 *     security: [{ bearerAuth: [] }, { basicAuth: [] }, { apiKeyAuth: [] }]
 *     parameters:
 *       - { in: path, name: clientId, required: true, schema: { type: string } }
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             required: [jwtAlgorithm]
 *             properties:
 *               jwtAlgorithm: { type: string, enum: [HS256, RS256, ES256] }
 *               jwtPublicKey: { type: string }
 *     responses:
 *       200: { description: Updated client (+ new jwtSecret for HS256) }
 */
router.delete("/clients/:clientId", authenticate, async (req, res) => {
  try {
    auth.assertNotDelegated(req.user);
    const deleted = await OAuthClient.findOneAndDelete({ clientId: req.params.clientId, owner: req.user.id });
    if (!deleted) return res.status(404).json({ message: "Client not found" });
    res.json({ message: "Client deleted" });
  } catch (err) {
    sendOAuthError(res, err);
  }
});

router.post("/clients/:clientId/jwt-key", authenticate, async (req, res) => {
  try {
    auth.assertNotDelegated(req.user);
    res.json(await oauth.rotateJwtKey(req.user.id, req.params.clientId, req.body || {}));
  } catch (err) {
    sendOAuthError(res, err);
  }
});

// ---------------------------------------------------------------- authorization endpoint (browser)
function page(title, body) {
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)}</title>
<style>
  body{font-family:system-ui,sans-serif;background:#f4f5f7;margin:0;display:flex;min-height:100vh;align-items:center;justify-content:center;padding:16px}
  .card{background:#fff;border-radius:12px;box-shadow:0 2px 12px rgba(0,0,0,.08);padding:28px;max-width:380px;width:100%}
  h1{font-size:20px;margin:0 0 4px} p{color:#555;margin:6px 0 16px}
  label{display:block;font-size:13px;margin:12px 0 4px;color:#333}
  input{width:100%;box-sizing:border-box;padding:10px;border:1px solid #ccc;border-radius:8px;font-size:15px}
  .scopes{background:#f4f5f7;border-radius:8px;padding:10px 14px;margin:8px 0}
  .scopes li{margin:4px 0}
  .row{display:flex;gap:10px;margin-top:18px}
  button{flex:1;padding:11px;border-radius:8px;border:0;font-size:15px;cursor:pointer}
  .approve{background:#2563eb;color:#fff} .deny{background:#e5e7eb}
  .error{background:#fee2e2;color:#991b1b;padding:10px;border-radius:8px;font-size:14px}
</style></head><body><div class="card">${body}</div></body></html>`;
}

const SCOPE_TEXT = {
  read: "View products (and users, if you are an admin)",
  write: "Create, edit and delete products",
  payments: "Make and view payments",
};

function consentPage(req, params, ctx, error) {
  const hidden = ["response_type", "client_id", "redirect_uri", "scope", "state", "code_challenge", "code_challenge_method"]
    .filter((k) => params[k] !== undefined)
    .map((k) => `<input type="hidden" name="${k}" value="${escapeHtml(params[k])}">`)
    .join("");
  const scopes = ctx.scope
    .split(" ")
    .map((s) => `<li><b>${escapeHtml(s)}</b> – ${escapeHtml(SCOPE_TEXT[s] || s)}</li>`)
    .join("");
  return page(
    "Authorize",
    `<h1>Sign in to Class API</h1>
     <p><b>${escapeHtml(ctx.client.name)}</b> wants to access your account:</p>
     <ul class="scopes">${scopes}</ul>
     ${error ? `<div class="error">${escapeHtml(error)}</div>` : ""}
     <form method="post" action="/oauth/authorize">
       ${hidden}
       <label>Email</label><input name="email" type="email" autocomplete="username" value="${escapeHtml(req.body?.email || "")}" required>
       <label>Password</label><input name="password" type="password" autocomplete="current-password" required>
       <div class="row">
         <button class="deny" name="decision" value="deny" formnovalidate>Deny</button>
         <button class="approve" name="decision" value="approve">Allow</button>
       </div>
     </form>`
  );
}

function redirectWith(res, redirectUri, values) {
  const url = new URL(redirectUri);
  for (const [k, v] of Object.entries(values)) if (v !== undefined) url.searchParams.set(k, v);
  res.redirect(302, url.toString());
}

// Handles errors from the authorize endpoint: either redirect back or show a page
function authorizeError(req, res, err) {
  if (!(err instanceof oauth.OAuthError)) {
    console.error("OAuth authorize error:", err);
    return res.status(500).send(page("Error", `<h1>Something went wrong</h1>`));
  }
  if (err.redirect) {
    return redirectWith(res, err.redirect, {
      error: err.error,
      error_description: err.message,
      state: err.state,
      iss: issuerFor(req),
    });
  }
  // Never redirect to an unverified URI: show the error instead
  res.status(400).send(page("Authorization error", `<h1>Authorization error</h1><div class="error">${escapeHtml(err.message)}</div>`));
}

/**
 * @openapi
 * /oauth/authorize:
 *   get:
 *     tags: [OAuth 2.1]
 *     summary: Authorization endpoint (opens a login + consent page in the browser)
 *     description: Requires response_type=code, client_id, code_challenge and code_challenge_method=S256.
 *     parameters:
 *       - { in: query, name: response_type, required: true, schema: { type: string, enum: [code] } }
 *       - { in: query, name: client_id, required: true, schema: { type: string } }
 *       - { in: query, name: redirect_uri, schema: { type: string } }
 *       - { in: query, name: scope, schema: { type: string, example: read write payments } }
 *       - { in: query, name: state, schema: { type: string } }
 *       - { in: query, name: code_challenge, required: true, schema: { type: string } }
 *       - { in: query, name: code_challenge_method, required: true, schema: { type: string, enum: [S256] } }
 *     responses:
 *       200: { description: HTML login/consent page }
 */
router.get("/authorize", async (req, res) => {
  res.set("X-Frame-Options", "DENY"); // the login page must not be framed (clickjacking)
  try {
    const ctx = await oauth.validateAuthorizeRequest(req.query);
    res.send(consentPage(req, req.query, ctx));
  } catch (err) {
    authorizeError(req, res, err);
  }
});

router.post("/authorize", async (req, res) => {
  res.set("X-Frame-Options", "DENY");
  const params = req.body || {};
  try {
    const ctx = await oauth.validateAuthorizeRequest(params);
    if (params.decision !== "approve") {
      return redirectWith(res, ctx.redirectUri, {
        error: "access_denied",
        error_description: "The user denied the request",
        state: ctx.state,
        iss: issuerFor(req),
      });
    }
    let user;
    try {
      user = await auth.checkPassword(params.email, params.password);
    } catch {
      return res.status(401).send(consentPage(req, params, ctx, "Invalid email or password"));
    }
    const code = await oauth.createAuthorizationCode({ ...ctx, user });
    redirectWith(res, ctx.redirectUri, { code, state: ctx.state, iss: issuerFor(req) });
  } catch (err) {
    authorizeError(req, res, err);
  }
});

/**
 * @openapi
 * /oauth/token:
 *   post:
 *     tags: [OAuth 2.1]
 *     summary: Token endpoint
 *     description: |
 *       grant_type = authorization_code | client_credentials | refresh_token |
 *       urn:ietf:params:oauth:grant-type:jwt-bearer.
 *       Client auth: HTTP Basic (client_id:client_secret) or client_id/client_secret in the body.
 *     requestBody:
 *       required: true
 *       content:
 *         application/x-www-form-urlencoded:
 *           schema:
 *             type: object
 *             required: [grant_type]
 *             properties:
 *               grant_type: { type: string, example: client_credentials }
 *               client_id: { type: string }
 *               client_secret: { type: string }
 *               scope: { type: string, example: read }
 *               code: { type: string }
 *               redirect_uri: { type: string }
 *               code_verifier: { type: string }
 *               refresh_token: { type: string }
 *               assertion: { type: string, description: client-signed JWT (jwt-bearer grant) }
 *     responses:
 *       200: { description: access_token, token_type, expires_in, scope (+ refresh_token) }
 *       400: { description: OAuth error (invalid_grant, invalid_request, ...) }
 *       401: { description: invalid_client }
 */
router.post("/token", async (req, res) => {
  res.set({ "Cache-Control": "no-store", Pragma: "no-cache" });
  try {
    res.json(await oauth.token(req));
  } catch (err) {
    sendOAuthError(res, err);
  }
});

/**
 * @openapi
 * /oauth/revoke:
 *   post:
 *     tags: [OAuth 2.1]
 *     summary: Revoke a refresh token (RFC 7009)
 *     requestBody:
 *       required: true
 *       content:
 *         application/x-www-form-urlencoded:
 *           schema:
 *             type: object
 *             required: [token]
 *             properties:
 *               token: { type: string }
 *               client_id: { type: string }
 *               client_secret: { type: string }
 *     responses:
 *       200: { description: Revoked (also returned for unknown tokens) }
 */
router.post("/revoke", async (req, res) => {
  try {
    await oauth.revoke(req);
    res.status(200).end();
  } catch (err) {
    sendOAuthError(res, err);
  }
});

const metadataHandler = (req, res) => res.json(oauth.metadata(issuerFor(req)));

module.exports = { router, metadataHandler };

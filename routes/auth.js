const express = require("express");
const auth = require("../services/auth");
const { authenticate } = require("../middleware/auth");
const { httpStatus } = require("../utils/errors");

const router = express.Router();

// Small helper: run a service call and turn AppErrors into HTTP responses
const handle = (fn) => async (req, res) => {
  try {
    await fn(req, res);
  } catch (err) {
    res.status(httpStatus(err)).json({ message: err.message });
  }
};

/**
 * @openapi
 * tags:
 *   - name: Auth
 *     description: |
 *       Register, login and the other auth types. Every protected endpoint accepts ANY of:
 *       **Bearer JWT**, **Basic** (email:password) or an **X-API-Key** header.
 *   - name: Products
 *     description: Product CRUD (login required)
 *   - name: Users
 *     description: User management (admin only)
 */

/**
 * @openapi
 * /api/auth/register:
 *   post:
 *     tags: [Auth]
 *     summary: Register a new account (role is always "user")
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             required: [name, email, password]
 *             properties:
 *               name: { type: string, example: Jane Doe }
 *               email: { type: string, example: jane@example.com }
 *               password: { type: string, example: Secret123 }
 *     responses:
 *       201: { description: Account created }
 *       400: { description: Validation error or email already used }
 */
router.post(
  "/register",
  handle(async (req, res) => {
    const user = await auth.register(req.body || {});
    res.status(201).json({ message: "Account created", user });
  })
);

/**
 * @openapi
 * /api/auth/login:
 *   post:
 *     tags: [Auth]
 *     summary: Login and receive a JWT access token + a refresh token
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             required: [email, password]
 *             properties:
 *               email: { type: string, example: admin@example.com }
 *               password: { type: string, example: Admin123! }
 *     responses:
 *       200: { description: Returns token, refreshToken and user info }
 *       401: { description: Invalid credentials }
 */
router.post(
  "/login",
  handle(async (req, res) => {
    res.json(await auth.login(req.body || {}));
  })
);

/**
 * @openapi
 * /api/auth/refresh:
 *   post:
 *     tags: [Auth]
 *     summary: Exchange a refresh token for a new access token (the refresh token is rotated)
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             required: [refreshToken]
 *             properties:
 *               refreshToken: { type: string }
 *     responses:
 *       200: { description: New token and NEW refreshToken (the old one stops working) }
 *       401: { description: Invalid or expired refresh token }
 */
router.post(
  "/refresh",
  handle(async (req, res) => {
    res.json(await auth.refresh((req.body || {}).refreshToken));
  })
);

/**
 * @openapi
 * /api/auth/logout:
 *   post:
 *     tags: [Auth]
 *     summary: Revoke your refresh token
 *     security: [{ bearerAuth: [] }, { basicAuth: [] }, { apiKeyAuth: [] }]
 *     responses:
 *       200: { description: Logged out }
 */
router.post(
  "/logout",
  authenticate,
  handle(async (req, res) => {
    await auth.logout(req.user.id);
    res.json({ message: "Logged out; refresh token revoked" });
  })
);

/**
 * @openapi
 * /api/auth/me:
 *   get:
 *     tags: [Auth]
 *     summary: Who am I? Shows which auth method you used
 *     security: [{ bearerAuth: [] }, { basicAuth: [] }, { apiKeyAuth: [] }]
 *     responses:
 *       200: { description: Current user and authMethod (bearer, basic or apiKey) }
 *       401: { description: Missing or bad credentials }
 */
router.get(
  "/me",
  authenticate,
  handle(async (req, res) => {
    const user = await auth.getUser(req.user.id);
    res.json({
      user: auth.publicUser(user),
      authMethod: req.user.method,
      scopes: req.user.scopes, // null = not limited
      clientId: req.user.clientId,
      hasApiKey: Boolean(user.apiKeyPrefix),
    });
  })
);

/**
 * @openapi
 * /api/auth/api-key:
 *   post:
 *     tags: [Auth]
 *     summary: Create (or rotate) your API key. It is shown ONLY ONCE.
 *     security: [{ bearerAuth: [] }, { basicAuth: [] }, { apiKeyAuth: [] }]
 *     responses:
 *       201: { description: The new apiKey; send it later as the X-API-Key header }
 *   delete:
 *     tags: [Auth]
 *     summary: Revoke your API key
 *     security: [{ bearerAuth: [] }, { basicAuth: [] }, { apiKeyAuth: [] }]
 *     responses:
 *       200: { description: API key revoked }
 */
router.post(
  "/api-key",
  authenticate,
  handle(async (req, res) => {
    auth.assertNotDelegated(req.user);
    const { apiKey } = await auth.createApiKey(req.user.id);
    res.status(201).json({
      apiKey,
      message: "Store this key now; it will not be shown again. Send it as the X-API-Key header.",
    });
  })
);

router.delete(
  "/api-key",
  authenticate,
  handle(async (req, res) => {
    auth.assertNotDelegated(req.user);
    await auth.revokeApiKey(req.user.id);
    res.json({ message: "API key revoked" });
  })
);

module.exports = router;

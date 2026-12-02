# Class API

Node.js + Express + MongoDB. JWT login, roles (`admin`, `user`), Products CRUD, Swagger docs at `/api-docs`.

## Roles
| Action | user | admin |
|---|---|---|
| Register / Login | yes | yes |
| View products | yes | yes |
| Create product | yes | yes |
| Edit product | own only | any |
| Delete product | no | yes |
| List users / change roles | no | yes |

## 1. Run locally
```bash
npm install
# Ensure .env contains MONGO_URI and JWT_SECRET
npm run dev
```
Open http://localhost:3000/api-docs

Default admin (from `.env`): `admin@example.com` / `Admin123!`

## 2. Free database (MongoDB Atlas)
1. Sign up at https://www.mongodb.com/atlas and create a free **M0** cluster.
2. Database Access -> add a user with a password.
3. Network Access -> Add IP Address -> **Allow access from anywhere** (0.0.0.0/0).
4. Connect -> Drivers -> copy the connection string, put your password in, and add the db name (`/classapi`) before the `?`.

## 3. Host it (Render, free)
1. Push this folder to a GitHub repo (`.env` is ignored, good).
2. On https://render.com -> New -> **Web Service** -> pick the repo.
3. Build command: `npm install`  |  Start command: `npm start`
4. Add environment variables: `MONGO_URI`, `JWT_SECRET`, `ADMIN_EMAIL`, `ADMIN_PASSWORD`
5. Deploy. Your API and docs are live at `https://<your-app>.onrender.com/api-docs`

(Free Render apps sleep after inactivity; the first request can take ~30-60s. Open it once before class.)

## 4. User endpoints
- `POST /api/auth/register` — public registration; new accounts always have the `user` role.
- `POST /api/auth/login` — public login.
- `GET /api/users` and `GET /api/users/:id` — list users or get one user (admin token required).
- `PATCH /api/users/:id` — update a user's name, email, or password (admin token required; passwords are hashed).
- `DELETE /api/users/:id` — delete a user (admin token required).
- `PATCH /api/users/:id/role` — change a user's role (admin token required).

User responses do not include password hashes. The `.http` file contains requests to register, list, get, update, and delete a test user.

## 5. Quick test flow in Swagger
1. `POST /api/auth/login` with the admin account, copy the `token`.
2. Click **Authorize**, paste the token.
3. Try create / view / edit / delete on `/api/products`.
4. Register a normal user, log in as them, and see that DELETE returns 403.

## 6. Check the API and database
Start the server with `npm run dev`, then open [`class-api.http`](./class-api.http) in VS Code with the REST Client extension. Send the health-check request first; it pings MongoDB and returns `503` if the database is unavailable. The remaining requests log in, create a product, read it back, update it, and delete it.

To run the product CRUD check from a second terminal:
```bash
npm run test:api
```
The script uses `API_URL` if set (otherwise `http://localhost:<PORT>`), and the admin credentials from `.env` (or the documented defaults). It needs the API server to already be running.

## 6. Auth types
Every protected endpoint (REST, SOAP, GraphQL) accepts **any** of these:

| Type | How to send it | How to get it |
|---|---|---|
| Bearer JWT | `Authorization: Bearer <token>` | `POST /api/auth/login` |
| Refresh token | body of `POST /api/auth/refresh` | returned by login; rotated on every use, revoked by `POST /api/auth/logout` |
| HTTP Basic | `Authorization: Basic base64(email:password)` | your normal credentials |
| API key | `X-API-Key: ck_...` | `POST /api/auth/api-key` (shown once; only a hash is stored) |
| WS-Security | `<wsse:UsernameToken>` in the SOAP header | SOAP only |
| OAuth 2.1 | `Authorization: Bearer <access_token>` | `/oauth/token` (see section 9) |
| JWT Bearer | `Authorization: Bearer <JWT you sign yourself>` | register a client with a JWT key (see section 10) |

`GET /api/auth/me` tells you which method you used.

## 7. One server, three API styles
All three share the same services (`services/`), so the rules are identical everywhere.

| Style | Where | Try it |
|---|---|---|
| REST | `/api/...` | Swagger at `/api-docs` |
| SOAP (payments) | `POST /soap/payment`, contract at `/soap/payment?wsdl` | Open `/soap/payment` in a browser for the built-in tester, or use `class-api.http`, SoapUI or Postman (import the WSDL) |
| GraphQL | `POST /graphql` | open `/graphql` in a browser (GraphiQL) |

## 8. Payments (simulated gateway)
`services/payments.js` simulates a card processor. Nothing real is charged and only the card brand + last 4 digits are stored.

| Test card | Result |
|---|---|
| 4242 4242 4242 4242 | approved (Visa) |
| 5555 5555 5555 4444 | approved (Mastercard) |
| 4000 0000 0000 0002 | declined |
| 4000 0000 0000 9995 | declined: insufficient funds |

Use any future expiry and any 3-digit CVV. You can pay for a product (`productId` + `quantity`: the amount is calculated and stock is reduced) or pay a free `amount`. Admins can refund, which puts the stock back. Operations: ProcessPayment, GetPaymentStatus, ListPayments, RefundPayment (SOAP); `makePayment`, `payments`, `payment`, `refundPayment` (GraphQL).

To use a real provider (Stripe, Paystack, M-Pesa...), replace `chargeCard()` in `services/payments.js`.

Optional env vars: `PUBLIC_URL` (overrides the WSDL address, which otherwise follows the request host, e.g. `https://your-app.onrender.com`), `REFRESH_TOKEN_DAYS` (default 7).

## 9. OAuth 2.1
This API is its own OAuth 2.1 authorization server. Discovery document: `/.well-known/oauth-authorization-server`.

| | |
|---|---|
| Grants | `authorization_code` (+ PKCE, **required**), `client_credentials`, `refresh_token`, `urn:ietf:params:oauth:grant-type:jwt-bearer` |
| Removed in 2.1 (rejected) | implicit grant, password grant, PKCE `plain` |
| Scopes | `read` (view), `write` (create/edit/delete), `payments`. Enforced on REST, GraphQL and SOAP |
| Access token | JWT, 15 min (`OAUTH_ACCESS_TOKEN_SECONDS`) |
| Refresh token | 30 days (`OAUTH_REFRESH_TOKEN_DAYS`), rotated on every use; replaying an old one revokes the whole chain |

**Step 1: register a client** (logged in as any user):
```json
POST /oauth/clients
{ "name": "Postman",
  "redirectUris": ["https://oauth.pstmn.io/v1/callback", "https://oauth.pstmn.io/v1/browser-callback"] }
```
Copy `client.clientId` and `clientSecret` (shown once). Use `"type": "public"` for apps that can't keep a secret (SPA/mobile).

**Step 2: Postman → Authorization → OAuth 2.0**
- Grant type: **Authorization Code (With PKCE)**, Code Challenge Method: **SHA-256**
- Callback URL: `https://oauth.pstmn.io/v1/callback`
- Auth URL: `http://localhost:3000/oauth/authorize`, Access Token URL: `http://localhost:3000/oauth/token`
- Client ID / Client Secret from step 1, Scope: `read write payments`
- Client Authentication: "Send as Basic Auth header" (or "in body", both work)
- **Get New Access Token** → log in on the page that opens → **Use Token**

For machine-to-machine, pick **Client Credentials** instead (no browser; the token acts as the client's owner).
In Swagger, register `http://localhost:3000/api-docs/oauth2-redirect.html` as a redirect URI and use **Authorize → oauth2**.

## 10. JWT Bearer
The client signs its **own** JWT. The server checks it against the key registered for that client.

**Register a key** (on a new client, or later with `POST /oauth/clients/{clientId}/jwt-key`):
- `{"name": "my-service", "jwtAlgorithm": "HS256"}` → returns a `jwtSecret` (shown once)
- `{"name": "my-service", "jwtAlgorithm": "RS256", "jwtPublicKey": "-----BEGIN PUBLIC KEY-----..."}` → keep the private key yourself (same for `ES256`)

**Postman → Authorization → JWT Bearer**
- Algorithm: `HS256`, Secret: the `jwtSecret`, "Secret Base64 encoded": off
- Payload:
  ```json
  { "iss": "<your clientId>", "iat": {{$timestamp}} }
  ```
- Request header prefix: `Bearer` (default)

**JWT rules:** `iss` = clientId (required) · `exp` or `iat` required · max lifetime 1 h · without `exp` the `iat` must be under 5 min old ·
optional `sub` (owner's id or email), `aud` (this server's URL or its `/oauth/token` URL), `scope` (e.g. `"read"`).
The JWT acts as the client's owner. Only the registered algorithm is accepted, so `alg: none` and algorithm-swap tricks are rejected.

You can also swap a signed JWT for a normal access token: `POST /oauth/token` with
`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=<jwt>`.

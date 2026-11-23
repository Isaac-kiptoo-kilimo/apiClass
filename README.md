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

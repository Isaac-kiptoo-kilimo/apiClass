require("dotenv").config();

const assert = require("node:assert/strict");

const baseUrl = process.env.API_URL || `http://localhost:${process.env.PORT || 3000}`;
const adminEmail = process.env.ADMIN_EMAIL || "admin@example.com";
const adminPassword = process.env.ADMIN_PASSWORD || "Admin123!";

async function request(path, { method = "GET", token, body } = {}) {
  const headers = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (token) headers.Authorization = `Bearer ${token}`;

  let response;
  try {
    response = await fetch(new URL(path, baseUrl), {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch (err) {
    throw new Error(`Could not reach API at ${baseUrl}: ${err.cause?.code || err.cause?.message || err.message}`);
  }
  const data = response.headers.get("content-type")?.includes("application/json")
    ? await response.json()
    : await response.text();

  return { response, data };
}

function expectStatus(result, expectedStatus, label) {
  assert.equal(
    result.response.status,
    expectedStatus,
    `${label}: expected HTTP ${expectedStatus}, received ${result.response.status}: ${JSON.stringify(result.data)}`
  );
  return result.data;
}

async function run() {
  const health = expectStatus(await request("/api/health"), 200, "Database health check");
  assert.equal(health.database, "connected", "MongoDB ping did not report a connection");

  const login = expectStatus(
    await request("/api/auth/login", {
      method: "POST",
      body: { email: adminEmail, password: adminPassword },
    }),
    200,
    "Admin login"
  );
  assert.ok(login.token, "Admin login did not return a token");

  const token = login.token;
  let productId;

  try {
    const createdProduct = expectStatus(
      await request("/api/products", {
        method: "POST",
        token,
        body: {
          name: `API smoke test ${Date.now()}`,
          description: "Created by npm run test:api",
          price: 12.5,
          quantity: 2,
        },
      }),
      201,
      "Create product"
    );
    productId = createdProduct._id;
    assert.ok(productId, "Create product did not return an ID");

    const fetchedProduct = expectStatus(
      await request(`/api/products/${productId}`, { token }),
      200,
      "Read created product"
    );
    assert.equal(fetchedProduct._id, productId, "Fetched product ID does not match");

    const products = expectStatus(
      await request("/api/products", { token }),
      200,
      "List products"
    );
    assert.ok(products.some((product) => product._id === productId), "Created product was missing from the list");

    const updatedProduct = expectStatus(
      await request(`/api/products/${productId}`, {
        method: "PUT",
        token,
        body: { price: 13.5 },
      }),
      200,
      "Update product"
    );
    assert.equal(updatedProduct.price, 13.5, "Updated price was not returned");

    expectStatus(
      await request(`/api/products/${productId}`, { method: "DELETE", token }),
      200,
      "Delete test product"
    );
    productId = undefined;

    expectStatus(
      await request(`/api/products/${createdProduct._id}`, { token }),
      404,
      "Confirm deleted product is absent"
    );
  } finally {
    if (productId) {
      const cleanup = await request(`/api/products/${productId}`, { method: "DELETE", token });
      if (cleanup.response.status !== 200 && cleanup.response.status !== 404) {
        throw new Error(
          `Could not clean up test product ${productId}: HTTP ${cleanup.response.status}: ${JSON.stringify(cleanup.data)}`
        );
      }
    }
  }

  console.log("API smoke test passed: MongoDB ping and product create/read/update/delete verified.");
}

run().catch((err) => {
  console.error(`API smoke test failed: ${err.message}`);
  process.exitCode = 1;
});

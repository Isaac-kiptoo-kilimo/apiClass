const swaggerJsdoc = require("swagger-jsdoc");

module.exports = swaggerJsdoc({
  definition: {
    openapi: "3.0.0",
    info: {
      title: "Class API",
      version: "1.0.0",
      description:
        "Products API with JWT login and roles (admin, user).\n\n" +
        "**How to test:** call `POST /api/auth/login`, copy the token, click **Authorize** and paste it.\n\n" +
        "**Auth types:** Bearer JWT, refresh tokens (`/api/auth/refresh`), HTTP Basic (email:password), API keys (`X-API-Key`), " +
        "OAuth 2.1 (`/oauth/*`, PKCE required) and JWT Bearer (JWTs signed by a registered client).\n\n" +
        "**Other APIs on this server:** GraphQL at `/graphql` and SOAP payments at `/soap/payment?wsdl`.",
    },
    servers: [{ url: "/" }], // relative, so it works locally and when hosted
    components: {
      securitySchemes: {
        bearerAuth: { type: "http", scheme: "bearer", bearerFormat: "JWT" },
        basicAuth: { type: "http", scheme: "basic", description: "email + password" },
        oauth2: {
          type: "oauth2",
          description: "OAuth 2.1. Register a client first with POST /oauth/clients.",
          flows: {
            authorizationCode: {
              authorizationUrl: "/oauth/authorize",
              tokenUrl: "/oauth/token",
              refreshUrl: "/oauth/token",
              scopes: { read: "View products", write: "Change products", payments: "Make and view payments" },
            },
            clientCredentials: {
              tokenUrl: "/oauth/token",
              scopes: { read: "View products", write: "Change products", payments: "Make and view payments" },
            },
          },
        },
        apiKeyAuth: { type: "apiKey", in: "header", name: "X-API-Key", description: "Create one with POST /api/auth/api-key" },
      },
      schemas: {
        Product: {
          type: "object",
          properties: {
            _id: { type: "string" },
            name: { type: "string", example: "Laptop" },
            description: { type: "string", example: "14 inch, 16GB RAM" },
            price: { type: "number", example: 850 },
            quantity: { type: "integer", example: 10 },
            createdBy: { type: "string" },
            createdAt: { type: "string", format: "date-time" },
            updatedAt: { type: "string", format: "date-time" },
          },
        },
        ProductInput: {
          type: "object",
          required: ["name", "price"],
          properties: {
            name: { type: "string", example: "Laptop" },
            description: { type: "string", example: "14 inch, 16GB RAM" },
            price: { type: "number", example: 850 },
            quantity: { type: "integer", example: 10 },
          },
        },
      },
    },
  },
  apis: ["./routes/*.js"],
});

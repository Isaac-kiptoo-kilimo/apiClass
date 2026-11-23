const swaggerJsdoc = require("swagger-jsdoc");

module.exports = swaggerJsdoc({
  definition: {
    openapi: "3.0.0",
    info: {
      title: "Class API",
      version: "1.0.0",
      description:
        "Products API with JWT login and roles (admin, user).\n\n" +
        "**How to test:** call `POST /api/auth/login`, copy the token, click **Authorize** and paste it.",
    },
    servers: [{ url: "/" }], // relative, so it works locally and when hosted
    components: {
      securitySchemes: {
        bearerAuth: { type: "http", scheme: "bearer", bearerFormat: "JWT" },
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

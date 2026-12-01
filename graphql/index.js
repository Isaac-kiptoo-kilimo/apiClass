/**
 * GraphQL API
 *   Endpoint:   POST /graphql   { "query": "...", "variables": { ... } }
 *   Playground: open http://localhost:3000/graphql in a browser (GraphiQL)
 *
 * Auth: same headers as REST (Authorization: Bearer | Basic, or X-API-Key).
 * register/login/refreshToken are public; everything else needs a user.
 */
const { buildSchema, GraphQLError } = require("graphql");
const { createHandler } = require("graphql-http/lib/use/express");
const auth = require("../services/auth");
const products = require("../services/products");
const payments = require("../services/payments");
const { AppError } = require("../utils/errors");

const schema = buildSchema(`
  type User {
    id: ID!
    name: String!
    email: String!
    role: String!
  }

  type AuthPayload {
    token: String!
    refreshToken: String!
    user: User!
  }

  type Me {
    user: User!
    authMethod: String!
  }

  type Product {
    id: ID!
    name: String!
    description: String
    price: Float!
    quantity: Int!
    createdBy: ID!
    createdAt: String
    updatedAt: String
  }

  enum PaymentStatus { SUCCESS DECLINED REFUNDED }

  type Payment {
    reference: String!
    status: PaymentStatus!
    amount: Float!
    currency: String!
    description: String
    cardBrand: String
    cardLast4: String
    productId: ID
    quantity: Int
    userId: ID!
    failureReason: String
    createdAt: String
    refundedAt: String
  }

  input ProductInput {
    name: String!
    description: String
    price: Float!
    quantity: Int
  }

  input ProductUpdateInput {
    name: String
    description: String
    price: Float
    quantity: Int
  }

  "Pay for a product (productId + quantity) OR a free amount. Test card: 4242424242424242"
  input PaymentInput {
    cardNumber: String!
    expiryMonth: Int!
    expiryYear: Int!
    cvv: String!
    currency: String
    amount: Float
    productId: ID
    quantity: Int
    description: String
  }

  type Query {
    me: Me!
    products: [Product!]!
    product(id: ID!): Product
    payments: [Payment!]!
    payment(reference: String!): Payment
    "Admin only"
    users: [User!]!
  }

  type Mutation {
    register(name: String!, email: String!, password: String!): User!
    login(email: String!, password: String!): AuthPayload!
    refreshToken(refreshToken: String!): AuthPayload!
    createApiKey: String!

    createProduct(input: ProductInput!): Product!
    updateProduct(id: ID!, input: ProductUpdateInput!): Product!
    "Admin only"
    deleteProduct(id: ID!): Boolean!

    makePayment(input: PaymentInput!): Payment!
    "Admin only"
    refundPayment(reference: String!): Payment!
  }
`);

// Turn AppErrors into GraphQL errors with a machine readable code
const resolver = (fn) => async (args, ctx) => {
  try {
    if (ctx.authError) throw ctx.authError; // bad credentials were sent
    return await fn(args, ctx.user);
  } catch (err) {
    if (err instanceof AppError) {
      throw new GraphQLError(err.message, { extensions: { code: err.code } });
    }
    console.error("GraphQL error:", err);
    throw new GraphQLError("Internal server error", { extensions: { code: "INTERNAL" } });
  }
};

// Public operations ignore a bad token instead of failing
const publicResolver = (fn) => (args, ctx) => resolver(fn)(args, { ...ctx, authError: null });

const rootValue = {
  // ---- queries
  me: resolver(async (_, user) => {
    products.requireUser(user);
    return { user: auth.publicUser(await auth.getUser(user.id)), authMethod: user.method };
  }),
  products: resolver(async (_, user) => (await products.list(user)).map(products.toDTO)),
  product: resolver(async ({ id }, user) => products.toDTO(await products.get(user, id))),
  payments: resolver(async (_, user) => (await payments.listPayments(user)).map(payments.toDTO)),
  payment: resolver(async ({ reference }, user) =>
    payments.toDTO(await payments.getPayment(user, reference))
  ),
  users: resolver(async (_, user) => {
    products.requireScope(user, "read");
    if (user.role !== "admin") throw new AppError("FORBIDDEN", "Admin only");
    const User = require("../models/User");
    return (await User.find()).map(auth.publicUser);
  }),

  // ---- mutations
  register: publicResolver((args) => auth.register(args)),
  login: publicResolver((args) => auth.login(args)),
  refreshToken: publicResolver(({ refreshToken }) => auth.refresh(refreshToken)),
  createApiKey: resolver(async (_, user) => {
    auth.assertNotDelegated(user);
    return (await auth.createApiKey(user.id)).apiKey;
  }),

  createProduct: resolver(async ({ input }, user) =>
    products.toDTO(await products.create(user, input))
  ),
  updateProduct: resolver(async ({ id, input }, user) =>
    products.toDTO(await products.update(user, id, input))
  ),
  deleteProduct: resolver(async ({ id }, user) => {
    await products.remove(user, id);
    return true;
  }),

  makePayment: resolver(async ({ input }, user) =>
    payments.toDTO(await payments.processPayment(user, input))
  ),
  refundPayment: resolver(async ({ reference }, user) =>
    payments.toDTO(await payments.refundPayment(user, reference))
  ),
};

const graphqlHandler = createHandler({
  schema,
  rootValue,
  context: async (req) => {
    try {
      return { user: await auth.resolveUser(req.raw.headers), authError: null };
    } catch (err) {
      return { user: null, authError: err };
    }
  },
});

// GraphiQL playground (loaded from a CDN) shown when a browser opens /graphql
const graphiqlPage = `<!doctype html>
<html>
<head>
  <title>Class API - GraphiQL</title>
  <link rel="stylesheet" href="https://unpkg.com/graphiql@3.8.3/graphiql.min.css" />
  <style>body { margin: 0; height: 100vh; } #graphiql { height: 100vh; }</style>
</head>
<body>
  <div id="graphiql">Loading GraphiQL...</div>
  <script src="https://unpkg.com/react@18.3.1/umd/react.production.min.js"></script>
  <script src="https://unpkg.com/react-dom@18.3.1/umd/react-dom.production.min.js"></script>
  <script src="https://unpkg.com/graphiql@3.8.3/graphiql.min.js"></script>
  <script>
    const fetcher = GraphiQL.createFetcher({ url: "/graphql" });
    ReactDOM.createRoot(document.getElementById("graphiql")).render(
      React.createElement(GraphiQL, {
        fetcher,
        defaultHeaders: '{\\n  "Authorization": "Bearer <paste token from login>"\\n}',
        defaultQuery: "# 1) Run login, copy the token into the Headers tab below\\n" +
          "mutation Login {\\n  login(email: \\"admin@example.com\\", password: \\"Admin123!\\") {\\n    token\\n    user { id name role }\\n  }\\n}\\n\\n" +
          "# 2) Then try:\\nquery Products {\\n  products { id name price quantity }\\n}\\n"
      })
    );
  </script>
</body>
</html>`;

function mountGraphQL(app) {
  app.get("/graphql", (req, res, next) => {
    // Browser visit (no query) -> playground; API clients -> GraphQL handler
    if (!req.query.query && req.accepts(["application/json", "html"]) === "html") {
      return res.type("html").send(graphiqlPage);
    }
    next();
  });
  app.all("/graphql", graphqlHandler);
}

module.exports = { mountGraphQL, schema };

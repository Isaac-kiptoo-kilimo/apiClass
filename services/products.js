// Product rules shared by GraphQL and SOAP (same rules as routes/products.js)
const Product = require("../models/Product");
const { AppError, isValidId } = require("../utils/errors");

const requireUser = (user) => {
  if (!user) throw new AppError("UNAUTHENTICATED", "Login required");
};

// OAuth / JWT Bearer tokens carry scopes; other auth types (scopes === null) are not limited
const SCOPES = ["read", "write", "payments"];
const requireScope = (user, scope) => {
  requireUser(user);
  if (user.scopes && !user.scopes.includes(scope)) {
    throw new AppError("FORBIDDEN", `Token is missing the "${scope}" scope`);
  }
};

const wrapValidation = async (fn) => {
  try {
    return await fn();
  } catch (err) {
    if (err.name === "ValidationError" || err.name === "CastError") {
      throw new AppError("BAD_REQUEST", err.message);
    }
    throw err;
  }
};

async function list(user) {
  requireScope(user, "read");
  return Product.find().sort({ createdAt: -1 });
}

async function findProduct(id) {
  if (!isValidId(id)) throw new AppError("BAD_REQUEST", "Invalid id");
  const product = await Product.findById(id);
  if (!product) throw new AppError("NOT_FOUND", "Product not found");
  return product;
}

async function get(user, id) {
  requireScope(user, "read");
  return findProduct(id);
}

async function create(user, { name, description, price, quantity }) {
  requireScope(user, "write");
  return wrapValidation(() =>
    Product.create({ name, description, price, quantity, createdBy: user.id })
  );
}

async function update(user, id, changes) {
  requireScope(user, "write");
  const product = await findProduct(id);
  if (user.role !== "admin" && String(product.createdBy) !== user.id) {
    throw new AppError("FORBIDDEN", "You can only edit your own products");
  }
  for (const key of ["name", "description", "price", "quantity"]) {
    if (changes[key] !== undefined && changes[key] !== null) product[key] = changes[key];
  }
  return wrapValidation(() => product.save());
}

async function remove(user, id) {
  requireScope(user, "write");
  if (user.role !== "admin") throw new AppError("FORBIDDEN", "Forbidden: insufficient role");
  if (!isValidId(id)) throw new AppError("BAD_REQUEST", "Invalid id");
  const product = await Product.findByIdAndDelete(id);
  if (!product) throw new AppError("NOT_FOUND", "Product not found");
  return product;
}

// Plain object used by GraphQL
const toDTO = (p) => ({
  id: String(p._id),
  name: p.name,
  description: p.description || "",
  price: p.price,
  quantity: p.quantity || 0,
  createdBy: String(p.createdBy),
  createdAt: p.createdAt ? p.createdAt.toISOString() : "",
  updatedAt: p.updatedAt ? p.updatedAt.toISOString() : "",
});

module.exports = { list, get, create, update, remove, requireUser, requireScope, SCOPES, toDTO };

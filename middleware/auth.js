const { resolveUser } = require("../services/auth");
const { httpStatus } = require("../utils/errors");

// Accepts Bearer JWT, Basic (email:password) or X-API-Key and attaches { id, role, method } to req.user
async function authenticate(req, res, next) {
  try {
    const user = await resolveUser(req.headers);
    if (!user) {
      return res.status(401).json({
        message: "No credentials provided (use Bearer token, Basic auth or X-API-Key)",
      });
    }
    req.user = user;
    next();
  } catch (err) {
    res.status(httpStatus(err)).json({ message: err.message });
  }
}

// Allows only the listed roles, e.g. authorize("admin")
function authorize(...roles) {
  return (req, res, next) => {
    if (!roles.includes(req.user.role)) {
      return res.status(403).json({ message: "Forbidden: insufficient role" });
    }
    next();
  };
}

// OAuth / JWT Bearer scope check for REST: GET needs "read", anything else needs "write"
function scopeByMethod(req, res, next) {
  const needed = req.method === "GET" ? "read" : "write";
  if (req.user.scopes && !req.user.scopes.includes(needed)) {
    return res.status(403).json({ message: `Token is missing the "${needed}" scope` });
  }
  next();
}

module.exports = { authenticate, authorize, scopeByMethod };

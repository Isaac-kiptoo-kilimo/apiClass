// One error type shared by REST, SOAP and GraphQL.
// Each transport maps `code` to its own status (HTTP status, SOAP fault, GraphQL error code).
class AppError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code; // BAD_REQUEST | UNAUTHENTICATED | FORBIDDEN | NOT_FOUND | CONFLICT | PAYMENT_DECLINED
  }
}

const HTTP_STATUS = {
  BAD_REQUEST: 400,
  UNAUTHENTICATED: 401,
  PAYMENT_DECLINED: 402,
  FORBIDDEN: 403,
  NOT_FOUND: 404,
  CONFLICT: 409,
};

const httpStatus = (err) => HTTP_STATUS[err.code] || 500;

const isValidId = (id) => typeof id === "string" && /^[a-f\d]{24}$/i.test(id);

module.exports = { AppError, httpStatus, isValidId };

/**
 * SOAP Payment API
 *   Endpoint: POST /soap/payment     (Content-Type: text/xml)
 *   Contract: GET  /soap/payment?wsdl
 *
 * Auth (any one of):
 *   - HTTP headers, same as REST: Authorization: Bearer <jwt> | Basic <base64> | X-API-Key
 *   - WS-Security UsernameToken in the SOAP Header (classic SOAP auth):
 *       <wsse:Security><wsse:UsernameToken>
 *         <wsse:Username>email</wsse:Username><wsse:Password>password</wsse:Password>
 *       </wsse:UsernameToken></wsse:Security>
 */
const fs = require("fs");
const path = require("path");
const soap = require("soap");
const { resolveUser } = require("../services/auth");
const payments = require("../services/payments");
const { AppError } = require("../utils/errors");

const SOAP_PATH = "/soap/payment";

const FAULT_STATUS = {
  BAD_REQUEST: 400,
  UNAUTHENTICATED: 401,
  PAYMENT_DECLINED: 402,
  FORBIDDEN: 403,
  NOT_FOUND: 404,
  CONFLICT: 409,
};

// Converts any error into a SOAP 1.1 Fault
function toFault(err) {
  const known = err instanceof AppError;
  if (!known) console.error("SOAP error:", err);
  return {
    Fault: {
      faultcode: known ? "soap:Client" : "soap:Server", // Client = caller's fault, Server = ours
      faultstring: known ? err.message : "Internal server error",
      detail: { code: known ? err.code : "INTERNAL" },
      statusCode: known ? FAULT_STATUS[err.code] || 400 : 500,
    },
  };
}

// node-soap gives text values either as strings or as { $value }
const text = (v) => (v && typeof v === "object" ? v.$value : v);

// Who is calling? HTTP auth headers first, then WS-Security UsernameToken.
async function soapUser(soapHeaders, req) {
  const fromHttp = await resolveUser(req.headers);
  if (fromHttp) return fromHttp;

  const token = soapHeaders && soapHeaders.Security && soapHeaders.Security.UsernameToken;
  if (token) {
    const basic = Buffer.from(`${text(token.Username)}:${text(token.Password)}`).toString("base64");
    const user = await resolveUser({ authorization: `Basic ${basic}` });
    return { ...user, method: "wsSecurity" };
  }
  throw new AppError(
    "UNAUTHENTICATED",
    "Authentication required: send an Authorization/X-API-Key header or a WS-Security UsernameToken"
  );
}

// Wraps an operation: authenticates, runs it, and converts errors into SOAP Faults
const operation = (fn) => async (args, callback, soapHeaders, req) => {
  try {
    const user = await soapUser(soapHeaders, req);
    return await fn(user, args || {});
  } catch (err) {
    throw toFault(err);
  }
};

const service = {
  PaymentService: {
    PaymentPort: {
      ProcessPayment: operation(async (user, args) => ({
        payment: payments.toDTO(await payments.processPayment(user, args)),
      })),
      GetPaymentStatus: operation(async (user, args) => ({
        payment: payments.toDTO(await payments.getPayment(user, args.reference)),
      })),
      ListPayments: operation(async (user) => ({
        payment: (await payments.listPayments(user)).map(payments.toDTO),
      })),
      RefundPayment: operation(async (user, args) => ({
        payment: payments.toDTO(await payments.refundPayment(user, args.reference)),
      })),
    },
  },
};

function attachSoap(httpServer, port) {
  const baseUrl = process.env.PUBLIC_URL || `http://localhost:${port}`;
  const wsdl = fs
    .readFileSync(path.join(__dirname, "payment.wsdl"), "utf8")
    .replace("{{SOAP_LOCATION}}", `${baseUrl}${SOAP_PATH}`);
  return soap.listen(httpServer, SOAP_PATH, service, wsdl);
}

module.exports = { attachSoap, SOAP_PATH };

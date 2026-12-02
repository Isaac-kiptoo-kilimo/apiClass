/**
 * SOAP Payment API
 *   Endpoint: POST /soap/payment     (Content-Type: text/xml)
 *   Contract: GET  /soap/payment?wsdl
 *   Tester:   GET  /soap/payment         (open in a browser)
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

const WSDL_TEMPLATE = fs.readFileSync(path.join(__dirname, "payment.wsdl"), "utf8");
const wsdlFor = (baseUrl) => WSDL_TEMPLATE.replace("{{SOAP_LOCATION}}", `${baseUrl.replace(/\/$/, "")}${SOAP_PATH}`);

// The public base URL as the caller sees it: PUBLIC_URL if set, otherwise taken from the
// request (honouring the X-Forwarded-* headers a hosting proxy such as Render adds).
function baseUrlFor(req) {
  if (process.env.PUBLIC_URL) return process.env.PUBLIC_URL;
  const first = (v) => (v || "").split(",")[0].trim();
  const proto = first(req.headers["x-forwarded-proto"]) || (req.socket.encrypted ? "https" : "http");
  const host = first(req.headers["x-forwarded-host"]) || req.headers.host;
  return `${proto}://${host}`;
}

function attachSoap(httpServer, port) {
  const wsdl = wsdlFor(process.env.PUBLIC_URL || `http://localhost:${port}`);
  // node-soap installs its request listener once the WSDL is parsed, so wrap it from the ready callback
  return soap.listen(httpServer, {
    path: SOAP_PATH,
    services: service,
    xml: wsdl,
    callback: (err) => {
      if (err) return console.error("SOAP setup failed:", err);
      serveTesterPage(httpServer);
    },
  });
}

// A plain browser GET on /soap/payment (no ?wsdl) shows an interactive tester page.
// node-soap otherwise answers such a GET with an empty body.
// GET ?wsdl is answered here too, so the soap:address matches the host the client used.
const TESTER_HTML = fs.readFileSync(path.join(__dirname, "tester.html"));
function serveTesterPage(httpServer) {
  const listeners = httpServer.listeners("request").slice();
  httpServer.removeAllListeners("request");
  httpServer.on("request", (req, res) => {
    const [pathname, query = ""] = req.url.split("?");
    const isSoapGet = req.method === "GET" && pathname.replace(/\/$/, "") === SOAP_PATH;
    const wantsWsdl = query.toLowerCase().startsWith("wsdl");
    if (isSoapGet && wantsWsdl) {
      res.writeHead(200, { "Content-Type": "text/xml; charset=utf-8" });
      return res.end(wsdlFor(baseUrlFor(req)));
    }
    if (isSoapGet) {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      return res.end(TESTER_HTML);
    }
    for (const listener of listeners) listener.call(httpServer, req, res);
  });
}

module.exports = { attachSoap, SOAP_PATH };

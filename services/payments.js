/**
 * A simple, SIMULATED card payment gateway.
 * Shared by the SOAP and GraphQL payment endpoints.
 *
 * Test cards (any future expiry, any 3-digit CVV):
 *   4242 4242 4242 4242  -> approved (Visa)
 *   5555 5555 5555 4444  -> approved (Mastercard)
 *   4000 0000 0000 0002  -> declined: card declined
 *   4000 0000 0000 9995  -> declined: insufficient funds
 * Any other number that passes the Luhn check is approved.
 *
 * To go live, replace chargeCard() with a call to a real provider (Stripe, Paystack, M-Pesa...).
 */
const crypto = require("crypto");
const Payment = require("../models/Payment");
const Product = require("../models/Product");
const { AppError, isValidId } = require("../utils/errors");
const { requireScope } = require("./products");
const requireUser = (user) => requireScope(user, "payments"); // every payment call needs the "payments" scope

const CURRENCIES = ["USD", "EUR", "GBP", "KES"];

const DECLINED_CARDS = {
  "4000000000000002": "Card declined",
  "4000000000009995": "Insufficient funds",
};

function luhnValid(number) {
  let sum = 0;
  for (let i = 0; i < number.length; i++) {
    let digit = Number(number[number.length - 1 - i]);
    if (i % 2 === 1) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
  }
  return sum % 10 === 0;
}

function cardBrand(number) {
  if (/^4/.test(number)) return "VISA";
  if (/^(5[1-5]|2[2-7])/.test(number)) return "MASTERCARD";
  if (/^3[47]/.test(number)) return "AMEX";
  return "CARD";
}

function validateCard({ cardNumber, expiryMonth, expiryYear, cvv }) {
  const number = String(cardNumber || "").replace(/[\s-]/g, "");
  if (!/^\d{12,19}$/.test(number) || !luhnValid(number)) {
    throw new AppError("BAD_REQUEST", "Invalid card number");
  }
  const month = Number(expiryMonth);
  let year = Number(expiryYear);
  if (year < 100) year += 2000;
  if (!Number.isInteger(month) || month < 1 || month > 12 || !Number.isInteger(year)) {
    throw new AppError("BAD_REQUEST", "Invalid expiry date");
  }
  const now = new Date();
  if (year < now.getFullYear() || (year === now.getFullYear() && month < now.getMonth() + 1)) {
    throw new AppError("BAD_REQUEST", "Card has expired");
  }
  if (!/^\d{3,4}$/.test(String(cvv || ""))) throw new AppError("BAD_REQUEST", "Invalid CVV");
  return number;
}

// The "gateway" call. Swap this for a real provider's SDK.
async function chargeCard(number) {
  const reason = DECLINED_CARDS[number];
  return reason ? { approved: false, reason } : { approved: true };
}

const newReference = () =>
  `PAY-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(3).toString("hex").toUpperCase()}`;

/**
 * Pay for a product (productId + quantity: amount is computed and stock is reduced)
 * OR make a free-form payment (amount + description).
 */
async function processPayment(user, input) {
  requireUser(user);
  const currency = String(input.currency || "USD").toUpperCase();
  if (!CURRENCIES.includes(currency)) {
    throw new AppError("BAD_REQUEST", `currency must be one of ${CURRENCIES.join(", ")}`);
  }
  const number = validateCard(input);

  let amount;
  let product = null;
  let quantity;
  if (input.productId) {
    if (!isValidId(input.productId)) throw new AppError("BAD_REQUEST", "Invalid productId");
    quantity = Number(input.quantity || 1);
    if (!Number.isInteger(quantity) || quantity < 1) {
      throw new AppError("BAD_REQUEST", "quantity must be a positive integer");
    }
    // Reserve stock atomically so two buyers cannot both buy the last item
    product = await Product.findOneAndUpdate(
      { _id: input.productId, quantity: { $gte: quantity } },
      { $inc: { quantity: -quantity } },
      { new: true }
    );
    if (!product) {
      const exists = await Product.exists({ _id: input.productId });
      throw exists
        ? new AppError("CONFLICT", "Not enough stock")
        : new AppError("NOT_FOUND", "Product not found");
    }
    amount = Math.round(product.price * quantity * 100) / 100;
  } else {
    amount = Math.round(Number(input.amount) * 100) / 100;
    if (!Number.isFinite(amount) || amount <= 0) {
      throw new AppError("BAD_REQUEST", "Provide productId, or an amount greater than 0");
    }
  }

  const result = await chargeCard(number);
  if (!result.approved && product) {
    await Product.updateOne({ _id: product._id }, { $inc: { quantity } }); // release reserved stock
  }

  return Payment.create({
    reference: newReference(),
    user: user.id,
    product: product ? product._id : undefined,
    quantity,
    amount,
    currency,
    description: input.description || (product ? `${quantity} x ${product.name}` : ""),
    cardBrand: cardBrand(number),
    cardLast4: number.slice(-4),
    status: result.approved ? "SUCCESS" : "DECLINED",
    failureReason: result.reason,
  });
}

async function getPayment(user, reference) {
  requireUser(user);
  const payment = await Payment.findOne({ reference: String(reference || "") });
  if (!payment) throw new AppError("NOT_FOUND", "Payment not found");
  if (user.role !== "admin" && String(payment.user) !== user.id) {
    throw new AppError("FORBIDDEN", "You can only view your own payments");
  }
  return payment;
}

// Users see their own payments; admins see all
async function listPayments(user) {
  requireUser(user);
  const filter = user.role === "admin" ? {} : { user: user.id };
  return Payment.find(filter).sort({ createdAt: -1 });
}

// Admin only. Marks the payment REFUNDED and puts the stock back.
async function refundPayment(user, reference) {
  requireUser(user);
  if (user.role !== "admin") throw new AppError("FORBIDDEN", "Only admins can refund payments");
  const payment = await Payment.findOneAndUpdate(
    { reference: String(reference || ""), status: "SUCCESS" },
    { status: "REFUNDED", refundedAt: new Date() },
    { new: true }
  );
  if (!payment) {
    const exists = await Payment.exists({ reference: String(reference || "") });
    throw exists
      ? new AppError("CONFLICT", "Only successful payments can be refunded")
      : new AppError("NOT_FOUND", "Payment not found");
  }
  if (payment.product && payment.quantity) {
    await Product.updateOne({ _id: payment.product }, { $inc: { quantity: payment.quantity } });
  }
  return payment;
}

// Plain object used by every transport
const toDTO = (p) => ({
  reference: p.reference,
  status: p.status,
  amount: p.amount,
  currency: p.currency,
  description: p.description || "",
  cardBrand: p.cardBrand || "",
  cardLast4: p.cardLast4 || "",
  productId: p.product ? String(p.product) : "",
  quantity: p.quantity || 0,
  userId: String(p.user),
  failureReason: p.failureReason || "",
  createdAt: p.createdAt ? p.createdAt.toISOString() : "",
  refundedAt: p.refundedAt ? p.refundedAt.toISOString() : "",
});

module.exports = { processPayment, getPayment, listPayments, refundPayment, toDTO, CURRENCIES };

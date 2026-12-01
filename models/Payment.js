const mongoose = require("mongoose");

// Card data is NEVER stored in full: only brand + last 4 digits (PCI-DSS basics)
const paymentSchema = new mongoose.Schema(
  {
    reference: { type: String, required: true, unique: true },
    user: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
    product: { type: mongoose.Schema.Types.ObjectId, ref: "Product" },
    quantity: { type: Number, min: 1 },
    amount: { type: Number, required: true, min: 0.01 },
    currency: { type: String, required: true, uppercase: true, default: "USD" },
    description: { type: String, default: "" },
    cardBrand: { type: String },
    cardLast4: { type: String },
    status: { type: String, enum: ["SUCCESS", "DECLINED", "REFUNDED"], required: true },
    failureReason: { type: String },
    refundedAt: { type: Date },
  },
  { timestamps: true }
);

module.exports = mongoose.model("Payment", paymentSchema);

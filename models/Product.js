const mongoose = require("mongoose");

const productSchema = new mongoose.Schema(
  {
    name: { type: String, required: true, trim: true },
    description: { type: String, default: "" },
    price: { type: Number, required: true, min: 0 },
    // Whole number that fits GraphQL's 32-bit Int, so every API can return it
    quantity: {
      type: Number,
      default: 0,
      min: [0, "quantity cannot be negative"],
      max: [2147483647, "quantity cannot exceed 2147483647"],
      validate: { validator: Number.isInteger, message: "quantity must be a whole number" },
    },
    createdBy: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
  },
  { timestamps: true }
);

module.exports = mongoose.model("Product", productSchema);

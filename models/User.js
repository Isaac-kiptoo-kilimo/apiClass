const mongoose = require("mongoose");

const userSchema = new mongoose.Schema(
  {
    name: { type: String, required: true, trim: true },
    email: { type: String, required: true, unique: true, lowercase: true, trim: true },
    password: { type: String, required: true, minlength: 6 },
    role: { type: String, enum: ["admin", "user"], default: "user" },

    // API key auth: we keep only a public prefix (for lookup) and a SHA-256 hash, never the key itself
    apiKeyPrefix: { type: String, index: { unique: true, sparse: true } },
    apiKeyHash: { type: String },
    apiKeyCreatedAt: { type: Date },

    // Refresh token auth: hashed, single active refresh token per user (rotated on every use)
    refreshTokenHash: { type: String },
    refreshTokenExpires: { type: Date },
  },
  { timestamps: true }
);

// Never leak secrets when a user document is turned into JSON
userSchema.set("toJSON", {
  transform: (doc, ret) => {
    delete ret.password;
    delete ret.apiKeyHash;
    delete ret.refreshTokenHash;
    delete ret.refreshTokenExpires;
    delete ret.__v;
    return ret;
  },
});

module.exports = mongoose.model("User", userSchema);

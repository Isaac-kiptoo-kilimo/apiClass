const mongoose = require("mongoose");

// OAuth refresh tokens (hashed). Rotated on every use; all tokens sharing a familyId
// are deleted if an already-used token is presented again (token theft detection).
const oauthRefreshTokenSchema = new mongoose.Schema({
  tokenHash: { type: String, required: true, unique: true },
  clientId: { type: String, required: true },
  user: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
  scope: { type: String, default: "" },
  familyId: { type: String, required: true, index: true },
  usedAt: { type: Date },
  expiresAt: { type: Date, required: true, index: { expires: 0 } },
});

module.exports = mongoose.model("OAuthRefreshToken", oauthRefreshTokenSchema);

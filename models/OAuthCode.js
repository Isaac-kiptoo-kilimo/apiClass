const mongoose = require("mongoose");

// Short-lived, single-use authorization code (stored hashed)
const oauthCodeSchema = new mongoose.Schema({
  codeHash: { type: String, required: true, unique: true },
  clientId: { type: String, required: true },
  user: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
  redirectUri: { type: String, required: true },
  codeChallenge: { type: String, required: true }, // PKCE S256
  scope: { type: String, default: "" },
  familyId: { type: String, required: true }, // links the refresh tokens issued from this code
  usedAt: { type: Date },
  expiresAt: { type: Date, required: true, index: { expires: 0 } }, // MongoDB deletes it after expiry
});

module.exports = mongoose.model("OAuthCode", oauthCodeSchema);

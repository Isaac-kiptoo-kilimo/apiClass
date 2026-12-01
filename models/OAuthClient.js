const mongoose = require("mongoose");

// An application registered to use OAuth 2.1 / JWT Bearer against this API.
// The client acts on behalf of its owner for client_credentials and JWT Bearer.
const oauthClientSchema = new mongoose.Schema(
  {
    clientId: { type: String, required: true, unique: true },
    clientSecretHash: { type: String }, // only for confidential clients (SHA-256)
    name: { type: String, required: true, trim: true },
    type: { type: String, enum: ["confidential", "public"], required: true },
    redirectUris: [{ type: String }],
    owner: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },

    // JWT Bearer: how this client signs its own JWTs
    jwtAlgorithm: { type: String, enum: ["HS256", "RS256", "ES256"] },
    jwtSecret: { type: String }, // HS256: HMAC needs the raw shared secret to verify
    jwtPublicKey: { type: String }, // RS256 / ES256: PEM public key (private key stays with the client)
  },
  { timestamps: true }
);

oauthClientSchema.set("toJSON", {
  transform: (doc, ret) => {
    delete ret.clientSecretHash;
    delete ret.jwtSecret;
    delete ret.__v;
    return ret;
  },
});

module.exports = mongoose.model("OAuthClient", oauthClientSchema);

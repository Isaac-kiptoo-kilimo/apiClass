require("dotenv").config();
const express = require("express");
const cors = require("cors");
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const swaggerUi = require("swagger-ui-express");
const dns = require("dns");
dns.setServers(["8.8.8.8", "1.1.1.1"]);

const swaggerSpec = require("./config/swagger");
const User = require("./models/User");

const app = express();
app.use(cors());
app.use(express.json());

// Swagger docs and API are served by the same app
app.use("/api-docs", swaggerUi.serve, swaggerUi.setup(swaggerSpec));
app.get("/", (req, res) => res.redirect("/api-docs"));

app.get("/api/health", async (req, res) => {
  if (mongoose.connection.readyState !== 1) {
    return res.status(503).json({ status: "unavailable", database: "disconnected" });
  }

  try {
    await mongoose.connection.db.admin().ping();
    res.json({ status: "ok", database: "connected" });
  } catch (err) {
    console.error("MongoDB health check failed:", err.message);
    res.status(503).json({ status: "unavailable", database: "disconnected" });
  }
});

app.use("/api/auth", require("./routes/auth"));
app.use("/api/products", require("./routes/products"));
app.use("/api/users", require("./routes/users"));

app.use((req, res) => res.status(404).json({ message: "Route not found" }));

// Creates the first admin so you can log in right away
async function seedAdmin() {
  const email = (process.env.ADMIN_EMAIL || "admin@example.com").toLowerCase();
  if (await User.findOne({ email })) return;
  await User.create({
    name: "Admin",
    email,
    password: await bcrypt.hash(process.env.ADMIN_PASSWORD || "Admin123!", 10),
    role: "admin",
  });
  console.log(`Admin created: ${email}`);
}

const PORT = process.env.PORT || 3000;

mongoose
  .connect(process.env.MONGO_URI)
  .then(async () => {
    console.log("MongoDB connected");
    await seedAdmin();
    app.listen(PORT, () => console.log(`Server on port ${PORT} -> /api-docs`));
  })
  .catch((err) => {
    console.error("MongoDB connection failed:", err.message);
    process.exit(1);
  });

const path = require("path");
const crypto = require("crypto");
const fs = require("fs");

const ROOT = path.join(__dirname, "..", "..");
const ENV_FILE = path.join(ROOT, ".env");

if (fs.existsSync(ENV_FILE)) {
  for (const line of fs.readFileSync(ENV_FILE, "utf8").split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#") || !trimmed.includes("=")) continue;
    const [key, ...valueParts] = trimmed.split("=");
    if (!process.env[key]) process.env[key] = valueParts.join("=").replace(/^["']|["']$/g, "");
  }
}

module.exports = {
  ROOT,
  PUBLIC: path.join(ROOT, "public"),
  DB_FILE: path.join(ROOT, "db", "vault-db.json"),
  SQLITE_FILE: path.join(ROOT, "db", "database.db"),
  STORAGE: path.join(ROOT, "storage", "encrypted"),
  CERT_DIR: path.join(ROOT, "certs"),
  PORT: Number(process.env.PORT || 3443),
  HTTP_PORT: Number(process.env.HTTP_PORT || 3080),
  JWT_SECRET: process.env.JWT_SECRET || "dev-change-this-secret-before-production",
  DATA_KEY: crypto.createHash("sha256").update(process.env.DATA_KEY || "local-demo-data-key").digest(),
  ALLOWED_TYPES: new Set(["application/pdf", "text/plain", "image/png", "image/jpeg"]),
  MAX_FILE_SIZE: 10 * 1024 * 1024,
};

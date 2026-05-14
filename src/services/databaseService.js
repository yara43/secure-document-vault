const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { execFileSync } = require("child_process");
const { DB_FILE, SQLITE_FILE, STORAGE, CERT_DIR, ROOT } = require("../config/appConfig");
const { createUserRecord } = require("./authService");

function ensureProjectStorage() {
  fs.mkdirSync(path.dirname(DB_FILE), { recursive: true });
  fs.mkdirSync(STORAGE, { recursive: true });
  fs.mkdirSync(CERT_DIR, { recursive: true });
}

function readDb() {
  ensureProjectStorage();
  if (!fs.existsSync(DB_FILE)) {
    const keys = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    const db = {
      users: [],
      documents: [],
      audit: [],
      signingPrivateKey: keys.privateKey.export({ type: "pkcs8", format: "pem" }),
      signingPublicKey: keys.publicKey.export({ type: "spki", format: "pem" }),
    };
    writeDb(db);
    seedUsers(db);
    return db;
  }
  return JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
}

function writeDb(db) {
  ensureProjectStorage();
  fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));
  syncSqliteDatabase();
}

function audit(db, userId, action, details) {
  db.audit.unshift({ id: crypto.randomUUID(), userId, action, details, at: new Date().toISOString() });
  db.audit = db.audit.slice(0, 100);
}

function seedUsers(db) {
  if (db.users.length) return;
  const admin = createUserRecord("admin@vault.local", "Admin@12345", "Admin", "admin", true);
  const manager = createUserRecord("manager@vault.local", "Manager@12345", "Manager", "manager", true);
  const user = createUserRecord("user@vault.local", "User@12345", "User", "user", true);
  db.users.push(admin, manager, user);
  audit(db, admin.id, "seed", "Created demo users");
  writeDb(db);
}

function syncSqliteDatabase() {
  const script = path.join(ROOT, "scripts", "sync_sqlite.py");
  if (!fs.existsSync(script)) return;
  try {
    execFileSync("python", [script, DB_FILE, SQLITE_FILE], { stdio: "ignore" });
  } catch {
    // The JSON database remains the source of truth if Python is unavailable.
  }
}

module.exports = { ensureProjectStorage, readDb, writeDb, audit, syncSqliteDatabase };

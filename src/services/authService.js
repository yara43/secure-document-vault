const crypto = require("crypto");
const bcrypt = require("bcryptjs");
const { JWT_SECRET } = require("../config/appConfig");

function b64url(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input);
  return buf.toString("base64").replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

function base32(buffer) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const byte of buffer) bits += byte.toString(2).padStart(8, "0");
  return bits.match(/.{1,5}/g).map((chunk) => alphabet[parseInt(chunk.padEnd(5, "0"), 2)]).join("");
}

function fromBase32(text) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bits = text.replace(/=+$/, "").split("").map((c) => alphabet.indexOf(c).toString(2).padStart(5, "0")).join("");
  return Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
}

function createUserRecord(email, password, name, role = "user", verified = false) {
  const salt = bcrypt.genSaltSync(12);
  const hash = bcrypt.hashSync(password, salt);
  return {
    id: crypto.randomUUID(),
    email: email.toLowerCase(),
    name,
    role,
    salt,
    passwordHash: hash,
    twoFactorEnabled: false,
    twoFactorSecret: base32(crypto.randomBytes(20)),
    oauthProvider: null,
    verified,
    createdAt: new Date().toISOString(),
  };
}

function passwordOk(password) {
  return /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{10,}$/.test(password);
}

function verifyPassword(user, password) {
  if (String(user.passwordHash || "").startsWith("$2")) return bcrypt.compareSync(password, user.passwordHash);
  // Backward-compatible support for old demo users created before the project switched to bcrypt.
  const hash = crypto.scryptSync(password, user.salt, 64);
  const stored = Buffer.from(user.passwordHash, "hex");
  return stored.length === hash.length && crypto.timingSafeEqual(stored, hash);
}

function signJwt(payload, expiresSeconds = 60 * 60 * 3) {
  const header = b64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const body = b64url(JSON.stringify({ ...payload, exp: Math.floor(Date.now() / 1000) + expiresSeconds }));
  const sig = b64url(crypto.createHmac("sha256", JWT_SECRET).update(`${header}.${body}`).digest());
  return `${header}.${body}.${sig}`;
}

function verifyJwt(token) {
  if (!token) return null;
  const [header, body, sig] = token.split(".");
  if (!header || !body || !sig) return null;
  const expected = b64url(crypto.createHmac("sha256", JWT_SECRET).update(`${header}.${body}`).digest());
  if (sig.length !== expected.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  const payload = JSON.parse(Buffer.from(body.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString());
  if (payload.exp < Math.floor(Date.now() / 1000)) return null;
  return payload;
}

function totp(secret, step = Math.floor(Date.now() / 30000)) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const hmac = crypto.createHmac("sha1", fromBase32(secret)).update(counter).digest();
  const offset = hmac[hmac.length - 1] & 0xf;
  const code = (hmac.readUInt32BE(offset) & 0x7fffffff) % 1000000;
  return String(code).padStart(6, "0");
}

function verifyTotp(secret, code) {
  const now = Math.floor(Date.now() / 30000);
  return [-1, 0, 1].some((skew) => totp(secret, now + skew) === String(code).trim());
}

module.exports = {
  base32,
  b64url,
  createUserRecord,
  passwordOk,
  verifyPassword,
  signJwt,
  verifyJwt,
  totp,
  verifyTotp,
};

const crypto = require("crypto");
const fs = require("fs");
const { DATA_KEY } = require("../config/appConfig");

function encrypt(buffer) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", DATA_KEY, iv);
  const encrypted = Buffer.concat([cipher.update(buffer), cipher.final()]);
  return { iv: iv.toString("hex"), tag: cipher.getAuthTag().toString("hex"), encrypted };
}

function decrypt(record) {
  const decipher = crypto.createDecipheriv("aes-256-gcm", DATA_KEY, Buffer.from(record.iv, "hex"));
  decipher.setAuthTag(Buffer.from(record.tag, "hex"));
  return Buffer.concat([decipher.update(fs.readFileSync(record.storagePath)), decipher.final()]);
}

function sha256(buffer) {
  return crypto.createHash("sha256").update(buffer).digest("hex");
}

function signHash(db, hashHex) {
  return crypto.sign("RSA-SHA256", Buffer.from(hashHex, "hex"), db.signingPrivateKey).toString("base64");
}

function verifySignature(db, hashHex, signature) {
  return crypto.verify("RSA-SHA256", Buffer.from(hashHex, "hex"), db.signingPublicKey, Buffer.from(signature, "base64"));
}

module.exports = { encrypt, decrypt, sha256, signHash, verifySignature };

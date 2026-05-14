const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { STORAGE, ALLOWED_TYPES, MAX_FILE_SIZE } = require("../config/appConfig");
const { send, readBody, readJson } = require("../utils/http");
const { hideDocumentStorage } = require("../utils/viewModels");
const { audit, writeDb } = require("../services/databaseService");
const { encrypt, decrypt, sha256, signHash, verifySignature } = require("../services/cryptoService");
const { canAccessDoc } = require("../middleware/rbac");

function listDocuments(req, res, db, user) {
  const docs = db.documents.filter((d) => canAccessDoc(user, d)).map(hideDocumentStorage);
  send(res, 200, docs);
}

async function uploadDocument(req, res, db, user) {
  const name = decodeURIComponent(req.headers["x-file-name"] || "document.bin").replace(/[^\w.\- ]/g, "_");
  const type = req.headers["content-type"] || "application/octet-stream";
  if (!ALLOWED_TYPES.has(type)) return send(res, 415, { error: "Allowed types: PDF, TXT, PNG, JPG" });
  const body = await readBody(req);
  if (!body.length || body.length > MAX_FILE_SIZE) return send(res, 400, { error: "File is empty or larger than 10MB" });
  const hash = sha256(body);
  const encrypted = encrypt(body);
  const id = crypto.randomUUID();
  const storagePath = path.join(STORAGE, `${id}.vault`);
  fs.writeFileSync(storagePath, encrypted.encrypted);
  const record = {
    id,
    ownerId: user.id,
    ownerName: user.name,
    originalName: name,
    mimeType: type,
    size: body.length,
    sha256: hash,
    encryptionAlgorithm: "AES-256-GCM",
    hashAlgorithm: "SHA-256",
    signatureAlgorithm: "RSA-SHA256",
    signature: signHash(db, hash),
    signedBy: user.name,
    signedAt: new Date().toISOString(),
    iv: encrypted.iv,
    tag: encrypted.tag,
    storagePath,
    status: "pending",
    reviewedBy: null,
    uploadedAt: new Date().toISOString(),
  };
  db.documents.unshift(record);
  audit(db, user.id, "upload", `Uploaded and signed ${name}`);
  writeDb(db);
  send(res, 201, hideDocumentStorage(record));
}

function getDocument(req, res, doc) {
  send(res, 200, hideDocumentStorage(doc));
}

function downloadDocument(req, res, doc) {
  const plain = decrypt(doc);
  res.writeHead(200, {
    "Content-Type": doc.mimeType,
    "Content-Disposition": `attachment; filename="${doc.originalName.replace(/"/g, "")}"`,
    "X-Content-Type-Options": "nosniff",
  });
  res.end(plain);
}

function viewDocument(req, res, doc) {
  const plain = decrypt(doc);
  res.writeHead(200, {
    "Content-Type": doc.mimeType,
    "Content-Disposition": `inline; filename="${doc.originalName.replace(/"/g, "")}"`,
    "X-Content-Type-Options": "nosniff",
  });
  res.end(plain);
}

function verifyDocument(req, res, db, user, doc) {
  if (!doc.signature) return send(res, 400, { error: "Document is not signed yet. Click Sign first, then Verify." });
  const plain = decrypt(doc);
  const actual = sha256(plain);
  const signatureOk = verifySignature(db, doc.sha256, doc.signature);
  const integrityOk = actual === doc.sha256 && signatureOk;
  audit(db, user.id, "verify", `${doc.originalName}: ${integrityOk ? "valid" : "modified"}`);
  writeDb(db);
  send(res, 200, { integrityOk, signatureOk, expectedSha256: doc.sha256, actualSha256: actual });
}

function signDocument(req, res, db, user, doc) {
  const plain = decrypt(doc);
  const actual = sha256(plain);
  if (actual !== doc.sha256) {
    audit(db, user.id, "sign-failed", `${doc.originalName}: hash mismatch`);
    writeDb(db);
    return send(res, 409, { error: "Cannot sign. Document hash does not match stored SHA-256; file may be modified." });
  }
  doc.signature = signHash(db, doc.sha256);
  doc.signatureAlgorithm = "RSA-SHA256";
  doc.signedBy = user.name;
  doc.signedAt = new Date().toISOString();
  audit(db, user.id, "sign", `Re-signed ${doc.originalName}`);
  writeDb(db);
  send(res, 200, hideDocumentStorage(doc));
}

async function reviewDocument(req, res, db, user, doc) {
  if (!["admin", "manager"].includes(user.role)) return send(res, 403, { error: "Manager or admin role required" });
  const body = await readJson(req);
  doc.status = body.status === "verified" ? "verified" : "rejected";
  doc.reviewedBy = user.name;
  audit(db, user.id, "review", `${doc.status}: ${doc.originalName}`);
  writeDb(db);
  send(res, 200, hideDocumentStorage(doc));
}

function deleteDocument(req, res, db, user, doc) {
  if (doc.ownerId !== user.id && user.role !== "admin") return send(res, 403, { error: "Only owners or admins can delete documents" });
  db.documents = db.documents.filter((d) => d.id !== doc.id);
  if (fs.existsSync(doc.storagePath)) fs.unlinkSync(doc.storagePath);
  audit(db, user.id, "delete", `Deleted ${doc.originalName}`);
  writeDb(db);
  send(res, 200, { ok: true });
}

module.exports = {
  listDocuments,
  uploadDocument,
  getDocument,
  viewDocument,
  downloadDocument,
  signDocument,
  verifyDocument,
  reviewDocument,
  deleteDocument,
};

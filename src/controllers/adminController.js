const { send, readJson } = require("../utils/http");
const { publicUser } = require("../utils/viewModels");
const { audit, writeDb } = require("../services/databaseService");

function listUsers(req, res, db, user) {
  if (user.role !== "admin") return send(res, 403, { error: "Admin role required" });
  send(res, 200, db.users.map(publicUser));
}

async function updateUserRole(req, res, db, user, targetId) {
  if (user.role !== "admin") return send(res, 403, { error: "Admin role required" });
  const target = db.users.find((u) => u.id === targetId);
  if (!target) return send(res, 404, { error: "User not found" });
  const body = await readJson(req);
  if (["admin", "manager", "user"].includes(body.role)) target.role = body.role;
  audit(db, user.id, "role", `Changed ${target.email} to ${target.role}`);
  writeDb(db);
  send(res, 200, publicUser(target));
}

function listAudit(req, res, db, user) {
  if (!["admin", "manager"].includes(user.role)) return send(res, 403, { error: "Manager or admin role required" });
  send(res, 200, db.audit);
}

module.exports = { listUsers, updateUserRole, listAudit };

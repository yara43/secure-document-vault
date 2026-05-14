const { parseCookies, send } = require("../utils/http");
const { verifyJwt } = require("../services/authService");

function requireUser(req, res, db) {
  const auth = req.headers.authorization || "";
  const url = new URL(req.url, `https://${req.headers.host}`);
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : parseCookies(req).token || url.searchParams.get("token");
  const payload = verifyJwt(token);
  if (!payload) {
    send(res, 401, { error: "Authentication required" });
    return null;
  }
  const user = db.users.find((u) => u.id === payload.sub);
  if (!user) {
    send(res, 401, { error: "User not found" });
    return null;
  }
  return user;
}

function requireRole(res, user, roles) {
  if (roles.includes(user.role)) return true;
  send(res, 403, { error: `${roles.join(" or ")} role required` });
  return false;
}

module.exports = { requireUser, requireRole };

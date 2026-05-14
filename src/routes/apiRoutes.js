const { send } = require("../utils/http");
const { readDb } = require("../services/databaseService");
const { requireUser } = require("../middleware/authMiddleware");
const { canAccessDoc } = require("../middleware/rbac");
const auth = require("../controllers/authController");
const docs = require("../controllers/documentController");
const admin = require("../controllers/adminController");

async function apiRouter(req, res, pathname) {
  const db = readDb();
  try {
    if (req.method === "POST" && pathname === "/api/register") return auth.register(req, res, db);
    if (req.method === "GET" && pathname === "/api/register/2fa") return auth.registration2fa(req, res);
    if (req.method === "POST" && pathname === "/api/login") return auth.login(req, res, db);
    if (req.method === "POST" && pathname === "/api/mitm-demo/login") return auth.mitmDemoLogin(req, res);
    if (req.method === "POST" && pathname === "/api/login/2fa-qr") return auth.login2faQr(req, res, db);
    if (req.method === "POST" && pathname === "/api/logout") return auth.logout(req, res);
    if ((req.method === "POST" || req.method === "GET") && pathname === "/api/oauth/complete") return auth.completeOAuthRegistration(req, res, db);
    if (req.method === "GET" && pathname === "/api/oauth/github") return auth.startGithubOAuth(req, res, db);
    if (req.method === "GET" && pathname === "/api/oauth/google") return auth.startGoogleOAuth(req, res);
    if (req.method === "GET" && pathname === "/api/oauth/github/callback") return auth.githubCallback(req, res, db);
    if (req.method === "GET" && pathname === "/api/oauth/google/callback") return auth.googleCallback(req, res, db);

    const user = requireUser(req, res, db);
    if (!user) return;

    if (req.method === "GET" && pathname === "/api/me") return auth.me(req, res, user);
    if (req.method === "POST" && pathname === "/api/2fa/setup") return auth.setup2fa(req, res, user);
    if (req.method === "POST" && pathname === "/api/2fa/enable") return auth.enable2fa(req, res, db, user);
    if (req.method === "POST" && pathname === "/api/2fa/disable") return auth.disable2fa(req, res, db, user);

    if (req.method === "GET" && pathname === "/api/documents") return docs.listDocuments(req, res, db, user);
    if (req.method === "POST" && pathname === "/api/documents") return docs.uploadDocument(req, res, db, user);

    const docMatch = pathname.match(/^\/api\/documents\/([^/]+)(?:\/(view|download|sign|verify|review))?$/);
    if (docMatch) {
      const doc = db.documents.find((d) => d.id === docMatch[1]);
      if (!doc || !canAccessDoc(user, doc)) return send(res, 404, { error: "Document not found" });
      const action = docMatch[2];
      if (req.method === "GET" && !action) return docs.getDocument(req, res, doc);
      if (req.method === "GET" && action === "view") return docs.viewDocument(req, res, doc);
      if (req.method === "GET" && action === "download") return docs.downloadDocument(req, res, doc);
      if (req.method === "POST" && action === "sign") return docs.signDocument(req, res, db, user, doc);
      if (req.method === "POST" && action === "verify") return docs.verifyDocument(req, res, db, user, doc);
      if (req.method === "POST" && action === "review") return docs.reviewDocument(req, res, db, user, doc);
      if (req.method === "DELETE" && !action) return docs.deleteDocument(req, res, db, user, doc);
    }

    if (req.method === "GET" && pathname === "/api/users") return admin.listUsers(req, res, db, user);
    const userMatch = pathname.match(/^\/api\/users\/([^/]+)$/);
    if (userMatch && req.method === "PATCH") return admin.updateUserRole(req, res, db, user, userMatch[1]);
    if (req.method === "GET" && pathname === "/api/audit") return admin.listAudit(req, res, db, user);

    send(res, 404, { error: "Route not found" });
  } catch (error) {
    send(res, 500, { error: error.message || "Server error" });
  }
}

module.exports = { apiRouter };

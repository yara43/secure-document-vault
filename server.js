const http = require("http");
const https = require("https");
const { PORT, HTTP_PORT } = require("./src/config/appConfig");
const { ensureProjectStorage } = require("./src/services/databaseService");
const { ensureCert } = require("./src/services/certificateService");
const { apiRouter } = require("./src/routes/apiRoutes");
const { serveStatic } = require("./src/routes/staticRoutes");

ensureProjectStorage();

function handler(req, res) {
  const url = new URL(req.url, `https://${req.headers.host}`);
  if (url.pathname.startsWith("/api/")) return apiRouter(req, res, url.pathname);
  return serveStatic(req, res, url.pathname);
}

const credentials = ensureCert();

https.createServer(credentials, handler).listen(PORT, () => {
  console.log(`Secure Document Vault HTTPS: https://localhost:${PORT}`);
});

http.createServer(handler).listen(HTTP_PORT, () => {
  console.log(`HTTP MITM demo endpoint: http://localhost:${HTTP_PORT}`);
});

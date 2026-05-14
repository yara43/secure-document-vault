const fs = require("fs");
const path = require("path");
const { PUBLIC } = require("../config/appConfig");
const { send } = require("../utils/http");

function serveStatic(req, res, pathname) {
  const file = pathname === "/" ? "index.html" : pathname.slice(1);
  const target = path.normalize(path.join(PUBLIC, file));
  if (!target.startsWith(PUBLIC) || !fs.existsSync(target) || fs.statSync(target).isDirectory()) {
    send(res, 404, "Not found");
    return;
  }
  const ext = path.extname(target);
  const types = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
  };
  res.writeHead(200, { "Content-Type": types[ext] || "application/octet-stream" });
  fs.createReadStream(target).pipe(res);
}

module.exports = { serveStatic };

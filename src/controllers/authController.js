const crypto = require("crypto");
let QRCode = null;
try {
  QRCode = require("qrcode");
} catch {
  QRCode = null;
}

const { send, sendHtml, readJson, requestJson, origin } = require("../utils/http");
const { JWT_SECRET } = require("../config/appConfig");
const { publicSession, publicUser } = require("../utils/viewModels");
const { audit, writeDb } = require("../services/databaseService");
const {
  b64url,
  base32,
  createUserRecord,
  passwordOk,
  verifyPassword,
  signJwt,
  totp,
  verifyTotp,
} = require("../services/authService");

const pendingOAuth = new Map();

async function register(req, res, db) {
  const body = await readJson(req);
  if (!body.email || !body.password || !body.name) return send(res, 400, { error: "Name, email, and password are required" });
  if (!passwordOk(body.password)) return send(res, 400, { error: "Password must be 10+ chars with uppercase, lowercase, number, and symbol" });
  if (!body.twoFactorSecret) return send(res, 400, { error: "Generate and scan the 2FA QR code before creating the account" });
  if (db.users.some((u) => u.email === body.email.toLowerCase())) return send(res, 409, { error: "Email already exists" });
  const role = ["admin", "manager", "user"].includes(body.role) ? body.role : "user";
  const user = createUserRecord(body.email, body.password, body.name, role, true);
  user.twoFactorEnabled = true;
  user.twoFactorSecret = body.twoFactorSecret;
  db.users.push(user);
  audit(db, user.id, "register", "Created local account");
  writeDb(db);
  send(res, 201, { ok: true, message: "Account created. Please login with your email and password.", user: publicUser(user) });
}

async function registration2fa(req, res) {
  const secret = base32(crypto.randomBytes(20));
  const otpauth = `otpauth://totp/SecureVault:registration?secret=${secret}&issuer=SecureVault`;
  const qrDataUrl = QRCode
    ? await QRCode.toDataURL(otpauth, { margin: 2, width: 220 })
    : `https://api.qrserver.com/v1/create-qr-code/?size=220x220&data=${encodeURIComponent(otpauth)}`;
  send(res, 200, { secret, currentDemoCode: totp(secret), qrDataUrl, otpauth });
}

async function login(req, res, db) {
  const body = await readJson(req);
  const user = db.users.find((u) => u.email === String(body.email || "").toLowerCase());
  if (!user || !verifyPassword(user, body.password || "")) return send(res, 401, { error: "Invalid email or password" });
  if (user.twoFactorEnabled) {
    if (!body.otp) return send(res, 202, { twoFactorRequired: true, email: user.email });
    if (!verifyTotp(user.twoFactorSecret, body.otp)) return send(res, 401, { error: "Invalid 2FA code" });
  }
  audit(db, user.id, "login", "Password login");
  writeDb(db);
  send(res, 200, publicSession(user, signJwt({ sub: user.id, role: user.role })));
}

async function mitmDemoLogin(req, res) {
  const body = await readJson(req);
  send(res, 200, {
    warning: "MITM classroom demo only. HTTP traffic exposes these values in Wireshark.",
    receivedEmail: body.email || "",
    receivedPassword: body.password || "",
    transport: req.socket.encrypted ? "HTTPS encrypted transport" : "HTTP plain-text transport",
  });
}

async function login2faQr(req, res, db) {
  const body = await readJson(req);
  const user = db.users.find((u) => u.email === String(body.email || "").toLowerCase());
  if (!user || !verifyPassword(user, body.password || "")) return send(res, 401, { error: "Invalid email or password" });
  if (!user.twoFactorEnabled) return send(res, 400, { error: "2FA is not enabled for this account" });
  const otpauth = `otpauth://totp/SecureVault:${encodeURIComponent(user.email)}?secret=${user.twoFactorSecret}&issuer=SecureVault`;
  const qrDataUrl = QRCode
    ? await QRCode.toDataURL(otpauth, { margin: 2, width: 220 })
    : `https://api.qrserver.com/v1/create-qr-code/?size=220x220&data=${encodeURIComponent(otpauth)}`;
  send(res, 200, { secret: user.twoFactorSecret, qrDataUrl, otpauth });
}

function logout(req, res) {
  send(res, 200, { ok: true }, { "Set-Cookie": "token=; Max-Age=0; HttpOnly; Secure; SameSite=Strict; Path=/" });
}

function oauthDemoPage(provider) {
  const label = provider[0].toUpperCase() + provider.slice(1);
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${label} OAuth Demo</title><style>body{margin:0;font-family:Segoe UI,system-ui,sans-serif;background:#eef4fb;color:#17202a;display:grid;min-height:100vh;place-items:center}.box{width:min(480px,92vw);background:white;border:1px solid #d8dee8;border-radius:8px;padding:28px;box-shadow:0 16px 40px rgba(16,24,40,.12)}h1{margin:0 0 10px;font-size:28px}p{color:#667085;line-height:1.6}a{display:inline-block;background:#0b6bcb;color:white;text-decoration:none;font-weight:800;border-radius:7px;padding:12px 16px;margin-right:8px}.secondary{background:#e8eef6;color:#17202a}</style></head><body><section class="box"><h1>${label} OAuth demo mode</h1><p>No real ${label} client keys are configured on this machine, so the project will use a named classroom demo account. If keys are configured, this same button redirects to the real ${label} OAuth consent screen.</p><a href="/api/oauth/${provider}/demo">Continue with demo account</a><a class="secondary" href="/">Back to login</a></section></body></html>`;
}

function startGithubOAuth(req, res, db) {
  if (!process.env.GITHUB_CLIENT_ID || !process.env.GITHUB_CLIENT_SECRET) return sendHtml(res, 500, oauthSetupPage("github"));
  return redirectToGithubOAuth(req, res, db);
}

function redirectToGithubOAuth(req, res, db) {
  const selectedEmail = String(new URL(req.url, origin(req)).searchParams.get("email") || "").trim().toLowerCase();
  if (selectedEmail && !db.users.some((u) => u.email === selectedEmail)) return sendHtml(res, 403, oauthSimplePage("Account not registered", "Choose a registered Secure Vault account first."));
  const redirect = encodeURIComponent(githubCallbackUrl(req));
  const state = createOAuthState(selectedEmail || null);
  res.writeHead(302, { Location: `https://github.com/login/oauth/authorize?client_id=${process.env.GITHUB_CLIENT_ID}&redirect_uri=${redirect}&scope=user:email&state=${state}&allow_signup=false` });
  res.end();
}

function githubAccountPortal(db) {
  const accounts = db.users.map((user) => `
    <a class="account-row" href="/api/oauth/github?portal=1&email=${encodeURIComponent(user.email)}">
      <span class="avatar">${escapeHtml((user.name || user.email || "U").slice(0, 1).toUpperCase())}</span>
      <span class="account-text">
        <strong>${escapeHtml(user.name)}</strong>
        <small>${escapeHtml(user.email)}</small>
      </span>
      <span class="role-pill">${escapeHtml(user.role)}</span>
    </a>`).join("");
  return `<!doctype html>
  <html lang="en">
    <head>
      <meta charset="utf-8">
      <meta name="viewport" content="width=device-width, initial-scale=1">
      <title>Sign in with GitHub</title>
      <style>
        :root{--ink:#202124;--muted:#5f6368;--line:#dadce0;--brand:#0969da}
        *{box-sizing:border-box}
        body{margin:0;min-height:100vh;background:#eef3f9;color:var(--ink);font-family:Arial,Segoe UI,system-ui,sans-serif;display:grid;place-items:center;padding:28px}
        .shell{width:min(1420px,100%);min-height:545px;background:#fff;border-radius:32px;overflow:hidden;box-shadow:0 1px 0 rgba(0,0,0,.08)}
        .top{height:64px;border-bottom:1px solid var(--line);display:flex;align-items:center;gap:14px;padding:0 22px;font-size:18px}
        .gh{width:28px;height:28px;border-radius:50%;display:grid;place-items:center;background:#24292f;color:#fff;font-size:13px;font-weight:800}
        .content{display:grid;grid-template-columns:1fr 1fr;gap:64px;padding:70px 46px 64px}
        h1{font-weight:400;font-size:46px;line-height:1.15;margin:0 0 22px;letter-spacing:0}
        p{font-size:21px;line-height:1.45;margin:0;color:#1f1f1f}
        p a{color:#0b57d0;text-decoration:none}
        .list{padding-top:12px}
        .account-row{display:grid;grid-template-columns:40px 1fr auto;align-items:center;gap:12px;min-height:86px;padding:13px 8px;text-decoration:none;color:var(--ink);border-bottom:1px solid var(--line)}
        .account-row:hover{background:#f8fbff}
        .avatar{width:36px;height:36px;border-radius:50%;display:grid;place-items:center;background:#6b7d89;color:#fff;font-weight:700}
        .account-text{display:grid;gap:4px}
        .account-text strong{font-size:20px;font-weight:500}
        .account-text small{font-size:17px;color:var(--muted)}
        .role-pill{justify-self:end;border:1px solid #d0d7de;border-radius:999px;padding:4px 10px;font-size:12px;color:#57606a;text-transform:capitalize}
        .other{display:grid;grid-template-columns:40px 1fr;align-items:center;gap:12px;min-height:66px;padding:13px 8px;color:var(--ink);text-decoration:none;border-bottom:1px solid var(--line);font-size:20px;font-weight:500}
        .other-icon{width:22px;height:22px;border-radius:50%;border:2px solid #5f6368;display:grid;place-items:center;font-size:13px;color:#5f6368;margin-left:7px}
        .footer{display:flex;justify-content:flex-end;gap:34px;padding:0 46px 26px;color:#3c4043;font-size:14px}
        .footer a{color:#3c4043;text-decoration:none}
        @media(max-width:900px){.shell{border-radius:18px}.content{grid-template-columns:1fr;gap:26px;padding:36px 24px}.footer{padding:0 24px 24px}h1{font-size:36px}.account-row{grid-template-columns:40px 1fr}.role-pill{display:none}}
      </style>
    </head>
    <body>
      <section class="shell">
        <header class="top"><span class="gh">GH</span><span>Sign in with GitHub</span></header>
        <div class="content">
          <div>
            <h1>Choose an account</h1>
            <p>to continue to <a href="/">SecureDocumentVault</a></p>
          </div>
          <div class="list">
            ${accounts || `<p>No registered accounts yet. Register first, then use GitHub OAuth.</p>`}
            <a class="other" href="/"><span class="other-icon">+</span><span>Use another account</span></a>
          </div>
        </div>
        <div class="footer">
          <a href="/">Back</a>
          <a href="/">Privacy</a>
          <a href="/">Terms</a>
        </div>
      </section>
    </body>
  </html>`;
}

function startGoogleOAuth(req, res) {
  if (!process.env.GOOGLE_CLIENT_ID || !process.env.GOOGLE_CLIENT_SECRET) return sendHtml(res, 500, oauthSetupPage("google"));
  const redirect = encodeURIComponent(googleCallbackUrl(req));
  const scope = encodeURIComponent("openid email profile");
  const state = createOAuthState();
  res.writeHead(302, { Location: `https://accounts.google.com/o/oauth2/v2/auth?client_id=${process.env.GOOGLE_CLIENT_ID}&redirect_uri=${redirect}&response_type=code&scope=${scope}&access_type=offline&prompt=select_account consent&state=${state}` });
  res.end();
}

function getRequestedOAuthEmail(req, res, db) {
  const email = String(new URL(req.url, origin(req)).searchParams.get("email") || "").trim().toLowerCase();
  if (!email) {
    sendHtml(res, 400, oauthSimplePage("Email required", "Type your registered Secure Vault email on the login page before using OAuth."));
    return null;
  }
  if (!db.users.some((u) => u.email === email)) {
    sendHtml(res, 403, oauthSimplePage("Account not registered", `The email ${email} is not registered in Secure Document Vault. Register it first, then use OAuth.`));
    return null;
  }
  return email;
}

function githubCallbackUrl(req) {
  return process.env.GITHUB_CALLBACK_URL || `${origin(req)}/api/oauth/github/callback`;
}

function googleCallbackUrl(req) {
  return process.env.GOOGLE_CALLBACK_URL || `${origin(req)}/api/oauth/google/callback`;
}

function createOAuthState(selectedEmail = null) {
  const body = b64url(JSON.stringify({ selectedEmail, nonce: b64url(crypto.randomBytes(12)), at: Date.now() }));
  const sig = b64url(crypto.createHmac("sha256", JWT_SECRET).update(body).digest());
  return `${body}.${sig}`;
}

function readOAuthState(state) {
  const [body, sig] = String(state || "").split(".");
  if (!body || !sig) return null;
  const expected = b64url(crypto.createHmac("sha256", JWT_SECRET).update(body).digest());
  if (sig.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  return JSON.parse(Buffer.from(body.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString());
}

function oauthSimplePage(title, message) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${title}</title><style>body{margin:0;font-family:Segoe UI,system-ui,sans-serif;background:#eef4fb;color:#17202a;display:grid;min-height:100vh;place-items:center}.box{width:min(560px,92vw);background:white;border:1px solid #d8dee8;border-radius:8px;padding:28px;box-shadow:0 16px 40px rgba(16,24,40,.12)}h1{margin:0 0 10px;font-size:28px}p{color:#667085;line-height:1.6}a{display:inline-block;background:#0b6bcb;color:white;text-decoration:none;font-weight:800;border-radius:7px;padding:12px 16px;margin-top:10px}</style></head><body><section class="box"><h1>${title}</h1><p>${message}</p><a href="/">Back to login</a></section></body></html>`;
}

function escapeHtml(text) {
  return String(text).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#039;" }[c]));
}

function oauthSetupPage(provider) {
  const label = provider[0].toUpperCase() + provider.slice(1);
  const keys = provider === "github"
    ? "GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET"
    : "GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET";
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${label} OAuth Setup Required</title><style>body{margin:0;font-family:Segoe UI,system-ui,sans-serif;background:#eef4fb;color:#17202a;display:grid;min-height:100vh;place-items:center}.box{width:min(560px,92vw);background:white;border:1px solid #d8dee8;border-radius:8px;padding:28px;box-shadow:0 16px 40px rgba(16,24,40,.12)}h1{margin:0 0 10px;font-size:28px}p{color:#667085;line-height:1.6}code{background:#eef4fb;padding:2px 6px;border-radius:5px}a{display:inline-block;background:#0b6bcb;color:white;text-decoration:none;font-weight:800;border-radius:7px;padding:12px 16px;margin-top:10px}</style></head><body><section class="box"><h1>${label} OAuth is real and needs keys</h1><p>This project no longer uses demo OAuth. To login with real ${label}, add <code>${keys}</code> to the project <code>.env</code> file, restart the server, then click the OAuth button again.</p><a href="/">Back to login</a></section></body></html>`;
}

function demoOAuth(req, res, db, provider) {
  const email = `${provider}-demo@vault.local`;
  let user = db.users.find((u) => u.email === email);
  if (!user) {
    user = createUserRecord(email, crypto.randomBytes(18).toString("base64") + "Aa1!", `${provider[0].toUpperCase() + provider.slice(1)} Demo`, "user", true);
    user.oauthProvider = `${provider}-demo`;
    db.users.push(user);
  }
  audit(db, user.id, "oauth", `Demo ${provider} OAuth login`);
  writeDb(db);
  res.writeHead(302, { Location: `/?token=${signJwt({ sub: user.id, role: user.role })}` });
  res.end();
}

async function githubCallback(req, res, db) {
  try {
    if (!process.env.GITHUB_CLIENT_ID || !process.env.GITHUB_CLIENT_SECRET) return send(res, 400, { error: "GitHub OAuth credentials are not configured." });
    const params = new URL(req.url, origin(req)).searchParams;
    const code = params.get("code");
    const state = readOAuthState(params.get("state"));
    if (!state) return sendHtml(res, 400, oauthSimplePage("Invalid OAuth state", "Start OAuth again from the login page."));
    if (!code) return sendHtml(res, 400, oauthSimplePage("Missing OAuth code", "GitHub did not return an authorization code. Start again from the login page."));
    const tokenResponse = await requestJson("https://github.com/login/oauth/access_token", { method: "POST" }, {
      client_id: process.env.GITHUB_CLIENT_ID,
      client_secret: process.env.GITHUB_CLIENT_SECRET,
      code,
      redirect_uri: githubCallbackUrl(req),
    });
    if (!tokenResponse.access_token) return sendHtml(res, 401, oauthSimplePage("GitHub OAuth failed", escapeHtml(tokenResponse.error_description || tokenResponse.error || "GitHub did not return an access token.")));
    const profile = await requestJson("https://api.github.com/user", { headers: { Authorization: `Bearer ${tokenResponse.access_token}` } });
    const emails = await requestJson("https://api.github.com/user/emails", { headers: { Authorization: `Bearer ${tokenResponse.access_token}` } }).catch(() => []);
    const primary = Array.isArray(emails) ? emails.find((mail) => mail.primary && mail.verified) || emails.find((mail) => mail.verified) : null;
    const email = (primary?.email || profile.email || `${profile.login}@github.local`).toLowerCase();
    if (state.selectedEmail && email !== state.selectedEmail) return sendHtml(res, 403, oauthSimplePage("GitHub account mismatch", `You selected ${escapeHtml(state.selectedEmail)}, but GitHub returned ${escapeHtml(email)}. Choose the matching GitHub account.`));
    finishOAuth(res, db, email, profile.name || profile.login || "GitHub User", "github");
  } catch (error) {
    sendHtml(res, 500, oauthSimplePage("GitHub connection failed", `The app could not complete GitHub OAuth: ${escapeHtml(error.message || "Unknown error")}`));
  }
}

async function googleCallback(req, res, db) {
  if (!process.env.GOOGLE_CLIENT_ID || !process.env.GOOGLE_CLIENT_SECRET) return send(res, 400, { error: "Google OAuth credentials are not configured." });
  const params = new URL(req.url, origin(req)).searchParams;
  const code = params.get("code");
  const state = readOAuthState(params.get("state"));
  if (!state) return sendHtml(res, 400, oauthSimplePage("Invalid OAuth state", "Start OAuth again from the login page."));
  if (!code) return send(res, 400, { error: "Missing OAuth code" });
  const tokenResponse = await requestJson("https://oauth2.googleapis.com/token", { method: "POST" }, {
    client_id: process.env.GOOGLE_CLIENT_ID,
    client_secret: process.env.GOOGLE_CLIENT_SECRET,
    code,
    redirect_uri: googleCallbackUrl(req),
    grant_type: "authorization_code",
  });
  if (!tokenResponse.access_token) return send(res, 401, { error: "Google OAuth failed" });
  const profile = await requestJson("https://www.googleapis.com/oauth2/v2/userinfo", { headers: { Authorization: `Bearer ${tokenResponse.access_token}` } });
  finishOAuth(res, db, String(profile.email || `${profile.id}@google.local`).toLowerCase(), profile.name || "Google User", "google");
}

function finishOAuth(res, db, email, name, provider) {
  let user = db.users.find((u) => u.email === email);
  if (!user) {
    const pendingId = b64url(crypto.randomBytes(18));
    pendingOAuth.set(pendingId, { email, name, provider, createdAt: Date.now() });
    return sendHtml(res, 200, oauthRolePage(pendingId, email, name, provider));
  }
  user.name = user.name || name;
  user.oauthProvider = provider;
  audit(db, user.id, "oauth", `${provider} OAuth login`);
  writeDb(db);
  res.writeHead(302, { Location: `/?token=${signJwt({ sub: user.id, role: user.role })}` });
  res.end();
}

async function completeOAuthRegistration(req, res, db) {
  const params = new URL(req.url, origin(req)).searchParams;
  const body = req.method === "GET"
    ? { pendingId: params.get("pendingId"), role: params.get("role") }
    : await readJson(req);
  const pending = pendingOAuth.get(body.pendingId);
  if (!pending || Date.now() - pending.createdAt > 10 * 60 * 1000) {
    if (req.method === "GET") return sendHtml(res, 400, oauthSimplePage("OAuth registration expired", "Start OAuth again from the login page."));
    return send(res, 400, { error: "OAuth registration expired. Start again." });
  }
  if (db.users.some((u) => u.email === pending.email)) {
    if (req.method === "GET") return sendHtml(res, 409, oauthSimplePage("Account already exists", "Login again with the same OAuth account."));
    return send(res, 409, { error: "Account already exists. Login again." });
  }
  const role = ["admin", "manager", "user"].includes(body.role) ? body.role : "user";
  const user = createUserRecord(pending.email, crypto.randomBytes(18).toString("base64") + "Aa1!", pending.name || pending.email, role, true);
  user.oauthProvider = pending.provider;
  user.twoFactorEnabled = false;
  db.users.push(user);
  audit(db, user.id, "oauth-register", `Created ${pending.provider} OAuth account with ${role} role`);
  writeDb(db);
  pendingOAuth.delete(body.pendingId);
  if (req.method === "GET") {
    res.writeHead(302, { Location: `/?token=${signJwt({ sub: user.id, role: user.role })}` });
    return res.end();
  }
  send(res, 200, publicSession(user, signJwt({ sub: user.id, role: user.role })));
}

function oauthRolePage(pendingId, email, name, provider) {
  const label = provider[0].toUpperCase() + provider.slice(1);
  const link = (role) => `/api/oauth/complete?pendingId=${encodeURIComponent(pendingId)}&role=${role}`;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Complete OAuth Registration</title><style>*{box-sizing:border-box}body{margin:0;font-family:Segoe UI,system-ui,sans-serif;background:linear-gradient(135deg,#eef3f8,#f8fbff);color:#111827;display:grid;min-height:100vh;place-items:center;padding:24px}.box{width:min(760px,100%);background:white;border:1px solid #d8e1ec;border-radius:8px;padding:30px;box-shadow:0 22px 60px rgba(16,24,40,.14)}.eyebrow{display:inline-flex;border:1px solid #c7dbee;border-radius:999px;padding:5px 10px;color:#0b416f;background:#edf6ff;font-size:12px;font-weight:900;text-transform:uppercase}h1{margin:10px 0 10px;font-size:32px}.account{color:#667085;line-height:1.6;margin:0 0 22px}.account strong{color:#344054}.roles{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:18px 0}.role{display:block;text-decoration:none;border:1px solid #d8e1ec;background:#f8fbff;border-radius:8px;padding:16px;text-align:left;color:#111827}.role:hover,.role:focus{border-color:#1167b1;background:#eaf4ff;box-shadow:inset 4px 0 0 #1167b1;outline:none}.role strong{display:block;font-size:18px;margin-bottom:6px}.role span{display:block;color:#667085;font-size:13px;line-height:1.45;margin-bottom:14px}.role em{display:block;font-style:normal;text-align:center;background:#1167b1;color:white;border-radius:8px;padding:10px 12px;font-weight:900}.hint{font-size:13px;color:#667085;line-height:1.55}@media(max-width:680px){.roles{grid-template-columns:1fr}.box{padding:22px}h1{font-size:26px}}</style></head><body><section class="box"><span class="eyebrow">${label} OAuth</span><h1>Choose account role</h1><p class="account">${escapeHtml(name || email)}<br><strong>${escapeHtml(email)}</strong></p><div class="roles"><a class="role" href="${link("user")}"><strong>User</strong><span>Upload and manage own documents.</span><em>Create as User</em></a><a class="role" href="${link("manager")}"><strong>Manager</strong><span>Review and verify documents.</span><em>Create as Manager</em></a><a class="role" href="${link("admin")}"><strong>Admin</strong><span>Manage users and roles.</span><em>Create as Admin</em></a></div><p class="hint">For the project demo you can choose a role here. In production, only admins should assign elevated roles.</p></section></body></html>`;
}

function oauthNotAllowedPage(email, provider) {
  const label = provider[0].toUpperCase() + provider.slice(1);
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>OAuth account not authorized</title><style>body{margin:0;font-family:Segoe UI,system-ui,sans-serif;background:#eef4fb;color:#17202a;display:grid;min-height:100vh;place-items:center}.box{width:min(560px,92vw);background:white;border:1px solid #d8dee8;border-radius:8px;padding:28px;box-shadow:0 16px 40px rgba(16,24,40,.12)}h1{margin:0 0 10px;font-size:28px}p{color:#667085;line-height:1.6}code{background:#eef4fb;padding:2px 6px;border-radius:5px}a{display:inline-block;background:#0b6bcb;color:white;text-decoration:none;font-weight:800;border-radius:7px;padding:12px 16px;margin-top:10px}</style></head><body><section class="box"><h1>${label} account is not allowed</h1><p>The ${label} email <code>${email}</code> is not registered in Secure Document Vault. Register first using the same email, or ask the admin to create your user account.</p><a href="/">Back to login</a></section></body></html>`;
}

function me(req, res, user) {
  send(res, 200, publicSession(user, null, false));
}

async function setup2fa(req, res, user) {
  const otpauth = `otpauth://totp/SecureVault:${encodeURIComponent(user.email)}?secret=${user.twoFactorSecret}&issuer=SecureVault`;
  const qrDataUrl = QRCode
    ? await QRCode.toDataURL(otpauth, { margin: 2, width: 220 })
    : `https://api.qrserver.com/v1/create-qr-code/?size=220x220&data=${encodeURIComponent(otpauth)}`;
  send(res, 200, { secret: user.twoFactorSecret, currentDemoCode: totp(user.twoFactorSecret), qrDataUrl, otpauth });
}

async function enable2fa(req, res, db, user) {
  const body = await readJson(req);
  if (!verifyTotp(user.twoFactorSecret, body.otp)) return send(res, 400, { error: "Invalid 2FA code" });
  user.twoFactorEnabled = true;
  audit(db, user.id, "2fa", "Enabled two-factor authentication");
  writeDb(db);
  send(res, 200, { ok: true });
}

function disable2fa(req, res, db, user) {
  user.twoFactorEnabled = false;
  user.twoFactorSecret = base32(crypto.randomBytes(20));
  audit(db, user.id, "2fa", "Disabled two-factor authentication");
  writeDb(db);
  send(res, 200, { ok: true });
}

module.exports = {
  registration2fa,
  register,
  login,
  mitmDemoLogin,
  login2faQr,
  completeOAuthRegistration,
  logout,
  startGithubOAuth,
  startGoogleOAuth,
  demoOAuth,
  githubCallback,
  googleCallback,
  me,
  setup2fa,
  enable2fa,
  disable2fa,
};

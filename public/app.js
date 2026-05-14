const app = document.querySelector("#app");
let token = localStorage.getItem("vault_token") || "";
let me = null;
let view = "dashboard";
let docs = [];
let users = [];
let audit = [];

const api = async (path, options = {}) => {
  const res = await fetch(path, {
    ...options,
    headers: {
      ...(options.headers || {}),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
  });
  const type = res.headers.get("content-type") || "";
  const data = type.includes("application/json") ? await res.json() : await res.text();
  if (!res.ok && res.status !== 202) throw new Error(data.error || data || "Request failed");
  return data;
};

function installTokenFromUrl() {
  const params = new URLSearchParams(location.search);
  if (params.get("token")) {
    token = params.get("token");
    localStorage.setItem("vault_token", token);
    history.replaceState({}, "", "/");
  }
}

async function boot() {
  installTokenFromUrl();
  if (!token) return renderAuth("login");
  try {
    const session = await api("/api/me");
    me = session.user;
    await loadData();
    renderApp();
  } catch {
    localStorage.removeItem("vault_token");
    token = "";
    renderAuth("login");
  }
}

async function loadData() {
  docs = await api("/api/documents");
  if (me?.role === "admin") users = await api("/api/users");
  if (["admin", "manager"].includes(me?.role)) audit = await api("/api/audit");
}

function renderAuth(mode) {
  const isLogin = mode === "login";
  app.innerHTML = `
    <section class="auth ${isLogin ? "auth-login" : "auth-register"}">
      <div class="auth-panel">
        <div class="brand"><div class="logo">SV</div><span>Secure Document Vault</span></div>
        <div class="auth-heading">
          <span class="eyebrow">${isLogin ? "Welcome back" : "Create secure access"}</span>
          <h1>${isLogin ? "Sign in to your vault" : "Register a protected vault account"}</h1>
          <p>${isLogin ? "Use your password and authenticator code to open your encrypted workspace." : "Choose your role, scan the authenticator QR, then use OTP on login."}</p>
        </div>
        <div class="tabs">
          <button class="${isLogin ? "active" : ""}" data-auth="login">Login</button>
          <button class="${!isLogin ? "active" : ""}" data-auth="register">Register</button>
        </div>
        <form class="form" id="authForm">
          <div class="auth-fields">
            ${!isLogin ? `<label>Name<input name="name" placeholder="Your name" required></label>` : ""}
            <label>Email<input name="email" type="text" placeholder="you@example.com" required></label>
            <label>Password<input name="password" type="password" placeholder="Minimum 10 chars" required></label>
            ${!isLogin ? roleField() : `<label id="otpBox" style="display:none">OTP from Google Authenticator<input name="otp" inputmode="numeric" placeholder="123456"></label>`}
            <div id="flash"></div>
            <button>${isLogin ? "Login securely" : "Create account with 2FA"}</button>
          </div>
          ${!isLogin ? registerFields() : ""}
          ${isLogin ? oauthButtons() : ""}
          ${isLogin ? `<p class="hint">Demo users: admin@vault.local / Admin@12345, manager@vault.local / Manager@12345, user@vault.local / User@12345</p>` : ""}
        </form>
      </div>
      <div class="auth-visual">
        <div class="auth-copy">
          <h1>Secure Document Vault</h1>
          <p>Upload confidential files, encrypt them before storage, sign every document hash, verify integrity, and control access through JWT, RBAC, OAuth, and 2FA.</p>
        </div>
      </div>
    </section>`;
  document.querySelectorAll("[data-auth]").forEach((btn) => btn.onclick = () => renderAuth(btn.dataset.auth));
  document.querySelector("#authForm").onsubmit = (event) => submitAuth(event, mode);
  if (!isLogin) setupRegistrationQr();
}

function roleField() {
  return `<label>Role
    <select name="role">
      <option value="user">User - upload and manage own documents</option>
      <option value="manager">Manager - review and verify documents</option>
      <option value="admin">Admin - manage users and roles</option>
    </select>
  </label>`;
}

function registerFields() {
  return `<section class="qr-panel register-qr">
    <div class="row between">
      <div>
        <strong>Two-Factor Authentication</strong>
        <p class="hint">Scan once now. The OTP is entered later on the login page.</p>
      </div>
      <button type="button" class="secondary" id="newRegisterQr">New QR</button>
    </div>
    <div id="registerQrBody" class="hint">Generating QR code...</div>
    <input type="hidden" name="twoFactorSecret" id="register2faSecret">
  </section>`;
}

function oauthButtons() {
  return `<a href="/api/oauth/github"><button type="button" class="secondary" style="width:100%">Continue with GitHub OAuth</button></a>
    <a href="/api/oauth/google"><button type="button" class="secondary" style="width:100%">Continue with Google OAuth</button></a>
    <p class="hint">OAuth opens the provider portal. The returned provider email must already exist in Secure Vault.</p>`;
}

async function setupRegistrationQr() {
  const box = document.querySelector("#registerQrBody");
  const secretInput = document.querySelector("#register2faSecret");
  try {
    const setup = await api("/api/register/2fa");
    secretInput.value = setup.secret;
    box.innerHTML = `
      <img alt="Registration 2FA QR code" src="${setup.qrDataUrl}" class="qr-img">
      <div class="qr-copy">
        <p>Open Google Authenticator and scan this code.</p>
        <p class="hint">Keep this authenticator entry. It is required for login.</p>
      </div>
      <label>Manual secret<input readonly value="${setup.secret}"></label>`;
  } catch (error) {
    box.innerHTML = `<div class="error">${error.message}</div>`;
  }
  document.querySelector("#newRegisterQr").onclick = setupRegistrationQr;
}

async function submitAuth(event, mode) {
  event.preventDefault();
  const form = new FormData(event.target);
  const body = Object.fromEntries(form.entries());
  try {
    const data = await api(mode === "login" ? "/api/login" : "/api/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    if (data.twoFactorRequired) {
      document.querySelector("#otpBox").style.display = "grid";
      return showLoginOtpHelp(body);
    }
    if (mode === "register") {
      flash(data.message || "Account created. Please login now.", true);
      setTimeout(() => renderAuth("login"), 900);
      return;
    }
    token = data.token;
    localStorage.setItem("vault_token", token);
    me = data.user;
    await loadData();
    renderApp();
  } catch (error) {
    flash(error.message);
  }
}

function showLoginOtpHelp(credentials) {
  const flashBox = document.querySelector("#flash");
  flashBox.innerHTML = `
    <div class="ok">Enter your OTP from Google Authenticator to finish login.</div>
    <button type="button" class="secondary" id="showLoginQr" style="width:100%;margin-top:10px">Show my QR again</button>
    <div id="loginQrBox" style="margin-top:12px"></div>`;
  document.querySelector("#showLoginQr").onclick = async () => {
    try {
      const setup = await api("/api/login/2fa-qr", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: credentials.email, password: credentials.password }),
      });
      document.querySelector("#loginQrBox").innerHTML = `
        <div class="qr-panel">
          <img alt="Login 2FA QR code" src="${setup.qrDataUrl}" class="qr-img">
          <p class="hint">Scan this QR code, then type the OTP in the login OTP field above.</p>
          <label>Manual secret<input readonly value="${setup.secret}"></label>
        </div>`;
    } catch (error) {
      document.querySelector("#loginQrBox").innerHTML = `<div class="error">${error.message}</div>`;
    }
  };
}

function renderApp() {
  app.innerHTML = `
    <section class="shell">
      <header class="topbar">
        <div class="brand" style="margin:0"><div class="logo">SV</div><span>Secure Vault</span></div>
        <div class="row"><span class="hint">${me.name} - ${me.role}</span><button class="secondary" id="logout">Logout</button></div>
      </header>
      <div class="workspace">
        <aside class="side"><nav class="nav">
          ${navButton("dashboard", "Documents")}
          ${navButton("upload", "Upload")}
          ${navButton("verify", "Integrity")}
          ${me.role === "admin" ? navButton("admin", "Admin Panel") : ""}
          ${navButton("security", "Security")}
        </nav></aside>
        <section class="content" id="content"></section>
      </div>
    </section>`;
  document.querySelectorAll("[data-view]").forEach((btn) => btn.onclick = () => { view = btn.dataset.view; renderApp(); });
  document.querySelector("#logout").onclick = logout;
  renderView();
}

function navButton(id, text) {
  return `<button data-view="${id}" class="${view === id ? "active" : ""}">${text}</button>`;
}

function renderView() {
  const target = document.querySelector("#content");
  if (view === "dashboard") return dashboard(target);
  if (view === "upload") return upload(target);
  if (view === "verify") return verify(target);
  if (view === "admin") return admin(target);
  if (view === "security") return security(target);
}

function dashboard(target) {
  const owned = docs.filter((d) => d.ownerId === me.id).length;
  target.innerHTML = `
    <div class="grid">
      <div>
        <h1>Uploaded Documents</h1>
        <p class="hint">View uploaded documents, inspect metadata, download, delete, verify integrity, and approve or reject pending documents.</p>
      </div>
      <div class="stats">
        ${stat("Documents", docs.length)}
        ${stat("My uploads", owned)}
        ${stat("Verified", docs.filter((d) => d.status === "verified").length)}
        ${stat("Pending", docs.filter((d) => d.status === "pending").length)}
      </div>
      <div class="card">
        <h2>Document Library</h2>
        ${docTable(docs)}
        <div id="docActionResult" style="margin-top:16px"></div>
      </div>
      ${["admin", "manager"].includes(me.role) ? `<div class="card"><h2>Audit Trail</h2>${auditList()}</div>` : ""}
    </div>`;
  bindDocButtons();
}

function stat(label, value) {
  return `<div class="card stat"><span class="hint">${label}</span><strong>${value}</strong></div>`;
}

function docTable(items) {
  if (!items.length) return `<p class="hint">No documents yet.</p>`;
  return `<table class="table">
    <thead><tr><th>Name</th><th>Owner</th><th>Status</th><th>Signature</th><th>SHA-256</th><th>Actions</th></tr></thead>
    <tbody>${items.map((d) => `<tr>
      <td><strong>${escapeHtml(d.originalName)}</strong><div class="hint">${d.mimeType} - ${formatSize(d.size)}</div></td>
      <td>${escapeHtml(d.ownerName)}</td>
      <td><span class="pill ${d.status}">${d.status}</span></td>
      <td><span class="pill ${d.signature ? "verified" : "pending"}">${d.signature ? "signed" : "unsigned"}</span></td>
      <td class="mono">${d.sha256}</td>
      <td><div class="row actions">
        <button class="secondary" data-viewdoc="${d.id}">View</button>
        <button class="secondary" data-meta="${d.id}">Metadata</button>
        <button class="secondary" data-download="${d.id}">Download</button>
        <button data-sign="${d.id}">${d.signature ? "Re-sign" : "Sign"}</button>
        <button data-check="${d.id}">Verify</button>
        ${(d.ownerId === me.id || me.role === "admin") ? `<button class="danger" data-delete="${d.id}">Delete</button>` : ""}
        ${["admin", "manager"].includes(me.role) && d.status === "pending" ? `<button data-review="${d.id}" data-status="verified">Approve</button><button class="secondary" data-review="${d.id}" data-status="rejected">Reject</button>` : ""}
      </div></td>
    </tr>`).join("")}</tbody>
  </table>`;
}

function upload(target) {
  target.innerHTML = `
    <div class="split">
      <div class="card">
        <h1>Upload Document</h1>
        <p class="hint">Accepted: PDF, TXT, PNG, JPG. Maximum 10MB. Invalid file types and large files are rejected by the server.</p>
        <form id="uploadForm" class="form">
          <label>Document<input id="fileInput" type="file" accept=".pdf,.txt,.png,.jpg,.jpeg" required></label>
          <div class="drop">Server process: validate file, AES-256-GCM encrypt, SHA-256 hash, then Sign stores an RSA signature.</div>
          <div id="flash"></div>
          <button>Encrypt and upload</button>
        </form>
      </div>
      <div class="card">
        <h2>Stored Security Data</h2>
        <p class="hint">The real file content is encrypted before storage. Metadata keeps the integrity and signature fields used for verification.</p>
        <pre class="mono">storage/encrypted/*.vault
db/database.db
db/vault-db.json
SHA-256 hash
RSA digital signature after Sign
AES-256-GCM IV and auth tag</pre>
      </div>
    </div>`;
  document.querySelector("#uploadForm").onsubmit = uploadFile;
}

async function uploadFile(event) {
  event.preventDefault();
  const file = document.querySelector("#fileInput").files[0];
  try {
    await api("/api/documents", {
      method: "POST",
      headers: { "Content-Type": file.type || "application/octet-stream", "X-File-Name": encodeURIComponent(file.name) },
      body: file,
    });
    await loadData();
    view = "dashboard";
    renderApp();
  } catch (error) {
    flash(error.message);
  }
}

function verify(target) {
  target.innerHTML = `
    <div class="card">
      <h1>Integrity Verification</h1>
      <p class="hint">Choose a document. The server decrypts it in memory, recomputes SHA-256, and verifies the stored RSA signature.</p>
      ${docTable(docs)}
      <div id="verifyResult" style="margin-top:16px"></div>
    </div>`;
  bindDocButtons();
}

function admin(target) {
  target.innerHTML = `
    <div class="grid">
      <div><h1>Admin Panel</h1><p class="hint">Manage users, roles, and RBAC permissions.</p></div>
      <div class="card">
        <h2>Users</h2>
        <table class="table"><thead><tr><th>User</th><th>Role</th><th>2FA</th><th>OAuth</th></tr></thead>
        <tbody>${users.map((u) => `<tr>
          <td><strong>${escapeHtml(u.name)}</strong><div class="hint">${escapeHtml(u.email)}</div></td>
          <td><select data-role="${u.id}">
            ${["admin", "manager", "user"].map((r) => `<option ${u.role === r ? "selected" : ""}>${r}</option>`).join("")}
          </select></td>
          <td>${u.twoFactorEnabled ? "Enabled" : "Off"}</td>
          <td>${u.oauthProvider || "Local"}</td>
        </tr>`).join("")}</tbody></table>
      </div>
    </div>`;
  document.querySelectorAll("[data-role]").forEach((select) => {
    select.onchange = async () => {
      const updated = await api(`/api/users/${select.dataset.role}`, { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ role: select.value }) });
      if (updated.id === me.id) {
        me = updated;
        view = "dashboard";
      }
      await loadData();
      renderApp();
    };
  });
}

function security(target) {
  target.innerHTML = `
    <div class="split">
      <div class="card">
        <h1>Two-Factor Authentication</h1>
        <p class="hint">New local accounts scan the QR code during registration. Login then requires the OTP from Google Authenticator.</p>
        <p>Status: <strong>${me.twoFactorEnabled ? "Enabled" : "Disabled"}</strong></p>
        ${me.twoFactorEnabled ? `<button id="disable2fa" class="danger">Disable 2FA</button>` : `<p class="hint">Create a new account from Register to activate QR-based 2FA.</p>`}
      </div>
      <div class="card">
        <h2>HTTPS and MITM demo</h2>
        <p class="hint">Use HTTPS for the real app. HTTP is also started only to capture plain-text traffic in Wireshark for the report.</p>
        <pre class="mono">HTTPS: https://localhost:3443
HTTP demo: http://localhost:3080</pre>
      </div>
    </div>`;
  const disable = document.querySelector("#disable2fa");
  if (disable) disable.onclick = async () => {
    await api("/api/2fa/disable", { method: "POST" });
    me.twoFactorEnabled = false;
    renderApp();
  };
}

function bindDocButtons() {
  document.querySelectorAll("[data-viewdoc]").forEach((btn) => btn.onclick = () => {
    window.open(`/api/documents/${btn.dataset.viewdoc}/view?token=${encodeURIComponent(token)}`, "_blank");
  });
  document.querySelectorAll("[data-meta]").forEach((btn) => btn.onclick = async () => {
    const doc = await api(`/api/documents/${btn.dataset.meta}`);
    showMetadata(doc);
  });
  document.querySelectorAll("[data-download]").forEach((btn) => btn.onclick = () => {
    location.href = `/api/documents/${btn.dataset.download}/download?token=${encodeURIComponent(token)}`;
  });
  document.querySelectorAll("[data-sign]").forEach((btn) => btn.onclick = async () => {
    const originalText = btn.textContent;
    try {
      btn.disabled = true;
      btn.textContent = "Signing...";
      const doc = await api(`/api/documents/${btn.dataset.sign}/sign`, { method: "POST" });
      await loadData();
      const box = actionResultBox();
      if (box) {
        box.innerHTML = `<div class="action-result">
          <strong>Document signed successfully</strong>
          <p>A new RSA-SHA256 digital signature was generated from the SHA-256 hash and stored in the document record.</p>
          <p class="mono">Stored field: documents.signature</p>
          <p class="mono">Signature preview: ${escapeHtml(doc.signature.slice(0, 80))}...</p>
          <p class="mono">Signed by: ${escapeHtml(doc.signedBy || "-")}</p>
        </div>`;
      }
      showMetadata(doc);
    } catch (error) {
      const box = actionResultBox();
      if (box) box.innerHTML = `<div class="error">${escapeHtml(error.message)}</div>`;
    } finally {
      btn.disabled = false;
      btn.textContent = originalText;
    }
  });
  document.querySelectorAll("[data-check]").forEach((btn) => btn.onclick = async () => {
    const originalText = btn.textContent;
    try {
      btn.disabled = true;
      btn.textContent = "Verifying...";
      const result = await api(`/api/documents/${btn.dataset.check}/verify`, { method: "POST" });
      const box = actionResultBox();
      if (box) box.innerHTML = `<div class="action-result"><strong>${result.integrityOk ? "Valid document" : "Tampering detected"}</strong>
        <p>Verify does not create a signature. It reads the stored signature and checks it against the current file hash.</p>
        <p>Stored signature: ${result.signatureOk ? "valid" : "invalid"}</p>
        <p class="mono">Expected: ${result.expectedSha256}</p>
        <p class="mono">Actual: ${result.actualSha256}</p></div>`;
    } catch (error) {
      const box = actionResultBox();
      if (box) box.innerHTML = `<div class="error">${escapeHtml(error.message)}</div>`;
    } finally {
      btn.disabled = false;
      btn.textContent = originalText;
    }
  });
  document.querySelectorAll("[data-delete]").forEach((btn) => btn.onclick = async () => {
    await api(`/api/documents/${btn.dataset.delete}`, { method: "DELETE" });
    await loadData();
    renderApp();
  });
  document.querySelectorAll("[data-review]").forEach((btn) => btn.onclick = async () => {
    await api(`/api/documents/${btn.dataset.review}/review`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ status: btn.dataset.status }) });
    await loadData();
    renderApp();
  });
}

function actionResultBox() {
  return document.querySelector("#docActionResult") || document.querySelector("#verifyResult") || document.querySelector("#flash");
}

function showMetadata(doc) {
  const old = document.querySelector("#modal");
  if (old) old.remove();
  const modal = document.createElement("div");
  modal.id = "modal";
  modal.className = "modal";
  modal.innerHTML = `
    <div class="modal-box">
      <div class="row between">
        <h2>Document Metadata</h2>
        <button class="secondary" id="closeModal">Close</button>
      </div>
      <table class="table metadata-table"><tbody>
        ${metaRow("Name", doc.originalName)}
        ${metaRow("Owner", doc.ownerName)}
        ${metaRow("MIME type", doc.mimeType)}
        ${metaRow("Size", formatSize(doc.size))}
        ${metaRow("Status", doc.status)}
        ${metaRow("Uploaded at", new Date(doc.uploadedAt).toLocaleString())}
        ${metaRow("SHA-256 hash", doc.sha256)}
        ${metaRow("Encryption algorithm", doc.encryptionAlgorithm || "AES-256-GCM")}
        ${metaRow("Hash algorithm", doc.hashAlgorithm || "SHA-256")}
        ${metaRow("Signature algorithm", doc.signatureAlgorithm || "RSA-SHA256")}
        ${metaRow("Digital signature", doc.signature || "Not signed yet")}
        ${metaRow("Signed by", doc.signedBy || "Not signed yet")}
        ${metaRow("Signed at", doc.signedAt ? new Date(doc.signedAt).toLocaleString() : "Not signed yet")}
        ${metaRow("AES-GCM IV", doc.iv)}
        ${metaRow("AES-GCM auth tag", doc.tag)}
      </tbody></table>
    </div>`;
  document.body.appendChild(modal);
  document.querySelector("#closeModal").onclick = () => modal.remove();
}

function metaRow(label, value) {
  return `<tr><th>${label}</th><td class="mono">${escapeHtml(value || "-")}</td></tr>`;
}

async function logout() {
  await api("/api/logout", { method: "POST" }).catch(() => {});
  localStorage.removeItem("vault_token");
  token = "";
  me = null;
  renderAuth("login");
}

function auditList() {
  if (!audit.length) return `<p class="hint">No audit events.</p>`;
  return `<table class="table"><tbody>${audit.slice(0, 8).map((a) => `<tr><td>${a.action}</td><td>${escapeHtml(a.details)}</td><td class="hint">${new Date(a.at).toLocaleString()}</td></tr>`).join("")}</tbody></table>`;
}

function flash(message, ok = false) {
  const el = document.querySelector("#flash");
  if (el) el.innerHTML = `<div class="${ok ? "ok" : "error"}">${message}</div>`;
}

function formatSize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

function escapeHtml(text) {
  return String(text).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#039;" }[c]));
}

boot();

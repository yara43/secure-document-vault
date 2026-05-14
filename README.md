# Secure Document Vault System

Secure Document Vault is a complete web-based final project demo for authentication, authorization, encryption, integrity verification, and HTTPS communication.

## Features

- Registration and login
- Secure password hashing with `bcrypt`
- Password policy enforcement
- JWT authentication
- GitHub OAuth entry point with classroom demo fallback
- Two-Factor Authentication using TOTP
- Role-Based Access Control: Admin, Manager, User
- Document upload, list, download, delete, metadata viewing
- File type and size validation
- AES-256-GCM document encryption before storage
- SHA-256 document hashes
- RSA digital signatures for document hashes
- Integrity verification after upload
- HTTPS with local self-signed certificate
- HTTP endpoint for Wireshark MITM comparison
- Admin panel and manager document review workflow

## Requirements

- Node.js 18 or newer
- OpenSSL available in PATH for first-time local certificate generation

Install dependencies once before running:

```bash
npm install
```

## Run

```bash
node server.js
```

Open:

- HTTPS app: `https://localhost:3443`
- HTTP Wireshark demo: `http://localhost:3080`

The browser will warn about the self-signed local certificate. Accept it for the demo.

## Demo Accounts

| Role | Email | Password |
| --- | --- | --- |
| Admin | `admin@vault.local` | `Admin@12345` |
| Manager | `manager@vault.local` | `Manager@12345` |
| User | `user@vault.local` | `User@12345` |

## Password Policy

Passwords must be at least 10 characters and include:

- Uppercase letter
- Lowercase letter
- Number
- Symbol

## Roles

- Admin: manage users and roles, delete any document, view audit logs.
- Manager: review and verify uploaded documents.
- User: upload, download, verify, and delete their own documents.

## Storage

Uploaded documents are encrypted and stored under:

```text
storage/encrypted/
```

The JSON database is stored at:

```text
db/vault-db.json
```

A SQLite viewer-friendly copy is generated at:

```text
db/database.db
```

The database schema equivalent is provided in:

```text
db/schema.sql
```

Open [db/README.md](db/README.md) for a short explanation of how to inspect the database and prove that passwords are stored as hashes, not plain text.

## Backend Code Structure

The backend is split into clear layers instead of one large file:

```text
server.js                         Starts HTTP/HTTPS servers
src/config/appConfig.js           Ports, paths, limits, secrets
src/routes/apiRoutes.js           API routing table
src/routes/staticRoutes.js        Frontend static file serving
src/controllers/authController.js Login, register, OAuth, 2FA
src/controllers/documentController.js Upload, download, sign, verify, review
src/controllers/adminController.js Users, roles, audit logs
src/middleware/authMiddleware.js  JWT authentication and role checks
src/middleware/rbac.js            Document access rules
src/services/authService.js       Password hashing, JWT, TOTP
src/services/cryptoService.js     AES encryption, SHA-256, RSA signatures
src/services/databaseService.js   JSON database read/write and seed users
src/services/certificateService.js HTTPS certificate setup
src/utils/http.js                 Request/response helpers
src/utils/viewModels.js           Safe API response objects
```

Important explanation for the demo:

- Routes receive the request.
- Middleware checks JWT and roles.
- Controllers handle the business action.
- Services perform security work such as hashing, encryption, signatures, and database access.

## OAuth

The GitHub and Google OAuth buttons use real OAuth. Demo OAuth has been removed.

OAuth opens the real GitHub or Google provider portal. If the returned provider email already exists in the `users` table, the stored role is used. If it is a first-time OAuth login, the app shows a role-selection page before creating the OAuth account.

Note: Google shows an account chooser. GitHub does not provide the same chooser in OAuth when the browser is already signed in; it uses the active GitHub session. To choose another GitHub account, sign out of GitHub or use an Incognito browser window.

Create a `.env` file in the project root using `.env.example` as a template:

```bash
GITHUB_CLIENT_ID=...
GITHUB_CLIENT_SECRET=...
GOOGLE_CLIENT_ID=...
GOOGLE_CLIENT_SECRET=...
JWT_SECRET=change-this-jwt-secret
DATA_KEY=change-this-data-encryption-key
```

After adding the keys, restart:

```bash
node server.js
```

For a production GitHub OAuth implementation, create a GitHub OAuth app and set:

```bash
GITHUB_CLIENT_ID=...
GITHUB_CLIENT_SECRET=...
```

Callback URL for GitHub OAuth app:

```text
https://localhost:3443/api/oauth/github/callback
```

For Google OAuth, create a Google OAuth client and set:

```bash
GOOGLE_CLIENT_ID=...
GOOGLE_CLIENT_SECRET=...
```

Callback URL for Google OAuth client:

```text
https://localhost:3443/api/oauth/google/callback
```

## Two-Factor Authentication

Open Register and scan the QR code with Google Authenticator. The register page does not ask for OTP. After registration, the Login page asks for the OTP code.

If a user created an account but forgot to scan the QR code, the Login page shows `Show my QR again` after the correct email and password are entered.

## Document Workflow

The Documents page supports every required document operation:

- Upload documents
- View uploaded documents
- Download documents
- Delete documents
- View document metadata
- Validate file type and size
- Encrypt documents before storage using AES-256-GCM
- Generate SHA-256 hashes
- Digitally sign document hashes automatically during upload using RSA
- Re-sign document hashes using RSA from the Sign/Re-sign button
- Store the generated signature in the document metadata/database
- Verify whether a document was modified after upload using the Verify button

## Wireshark Demo

Follow the steps in:

```text
docs/WIRESHARK_DEMO.md
```

Capture `tcp.port == 3080` to show readable HTTP login data, then capture `tcp.port == 3443` to show encrypted TLS traffic.

Use these demo pages:

```text
http://localhost:3080/mitm.html
https://localhost:3443/mitm.html
```

## Project Structure

```text
server.js              Backend, API, HTTPS, auth, crypto
public/index.html      Web UI entry
public/style.css       UI styling
public/app.js          Frontend application
db/schema.sql          Database script
docs/WIRESHARK_DEMO.md Wireshark report guide
storage/encrypted/     Encrypted uploaded documents
certs/                 Local HTTPS certificates
```

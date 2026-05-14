import json
import sqlite3
import sys
from pathlib import Path

json_path = Path(sys.argv[1])
sqlite_path = Path(sys.argv[2])
sqlite_path.parent.mkdir(parents=True, exist_ok=True)

data = json.loads(json_path.read_text(encoding="utf-8"))

conn = sqlite3.connect(sqlite_path)
cur = conn.cursor()

cur.executescript(
    """
    DROP TABLE IF EXISTS users;
    DROP TABLE IF EXISTS documents;
    DROP TABLE IF EXISTS audit_log;

    CREATE TABLE users (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,
      salt TEXT NOT NULL,
      role TEXT NOT NULL,
      two_factor_enabled INTEGER NOT NULL,
      two_factor_secret TEXT,
      oauth_provider TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE documents (
      id TEXT PRIMARY KEY,
      owner_id TEXT NOT NULL,
      owner_name TEXT NOT NULL,
      original_name TEXT NOT NULL,
      mime_type TEXT NOT NULL,
      size INTEGER NOT NULL,
      sha256 TEXT NOT NULL,
      signature TEXT,
      encryption_algorithm TEXT,
      hash_algorithm TEXT,
      signature_algorithm TEXT,
      signed_by TEXT,
      signed_at TEXT,
      iv TEXT NOT NULL,
      tag TEXT NOT NULL,
      storage_path TEXT NOT NULL,
      status TEXT NOT NULL,
      reviewed_by TEXT,
      uploaded_at TEXT NOT NULL
    );

    CREATE TABLE audit_log (
      id TEXT PRIMARY KEY,
      user_id TEXT,
      action TEXT NOT NULL,
      details TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
    """
)

for user in data.get("users", []):
    cur.execute(
        """
        INSERT INTO users (
          id, name, email, password, salt, role, two_factor_enabled,
          two_factor_secret, oauth_provider, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            user.get("id"),
            user.get("name"),
            user.get("email"),
            user.get("passwordHash"),
            user.get("salt"),
            user.get("role"),
            1 if user.get("twoFactorEnabled") else 0,
            user.get("twoFactorSecret"),
            user.get("oauthProvider"),
            user.get("createdAt"),
        ),
    )

for doc in data.get("documents", []):
    cur.execute(
        """
        INSERT INTO documents (
          id, owner_id, owner_name, original_name, mime_type, size,
          sha256, signature, encryption_algorithm, hash_algorithm, signature_algorithm,
          signed_by, signed_at, iv, tag, storage_path, status, reviewed_by, uploaded_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            doc.get("id"),
            doc.get("ownerId"),
            doc.get("ownerName"),
            doc.get("originalName"),
            doc.get("mimeType"),
            doc.get("size"),
            doc.get("sha256"),
            doc.get("signature"),
            doc.get("encryptionAlgorithm"),
            doc.get("hashAlgorithm"),
            doc.get("signatureAlgorithm"),
            doc.get("signedBy"),
            doc.get("signedAt"),
            doc.get("iv"),
            doc.get("tag"),
            doc.get("storagePath"),
            doc.get("status"),
            doc.get("reviewedBy"),
            doc.get("uploadedAt"),
        ),
    )

for event in data.get("audit", []):
    cur.execute(
        "INSERT INTO audit_log (id, user_id, action, details, created_at) VALUES (?, ?, ?, ?, ?)",
        (event.get("id"), event.get("userId"), event.get("action"), event.get("details"), event.get("at")),
    )

conn.commit()
conn.close()

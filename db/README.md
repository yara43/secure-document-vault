# Database Files

The project keeps a JSON database for the running app and also creates a real SQLite database file for inspection in database viewers like the screenshot.

SQLite database file:

```text
db/database.db
```

Open `db/database.db` with a SQLite viewer extension. You will see tables such as:

- `users`
- `documents`
- `audit_log`

Main database file:

```text
db/vault-db.json
```

Open it with VS Code, Notepad, or any text editor. You will see:

- `users`: registered users and roles
- `documents`: document metadata, hashes, signatures, IVs, and encrypted storage paths
- `audit`: login/upload/verify/admin events
- `signingPrivateKey` and `signingPublicKey`: RSA keys used for document signatures

Passwords are not stored in plain text. New accounts use bcrypt password hashes. In SQLite, the `users.password` column contains the password hash. In JSON, each user record contains:

```json
"salt": "...",
"passwordHash": "..."
```

You should not see the real password, for example `Admin@12345`, stored anywhere in the database.

The SQL design script is:

```text
db/schema.sql
```

The encrypted files themselves are stored here:

```text
storage/encrypted/
```

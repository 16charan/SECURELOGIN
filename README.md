# SECURE-LOGIN

Secure-Login is a FastAPI identity-provider demo with biometric enrollment/login, OAuth 2.0 authorization-code flow, and three separate integrated demo applications.

## Windows setup

Install Python 3.11, Git, and Git LFS first. Then use PowerShell:

```powershell
git lfs install
git clone https://github.com/16charan/SECURELOGIN.git
cd SECURELOGIN
git lfs pull
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
```

Edit `.env` and set a private, persistent `SECRET_KEY`. Generate one with:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Set `ADMIN_BOOTSTRAP_PASSWORD` before the first run if you want to choose the initial admin password. If it is unset in development, Secure-Login generates and prints a one-time password when it creates a new local admin account. Existing users and password hashes are not overwritten.
Demo OAuth client secrets are generated for each process by default and synchronized with the local database at startup. Set the corresponding `DEMO_*_CLIENT_SECRET` values in `.env` only when stable demo credentials are needed across restarts.

The first admin login uses `admin@securelogin.io` and either the `ADMIN_BOOTSTRAP_PASSWORD` you configured or the one-time password printed during the first startup. Keep `.env` private and do not share the password.

Start the application:

```powershell
python run.py
```

Open the identity provider and integrated portals:

- Secure-Login: <http://127.0.0.1:8000/>
- Admin Console (admin login required): <http://127.0.0.1:8000/secure-admin-panel>
- Student Portal: <http://127.0.0.1:8000/demo/student>
- Employee Portal: <http://127.0.0.1:8000/demo/employee>
- Digital Vault: <http://127.0.0.1:8000/demo/vault>
- OpenID Connect discovery: <http://127.0.0.1:8000/.well-known/openid-configuration>

The three portal routes are served by the main application. Optional standalone demo servers on ports 8001-8003 start only when explicitly requested with `python run.py --standalone-demos`.

## Authentication and integrations

The integrated portals use registered callback URLs and the OAuth authorization-code flow with unpredictable `state`, OIDC `nonce`, and PKCE `S256`. The portal callback validates the state transaction, exchanges the one-time authorization code, verifies the signed ID token's issuer, audience, expiration, and nonce, and creates an application-specific, database-backed session. Portal cookies are HTTP-only, scoped to their portal path, and expire after eight hours. Logging out of one portal invalidates only that portal's session.

For a new integration, register the application in the developer portal and use its registered redirect URI, client ID, and server-side client secret. Never put client secrets, passwords, biometric images, embeddings, or access tokens in browser code or URL parameters. Configure exact trusted CORS origins only when browser-based cross-origin API access is needed.

The OAuth server accepts only the supported `openid`, `profile`, `email`, and `biometric` scopes and returns claims according to the granted scopes. Access tokens are short-lived and checked against the token database; refresh tokens are client-bound and rotated when used. ID tokens are signed with the registered client's secret (HS256), so only that backend should verify them. YuNet and SFace model files remain in `app/biometrics/models/`.

## Demo applications

- **Student Portal:** separate academic dashboard with clearly labeled sample courses, grades, attendance, activities, and deadlines.
- **Employee Portal:** separate corporate dashboard with illustrative attendance, tasks, leave balance, meetings, and an account-scoped demo leave-request form.
- **Digital Vault:** per-user private document list with upload and download routes. The demo accepts PDF, PNG, JPEG, and UTF-8 text files up to 5 MB. Files are stored outside `static/`, downloads require the owning user's active vault session, and upload content is checked against its file extension.

Vault storage is intentionally a local demonstration, not production document security: files are not encrypted at rest and are not malware-scanned. Do not upload sensitive files. A production deployment should use encrypted object storage, malware scanning, key management, retention policies, and durable audit logging.

## Database and migration notes

The default SQLite database is `secure_login.db` in the project working directory. Back it up before deployment or schema changes. Startup uses SQLAlchemy `create_all`, which creates missing tables (including the portal-session, PKCE, and vault-document tables) without deleting existing rows. It does not alter existing table columns; use a versioned migration system before future column changes.

Private vault files are stored under `secure_vault_storage/`, outside the static web root. Back up or remove this directory separately from the database. Do not distribute a live database or `.env` file.

## Tests

Run the test suite from the project directory. Tests use an in-memory SQLite database by default; set `DATABASE_URL` explicitly only when you intend to use another test database.

```powershell
python -m unittest discover -s .\tests -v
```

The tests cover demo routing, authorization-code state/PKCE flow, portal session isolation, owner-only vault downloads, admin access control, and biometric enrollment/authentication behavior.

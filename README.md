# SECURE-LOGIN

**Authors:** Charan Gowda H, Murali K M, Lokajit

## Setup and run (Windows)

Install Python 3.11, Git, and Git LFS. Then open PowerShell and run:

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

In `.env`, set a private `SECRET_KEY`. Generate one with:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Optionally set `ADMIN_BOOTSTRAP_PASSWORD` before the first run. If unset, the app prints a one-time admin password at startup.

For local development, keep `PUBLIC_SITE_URL=http://127.0.0.1:8000` in `.env`.

Start the application:

```powershell
python run.py
```

Open <http://127.0.0.1:8000/>. The admin console is at <http://127.0.0.1:8000/secure-admin-panel>. The initial admin username is `admin@securelogin.io`.

## Production deployment configuration

In the hosting provider's environment settings, configure:

```env
PUBLIC_SITE_URL=https://secure-login-dwu4.onrender.com
ENVIRONMENT=production
```

Also set the production `DATABASE_URL`, a strong unique `SECRET_KEY`, and an `ADMIN_BOOTSTRAP_PASSWORD` of at least 12 characters. Preserve the existing production database URL and secrets when deploying updates. Never commit `.env` or expose secrets in logs or screenshots.

`PUBLIC_SITE_URL` is used as the canonical base URL for OAuth redirects. The integrated demo callback URLs are:

- Student Portal: `https://secure-login-dwu4.onrender.com/demo/student/callback`
- Employee Portal: `https://secure-login-dwu4.onrender.com/demo/employee/callback`
- Secure Vault: `https://secure-login-dwu4.onrender.com/demo/vault/callback`

At application startup, the demo OAuth clients are seeded with these deployed callback URLs while retaining their existing local-development callback URLs.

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

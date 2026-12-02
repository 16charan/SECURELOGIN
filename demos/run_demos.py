import base64
import hashlib
import secrets
import sys
import threading
import time
from urllib.parse import urlencode

import uvicorn
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse
import requests

from app.config import settings

def create_demo_portal(portal_name, port, client_id, client_secret, icon, theme_color):
    app = FastAPI(title=f"{portal_name} (Port {port})")
    sessions = {}
    login_transactions = {}

    @app.get("/", response_class=HTMLResponse)
    def home(request: Request):
        sess_token = request.cookies.get("app_session")
        user = sessions.get(sess_token) if sess_token else None

        if not user:
            return f'''<!DOCTYPE html>
<html lang="en" class="dark">
<head>
    <meta charset="UTF-8"><title>{portal_name} (Port {port})</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.1/css/all.min.css">
</head>
<body class="bg-[#0b0f19] text-slate-100 font-sans min-h-screen flex flex-col items-center justify-center p-4">
    <div class="max-w-md w-full bg-slate-900 border border-slate-800 rounded-3xl p-8 shadow-2xl text-center">
        <div class="w-16 h-16 rounded-2xl bg-{theme_color}-600/20 text-{theme_color}-400 flex items-center justify-center mx-auto mb-4 text-3xl">
            <i class="fa-solid {icon}"></i>
        </div>
        <h1 class="text-2xl font-black text-white">{portal_name}</h1>
        <p class="text-xs text-slate-400 mt-1 mb-8">Running on isolated origin: http://127.0.0.1:{port}</p>
        <a href="/login"
           class="w-full py-4 px-4 rounded-xl bg-{theme_color}-600 hover:bg-{theme_color}-500 text-white font-bold text-sm shadow-xl flex items-center justify-center gap-2 transition">
            <i class="fa-solid fa-shield-halved"></i>
            <span>Login with Secure-Login</span>
        </a>
        <div class="text-[10px] text-slate-500 font-mono mt-6">
            Client ID: {client_id} &bull; OAuth 2.0 Auth Code Flow
        </div>
    </div>
</body></html>'''

        return f'''<!DOCTYPE html>
<html lang="en" class="dark">
<head>
    <meta charset="UTF-8"><title>{portal_name} - Dashboard</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.1/css/all.min.css">
</head>
<body class="bg-[#0b0f19] text-slate-100 font-sans min-h-screen p-8">
    <div class="max-w-3xl mx-auto bg-slate-900 border border-slate-800 rounded-3xl p-8 shadow-2xl">
        <div class="flex items-center justify-between pb-6 border-b border-slate-800 mb-6">
            <div class="flex items-center gap-3">
                <i class="fa-solid {icon} text-2xl text-{theme_color}-400"></i>
                <h1 class="text-xl font-bold text-white">{portal_name} Dashboard</h1>
            </div>
            <a href="/logout" class="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs">Logout</a>
        </div>
        <div class="p-4 rounded-2xl bg-slate-950 border border-slate-800 mb-6 text-xs font-mono space-y-2">
            <div class="text-emerald-400 font-bold">✓ Authenticated via Secure-Login OAuth (Port 8000)</div>
            <div>Name: <span class="text-white">{user.get('name')}</span></div>
            <div>Email: <span class="text-white">{user.get('email')}</span></div>
            <div>Biometric Verified: <span class="text-cyan-400">{user.get('biometric_authenticated')}</span></div>
            <div>Sub (User ID): <span class="text-slate-400">{user.get('sub')}</span></div>
        </div>
        <p class="text-xs text-slate-400">
            This dashboard operates on its own session cookie on origin <code>http://127.0.0.1:{port}</code>.
            Secure-Login does not have access to this application's private state.
        </p>
    </div>
</body></html>'''

    @app.get("/login")
    def login():
        state = secrets.token_urlsafe(32)
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(
            hashlib.sha256(verifier.encode("ascii")).digest()
        ).rstrip(b"=").decode("ascii")
        login_transactions[state] = {
            "verifier": verifier,
            "created_at": time.time()
        }
        params = urlencode({
            "client_id": client_id,
            "redirect_uri": f"http://127.0.0.1:{port}/callback",
            "response_type": "code",
            "scope": "openid profile email biometric",
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256"
        })
        return RedirectResponse(url=f"http://127.0.0.1:8000/oauth/authorize?{params}", status_code=302)

    @app.get("/callback")
    def callback(request: Request, code: str, state: str):
        transaction = login_transactions.pop(state, None)
        if not transaction or time.time() - transaction["created_at"] > 300:
            raise HTTPException(status_code=400, detail="Invalid or expired OAuth state.")
        # Exchange authorization code with Secure-Login OAuth token endpoint
        token_res = requests.post("http://127.0.0.1:8000/oauth/token", data={
            "grant_type": "authorization_code",
            "code": code,
            "client_id": client_id,
            "client_secret": client_secret,
            "redirect_uri": f"http://127.0.0.1:{port}/callback",
            "code_verifier": transaction["verifier"]
        }, timeout=10)
        if token_res.status_code != 200:
            raise HTTPException(status_code=502, detail="Secure-Login rejected the authorization code.")
        token_data = token_res.json()
        access_token = token_data.get("access_token")
        if not access_token:
            raise HTTPException(status_code=502, detail="Secure-Login returned no access token.")

        # Fetch user info
        user_res = requests.get(
            "http://127.0.0.1:8000/oauth/userinfo",
            headers={"Authorization": f"Bearer {access_token}"},
            timeout=10
        )
        if user_res.status_code != 200:
            raise HTTPException(status_code=502, detail="Secure-Login user information could not be verified.")
        profile = user_res.json()
        if not profile.get("sub"):
            raise HTTPException(status_code=502, detail="Secure-Login returned an invalid user profile.")

        token = secrets.token_urlsafe(32)
        sessions[token] = profile

        resp = RedirectResponse(url="/", status_code=302)
        resp.set_cookie(
            key="app_session",
            value=token,
            httponly=True,
            secure=request.url.scheme == "https",
            samesite="lax",
            max_age=8 * 60 * 60
        )
        return resp

    @app.get("/logout")
    def logout():
        resp = RedirectResponse(url="/", status_code=302)
        resp.delete_cookie("app_session")
        return resp

    return app

def start_all_demos():
    student_app = create_demo_portal("Student Portal", 8001, "sl_client_student_portal_2026", settings.DEMO_STUDENT_CLIENT_SECRET, "fa-graduation-cap", "indigo")
    employee_app = create_demo_portal("Employee Portal", 8002, "sl_client_employee_portal_2026", settings.DEMO_EMPLOYEE_CLIENT_SECRET, "fa-id-badge", "emerald")
    vault_app = create_demo_portal("Secure Vault", 8003, "sl_client_secure_vault_2026", settings.DEMO_VAULT_CLIENT_SECRET, "fa-vault", "amber")

    t1 = threading.Thread(target=lambda: uvicorn.run(student_app, host="127.0.0.1", port=8001, log_level="warning"), daemon=True)
    t2 = threading.Thread(target=lambda: uvicorn.run(employee_app, host="127.0.0.1", port=8002, log_level="warning"), daemon=True)
    t3 = threading.Thread(target=lambda: uvicorn.run(vault_app, host="127.0.0.1", port=8003, log_level="warning"), daemon=True)

    t1.start()
    t2.start()
    t3.start()
    print("[Demos] Started Student Portal (http://127.0.0.1:8001)")
    print("[Demos] Started Employee Portal (http://127.0.0.1:8002)")
    print("[Demos] Started Secure Vault (http://127.0.0.1:8003)")

if __name__ == "__main__":
    start_all_demos()
    print("[Demos] Demo servers running. Press Ctrl+C to stop.")
    import time
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("Shutting down demos.")

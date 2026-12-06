from typing import Optional, List, Dict, Any
import base64
import hashlib
import hmac
import logging
import os
import secrets
import sys
from datetime import date, datetime, timedelta
from pathlib import Path
from urllib.parse import urlencode
from fastapi import FastAPI, Request, Depends, HTTPException, status, Form, Query, UploadFile, File
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from sqlalchemy.exc import SQLAlchemyError

from app.config import settings
from app.database import engine, get_db, init_db
from app.models.user import User
from app.models.oauth import OAuthClient
from app.models.biometric import BiometricCredential
from app.models.demo import DemoAppSession, DemoLoginTransaction, EmployeeLeaveRequest, VaultDocument, VaultDocumentAccess
from app.api import (
    auth_api_router,
    biometrics_api_router,
    dev_api_router,
    admin_api_router,
    user_api_router
)
from app.oauth.server import oauth_router
from app.security.auth import (
    get_current_user_optional,
    get_current_user,
    require_admin,
    hash_password,
    hash_token,
    create_user_session
)
from app.security.auth import decode_jwt_token
from app.biometrics.model_loader import ensure_models
from app.oauth.server import authenticate_oauth_client, exchange_authorization_code

app = FastAPI(
    title=settings.PROJECT_NAME,
    description="Enterprise Biometric Authentication Platform & OAuth 2.0 Identity Provider",
    version="1.0.0"
)

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Static & Templates
static_dir = settings.BASE_DIR / "static"
templates_dir = settings.BASE_DIR / "templates"
app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")
templates = Jinja2Templates(directory=str(templates_dir))
logger = logging.getLogger(__name__)

def render_template(request: Request, name: str, context: dict = None, status_code: int = 200):
    ctx = dict(context or {})
    ctx["request"] = request
    return templates.TemplateResponse(request=request, name=name, context=ctx, status_code=status_code)


def _is_safe_local_path(value: Optional[str]) -> bool:
    return bool(
        value
        and value.startswith("/")
        and not value.startswith("//")
        and "\\" not in value
        and not any(ord(char) < 32 for char in value)
    )


# Include API and OAuth routers
app.include_router(auth_api_router)
app.include_router(biometrics_api_router)
app.include_router(dev_api_router)
app.include_router(admin_api_router)
app.include_router(user_api_router)
app.include_router(oauth_router)

# -------------------------------------------------------------------
# Startup & Model Seeding
# -------------------------------------------------------------------
@app.on_event("startup")
def on_startup():
    init_db()
    ensure_models()
    seed_initial_data()

def seed_initial_data():
    from app.database import SessionLocal
    db = SessionLocal()
    try:
        # 1. Seed Administrator
        admin_email = "admin@securelogin.io"
        admin = db.query(User).filter(User.email == admin_email).first()
        if not admin:
            bootstrap_password = settings.ADMIN_BOOTSTRAP_PASSWORD or secrets.token_urlsafe(24)
            admin = User(
                email=admin_email,
                full_name="System Administrator",
                hashed_password=hash_password(bootstrap_password),
                role="admin",
                is_active=True,
                is_verified=True
            )
            db.add(admin)
            db.commit()
            db.refresh(admin)
            print("[Seed] Created default administrator: admin@securelogin.io")
            if not settings.ADMIN_BOOTSTRAP_PASSWORD:
                print(f"[Seed] One-time development admin password: {bootstrap_password}")

        # 2. Seed Demo OAuth Applications, including deployed HTTPS callbacks.
        public_base = getattr(settings, "PUBLIC_SITE_URL", "").rstrip("/")
        demos = [
            {
                "id": "sl_client_student_portal_2026",
                "secret": settings.DEMO_STUDENT_CLIENT_SECRET,
                "name": "Student Portal",
                "desc": "University academic portal and course management",
                "uris": ["http://localhost:8001/callback", "http://127.0.0.1:8001/callback", "http://localhost:8000/demo/student/callback", "http://127.0.0.1:8000/demo/student/callback", f"{public_base}/demo/student/callback" if public_base else None],
                "type": "web"
            },
            {
                "id": "sl_client_employee_portal_2026",
                "secret": settings.DEMO_EMPLOYEE_CLIENT_SECRET,
                "name": "Employee Portal",
                "desc": "Corporate intranet, attendance & payroll system",
                "uris": ["http://localhost:8002/callback", "http://127.0.0.1:8002/callback", "http://localhost:8000/demo/employee/callback", "http://127.0.0.1:8000/demo/employee/callback", f"{public_base}/demo/employee/callback" if public_base else None],
                "type": "web"
            },
            {
                "id": "sl_client_secure_vault_2026",
                "secret": settings.DEMO_VAULT_CLIENT_SECRET,
                "name": "Secure Vault",
                "desc": "High-security cryptographic asset and vault management",
                "uris": ["http://localhost:8003/callback", "http://127.0.0.1:8003/callback", "http://localhost:8000/demo/vault/callback", "http://127.0.0.1:8000/demo/vault/callback", f"{public_base}/demo/vault/callback" if public_base else None],
                "type": "web"
            }
        ]

        for d in demos:
            configured_uris = [uri for uri in d["uris"] if uri]
            client = db.query(OAuthClient).filter(OAuthClient.client_id == d["id"]).first()
            if not client:
                client = OAuthClient(
                    client_id=d["id"],
                    client_secret_hash=hash_token(d["secret"]),
                    client_name=d["name"],
                    description=d["desc"],
                    redirect_uris=",".join(configured_uris),
                    app_type=d["type"],
                    is_active=True,
                    is_trusted=True,
                    owner_user_id=admin.id
                )
                db.add(client)
                print(f"[Seed] Registered demo client: {d['name']}")
            else:
                # Preserve existing callbacks and append missing configured URLs.
                client.client_secret_hash = hash_token(d["secret"])
                existing_uris = [uri.strip() for uri in (client.redirect_uris or "").replace("\n", ",").split(",") if uri.strip()]
                for uri in configured_uris:
                    if uri not in existing_uris:
                        existing_uris.append(uri)
                client.redirect_uris = ",".join(existing_uris)
        db.commit()
    finally:
        db.close()

# -------------------------------------------------------------------
# Public Web Routes
# -------------------------------------------------------------------
@app.get("/", response_class=HTMLResponse)
def index_page(request: Request, db: Session = Depends(get_db)):
    """Landing page with dynamic hero carousel and showcase."""
    current_user = get_current_user_optional(request, db)
    return render_template(request, "index.html", {"request": request, "user": current_user})

@app.get("/login", response_class=HTMLResponse)
def login_page(
    request: Request,
    return_to: Optional[str] = None,
    client_id: Optional[str] = None,
    redirect_uri: Optional[str] = None,
    response_type: Optional[str] = None,
    scope: Optional[str] = None,
    state: Optional[str] = None,
    nonce: Optional[str] = None,
    code_challenge: Optional[str] = None,
    code_challenge_method: Optional[str] = None,
    db: Session = Depends(get_db)
):
    """Dual-mode login page (Face Recognition Scanner primary, Password fallback)."""
    current_user = get_current_user_optional(request, db)
    if current_user:
        if _is_safe_local_path(return_to):
            params = {
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "response_type": response_type,
                "scope": scope,
                "state": state,
                "nonce": nonce,
                "code_challenge": code_challenge,
                "code_challenge_method": code_challenge_method
            }
            query = urlencode({key: value for key, value in params.items() if value is not None})
            target = f"{return_to}?{query}" if query else return_to
            return RedirectResponse(url=target, status_code=302)
        return RedirectResponse(url="/dashboard", status_code=302)

    return render_template(request, "login.html", {
        "request": request,
        "user": None,
        "return_to": return_to or "",
        "client_id": client_id or "",
        "redirect_uri": redirect_uri or "",
        "response_type": response_type or "code",
        "scope": scope or "openid profile email",
        "state": state or "",
        "nonce": nonce or "",
        "code_challenge": code_challenge or "",
        "code_challenge_method": code_challenge_method or ""
    })

@app.get("/register", response_class=HTMLResponse)
def register_page(request: Request, db: Session = Depends(get_db)):
    """7-Step biometric enrollment wizard."""
    current_user = get_current_user_optional(request, db)
    if current_user:
        return RedirectResponse(url="/dashboard", status_code=302)
    return render_template(request, "register.html", {"request": request, "user": None})

@app.get("/dashboard", response_class=HTMLResponse)
def dashboard_page(request: Request, db: Session = Depends(get_db)):
    """User dashboard (Identity, Biometrics, Connected Apps, Sessions)."""
    current_user = get_current_user_optional(request, db)
    if not current_user:
        return RedirectResponse(url="/login?return_to=/dashboard", status_code=302)

    bio = db.query(BiometricCredential).filter(
        BiometricCredential.user_id == current_user.id,
        BiometricCredential.is_active == True
    ).first()

    return render_template(request, "dashboard.html", {
        "request": request,
        "user": current_user,
        "bio": bio
    })

@app.get("/developer", response_class=HTMLResponse)
def developer_portal(request: Request, db: Session = Depends(get_db)):
    """Developer portal for managing OAuth client applications."""
    current_user = get_current_user_optional(request, db)
    if not current_user:
        return RedirectResponse(url="/login?return_to=/developer", status_code=302)

    apps = db.query(OAuthClient).filter(
        OAuthClient.owner_user_id == current_user.id
    ).order_by(OAuthClient.created_at.desc()).all()

    return render_template(request, "developer/portal.html", {
        "request": request,
        "user": current_user,
        "apps": apps
    })

@app.get("/developer/docs", response_class=HTMLResponse)
def developer_docs(request: Request, db: Session = Depends(get_db)):
    """Integration guides, OAuth 2.0 flow documentation, and code samples."""
    current_user = get_current_user_optional(request, db)
    return render_template(request, "developer/docs.html", {
        "request": request,
        "user": current_user
    })

@app.get("/security", response_class=HTMLResponse)
def security_whitepaper(request: Request, db: Session = Depends(get_db)):
    """Technical explanation of CNN YuNet, SFace, Liveness, and OAuth architecture."""
    current_user = get_current_user_optional(request, db)
    return render_template(request, "security.html", {
        "request": request,
        "user": current_user
    })

@app.get("/privacy-policy", response_class=HTMLResponse)
def privacy_policy_page(request: Request, db: Session = Depends(get_db)):
    """Public privacy policy page for launch readiness and compliance."""
    current_user = get_current_user_optional(request, db)
    return render_template(request, "privacy_policy.html", {
        "request": request,
        "user": current_user
    })

@app.get("/terms", response_class=HTMLResponse)
def terms_page(request: Request, db: Session = Depends(get_db)):
    """Public terms and conditions page for launch readiness and compliance."""
    current_user = get_current_user_optional(request, db)
    return render_template(request, "terms.html", {
        "request": request,
        "user": current_user
    })

# -------------------------------------------------------------------
# Dedicated Admin Panel (Completely Separate, Hidden Route)
# -------------------------------------------------------------------
@app.get("/secure-admin-panel", response_class=HTMLResponse)
def admin_panel_root(request: Request, db: Session = Depends(get_db)):
    """
    Administrative Console Root.
    Strictly verifies server-side admin role.
    If unauthenticated, redirects to admin-specific login.
    If authenticated as normal user, raises 403 Forbidden!
    """
    user = get_current_user_optional(request, db)
    if not user:
        return render_template(request, "admin/login.html", {"request": request, "error": None})

    if user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Administrative privileges required."
        )

    return render_template(request, "admin/dashboard.html", {"request": request, "admin": user})

@app.post("/secure-admin-panel/login", response_class=HTMLResponse)
def admin_login_submit(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db)
):
    """Admin-specific login form submission."""
    user = db.query(User).filter(User.email == email.lower().strip(), User.is_active == True).first()
    from app.security.auth import verify_password
    if not user or user.role != "admin" or not verify_password(password, user.hashed_password):
        return render_template(request, 
            "admin/login.html",
            {"request": request, "error": "Invalid administrative credentials or insufficient permissions."},
            status_code=401
        )

    raw_token = create_user_session(db, user, request)
    resp = RedirectResponse(url="/secure-admin-panel", status_code=302)
    resp.set_cookie(
        key="sl_session",
        value=raw_token,
        httponly=True,
        samesite="lax",
        secure=False,
        max_age=8 * 3600
    )
    return resp

# -------------------------------------------------------------------
# Integrated Demos (Mounted on Port 8000 for effortless testing)
# -------------------------------------------------------------------
# In addition to running independently on ports 8001, 8002, 8003,
# each demo is also accessible via direct route with its own mock session cookie.

DEMO_APPLICATIONS = {
    "student": {
        "client_id": "sl_client_student_portal_2026",
        "client_secret": settings.DEMO_STUDENT_CLIENT_SECRET,
        "cookie": "secure_login_demo_student",
        "template": "demos/student.html"
    },
    "employee": {
        "client_id": "sl_client_employee_portal_2026",
        "client_secret": settings.DEMO_EMPLOYEE_CLIENT_SECRET,
        "cookie": "secure_login_demo_employee",
        "template": "demos/employee.html"
    },
    "vault": {
        "client_id": "sl_client_secure_vault_2026",
        "client_secret": settings.DEMO_VAULT_CLIENT_SECRET,
        "cookie": "secure_login_demo_vault",
        "template": "demos/vault.html"
    }
}


def _get_public_base_url(request: Request) -> str:
    """Return the canonical externally visible base URL for OAuth redirects."""
    configured_url = getattr(settings, "PUBLIC_SITE_URL", "")
    if configured_url:
        return configured_url.rstrip("/")
    return str(request.base_url).rstrip("/")


def _demo_config(app_key: str) -> dict:
    config = DEMO_APPLICATIONS.get(app_key)
    if not config:
        raise HTTPException(status_code=404, detail="Demo application not found.")
    return config


def _demo_session(request: Request, db: Session, app_key: str, config: dict) -> Optional[DemoAppSession]:
    raw_session = request.cookies.get(config["cookie"])
    if not raw_session:
        return None
    session = db.query(DemoAppSession).filter(
        DemoAppSession.session_hash == hash_token(raw_session),
        DemoAppSession.app_key == app_key,
        DemoAppSession.is_active == True,
        DemoAppSession.expires_at > datetime.utcnow()
    ).first()
    if not session:
        return None
    user = db.query(User).filter(User.id == session.user_id, User.is_active == True).first()
    if not user:
        session.is_active = False
        db.commit()
        return None
    if user.selected_demo != app_key:
        session.is_active = False
        db.commit()
        return None
    return session


def _demo_profile(request: Request, db: Session, app_key: str, config: dict) -> Optional[dict]:
    session = _demo_session(request, db, app_key, config)
    if not session:
        return None
    user = db.query(User).filter(User.id == session.user_id, User.is_active == True).first()
    if not user:
        return None
    return {
        "sub": str(user.id),
        "name": user.full_name,
        "email": user.email,
        "csrf_token": session.csrf_token
    }


@app.get("/demo/{app_key}", response_class=HTMLResponse)
def demo_app_view(app_key: str, request: Request, db: Session = Depends(get_db)):
    config = _demo_config(app_key)
    documents = []
    document_history = []
    leave_requests = []
    if app_key == "vault":
        profile = _demo_profile(request, db, app_key, config)
        if profile:
            documents = db.query(VaultDocument).filter(
                VaultDocument.user_id == int(profile["sub"])
            ).order_by(VaultDocument.created_at.desc()).all()
            document_history = db.query(VaultDocumentAccess, VaultDocument).join(
                VaultDocument,
                VaultDocumentAccess.document_id == VaultDocument.id
            ).filter(
                VaultDocumentAccess.user_id == int(profile["sub"])
            ).order_by(VaultDocumentAccess.accessed_at.desc()).limit(10).all()
    else:
        profile = _demo_profile(request, db, app_key, config)
        if app_key == "employee" and profile:
            leave_requests = db.query(EmployeeLeaveRequest).filter(
                EmployeeLeaveRequest.user_id == int(profile["sub"])
            ).order_by(EmployeeLeaveRequest.created_at.desc()).all()
    return render_template(request, config["template"], {
        "profile": profile,
        "app_key": app_key,
        "error": request.query_params.get("error"),
        "documents": documents,
        "document_history": document_history,
        "leave_requests": leave_requests,
        "leave_submitted": request.query_params.get("leave") == "submitted",
        "uploaded": request.query_params.get("uploaded") == "1"
    })


@app.get("/demo/{app_key}/login")
def demo_login(app_key: str, request: Request, db: Session = Depends(get_db)):
    config = _demo_config(app_key)
    current_user = get_current_user_optional(request, db)
    if current_user and current_user.selected_demo != app_key:
        raise HTTPException(
            status_code=403,
            detail=f"This account is registered only for the {current_user.selected_demo} demo."
        )
    client = authenticate_oauth_client(db, config["client_id"], config["client_secret"])
    redirect_uri = f"{_get_public_base_url(request)}/demo/{app_key}/callback"
    valid_uris = [uri.strip() for uri in client.redirect_uris.replace("\n", ",").split(",") if uri.strip()]
    if redirect_uri not in valid_uris:
        raise HTTPException(status_code=400, detail="This demo's callback URL is not registered.")

    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
    db.add(DemoLoginTransaction(
        state_hash=hash_token(state),
        app_key=app_key,
        redirect_uri=redirect_uri,
        code_verifier=verifier,
        nonce=nonce,
        expires_at=datetime.utcnow() + timedelta(minutes=5)
    ))
    db.commit()
    authorize_params = urlencode({
        "client_id": config["client_id"],
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": "openid profile email biometric",
        "state": state,
        "nonce": nonce,
        "prompt": "consent",
        "code_challenge": challenge,
        "code_challenge_method": "S256"
    })
    return RedirectResponse(url=f"/oauth/authorize?{authorize_params}", status_code=302)


@app.get("/demo/{app_key}/callback")
def demo_callback(
    app_key: str,
    request: Request,
    code: Optional[str] = None,
    state: Optional[str] = None,
    error: Optional[str] = None,
    db: Session = Depends(get_db)
):
    config = _demo_config(app_key)
    if not state or (not code and not error):
        raise HTTPException(status_code=400, detail="OAuth callback is missing its code or state.")
    transaction = db.query(DemoLoginTransaction).filter(
        DemoLoginTransaction.state_hash == hash_token(state),
        DemoLoginTransaction.app_key == app_key,
        DemoLoginTransaction.expires_at > datetime.utcnow()
    ).first()
    if not transaction:
        raise HTTPException(status_code=400, detail="OAuth state is invalid, expired, or already used.")

    redirect_uri = f"{_get_public_base_url(request)}/demo/{app_key}/callback"
    if transaction.redirect_uri != redirect_uri:
        raise HTTPException(status_code=400, detail="OAuth callback URL does not match the login request.")
    if error:
        db.delete(transaction)
        db.commit()
        return RedirectResponse(url=f"/demo/{app_key}?error=authentication", status_code=303)

    client = authenticate_oauth_client(db, config["client_id"], config["client_secret"])
    token_data = exchange_authorization_code(
        db, client, config["client_secret"], code, redirect_uri, transaction.code_verifier, request
    )
    db.delete(transaction)
    id_claims = decode_jwt_token(
        token_data["id_token"],
        audience=client.client_id,
        signing_key=config["client_secret"]
    )
    if not id_claims:
        db.commit()
        raise HTTPException(status_code=400, detail="Identity token signature or expiration validation failed.")
    if id_claims.get("iss") != str(request.base_url).rstrip("/"):
        db.commit()
        raise HTTPException(status_code=400, detail="Identity token issuer validation failed.")
    if id_claims.get("aud") != client.client_id:
        db.commit()
        raise HTTPException(status_code=400, detail="Identity token audience validation failed.")
    if id_claims.get("nonce") != transaction.nonce or not id_claims.get("sub"):
        db.commit()
        raise HTTPException(status_code=400, detail="Identity token nonce or subject validation failed.")

    user = db.query(User).filter(User.id == int(id_claims["sub"]), User.is_active == True).first()
    if not user:
        db.commit()
        raise HTTPException(status_code=400, detail="Authenticated user is no longer active.")
    if user.selected_demo != app_key:
        db.delete(transaction)
        db.commit()
        raise HTTPException(
            status_code=403,
            detail=f"This account is registered only for the {user.selected_demo or 'selected'} demo."
        )
    raw_session = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)
    db.add(DemoAppSession(
        session_hash=hash_token(raw_session),
        app_key=app_key,
        user_id=user.id,
        csrf_token=csrf_token,
        expires_at=datetime.utcnow() + timedelta(hours=8)
    ))
    db.commit()
    response = RedirectResponse(url=f"/demo/{app_key}", status_code=303)
    response.set_cookie(
        key=config["cookie"],
        value=raw_session,
        httponly=True,
        secure=request.url.scheme == "https",
        samesite="lax",
        max_age=8 * 60 * 60,
        path=f"/demo/{app_key}"
    )
    return response


@app.get("/demo/{app_key}/logout")
def demo_logout(app_key: str, request: Request, db: Session = Depends(get_db)):
    config = _demo_config(app_key)
    raw_session = request.cookies.get(config["cookie"])
    if raw_session:
        session = db.query(DemoAppSession).filter(
            DemoAppSession.session_hash == hash_token(raw_session),
            DemoAppSession.app_key == app_key,
            DemoAppSession.is_active == True
        ).first()
        if session:
            session.is_active = False
            db.commit()
    response = RedirectResponse(url=f"/demo/{app_key}", status_code=303)
    response.delete_cookie(config["cookie"], path=f"/demo/{app_key}")
    return response


@app.post("/demo/employee/leave")
def employee_leave_request(
    request: Request,
    start_date: date = Form(...),
    end_date: date = Form(...),
    reason: str = Form(...),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db)
):
    session = _demo_session(request, db, "employee", _demo_config("employee"))
    if not session:
        raise HTTPException(status_code=401, detail="Employee portal authentication is required.")
    if not hmac.compare_digest(session.csrf_token, csrf_token):
        raise HTTPException(status_code=403, detail="Invalid employee request token.")
    reason = reason.strip()
    if end_date < start_date:
        raise HTTPException(status_code=400, detail="Leave end date cannot be before its start date.")
    if (end_date - start_date).days > 30 or not 5 <= len(reason) <= 500:
        raise HTTPException(status_code=400, detail="Leave requests are limited to 31 days and a 5-500 character reason.")
    db.add(EmployeeLeaveRequest(
        user_id=session.user_id,
        start_date=start_date,
        end_date=end_date,
        reason=reason
    ))
    db.commit()
    return RedirectResponse(url="/demo/employee?leave=submitted", status_code=303)


@app.post("/demo/vault/upload")
def vault_upload(
    request: Request,
    file: UploadFile = File(...),
    category: str = Form("Personal"),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db)
):
    config = _demo_config("vault")
    session = _demo_session(request, db, "vault", config)
    if not session:
        raise HTTPException(status_code=401, detail="Vault authentication is required.")
    if not hmac.compare_digest(session.csrf_token, csrf_token):
        raise HTTPException(status_code=403, detail="Invalid vault request token.")
    if category not in {"Identity", "Finance", "Academic", "Personal"}:
        raise HTTPException(status_code=400, detail="Unsupported document category.")

    max_size = 5 * 1024 * 1024
    if file.size is not None and file.size > max_size:
        raise HTTPException(status_code=400, detail="Files must not exceed 5 MB.")
    original_name = Path(file.filename or "document").name
    suffix = Path(original_name).suffix.lower()
    allowed_types = {
        ".pdf": ("application/pdf", lambda data: data.startswith(b"%PDF-")),
        ".png": ("image/png", lambda data: data.startswith(b"\x89PNG\r\n\x1a\n")),
        ".jpg": ("image/jpeg", lambda data: data.startswith(b"\xff\xd8\xff")),
        ".jpeg": ("image/jpeg", lambda data: data.startswith(b"\xff\xd8\xff")),
        ".txt": ("text/plain", lambda data: _is_utf8_text(data))
    }
    file_type = allowed_types.get(suffix)
    if not file_type:
        raise HTTPException(status_code=400, detail="Only PDF, PNG, JPEG, and UTF-8 text files are supported.")
    content = file.file.read(max_size + 1)
    if not content or len(content) > max_size:
        raise HTTPException(status_code=400, detail="Files must be between 1 byte and 5 MB.")
    media_type, signature_check = file_type
    if not signature_check(content):
        raise HTTPException(status_code=400, detail="The uploaded file content does not match its file type.")

    safe_name = "".join(char for char in original_name if char.isprintable())[:255] or f"document{suffix}"
    storage_key = f"{secrets.token_hex(24)}{suffix}"
    storage_dir = settings.BASE_DIR / "secure_vault_storage"
    storage_dir.mkdir(parents=True, exist_ok=True)
    storage_path = storage_dir / storage_key
    storage_path.write_bytes(content)
    db.add(VaultDocument(
        user_id=session.user_id,
        storage_key=storage_key,
        original_name=safe_name,
        category=category,
        media_type=media_type,
        size_bytes=len(content)
    ))
    try:
        db.commit()
    except SQLAlchemyError:
        db.rollback()
        storage_path.unlink(missing_ok=True)
        logger.exception("Could not save uploaded vault document metadata")
        raise HTTPException(status_code=500, detail="The document could not be saved.")
    return RedirectResponse(url="/demo/vault?uploaded=1", status_code=303)


def _is_utf8_text(content: bytes) -> bool:
    try:
        content.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


@app.get("/demo/vault/documents/{document_id}")
def vault_download(document_id: int, request: Request, db: Session = Depends(get_db)):
    config = _demo_config("vault")
    session = _demo_session(request, db, "vault", config)
    if not session:
        raise HTTPException(status_code=401, detail="Vault authentication is required.")
    document = db.query(VaultDocument).filter(
        VaultDocument.id == document_id,
        VaultDocument.user_id == session.user_id
    ).first()
    if not document:
        raise HTTPException(status_code=404, detail="Document not found.")

    storage_dir = (settings.BASE_DIR / "secure_vault_storage").resolve()
    storage_path = (storage_dir / document.storage_key).resolve()
    if storage_path.parent != storage_dir or not storage_path.is_file():
        raise HTTPException(status_code=404, detail="Document data is unavailable.")
    db.add(VaultDocumentAccess(
        document_id=document.id,
        user_id=session.user_id,
        ip_address=request.client.host if request.client else None
    ))
    db.commit()
    return FileResponse(
        storage_path,
        media_type=document.media_type,
        filename=document.original_name,
        headers={"X-Content-Type-Options": "nosniff"}
    )

# -------------------------------------------------------------------
# Error Handlers
# -------------------------------------------------------------------
@app.exception_handler(404)
def not_found_handler(request: Request, exc: HTTPException):
    if request.url.path.startswith("/api/"):
        return JSONResponse(status_code=404, content={"error": "Not Found", "detail": str(exc.detail)})
    return render_template(request, "errors/404.html", {"request": request}, status_code=404)

@app.exception_handler(401)
def unauthorized_handler(request: Request, exc: HTTPException):
    if request.url.path.startswith("/api/"):
        return JSONResponse(status_code=401, content={"error": "Unauthorized", "detail": str(exc.detail)})
    return render_template(request, "errors/401.html", {"request": request, "detail": str(exc.detail)}, status_code=401)

@app.exception_handler(403)
def forbidden_handler(request: Request, exc: HTTPException):
    if request.url.path.startswith("/api/"):
        return JSONResponse(status_code=403, content={"error": "Forbidden", "detail": str(exc.detail)})
    return render_template(request, "errors/403.html", {"request": request, "detail": str(exc.detail)}, status_code=403)

@app.exception_handler(500)
def server_error_handler(request: Request, exc: Exception):
    if request.url.path.startswith("/api/"):
        return JSONResponse(status_code=500, content={"error": "Internal Server Error", "detail": "An unexpected server error occurred."})
    return render_template(request, "errors/500.html", {"request": request}, status_code=500)

import base64
import hashlib
import hmac
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional
from urllib.parse import urlencode

from fastapi import APIRouter, Request, Depends, HTTPException, Form, Query
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse
from sqlalchemy.orm import Session

from app.database import get_db
from app.config import settings
from app.models.user import User
from app.models.oauth import OAuthClient, AuthorizationCode, AccessToken, RefreshToken, UserConsent
from app.models.audit import UserSession
from app.models.demo import OAuthCodeChallenge, UserSessionAuthMethod
from app.security.auth import (
    get_current_user_optional,
    hash_token,
    generate_authorization_code,
    create_jwt_token,
    decode_jwt_token,
    log_audit_event
)

oauth_router = APIRouter(tags=["OAuth 2.0 / OIDC"])
SUPPORTED_SCOPES = {"openid", "profile", "email", "biometric"}


def _validate_redirect_uri(client: OAuthClient, redirect_uri: str) -> None:
    valid_uris = [uri.strip() for uri in client.redirect_uris.replace("\n", ",").split(",") if uri.strip()]
    if redirect_uri not in valid_uris:
        raise HTTPException(status_code=400, detail="Redirect URI is not registered for this client.")


def _validate_scopes(scope: str) -> None:
    requested = set(scope.split())
    if not requested or not requested.issubset(SUPPORTED_SCOPES):
        raise HTTPException(status_code=400, detail="One or more requested scopes are not supported.")


def _validate_code_challenge(challenge: Optional[str], method: Optional[str]) -> None:
    if challenge is None:
        if method is not None:
            raise HTTPException(status_code=400, detail="code_challenge_method requires code_challenge.")
        return
    if method != "S256" or not re.fullmatch(r"[A-Za-z0-9_-]{43,128}", challenge):
        raise HTTPException(status_code=400, detail="A valid S256 PKCE code challenge is required.")


def _validate_nonce(nonce: Optional[str]) -> None:
    if nonce is not None and not re.fullmatch(r"[A-Za-z0-9._~-]{1,128}", nonce):
        raise HTTPException(status_code=400, detail="A valid OIDC nonce is required.")


def authenticate_oauth_client(db: Session, client_id: str, client_secret: str) -> OAuthClient:
    client = db.query(OAuthClient).filter(
        OAuthClient.client_id == client_id,
        OAuthClient.is_active == True
    ).first()
    if not client or not hmac.compare_digest(client.client_secret_hash, hash_token(client_secret)):
        raise HTTPException(
            status_code=401,
            detail={"error": "invalid_client", "error_description": "Invalid client credentials"}
        )
    return client

@oauth_router.get("/.well-known/openid-configuration")
def openid_configuration(request: Request):
    """Standard OpenID Connect Discovery document."""
    base_url = str(request.base_url).rstrip("/")
    return {
        "issuer": base_url,
        "authorization_endpoint": f"{base_url}/oauth/authorize",
        "token_endpoint": f"{base_url}/oauth/token",
        "userinfo_endpoint": f"{base_url}/oauth/userinfo",
        "revocation_endpoint": f"{base_url}/oauth/revoke",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["HS256"],
        "code_challenge_methods_supported": ["S256"],
        "nonce_parameter_supported": True,
        "scopes_supported": ["openid", "profile", "email", "biometric"],
        "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
        "claims_supported": ["sub", "name", "email", "email_verified", "biometric_authenticated", "auth_time"]
    }

@oauth_router.get("/oauth/authorize")
def authorize(
    request: Request,
    client_id: str = Query(..., description="Registered Client ID"),
    redirect_uri: str = Query(..., description="Application Redirect URI"),
    response_type: str = Query("code", description="Must be 'code'"),
    scope: str = Query("openid profile email", description="OAuth scopes"),
    state: Optional[str] = Query(None, description="Anti-CSRF state parameter"),
    nonce: Optional[str] = Query(None),
    code_challenge: Optional[str] = Query(None),
    code_challenge_method: Optional[str] = Query(None),
    db: Session = Depends(get_db)
):
    """
    OAuth 2.0 Authorization Endpoint.
    Validates client and redirect URI, requires biometric user login,
    and returns authorization code.
    """
    # 1. Validate response_type
    if response_type != "code":
        raise HTTPException(status_code=400, detail="Unsupported response_type. Only 'code' is supported.")

    # 2. Validate Client
    client = db.query(OAuthClient).filter(OAuthClient.client_id == client_id, OAuthClient.is_active == True).first()
    if not client:
        raise HTTPException(status_code=400, detail="Invalid or inactive client_id.")

    # 3. Validate Redirect URI
    _validate_redirect_uri(client, redirect_uri)
    _validate_scopes(scope)
    _validate_code_challenge(code_challenge, code_challenge_method)
    _validate_nonce(nonce)
    if client.app_type in {"single_page_app", "native"} and not code_challenge:
        raise HTTPException(status_code=400, detail="PKCE is required for public clients.")

    # 4. Check Current User Session
    user = get_current_user_optional(request, db)
    if not user:
        # Redirect to login with return parameters
        login_params = {
            "return_to": request.url.path,
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "response_type": response_type,
            "scope": scope,
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge,
            "code_challenge_method": code_challenge_method
        }
        login_target = f"/login?{urlencode({key: value for key, value in login_params.items() if value is not None})}"
        return RedirectResponse(url=login_target, status_code=302)

    # 5. Check if consent screen or immediate code issue
    # If user has already granted consent for this client and scopes, issue code directly
    consent = db.query(UserConsent).filter(
        UserConsent.user_id == user.id,
        UserConsent.client_id == client_id,
        UserConsent.is_revoked == False
    ).first()

    requested_scopes = set(scope.split())
    consent_scopes = set(consent.scopes.split()) if consent else set()
    prompt_consent = (
        request.query_params.get("prompt") == "consent"
        or consent is None
        or not requested_scopes.issubset(consent_scopes)
    )

    if prompt_consent:
        # Render consent & biometric confirmation page
        from fastapi.templating import Jinja2Templates
        templates = Jinja2Templates(directory=str(settings.BASE_DIR / "templates"))
        return templates.TemplateResponse(
            request=request,
            name="oauth_authorize.html",
            context={
                "user": user,
                "client": client,
                "redirect_uri": redirect_uri,
                "scope": scope,
                "state": state or "",
                "nonce": nonce or "",
                "scopes_list": scope.split(),
                "code_challenge": code_challenge or "",
                "code_challenge_method": code_challenge_method or ""
            }
        )

    # Issue Authorization Code immediately
    return issue_authorization_code_and_redirect(
        db, user, client, redirect_uri, scope, state, request,
        code_challenge, nonce
    )

@oauth_router.post("/oauth/consent")
def submit_consent(
    request: Request,
    client_id: str = Form(...),
    redirect_uri: str = Form(...),
    scope: str = Form(...),
    state: Optional[str] = Form(None),
    nonce: Optional[str] = Form(None),
    code_challenge: Optional[str] = Form(None),
    code_challenge_method: Optional[str] = Form(None),
    action: str = Form(...),  # "authorize" or "deny"
    db: Session = Depends(get_db)
):
    """Handles submission from the OAuth consent form."""
    client = db.query(OAuthClient).filter(OAuthClient.client_id == client_id, OAuthClient.is_active == True).first()
    if not client:
        raise HTTPException(status_code=400, detail="Invalid client.")
    _validate_redirect_uri(client, redirect_uri)
    _validate_scopes(scope)
    _validate_code_challenge(code_challenge, code_challenge_method)
    _validate_nonce(nonce)

    user = get_current_user_optional(request, db)
    if not user:
        raise HTTPException(status_code=401, detail="Authentication required.")

    if action == "deny":
        # Redirect back with access_denied error
        error_params = {"error": "access_denied", "error_description": "User denied authorization"}
        if state:
            error_params["state"] = state
        delimiter = "&" if "?" in redirect_uri else "?"
        error_url = f"{redirect_uri}{delimiter}{urlencode(error_params)}"
        return RedirectResponse(url=error_url, status_code=302)
    if action != "authorize":
        raise HTTPException(status_code=400, detail="Invalid consent action.")

    # Save user consent
    consent = db.query(UserConsent).filter(
        UserConsent.user_id == user.id,
        UserConsent.client_id == client_id
    ).first()
    if not consent:
        consent = UserConsent(
            user_id=user.id,
            client_id=client_id,
            scopes=scope,
            granted_at=datetime.utcnow(),
            is_revoked=False
        )
        db.add(consent)
    else:
        consent.is_revoked = False
        consent.scopes = scope
        consent.granted_at = datetime.utcnow()
    db.commit()

    return issue_authorization_code_and_redirect(
        db, user, client, redirect_uri, scope, state, request,
        code_challenge, nonce
    )

def issue_authorization_code_and_redirect(
    db: Session,
    user: User,
    client: OAuthClient,
    redirect_uri: str,
    scope: str,
    state: Optional[str],
    request: Request,
    code_challenge: Optional[str] = None,
    nonce: Optional[str] = None
) -> RedirectResponse:
    code = generate_authorization_code()
    expires_at = datetime.utcnow() + timedelta(seconds=settings.AUTH_CODE_EXPIRE_SECONDS)

    auth_code_record = AuthorizationCode(
        code_hash=hash_token(code),
        client_id=client.client_id,
        user_id=user.id,
        redirect_uri=redirect_uri,
        scope=scope,
        expires_at=expires_at,
        is_used=False
    )
    db.add(auth_code_record)
    raw_session = request.cookies.get("sl_session")
    user_session = None
    auth_method = None
    if raw_session:
        user_session = db.query(UserSession).filter(
            UserSession.session_token == hash_token(raw_session),
            UserSession.user_id == user.id,
            UserSession.is_active == True,
            UserSession.expires_at > datetime.utcnow()
        ).first()
    if user_session:
        auth_method = db.query(UserSessionAuthMethod).filter(
            UserSessionAuthMethod.session_token_hash == user_session.session_token
        ).first()
    auth_time = (
        int(user_session.created_at.replace(tzinfo=timezone.utc).timestamp())
        if user_session else None
    )
    db.add(OAuthCodeChallenge(
        code_hash=hash_token(code),
        challenge=code_challenge,
        nonce=nonce,
        biometric_authenticated=bool(auth_method and auth_method.auth_method == "face_recognition"),
        auth_time=auth_time
    ))

    log_audit_event(
        db,
        event_type="OAUTH_CODE_ISSUED",
        status="SUCCESS",
        user_id=user.id,
        client_id=client.client_id,
        request=request,
        details={"redirect_uri": redirect_uri, "scope": scope}
    )
    db.commit()

    redirect_params = {"code": code}
    if state:
        redirect_params["state"] = state
    delimiter = "&" if "?" in redirect_uri else "?"
    redirect_target = f"{redirect_uri}{delimiter}{urlencode(redirect_params)}"

    return RedirectResponse(url=redirect_target, status_code=302)


def exchange_authorization_code(
    db: Session,
    client: OAuthClient,
    client_secret: str,
    code: str,
    redirect_uri: str,
    code_verifier: Optional[str],
    request: Request
) -> dict:
    code_hash = hash_token(code)
    auth_code = db.query(AuthorizationCode).filter(
        AuthorizationCode.code_hash == code_hash,
        AuthorizationCode.client_id == client.client_id
    ).first()
    if not auth_code or auth_code.is_used or auth_code.expires_at < datetime.utcnow():
        raise HTTPException(
            status_code=400,
            detail={"error": "invalid_grant", "error_description": "Authorization code is invalid, expired, or used"}
        )
    if auth_code.redirect_uri != redirect_uri:
        raise HTTPException(
            status_code=400,
            detail={"error": "invalid_grant", "error_description": "Redirect URI mismatch"}
        )

    proof = db.query(OAuthCodeChallenge).filter(OAuthCodeChallenge.code_hash == code_hash).first()
    if proof and proof.challenge:
        if not code_verifier or not re.fullmatch(r"[A-Za-z0-9._~-]{43,128}", code_verifier):
            raise HTTPException(status_code=400, detail={"error": "invalid_grant", "error_description": "PKCE verifier is required"})
        derived_challenge = base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
        if not hmac.compare_digest(derived_challenge, proof.challenge):
            raise HTTPException(status_code=400, detail={"error": "invalid_grant", "error_description": "PKCE verification failed"})

    user = db.query(User).filter(User.id == auth_code.user_id, User.is_active == True).first()
    if not user:
        raise HTTPException(status_code=400, detail={"error": "invalid_grant", "error_description": "User inactive"})

    biometric_authenticated = bool(proof and proof.biometric_authenticated)
    auth_code.is_used = True
    db.query(OAuthCodeChallenge).filter(OAuthCodeChallenge.code_hash == code_hash).delete()
    access_token_expires = timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    now_ts = int(datetime.now(timezone.utc).timestamp())
    access_token = create_jwt_token({
        "sub": str(user.id),
        "client_id": client.client_id,
        "scope": auth_code.scope,
        "token_type": "access_token",
        "biometric_authenticated": biometric_authenticated,
        "auth_time": proof.auth_time if proof and proof.auth_time else now_ts
    }, expires_delta=access_token_expires)

    id_token_payload = {
        "iss": str(request.base_url).rstrip("/"),
        "sub": str(user.id),
        "aud": client.client_id,
        "name": user.full_name,
        "email": user.email,
        "email_verified": user.is_verified,
        "biometric_authenticated": biometric_authenticated,
        "auth_time": proof.auth_time if proof and proof.auth_time else now_ts
    }
    if proof and proof.nonce:
        id_token_payload["nonce"] = proof.nonce
    id_token = create_jwt_token(
        id_token_payload,
        expires_delta=access_token_expires,
        signing_key=client_secret
    )

    raw_refresh_token = f"sl_refresh_{secrets.token_urlsafe(32)}"
    db.add(AccessToken(
        token_hash=hash_token(access_token),
        client_id=client.client_id,
        user_id=user.id,
        scope=auth_code.scope,
        expires_at=datetime.utcnow() + access_token_expires
    ))
    db.add(RefreshToken(
        token_hash=hash_token(raw_refresh_token),
        client_id=client.client_id,
        user_id=user.id,
        expires_at=datetime.utcnow() + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    ))
    log_audit_event(
        db,
        event_type="TOKEN_ISSUED",
        status="SUCCESS",
        user_id=user.id,
        client_id=client.client_id,
        request=request,
        details={"grant_type": "authorization_code", "scope": auth_code.scope}
    )
    db.commit()
    return {
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": int(access_token_expires.total_seconds()),
        "refresh_token": raw_refresh_token,
        "id_token": id_token,
        "scope": auth_code.scope
    }

@oauth_router.post("/oauth/token")
def exchange_token(
    request: Request,
    grant_type: str = Form(...),
    code: Optional[str] = Form(None),
    redirect_uri: Optional[str] = Form(None),
    client_id: Optional[str] = Form(None),
    client_secret: Optional[str] = Form(None),
    refresh_token: Optional[str] = Form(None),
    code_verifier: Optional[str] = Form(None),
    db: Session = Depends(get_db)
):
    """
    OAuth 2.0 Token Endpoint.
    Exchanges short-lived authorization code or refresh token for JWT access token and ID token.
    """
    # 1. Parse client credentials from Basic Auth header or Form
    auth_header = request.headers.get("Authorization")
    if auth_header and auth_header.startswith("Basic "):
        import binascii
        try:
            creds = base64.b64decode(auth_header.split(" ", 1)[1], validate=True).decode("utf-8").split(":", 1)
            if len(creds) != 2:
                raise ValueError("Malformed client credentials")
            client_id = creds[0]
            client_secret = creds[1]
        except (binascii.Error, UnicodeDecodeError, ValueError):
            raise HTTPException(status_code=401, detail={"error": "invalid_client", "error_description": "Malformed client credentials"})

    if not client_id or not client_secret:
        raise HTTPException(
            status_code=401,
            detail={"error": "invalid_client", "error_description": "Client credentials required"}
        )

    client = authenticate_oauth_client(db, client_id, client_secret)

    # 2. Authorization Code Grant
    if grant_type == "authorization_code":
        if not code or not redirect_uri:
            raise HTTPException(
                status_code=400,
                detail={"error": "invalid_request", "error_description": "code and redirect_uri are required"}
            )

        return exchange_authorization_code(
            db, client, client_secret, code, redirect_uri, code_verifier, request
        )

    # 3. Refresh Token Grant
    elif grant_type == "refresh_token":
        if not refresh_token:
            raise HTTPException(status_code=400, detail={"error": "invalid_request", "error_description": "refresh_token required"})

        ref_hash = hash_token(refresh_token)
        ref_record = db.query(RefreshToken).filter(
            RefreshToken.token_hash == ref_hash,
            RefreshToken.client_id == client_id,
            RefreshToken.is_revoked == False
        ).first()

        if not ref_record or ref_record.expires_at < datetime.utcnow():
            raise HTTPException(status_code=400, detail={"error": "invalid_grant", "error_description": "Refresh token expired or revoked"})

        user = db.query(User).filter(User.id == ref_record.user_id, User.is_active == True).first()
        if not user:
            raise HTTPException(status_code=400, detail={"error": "invalid_grant", "error_description": "User inactive"})

        access_token_expires = timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
        access_token = create_jwt_token({
            "sub": str(user.id),
            "client_id": client_id,
            "scope": "openid profile email",
            "token_type": "access_token"
        }, expires_delta=access_token_expires)

        db.add(AccessToken(
            token_hash=hash_token(access_token),
            client_id=client.client_id,
            user_id=user.id,
            scope="openid profile email",
            expires_at=datetime.utcnow() + access_token_expires
        ))
        new_refresh_token = f"sl_refresh_{secrets.token_urlsafe(32)}"
        ref_record.is_revoked = True
        db.add(RefreshToken(
            token_hash=hash_token(new_refresh_token),
            client_id=client.client_id,
            user_id=user.id,
            expires_at=datetime.utcnow() + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
        ))
        db.commit()

        return {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": int(access_token_expires.total_seconds()),
            "refresh_token": new_refresh_token,
            "scope": "openid profile email"
        }

    else:
        raise HTTPException(
            status_code=400,
            detail={"error": "unsupported_grant_type", "error_description": f"Unsupported grant_type '{grant_type}'"}
        )

@oauth_router.get("/oauth/userinfo")
def userinfo(
    request: Request,
    db: Session = Depends(get_db)
):
    """
    OpenID Connect UserInfo Endpoint.
    Returns authenticated user identity claims.
    IMPORTANT: Biometric raw templates are NEVER returned here!
    """
    auth_header = request.headers.get("Authorization")
    if not auth_header or not auth_header.startswith("Bearer "):
        raise HTTPException(
            status_code=401,
            detail="Bearer token required in Authorization header"
        )

    token = auth_header.split(" ", 1)[1]
    payload = decode_jwt_token(token)
    if not payload or "sub" not in payload or payload.get("token_type") != "access_token":
        raise HTTPException(status_code=401, detail="Invalid or expired access token")

    # Verify token is not revoked in database
    token_hash = hash_token(token)
    active_token = db.query(AccessToken).filter(
        AccessToken.token_hash == token_hash,
        AccessToken.client_id == payload.get("client_id"),
        AccessToken.is_revoked == False,
        AccessToken.expires_at > datetime.utcnow()
    ).first()

    if not active_token:
        raise HTTPException(status_code=401, detail="Access token is revoked or no longer active")

    try:
        user_id = int(payload["sub"])
    except (ValueError, TypeError):
        raise HTTPException(status_code=401, detail="Invalid token subject")

    user = db.query(User).filter(User.id == user_id, User.is_active == True).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    scopes = set(active_token.scope.split())
    claims = {"sub": str(user.id)}
    if "profile" in scopes:
        claims["name"] = user.full_name
    if "email" in scopes:
        claims["email"] = user.email
        claims["email_verified"] = user.is_verified
    claims["auth_time"] = payload.get("auth_time", payload.get("iat", int(datetime.utcnow().timestamp())))
    if "biometric" in scopes:
        claims["biometric_authenticated"] = bool(payload.get("biometric_authenticated"))
    return claims

@oauth_router.post("/oauth/revoke")
def revoke_token(
    token: str = Form(...),
    token_type_hint: Optional[str] = Form(None),
    client_id: Optional[str] = Form(None),
    client_secret: Optional[str] = Form(None),
    db: Session = Depends(get_db)
):
    """Token Revocation endpoint per RFC 7009."""
    if not client_id or not client_secret:
        raise HTTPException(
            status_code=401,
            detail={"error": "invalid_client", "error_description": "Client credentials required"}
        )
    client = authenticate_oauth_client(db, client_id, client_secret)
    hashed = hash_token(token)
    # Check access tokens
    access = db.query(AccessToken).filter(
        AccessToken.token_hash == hashed,
        AccessToken.client_id == client.client_id
    ).first()
    if access:
        access.is_revoked = True

    # Check refresh tokens
    ref = db.query(RefreshToken).filter(
        RefreshToken.token_hash == hashed,
        RefreshToken.client_id == client.client_id
    ).first()
    if ref:
        ref.is_revoked = True

    db.commit()
    return {"revoked": True}

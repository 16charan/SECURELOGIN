import secrets
import hashlib
from datetime import datetime, timedelta, timezone
from typing import Optional, Dict, Any
from fastapi import Request, HTTPException, Depends, status
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session
import jwt
from jwt.exceptions import PyJWTError as JWTError
from passlib.context import CryptContext

from app.config import settings
from app.database import get_db
from app.models.user import User
from app.models.audit import UserSession, AuditLog
from app.models.demo import UserSessionAuthMethod
from app.models.oauth import AccessToken

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


def _normalize_bcrypt_password(password: str) -> str:
    """bcrypt only accepts passwords up to 72 bytes; truncate safely to match library limits."""
    if password is None:
        return ""
    encoded = password.encode("utf-8")
    if len(encoded) <= 72:
        return password
    return encoded[:72].decode("utf-8", errors="ignore")


def hash_password(password: str) -> str:
    return pwd_context.hash(_normalize_bcrypt_password(password))


def verify_password(plain_password: str, hashed_password: str) -> bool:
    if not hashed_password:
        return False
    return pwd_context.verify(_normalize_bcrypt_password(plain_password), hashed_password)

def hash_token(token: str) -> str:
    """Produces SHA-256 hash of tokens/secrets for safe database lookup."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()

def generate_client_credentials() -> tuple[str, str]:
    """Generates (client_id, raw_client_secret). Raw secret shown once."""
    client_id = f"sl_client_{secrets.token_hex(12)}"
    client_secret = f"sl_secret_{secrets.token_urlsafe(32)}"
    return client_id, client_secret

def generate_authorization_code() -> str:
    return f"sl_code_{secrets.token_urlsafe(32)}"

def create_jwt_token(
    data: Dict[str, Any],
    expires_delta: Optional[timedelta] = None,
    signing_key: Optional[str] = None
) -> str:
    to_encode = data.copy()
    now = datetime.now(timezone.utc)
    if expires_delta:
        expire = now + expires_delta
    else:
        expire = now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"iat": int(now.timestamp()), "exp": int(expire.timestamp())})
    return jwt.encode(to_encode, signing_key or settings.SECRET_KEY, algorithm=settings.ALGORITHM)

def decode_jwt_token(
    token: str,
    audience: Optional[str] = None,
    signing_key: Optional[str] = None
) -> Optional[Dict[str, Any]]:
    try:
        payload = jwt.decode(
            token,
            signing_key or settings.SECRET_KEY,
            algorithms=[settings.ALGORITHM],
            audience=audience
        )
        return payload
    except JWTError:
        return None

def create_user_session(
    db: Session,
    user: User,
    request: Request,
    auth_method: str = "password"
) -> str:
    """Creates a database-tracked user session and returns raw session token."""
    raw_token = f"sl_sess_{secrets.token_urlsafe(32)}"
    ip = request.client.host if request.client else "127.0.0.1"
    ua = request.headers.get("user-agent", "Unknown")[:500]

    expires_at = datetime.utcnow() + timedelta(days=7)
    session_obj = UserSession(
        session_token=hash_token(raw_token),
        user_id=user.id,
        ip_address=ip,
        user_agent=ua,
        expires_at=expires_at,
        is_active=True
    )
    db.add(session_obj)
    db.add(UserSessionAuthMethod(
        session_token_hash=hash_token(raw_token),
        auth_method=auth_method
    ))

    # Log audit event
    log_audit_event(
        db,
        event_type="LOGIN_SUCCESS",
        user_id=user.id,
        status="SUCCESS",
        request=request,
        details={"method": "session_created"}
    )
    db.commit()
    return raw_token

def log_audit_event(
    db: Session,
    event_type: str,
    status: str,
    user_id: Optional[int] = None,
    client_id: Optional[str] = None,
    request: Optional[Request] = None,
    details: Optional[Dict[str, Any]] = None
):
    ip = request.client.host if request and request.client else "127.0.0.1"
    ua = request.headers.get("user-agent", "Unknown")[:500] if request else "Unknown"
    import json
    log = AuditLog(
        timestamp=datetime.utcnow(),
        event_type=event_type,
        user_id=user_id,
        client_id=client_id,
        ip_address=ip,
        user_agent=ua,
        status=status,
        details_json=json.dumps(details or {})
    )
    db.add(log)

def get_current_user_optional(request: Request, db: Session = Depends(get_db)) -> Optional[User]:
    """Retrieves authenticated user from session cookie or Authorization Bearer header."""
    # 1. Check session cookie
    raw_token = request.cookies.get("sl_session")
    if raw_token:
        hashed = hash_token(raw_token)
        sess = db.query(UserSession).filter(
            UserSession.session_token == hashed,
            UserSession.is_active == True,
            UserSession.expires_at > datetime.utcnow()
        ).first()
        if sess and sess.user and sess.user.is_active:
            return sess.user

    # 2. Check Bearer Authorization header
    auth_header = request.headers.get("Authorization")
    if auth_header and auth_header.startswith("Bearer "):
        token = auth_header.split(" ", 1)[1]
        payload = decode_jwt_token(token)
        if payload and "sub" in payload and payload.get("token_type") == "access_token":
            token_record = db.query(AccessToken).filter(
                AccessToken.token_hash == hash_token(token),
                AccessToken.client_id == payload.get("client_id"),
                AccessToken.is_revoked == False,
                AccessToken.expires_at > datetime.utcnow()
            ).first()
            if not token_record:
                return None
            try:
                user_id = int(payload["sub"])
                user = db.query(User).filter(User.id == user_id, User.is_active == True).first()
                if user:
                    return user
            except (ValueError, TypeError):
                pass
    return None

def get_current_user(request: Request, db: Session = Depends(get_db)) -> User:
    """Dependency requiring active user authentication. Raises 401 if missing."""
    user = get_current_user_optional(request, db)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required"
        )
    return user

def require_admin(request: Request, db: Session = Depends(get_db)) -> User:
    """
    CRITICAL SECURITY CHECK:
    Strict server-side RBAC validation.
    Normal users MUST NEVER access admin endpoints.
    Checks authenticated user role == 'admin'.
    """
    user = get_current_user_optional(request, db)
    if not user:
        # If API or HTML request
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Administrative authentication required"
        )
    if user.role != "admin":
        # Log unauthorized attempt
        log_audit_event(
            db,
            event_type="UNAUTHORIZED_ADMIN_ACCESS_ATTEMPT",
            status="FAILURE",
            user_id=user.id,
            request=request,
            details={"attempted_path": request.url.path, "role": user.role}
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access forbidden: Administrator privileges required."
        )
    return user

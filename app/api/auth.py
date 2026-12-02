from datetime import datetime
from fastapi import APIRouter, Request, Depends, HTTPException, Form, status
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.user import User
from app.schemas.user import UserCreate, UserLogin, UserResponse
from app.security.auth import (
    hash_password,
    verify_password,
    create_user_session,
    get_current_user_optional,
    log_audit_event
)

auth_api_router = APIRouter(prefix="/api/auth", tags=["Authentication API"])

@auth_api_router.post("/register", response_model=UserResponse)
def register_user(
    payload: UserCreate,
    request: Request,
    db: Session = Depends(get_db)
):
    """Registers account credentials before biometric enrollment."""
    existing = db.query(User).filter(User.email == payload.email.lower().strip()).first()
    if existing:
        raise HTTPException(
            status_code=400,
            detail="An account with this email address already exists."
        )

    hashed_pwd = hash_password(payload.password) if payload.password else None
    user = User(
        email=payload.email.lower().strip(),
        full_name=payload.full_name.strip(),
        hashed_password=hashed_pwd,
        role="user",
        selected_demo=payload.selected_demo,
        is_active=True,
        is_verified=True
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    log_audit_event(
        db,
        event_type="USER_REGISTERED",
        status="SUCCESS",
        user_id=user.id,
        request=request,
        details={"email": user.email}
    )
    db.commit()

    return user

@auth_api_router.post("/login-password")
def login_password(
    request: Request,
    payload: UserLogin,
    db: Session = Depends(get_db)
):
    """Fallback password login."""
    user = db.query(User).filter(User.email == payload.email.lower().strip(), User.is_active == True).first()
    if not user or not verify_password(payload.password, user.hashed_password):
        log_audit_event(
            db,
            event_type="LOGIN_FAILED",
            status="FAILURE",
            request=request,
            details={"email": payload.email, "reason": "invalid_credentials"}
        )
        db.commit()
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password."
        )

    raw_token = create_user_session(db, user, request)
    response = JSONResponse(content={
        "status": "success",
        "message": "Authentication successful",
        "user": {
            "id": user.id,
            "email": user.email,
            "full_name": user.full_name,
            "role": user.role
        }
    })
    response.set_cookie(
        key="sl_session",
        value=raw_token,
        httponly=True,
        samesite="lax",
        secure=False,  # Set to True in production HTTPS
        max_age=7 * 24 * 3600
    )
    return response

@auth_api_router.post("/logout")
def logout(
    request: Request,
    db: Session = Depends(get_db)
):
    """Logs out current user session."""
    raw_token = request.cookies.get("sl_session")
    if raw_token:
        from app.models.audit import UserSession
        from app.security.auth import hash_token
        hashed = hash_token(raw_token)
        sess = db.query(UserSession).filter(UserSession.session_token == hashed).first()
        if sess:
            sess.is_active = False
            db.commit()

    response = JSONResponse(content={"status": "success", "message": "Logged out successfully"})
    response.delete_cookie("sl_session")
    return response

from datetime import datetime
from fastapi import APIRouter, Request, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.user import User
from app.models.biometric import BiometricCredential
from app.models.oauth import UserConsent, OAuthClient
from app.models.audit import UserSession, AuditLog
from app.security.auth import get_current_user

user_api_router = APIRouter(prefix="/api/user", tags=["User Profile & Security APIs"])

@user_api_router.get("/profile")
def get_user_profile(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Returns profile information for currently authenticated user."""
    bio = db.query(BiometricCredential).filter(
        BiometricCredential.user_id == current_user.id,
        BiometricCredential.is_active == True
    ).first()

    connected_apps_count = db.query(UserConsent).filter(
        UserConsent.user_id == current_user.id,
        UserConsent.is_revoked == False
    ).count()

    active_sessions_count = db.query(UserSession).filter(
        UserSession.user_id == current_user.id,
        UserSession.is_active == True,
        UserSession.expires_at > datetime.utcnow()
    ).count()

    return {
        "id": current_user.id,
        "email": current_user.email,
        "full_name": current_user.full_name,
        "role": current_user.role,
        "has_biometrics": bio is not None,
        "biometric_details": {
            "model_name": bio.model_name if bio else None,
            "model_version": bio.model_version if bio else None,
            "embedding_dim": bio.embedding_dim if bio else None,
            "quality_score": bio.quality_score if bio else None,
            "enrolled_at": bio.enrolled_at if bio else None
        } if bio else None,
        "connected_apps_count": connected_apps_count,
        "active_sessions_count": active_sessions_count,
        "created_at": current_user.created_at
    }

@user_api_router.get("/connected-apps")
def get_connected_applications(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Lists external applications the user has granted OAuth consent to."""
    consents = db.query(UserConsent).filter(
        UserConsent.user_id == current_user.id,
        UserConsent.is_revoked == False
    ).all()

    results = []
    for c in consents:
        client = db.query(OAuthClient).filter(OAuthClient.client_id == c.client_id).first()
        results.append({
            "id": c.id,
            "client_id": c.client_id,
            "client_name": client.client_name if client else "Unknown Application",
            "description": client.description if client else "",
            "scopes": c.scopes,
            "granted_at": c.granted_at
        })
    return results

@user_api_router.post("/connected-apps/{client_id}/revoke")
def revoke_connected_app(
    client_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Revokes user's consent for a specific external application."""
    consent = db.query(UserConsent).filter(
        UserConsent.user_id == current_user.id,
        UserConsent.client_id == client_id
    ).first()

    if not consent:
        raise HTTPException(status_code=404, detail="Application consent not found.")

    consent.is_revoked = True
    db.commit()
    return {"status": "success", "message": "Application access revoked."}

@user_api_router.get("/sessions")
def get_active_sessions(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Lists current user's active device sessions."""
    sessions = db.query(UserSession).filter(
        UserSession.user_id == current_user.id,
        UserSession.is_active == True,
        UserSession.expires_at > datetime.utcnow()
    ).order_by(UserSession.created_at.desc()).all()

    results = []
    for s in sessions:
        results.append({
            "id": s.id,
            "ip_address": s.ip_address,
            "user_agent": s.user_agent,
            "created_at": s.created_at,
            "expires_at": s.expires_at
        })
    return results

@user_api_router.post("/sessions/{session_id}/terminate")
def terminate_session(
    session_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Terminates a specific session of the current user."""
    sess = db.query(UserSession).filter(
        UserSession.id == session_id,
        UserSession.user_id == current_user.id
    ).first()

    if not sess:
        raise HTTPException(status_code=404, detail="Session not found.")

    sess.is_active = False
    db.commit()
    return {"status": "success", "message": "Session terminated successfully."}

@user_api_router.get("/activity")
def get_user_activity(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Returns recent security activity timeline for user."""
    logs = db.query(AuditLog).filter(
        AuditLog.user_id == current_user.id
    ).order_by(AuditLog.timestamp.desc()).limit(20).all()

    results = []
    for l in logs:
        results.append({
            "id": l.id,
            "event_type": l.event_type,
            "timestamp": l.timestamp,
            "ip_address": l.ip_address,
            "status": l.status,
            "details": l.details_json
        })
    return results

from datetime import datetime, timedelta
from typing import Optional, List
from fastapi import APIRouter, Request, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session
from sqlalchemy import func

from app.database import get_db
from app.config import settings
from app.models.user import User
from app.models.biometric import BiometricCredential
from app.models.oauth import OAuthClient, AccessToken
from app.models.audit import AuditLog, UserSession
from app.security.auth import require_admin, log_audit_event

admin_api_router = APIRouter(prefix="/api/admin", tags=["Admin Management APIs"])

@admin_api_router.get("/stats")
def get_system_stats(
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Returns platform health, security and verification statistics."""
    total_users = db.query(func.count(User.id)).scalar() or 0
    total_biometrics = db.query(func.count(BiometricCredential.id)).filter(BiometricCredential.is_active == True).scalar() or 0
    total_clients = db.query(func.count(OAuthClient.id)).filter(OAuthClient.is_active == True).scalar() or 0
    active_sessions = db.query(func.count(UserSession.id)).filter(
        UserSession.is_active == True,
        UserSession.expires_at > datetime.utcnow()
    ).scalar() or 0

    # 24h event counts
    since_24h = datetime.utcnow() - timedelta(hours=24)
    total_auth_attempts = db.query(func.count(AuditLog.id)).filter(
        AuditLog.timestamp >= since_24h,
        AuditLog.event_type.in_(["LOGIN_SUCCESS", "LOGIN_FAILED", "FACE_MISMATCH"])
    ).scalar() or 0

    successful_auth = db.query(func.count(AuditLog.id)).filter(
        AuditLog.timestamp >= since_24h,
        AuditLog.event_type == "LOGIN_SUCCESS"
    ).scalar() or 0

    face_mismatches = db.query(func.count(AuditLog.id)).filter(
        AuditLog.timestamp >= since_24h,
        AuditLog.event_type == "FACE_MISMATCH"
    ).scalar() or 0

    liveness_failures = db.query(func.count(AuditLog.id)).filter(
        AuditLog.timestamp >= since_24h,
        AuditLog.event_type == "LIVENESS_FAILED"
    ).scalar() or 0

    pass_rate = round((successful_auth / total_auth_attempts * 100), 1) if total_auth_attempts > 0 else 100.0

    return {
        "total_users": total_users,
        "total_biometrics": total_biometrics,
        "total_clients": total_clients,
        "active_sessions": active_sessions,
        "stats_24h": {
            "auth_attempts": total_auth_attempts,
            "auth_success": successful_auth,
            "face_mismatches": face_mismatches,
            "liveness_failures": liveness_failures,
            "pass_rate_percentage": pass_rate
        },
        "config": {
            "similarity_threshold": settings.BIOMETRIC_SIMILARITY_THRESHOLD,
            "liveness_timeout": settings.LIVENESS_CHALLENGE_TIMEOUT,
            "detection_threshold": settings.FACE_DETECTION_SCORE_THRESHOLD
        }
    }

@admin_api_router.get("/users")
def list_users(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    search: Optional[str] = Query(None),
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Lists registered users with their biometric status."""
    q = db.query(User)
    if search:
        search_filter = f"%{search}%"
        q = q.filter((User.email.ilike(search_filter)) | (User.full_name.ilike(search_filter)))

    total = q.count()
    users = q.order_by(User.created_at.desc()).offset(offset).limit(limit).all()

    results = []
    for u in users:
        bio = db.query(BiometricCredential).filter(BiometricCredential.user_id == u.id).first()
        results.append({
            "id": u.id,
            "email": u.email,
            "full_name": u.full_name,
            "role": u.role,
            "is_active": u.is_active,
            "has_biometric": bio is not None and bio.is_active,
            "biometric_enrolled_at": bio.enrolled_at if bio else None,
            "created_at": u.created_at
        })

    return {"total": total, "users": results}

@admin_api_router.post("/users/{user_id}/toggle-status")
def toggle_user_status(
    user_id: int,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Enables or disables a user account."""
    if user_id == admin.id:
        raise HTTPException(status_code=400, detail="Administrators cannot disable their own account.")

    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")

    user.is_active = not user.is_active
    status_str = "ENABLED" if user.is_active else "DISABLED"

    log_audit_event(
        db,
        event_type="ADMIN_USER_STATUS_CHANGE",
        status="WARNING",
        user_id=user.id,
        request=request,
        details={"admin_id": admin.id, "new_status": status_str}
    )
    db.commit()

    return {"status": "success", "is_active": user.is_active, "message": f"User {status_str.lower()} successfully."}

@admin_api_router.delete("/users/{user_id}")
def delete_user(
    user_id: int,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Permanently removes user and cascaded credentials."""
    if user_id == admin.id:
        raise HTTPException(status_code=400, detail="Administrators cannot delete their own account.")

    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")

    db.delete(user)
    db.commit()
    return {"status": "success", "message": "User deleted successfully."}

@admin_api_router.get("/biometrics")
def list_biometrics(
    limit: int = Query(50, ge=1, le=200),
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """
    Lists biometric credentials metadata.
    PROTECTED: Raw embeddings are strictly withheld!
    """
    bios = db.query(BiometricCredential).join(User).order_by(BiometricCredential.enrolled_at.desc()).limit(limit).all()
    results = []
    for b in bios:
        results.append({
            "id": b.id,
            "user_id": b.user_id,
            "user_email": b.user.email if b.user else "Unknown",
            "user_name": b.user.full_name if b.user else "Unknown",
            "model_name": b.model_name,
            "model_version": b.model_version,
            "embedding_dim": b.embedding_dim,
            "quality_score": b.quality_score,
            "sample_count": b.sample_count,
            "is_active": b.is_active,
            "enrolled_at": b.enrolled_at,
            "updated_at": b.updated_at
        })
    return results

@admin_api_router.get("/clients")
def list_all_clients(
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Lists all registered OAuth applications across the platform."""
    clients = db.query(OAuthClient).order_by(OAuthClient.created_at.desc()).all()
    results = []
    for c in clients:
        results.append({
            "id": c.id,
            "client_id": c.client_id,
            "client_name": c.client_name,
            "description": c.description,
            "redirect_uris": c.redirect_uris,
            "app_type": c.app_type,
            "is_active": c.is_active,
            "is_trusted": c.is_trusted,
            "owner_email": c.owner.email if c.owner else "System Pre-registered",
            "created_at": c.created_at
        })
    return results

@admin_api_router.post("/clients/{client_id}/toggle-status")
def toggle_client_status(
    client_id: str,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Enables or disables an external application's OAuth integration."""
    client = db.query(OAuthClient).filter(OAuthClient.client_id == client_id).first()
    if not client:
        raise HTTPException(status_code=404, detail="Client not found.")

    client.is_active = not client.is_active
    db.commit()
    return {"status": "success", "is_active": client.is_active}

@admin_api_router.get("/audit-logs")
def list_audit_logs(
    limit: int = Query(50, ge=1, le=200),
    event_type: Optional[str] = Query(None),
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Returns platform security audit logs."""
    q = db.query(AuditLog)
    if event_type:
        q = q.filter(AuditLog.event_type == event_type)

    logs = q.order_by(AuditLog.timestamp.desc()).limit(limit).all()
    results = []
    for l in logs:
        results.append({
            "id": l.id,
            "timestamp": l.timestamp,
            "event_type": l.event_type,
            "user_email": l.user.email if l.user else None,
            "client_id": l.client_id,
            "ip_address": l.ip_address,
            "user_agent": l.user_agent,
            "status": l.status,
            "details": l.details_json
        })
    return results

@admin_api_router.get("/sessions")
def list_active_sessions(
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Lists currently active sessions."""
    sessions = db.query(UserSession).join(User).filter(
        UserSession.is_active == True,
        UserSession.expires_at > datetime.utcnow()
    ).order_by(UserSession.created_at.desc()).limit(50).all()

    results = []
    for s in sessions:
        results.append({
            "id": s.id,
            "user_email": s.user.email,
            "ip_address": s.ip_address,
            "user_agent": s.user_agent,
            "created_at": s.created_at,
            "expires_at": s.expires_at
        })
    return results

@admin_api_router.post("/sessions/{session_id}/terminate")
def terminate_session(
    session_id: int,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Remotely terminates a user session."""
    sess = db.query(UserSession).filter(UserSession.id == session_id).first()
    if not sess:
        raise HTTPException(status_code=404, detail="Session not found.")
    sess.is_active = False
    db.commit()
    return {"status": "success", "message": "Session terminated."}

@admin_api_router.post("/settings")
def update_settings(
    payload: dict,
    admin: User = Depends(require_admin)
):
    """Updates biometric matching parameters dynamically."""
    if "similarity_threshold" in payload:
        new_val = float(payload["similarity_threshold"])
        if 0.1 <= new_val <= 0.9:
            settings.BIOMETRIC_SIMILARITY_THRESHOLD = new_val

    if "liveness_timeout" in payload:
        new_timeout = int(payload["liveness_timeout"])
        if 30 <= new_timeout <= 300:
            settings.LIVENESS_CHALLENGE_TIMEOUT = new_timeout

    return {
        "status": "success",
        "message": "Security settings updated successfully.",
        "settings": {
            "similarity_threshold": settings.BIOMETRIC_SIMILARITY_THRESHOLD,
            "liveness_timeout": settings.LIVENESS_CHALLENGE_TIMEOUT
        }
    }

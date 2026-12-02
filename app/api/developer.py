from datetime import datetime
from typing import List, Optional
from fastapi import APIRouter, Request, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.user import User
from app.models.oauth import OAuthClient
from app.schemas.oauth import (
    ClientRegisterRequest,
    ClientResponse,
    ClientCreatedResponse
)
from app.security.auth import (
    get_current_user,
    generate_client_credentials,
    hash_token,
    log_audit_event
)

dev_api_router = APIRouter(prefix="/api/developer", tags=["Developer APIs"])

@dev_api_router.get("/apps", response_model=List[ClientResponse])
def list_developer_apps(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Lists all OAuth client applications registered by the logged-in developer."""
    clients = db.query(OAuthClient).filter(
        OAuthClient.owner_user_id == current_user.id
    ).order_by(OAuthClient.created_at.desc()).all()
    return clients

@dev_api_router.post("/apps", response_model=ClientCreatedResponse)
def register_application(
    payload: ClientRegisterRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Registers a new external application for Secure-Login OAuth integration.
    Generates unique Client ID and cryptographically secure Client Secret.
    """
    client_id, raw_client_secret = generate_client_credentials()

    client = OAuthClient(
        client_id=client_id,
        client_secret_hash=hash_token(raw_client_secret),
        client_name=payload.client_name.strip(),
        description=payload.description.strip() if payload.description else "",
        redirect_uris=payload.redirect_uris.strip(),
        app_type=payload.app_type,
        owner_user_id=current_user.id,
        is_active=True,
        is_trusted=False
    )
    db.add(client)
    db.commit()
    db.refresh(client)

    log_audit_event(
        db,
        event_type="CLIENT_CREATED",
        status="SUCCESS",
        user_id=current_user.id,
        client_id=client.client_id,
        request=request,
        details={"client_name": client.client_name}
    )
    db.commit()

    return ClientCreatedResponse(
        id=client.id,
        client_id=client.client_id,
        client_secret=raw_client_secret,
        client_name=client.client_name,
        description=client.description,
        redirect_uris=client.redirect_uris,
        app_type=client.app_type,
        is_active=client.is_active,
        created_at=client.created_at
    )

@dev_api_router.put("/apps/{app_id}", response_model=ClientResponse)
def update_application(
    app_id: int,
    payload: ClientRegisterRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Updates application details and redirect URIs."""
    client = db.query(OAuthClient).filter(
        OAuthClient.id == app_id,
        OAuthClient.owner_user_id == current_user.id
    ).first()
    if not client:
        raise HTTPException(status_code=404, detail="Application not found.")

    client.client_name = payload.client_name.strip()
    client.description = payload.description.strip() if payload.description else ""
    client.redirect_uris = payload.redirect_uris.strip()
    client.app_type = payload.app_type
    client.updated_at = datetime.utcnow()
    db.commit()
    db.refresh(client)
    return client

@dev_api_router.post("/apps/{app_id}/regenerate-secret")
def regenerate_client_secret(
    app_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Regenerates the client secret. The old secret is immediately invalidated."""
    client = db.query(OAuthClient).filter(
        OAuthClient.id == app_id,
        OAuthClient.owner_user_id == current_user.id
    ).first()
    if not client:
        raise HTTPException(status_code=404, detail="Application not found.")

    _, new_secret = generate_client_credentials()
    client.client_secret_hash = hash_token(new_secret)
    client.updated_at = datetime.utcnow()

    log_audit_event(
        db,
        event_type="CLIENT_SECRET_REGENERATED",
        status="SUCCESS",
        user_id=current_user.id,
        client_id=client.client_id,
        request=request
    )
    db.commit()

    return {
        "client_id": client.client_id,
        "new_client_secret": new_secret,
        "message": "Store this new secret securely. It will not be shown again."
    }

@dev_api_router.delete("/apps/{app_id}")
def revoke_application(
    app_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Deletes/revokes an OAuth client application and invalidates all associated tokens."""
    client = db.query(OAuthClient).filter(
        OAuthClient.id == app_id,
        OAuthClient.owner_user_id == current_user.id
    ).first()
    if not client:
        raise HTTPException(status_code=404, detail="Application not found.")

    log_audit_event(
        db,
        event_type="CLIENT_REVOKED",
        status="WARNING",
        user_id=current_user.id,
        client_id=client.client_id,
        request=request,
        details={"client_name": client.client_name}
    )
    db.delete(client)
    db.commit()

    return {"status": "success", "message": "Application revoked successfully."}

from datetime import datetime
from typing import Optional, List
from pydantic import BaseModel, Field

class ClientRegisterRequest(BaseModel):
    client_name: str = Field(..., min_length=3, max_length=100)
    description: Optional[str] = Field(None, max_length=500)
    redirect_uris: str = Field(..., description="Comma-separated or newline-separated valid redirect URIs")
    app_type: str = Field("web", description="web, single_page_app, native")

class ClientResponse(BaseModel):
    id: int
    client_id: str
    client_name: str
    description: Optional[str] = None
    redirect_uris: str
    app_type: str
    is_active: bool
    created_at: datetime

    class Config:
        from_attributes = True

class ClientCreatedResponse(ClientResponse):
    client_secret: str  # Only returned once on initial generation

class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "Bearer"
    expires_in: int
    refresh_token: Optional[str] = None
    id_token: Optional[str] = None
    scope: str

class UserInfoResponse(BaseModel):
    sub: str
    name: str
    email: str
    email_verified: bool = True
    biometric_authenticated: bool = True
    auth_time: int

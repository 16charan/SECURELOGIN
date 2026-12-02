from datetime import datetime
from typing import Optional, Literal
from pydantic import BaseModel, EmailStr, Field

class UserCreate(BaseModel):
    email: EmailStr
    full_name: str = Field(..., min_length=2, max_length=100)
    password: Optional[str] = Field(None, min_length=8)
    selected_demo: Literal["student", "employee", "vault"]

class UserLogin(BaseModel):
    email: EmailStr
    password: str

class UserResponse(BaseModel):
    id: int
    email: EmailStr
    full_name: str
    role: str
    is_active: bool
    is_verified: bool
    has_biometric: bool = False
    created_at: datetime

    class Config:
        from_attributes = True

class UserProfile(BaseModel):
    id: int
    email: EmailStr
    full_name: str
    role: str
    is_active: bool
    has_biometrics: bool
    biometric_enrolled_at: Optional[datetime] = None
    biometric_model: Optional[str] = None
    connected_apps_count: int = 0
    active_sessions_count: int = 0

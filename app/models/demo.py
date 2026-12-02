from datetime import datetime

from sqlalchemy import Boolean, Column, Date, DateTime, ForeignKey, Integer, String, Text

from app.database import Base


class OAuthCodeChallenge(Base):
    __tablename__ = "oauth_code_challenges"

    code_hash = Column(String(64), primary_key=True)
    challenge = Column(String(128), nullable=True)
    nonce = Column(String(128), nullable=True)
    biometric_authenticated = Column(Boolean, default=False, nullable=False)
    auth_time = Column(Integer, nullable=True)


class UserSessionAuthMethod(Base):
    __tablename__ = "user_session_auth_methods"

    session_token_hash = Column(String(64), primary_key=True)
    auth_method = Column(String(50), nullable=False)


class DemoLoginTransaction(Base):
    __tablename__ = "demo_login_transactions"

    state_hash = Column(String(64), primary_key=True)
    app_key = Column(String(50), nullable=False)
    redirect_uri = Column(String(500), nullable=False)
    code_verifier = Column(String(128), nullable=False)
    nonce = Column(String(128), nullable=False)
    expires_at = Column(DateTime, nullable=False)


class DemoAppSession(Base):
    __tablename__ = "demo_app_sessions"

    session_hash = Column(String(64), primary_key=True)
    app_key = Column(String(50), nullable=False, index=True)
    user_id = Column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    csrf_token = Column(String(64), nullable=False)
    expires_at = Column(DateTime, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class VaultDocument(Base):
    __tablename__ = "vault_documents"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    storage_key = Column(String(100), unique=True, nullable=False)
    original_name = Column(String(255), nullable=False)
    category = Column(String(50), nullable=False)
    media_type = Column(String(100), nullable=False)
    size_bytes = Column(Integer, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class VaultDocumentAccess(Base):
    __tablename__ = "vault_document_accesses"

    id = Column(Integer, primary_key=True, index=True)
    document_id = Column(ForeignKey("vault_documents.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    ip_address = Column(String(100), nullable=True)
    accessed_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class EmployeeLeaveRequest(Base):
    __tablename__ = "employee_leave_requests"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    start_date = Column(Date, nullable=False)
    end_date = Column(Date, nullable=False)
    reason = Column(Text, nullable=False)
    status = Column(String(30), default="Pending", nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

from datetime import datetime
from sqlalchemy import Column, Integer, String, Boolean, Float, Text, DateTime, ForeignKey
from sqlalchemy.orm import relationship
from app.database import Base

class BiometricCredential(Base):
    __tablename__ = "biometric_credentials"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), unique=True, index=True, nullable=False)
    # 128-dimensional floating point embedding vector stored as base64 string
    embedding_vector = Column(Text, nullable=False)
    model_name = Column(String(100), default="OpenCV YuNet + SFace CNN", nullable=False)
    model_version = Column(String(50), default="v1.0", nullable=False)
    embedding_dim = Column(Integer, default=128, nullable=False)
    quality_score = Column(Float, default=0.95, nullable=False)
    sample_count = Column(Integer, default=3, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    enrolled_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    user = relationship("User", back_populates="biometric_credential")

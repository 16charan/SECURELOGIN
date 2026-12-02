from pathlib import Path
import secrets
from typing import List, Optional
from pydantic import Field, model_validator
from pydantic_settings import BaseSettings

BASE_DIR = Path(__file__).resolve().parent.parent

class Settings(BaseSettings):
    PROJECT_NAME: str = "Secure-Login"
    ENVIRONMENT: str = "development"
    DEBUG: bool = True

    # Security Keys
    SECRET_KEY: str = Field(default_factory=lambda: secrets.token_urlsafe(48))
    ADMIN_BOOTSTRAP_PASSWORD: Optional[str] = None
    DEMO_STUDENT_CLIENT_SECRET: str = Field(default_factory=lambda: secrets.token_urlsafe(32))
    DEMO_EMPLOYEE_CLIENT_SECRET: str = Field(default_factory=lambda: secrets.token_urlsafe(32))
    DEMO_VAULT_CLIENT_SECRET: str = Field(default_factory=lambda: secrets.token_urlsafe(32))
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    AUTH_CODE_EXPIRE_SECONDS: int = 300
    REFRESH_TOKEN_EXPIRE_DAYS: int = 30

    # Admin console route; access is enforced by admin authentication and role checks.
    ADMIN_SECRET_ROUTE: str = "/secure-admin-panel"

    # Biometric Settings (YuNet + SFace CNN)
    BIOMETRIC_SIMILARITY_THRESHOLD: float = 0.363
    LIVENESS_CHALLENGE_TIMEOUT: int = 120
    FACE_DETECTION_SCORE_THRESHOLD: float = 0.80
    ENROLLMENT_SAMPLE_COUNT: int = 3
    LIVENESS_BLUR_THRESHOLD: float = 15.0

    # Paths
    BASE_DIR: Path = BASE_DIR
    MODELS_DIR: Path = BASE_DIR / "app" / "biometrics" / "models"
    YUNET_MODEL_NAME: str = "face_detection_yunet_2023mar.onnx"
    SFACE_MODEL_NAME: str = "face_recognition_sface_2021dec.onnx"

    # Database
    DATABASE_URL: str = "sqlite:///./secure_login.db"

    # Server Network
    PUBLIC_SITE_URL: str = "https://example.com"
    HOST: str = "127.0.0.1"
    PORT: int = 8000
    CORS_ALLOWED_ORIGINS: List[str] = Field(default_factory=list)

    @property
    def yunet_path(self) -> Path:
        return self.MODELS_DIR / self.YUNET_MODEL_NAME

    @property
    def sface_path(self) -> Path:
        return self.MODELS_DIR / self.SFACE_MODEL_NAME

    @model_validator(mode="after")
    def validate_production_secrets(self):
        if self.ENVIRONMENT.lower() not in {"development", "dev", "test"}:
            if len(self.SECRET_KEY) < 32:
                raise ValueError("SECRET_KEY must be at least 32 characters outside development.")
            if not self.ADMIN_BOOTSTRAP_PASSWORD or len(self.ADMIN_BOOTSTRAP_PASSWORD) < 12:
                raise ValueError("ADMIN_BOOTSTRAP_PASSWORD must be configured with at least 12 characters outside development.")
        return self

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"
        extra = "ignore"

settings = Settings()

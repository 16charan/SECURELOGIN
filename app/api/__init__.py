from app.api.auth import auth_api_router
from app.api.biometrics import biometrics_api_router
from app.api.developer import dev_api_router
from app.api.admin import admin_api_router
from app.api.user import user_api_router

__all__ = [
    "auth_api_router",
    "biometrics_api_router",
    "dev_api_router",
    "admin_api_router",
    "user_api_router"
]

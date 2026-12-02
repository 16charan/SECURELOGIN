import os
import sys
import threading
import time
from pathlib import Path

# Add project root to sys.path
BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))

from app.config import settings
from app.database import init_db
from app.biometrics.model_loader import ensure_models
from app.main import seed_initial_data
import uvicorn

def banner():
    print("=" * 70)
    print("   SECURE-LOGIN | Enterprise Biometric Authentication Platform")
    print("   CNN Deep Face Recognition (YuNet + SFace) & OAuth 2.0 Identity")
    print("=" * 70)
    print(f"   Main Platform URL:       http://127.0.0.1:{settings.PORT}")
    print(f"   Developer Portal:        http://127.0.0.1:{settings.PORT}/developer")
    print(f"   Admin Console:            http://127.0.0.1:{settings.PORT}{settings.ADMIN_SECRET_ROUTE}")
    print(f"   Admin Login:              admin@securelogin.io")
    print("-" * 70)
    print("   Integrated Demos (Single-Port):")
    print(f"   &bull; Student Portal:         http://127.0.0.1:{settings.PORT}/demo/student")
    print(f"   &bull; Employee Portal:        http://127.0.0.1:{settings.PORT}/demo/employee")
    print(f"   &bull; Secure Vault:           http://127.0.0.1:{settings.PORT}/demo/vault")
    print("-" * 70)
    print("   Optional standalone demos: run with --standalone-demos")
    print("   &bull; Student Portal:         http://127.0.0.1:8001")
    print("   &bull; Employee Portal:        http://127.0.0.1:8002")
    print("   &bull; Secure Vault:           http://127.0.0.1:8003")
    print("=" * 70)

def main():
    # 1. Initialize database tables
    print("[1/4] Initializing database...")
    init_db()

    # 2. Check and load OpenCV ONNX models
    print("[2/4] Verifying YuNet & SFace CNN models...")
    models_ready = ensure_models()
    if not models_ready:
        print("[WARNING] Biometric models could not be loaded. Fallback detection will be used.")

    # 3. Seed initial admin & demo client applications
    print("[3/4] Seeding initial administrative and demo accounts...")
    seed_initial_data()

    # 4. Optionally launch multi-port demo servers
    if "--standalone-demos" in sys.argv and "--no-demos" not in sys.argv:
        try:
            from demos.run_demos import start_all_demos
            start_all_demos()
        except Exception as e:
            print(f"[Demos] Standalone ports could not start ({e}). Single-port demo routes remain active.")

    banner()

    # 5. Run FastAPI Application
    print(f"[4/4] Starting Secure-Login server on http://{settings.HOST}:{settings.PORT}...\n")
    uvicorn.run(
        "app.main:app",
        host=settings.HOST,
        port=settings.PORT,
        reload=False,
        log_level="info"
    )

if __name__ == "__main__":
    main()

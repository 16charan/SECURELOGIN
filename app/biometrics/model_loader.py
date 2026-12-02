import os
import ssl
import urllib.request
from pathlib import Path
from app.config import settings

YUNET_URL = "https://raw.githubusercontent.com/opencv/opencv_zoo/main/models/face_detection_yunet/face_detection_yunet_2023mar.onnx"
SFACE_URL = "https://raw.githubusercontent.com/opencv/opencv_zoo/main/models/face_recognition_sface/face_recognition_sface_2021dec.onnx"

def ensure_model_file(path: Path, url: str, min_size: int, label: str):
    """Ensures model file exists and is of appropriate size. Downloads if missing."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and path.stat().st_size >= min_size:
        return True

    print(f"[Biometric Models] Downloading {label} model weights from {url}...")
    try:
        # Create unverified SSL context for Windows environments
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 Secure-Login-Installer"})
        with urllib.request.urlopen(req, context=ctx, timeout=60) as response, open(path, "wb") as out_file:
            chunk_size = 64 * 1024
            while True:
                chunk = response.read(chunk_size)
                if not chunk:
                    break
                out_file.write(chunk)
        print(f"[Biometric Models] Successfully downloaded {label} ({path.stat().st_size} bytes)")
        return True
    except Exception as e:
        print(f"[Biometric Models] ERROR: Failed to download {label}: {e}")
        return False

def ensure_models() -> bool:
    """Verifies and ensures both YuNet and SFace ONNX models are present on disk."""
    yunet_ok = ensure_model_file(settings.yunet_path, YUNET_URL, 200_000, "YuNet Face Detector")
    sface_ok = ensure_model_file(settings.sface_path, SFACE_URL, 20_000_000, "SFace CNN Recognizer")
    return yunet_ok and sface_ok

# File paths
YUNET_PATH = settings.yunet_path
SFACE_PATH = settings.sface_path

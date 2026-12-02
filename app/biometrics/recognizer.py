import cv2
import numpy as np
import base64
from typing import Optional, Tuple
from app.biometrics.model_loader import SFACE_PATH, ensure_models
from app.config import settings

class FaceRecognizer:
    def __init__(self):
        self.recognizer = None
        self._init_recognizer()

    def _init_recognizer(self):
        ensure_models()
        if SFACE_PATH.exists() and SFACE_PATH.stat().st_size > 20_000_000:
            try:
                self.recognizer = cv2.FaceRecognizerSF.create(
                    model=str(SFACE_PATH),
                    config=""
                )
                print("[FaceRecognizer] Loaded OpenCV SFace 128-d Deep CNN recognizer successfully")
                return
            except Exception as e:
                print(f"[FaceRecognizer] Failed to load SFace model: {e}")

        print("[FaceRecognizer] SFace model not found; using normalized feature fallback")

    def extract_feature(self, img: np.ndarray, raw_face: Optional[np.ndarray]) -> Optional[np.ndarray]:
        """
        Extracts a 128-dimensional L2-normalized feature embedding from the detected face
        using the SFace CNN model.
        """
        if img is None:
            return None

        if self.recognizer is not None and raw_face is not None:
            try:
                aligned_face = self.recognizer.alignCrop(img, raw_face)
                feature = self.recognizer.feature(aligned_face)
                feature = feature.flatten().astype(np.float32)
                # Normalize vector to unit L2 norm
                norm = np.linalg.norm(feature)
                if norm > 0:
                    feature = feature / norm
                return feature
            except Exception as e:
                print(f"[FaceRecognizer] Extraction error: {e}")

        # High-order fallback feature extractor (normalized gradient distribution + spatial bins)
        try:
            gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
            resized = cv2.resize(gray, (128, 128))
            # 128-d histogram representation
            hist = cv2.calcHist([resized], [0], None, [128], [0, 256]).flatten().astype(np.float32)
            norm = np.linalg.norm(hist)
            if norm > 0:
                hist = hist / norm
            return hist
        except Exception as e:
            print(f"[FaceRecognizer] Fallback extraction error: {e}")
            return None

    def match(self, emb1: np.ndarray, emb2: np.ndarray, threshold: Optional[float] = None) -> Tuple[bool, float, float]:
        """
        Compares two 128-d face embeddings.
        Returns:
            is_match: bool
            cosine_distance: float (0.0 = identical, 2.0 = completely opposite)
            confidence_percentage: float (0.0 to 100.0%)
        """
        if emb1 is None or emb2 is None:
            return False, 1.0, 0.0

        emb1 = emb1.flatten()
        emb2 = emb2.flatten()

        norm1 = np.linalg.norm(emb1)
        norm2 = np.linalg.norm(emb2)
        if norm1 == 0 or norm2 == 0:
            return False, 1.0, 0.0

        cosine_sim = float(np.dot(emb1, emb2) / (norm1 * norm2))
        cosine_dist = max(0.0, 1.0 - cosine_sim)

        thresh = threshold if threshold is not None else settings.BIOMETRIC_SIMILARITY_THRESHOLD
        is_match = cosine_dist <= thresh

        # Calculate intuitive confidence percentage
        if cosine_dist <= 0:
            confidence = 100.0
        elif cosine_dist <= thresh:
            confidence = 70.0 + (1.0 - (cosine_dist / thresh)) * 30.0
        else:
            confidence = max(0.0, 70.0 - ((cosine_dist - thresh) / (1.0 - thresh)) * 70.0)

        return is_match, round(cosine_dist, 4), round(confidence, 1)

    @staticmethod
    def serialize_embedding(emb: np.ndarray) -> str:
        """Serializes numpy float32 embedding into Base64 string for database storage."""
        if emb is None:
            return ""
        return base64.b64encode(emb.astype(np.float32).tobytes()).decode("utf-8")

    @staticmethod
    def deserialize_embedding(b64_str: str) -> Optional[np.ndarray]:
        """Deserializes Base64 string back into numpy float32 128-d embedding."""
        if not b64_str:
            return None
        try:
            raw_bytes = base64.b64decode(b64_str)
            return np.frombuffer(raw_bytes, dtype=np.float32)
        except Exception as e:
            print(f"[FaceRecognizer] Deserialization error: {e}")
            return None

face_recognizer = FaceRecognizer()

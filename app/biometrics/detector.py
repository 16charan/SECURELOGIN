import cv2
import numpy as np
import base64
from typing import Optional, List, Dict, Any
from app.biometrics.model_loader import YUNET_PATH, ensure_models
from app.config import settings

class FaceDetector:
    def __init__(self, score_threshold: float = None, nms_threshold: float = 0.3):
        self.score_threshold = score_threshold or settings.FACE_DETECTION_SCORE_THRESHOLD
        self.nms_threshold = nms_threshold
        self.detector = None
        self.fallback_cascade = None
        self._init_detector()

    def _init_detector(self):
        ensure_models()
        if YUNET_PATH.exists() and YUNET_PATH.stat().st_size > 200_000:
            try:
                self.detector = cv2.FaceDetectorYN.create(
                    model=str(YUNET_PATH),
                    config="",
                    input_size=(320, 320),
                    score_threshold=self.score_threshold,
                    nms_threshold=self.nms_threshold,
                    top_k=5000
                )
                print("[FaceDetector] Loaded OpenCV YuNet CNN face detector successfully")
                return
            except Exception as e:
                print(f"[FaceDetector] YuNet initialization error: {e}")

        # Fallback to Haar Cascade if ONNX unavailable
        cascade_path = cv2.data.haarcascades + "haarcascade_frontalface_default.xml"
        self.fallback_cascade = cv2.CascadeClassifier(cascade_path)
        print("[FaceDetector] Loaded Haar Cascade fallback detector")

    @staticmethod
    def decode_base64_image(base64_str: str) -> Optional[np.ndarray]:
        """Decodes base64 data URI or raw base64 string to OpenCV BGR image"""
        try:
            if not base64_str:
                return None
            if "," in base64_str:
                base64_str = base64_str.split(",", 1)[1]
            image_bytes = base64.b64decode(base64_str)
            nparr = np.frombuffer(image_bytes, np.uint8)
            img = cv2.imdecode(nparr, cv2.IMREAD_COLOR)
            return img
        except Exception as e:
            print(f"[FaceDetector] Failed to decode image: {e}")
            return None

    @staticmethod
    def compute_blur_variance(img: np.ndarray) -> float:
        """Calculates Laplacian variance to detect blurry images or low-res static photos."""
        if img is None:
            return 0.0
        gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
        return float(cv2.Laplacian(gray, cv2.CV_64F).var())

    def detect(self, img: np.ndarray) -> List[Dict[str, Any]]:
        """
        Detects faces and 5 facial landmarks in the given image.
        Returns a list of detections with bbox, landmarks, score, and raw face vector.
        """
        if img is None:
            return []

        h, w, _ = img.shape
        results = []

        if self.detector is not None:
            self.detector.setInputSize((w, h))
            _, faces = self.detector.detect(img)

            if faces is not None:
                for face in faces:
                    # YuNet output format:
                    # [x, y, w, h, x_re, y_re, x_le, y_le, x_nt, y_nt, x_rcm, y_rcm, x_lcm, y_lcm, score]
                    bbox = [int(face[0]), int(face[1]), int(face[2]), int(face[3])]
                    landmarks = {
                        "right_eye": (float(face[4]), float(face[5])),
                        "left_eye": (float(face[6]), float(face[7])),
                        "nose_tip": (float(face[8]), float(face[9])),
                        "right_mouth": (float(face[10]), float(face[11])),
                        "left_mouth": (float(face[12]), float(face[13]))
                    }
                    score = float(face[-1])

                    results.append({
                        "bbox": bbox,
                        "landmarks": landmarks,
                        "score": score,
                        "raw_face": face
                    })
            return results

        # Fallback Haar Cascade
        if self.fallback_cascade is not None:
            gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
            faces = self.fallback_cascade.detectMultiScale(gray, scaleFactor=1.1, minNeighbors=5, minSize=(60, 60))
            for (x, y, fw, fh) in faces:
                results.append({
                    "bbox": [int(x), int(y), int(fw), int(fh)],
                    "landmarks": {
                        "right_eye": (float(x + fw * 0.3), float(y + fh * 0.35)),
                        "left_eye": (float(x + fw * 0.7), float(y + fh * 0.35)),
                        "nose_tip": (float(x + fw * 0.5), float(y + fh * 0.55)),
                        "right_mouth": (float(x + fw * 0.35), float(y + fh * 0.75)),
                        "left_mouth": (float(x + fw * 0.65), float(y + fh * 0.75))
                    },
                    "score": 0.90,
                    "raw_face": None
                })
        return results

face_detector = FaceDetector()

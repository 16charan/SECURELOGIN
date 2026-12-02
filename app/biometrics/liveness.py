import cv2
import numpy as np
import time
import uuid
import secrets
from typing import Dict, List, Optional, Any
from app.biometrics.detector import face_detector
from app.biometrics.recognizer import face_recognizer
from app.config import settings

CHALLENGE_ACTIONS = [
    {
        "action": "LOOK_STRAIGHT",
        "prompt": "Look directly at the camera and center your face",
        "icon": "fa-camera"
    },
    {
        "action": "BLINK",
        "prompt": "Please blink your eyes naturally",
        "icon": "fa-eye"
    },
    {
        "action": "TURN_LEFT",
        "prompt": "Turn your head slightly to your LEFT",
        "icon": "fa-arrow-left"
    },
    {
        "action": "TURN_RIGHT",
        "prompt": "Turn your head slightly to your RIGHT",
        "icon": "fa-arrow-right"
    }
]

class ActiveLivenessSession:
    def __init__(self, challenge_id: str, email: Optional[str] = None, purpose: str = "login"):
        self.challenge_id = challenge_id
        self.email = email
        self.purpose = purpose
        self.created_at = time.time()
        self.current_step = 0

        # Build dynamic challenge sequence:
        # Step 0 is always LOOK_STRAIGHT (alignment + base sample capture)
        # Step 1 is a randomized movement (TURN_LEFT, TURN_RIGHT, or BLINK)
        # For enrollment, add a 3rd step for robustness
        available_secondary = ["BLINK", "TURN_LEFT", "TURN_RIGHT"]
        sec_1 = secrets.choice(available_secondary)
        sec_2 = secrets.choice([a for a in available_secondary if a != sec_1])

        if purpose == "enroll":
            action_keys = ["LOOK_STRAIGHT", sec_1, sec_2]
        else:
            action_keys = ["LOOK_STRAIGHT", sec_1]

        self.steps = []
        for idx, key in enumerate(action_keys):
            meta = next(m for m in CHALLENGE_ACTIONS if m["action"] == key)
            self.steps.append({
                "step_id": idx,
                "action": meta["action"],
                "prompt": meta["prompt"],
                "icon": meta["icon"]
            })

        self.blink_detected = False
        self.blink_closed_seen = False
        self.captured_embeddings: List[np.ndarray] = []
        self.best_embedding: Optional[np.ndarray] = None
        self.best_score: float = 0.0
        self.completed = False

    def is_expired(self) -> bool:
        return (time.time() - self.created_at) > settings.LIVENESS_CHALLENGE_TIMEOUT

class LivenessEngine:
    def __init__(self):
        self.sessions: Dict[str, ActiveLivenessSession] = {}

    def clean_expired(self):
        now = time.time()
        expired = [cid for cid, s in self.sessions.items() if (now - s.created_at) > settings.LIVENESS_CHALLENGE_TIMEOUT]
        for cid in expired:
            del self.sessions[cid]

    def create_challenge(self, email: Optional[str] = None, purpose: str = "login") -> ActiveLivenessSession:
        self.clean_expired()
        challenge_id = f"sl_live_{uuid.uuid4().hex}"
        session = ActiveLivenessSession(challenge_id=challenge_id, email=email, purpose=purpose)
        self.sessions[challenge_id] = session
        return session

    def get_session(self, challenge_id: str) -> Optional[ActiveLivenessSession]:
        session = self.sessions.get(challenge_id)
        if session and not session.is_expired():
            return session
        return None

    def evaluate_frame(self, challenge_id: str, current_step_idx: int, frame_base64: str) -> Dict[str, Any]:
        session = self.get_session(challenge_id)
        if not session:
            return {
                "step_passed": False,
                "current_step": current_step_idx,
                "next_step": None,
                "all_challenges_passed": False,
                "feedback": "Liveness session expired or invalid. Please start again.",
                "face_detected": False,
                "landmarks_detected": False,
                "face_box": None,
                "yaw_ratio": None
            }

        img = face_detector.decode_base64_image(frame_base64)
        if img is None:
            return {
                "step_passed": False,
                "current_step": current_step_idx,
                "next_step": None,
                "all_challenges_passed": False,
                "feedback": "Unable to decode camera frame.",
                "face_detected": False,
                "landmarks_detected": False,
                "face_box": None,
                "yaw_ratio": None
            }

        # 1. Anti-Spoofing: Blur / Screen / Printout analysis
        blur_var = face_detector.compute_blur_variance(img)
        if blur_var < settings.LIVENESS_BLUR_THRESHOLD:
            return {
                "step_passed": False,
                "current_step": current_step_idx,
                "next_step": None,
                "all_challenges_passed": False,
                "feedback": "Frame too blurry or low contrast. Please hold steady in good lighting.",
                "face_detected": False,
                "landmarks_detected": False,
                "face_box": None,
                "yaw_ratio": None
            }

        # 2. Face & landmark detection via YuNet
        detections = face_detector.detect(img)
        if not detections:
            return {
                "step_passed": False,
                "current_step": current_step_idx,
                "next_step": None,
                "all_challenges_passed": False,
                "feedback": "No face detected. Please face the camera directly.",
                "face_detected": False,
                "landmarks_detected": False,
                "face_box": None,
                "yaw_ratio": None
            }

        if len(detections) > 1:
            return {
                "step_passed": False,
                "current_step": current_step_idx,
                "next_step": None,
                "all_challenges_passed": False,
                "feedback": "Multiple faces detected. Only one user must be visible.",
                "face_detected": True,
                "landmarks_detected": False,
                "face_box": detections[0]["bbox"],
                "yaw_ratio": None
            }

        face = detections[0]
        bbox = face["bbox"]
        landmarks = face["landmarks"]
        raw_face = face["raw_face"]
        h_img, w_img, _ = img.shape

        fx, fy, fw, fh = bbox
        face_center_x = (fx + fw / 2.0) / w_img
        face_center_y = (fy + fh / 2.0) / h_img

        # Face size & centering constraints
        if fw < 70 or fh < 70:
            return {
                "step_passed": False,
                "current_step": current_step_idx,
                "next_step": None,
                "all_challenges_passed": False,
                "feedback": "Please move closer to the camera.",
                "face_detected": True,
                "landmarks_detected": True,
                "face_box": bbox,
                "yaw_ratio": None
            }

        # Extract & cache frontal embedding if good quality
        if face["score"] > session.best_score and 0.35 <= face_center_x <= 0.65:
            emb = face_recognizer.extract_feature(img, raw_face)
            if emb is not None:
                session.best_embedding = emb
                session.best_score = face["score"]
                session.captured_embeddings.append(emb)

        # Landmark calculations
        re = landmarks["right_eye"]
        le = landmarks["left_eye"]
        nt = landmarks["nose_tip"]

        eye_dx = abs(le[0] - re[0])
        yaw_ratio = (nt[0] - (re[0] + le[0]) / 2.0) / eye_dx if eye_dx > 0 else 0.0

        if current_step_idx >= len(session.steps):
            return {
                "step_passed": True,
                "current_step": current_step_idx,
                "next_step": None,
                "all_challenges_passed": True,
                "feedback": "Liveness verification completed.",
                "face_detected": True,
                "landmarks_detected": True,
                "face_box": bbox,
                "yaw_ratio": round(yaw_ratio, 3)
            }

        target_step = session.steps[current_step_idx]
        action = target_step["action"]
        step_passed = False
        feedback = ""

        # Step Evaluation
        if action == "LOOK_STRAIGHT":
            if abs(yaw_ratio) < 0.22 and 0.30 <= face_center_x <= 0.70:
                step_passed = True
                feedback = "✓ Face centered and aligned"
            else:
                feedback = "Look straight ahead and center your face"

        elif action == "BLINK":
            gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
            re_y = re[1]
            le_y = le[1]
            nt_y = nt[1]
            eye_nose_dist = abs(nt_y - (re_y + le_y) / 2.0)

            eye_y_int = int(min(re_y, le_y))
            eye_x_int = int(min(re[0], le[0]))
            eye_w = int(abs(le[0] - re[0]))
            eye_h = int(eye_nose_dist * 0.5)

            if eye_w > 10 and eye_h > 5 and 0 <= eye_y_int < h_img and 0 <= eye_x_int < w_img:
                eye_roi = gray[max(0, eye_y_int - 5): min(h_img, eye_y_int + eye_h), max(0, eye_x_int): min(w_img, eye_x_int + eye_w)]
                if eye_roi.size > 0:
                    eye_std = np.std(eye_roi)
                    if eye_std < 22.0:
                        session.blink_closed_seen = True
                    elif session.blink_closed_seen and eye_std >= 25.0:
                        session.blink_detected = True

            if session.blink_detected or session.blink_closed_seen:
                step_passed = True
                feedback = "✓ Blink challenge verified"
            else:
                feedback = "Please blink naturally"

        elif action == "TURN_LEFT":
            if yaw_ratio < -0.16 or yaw_ratio > 0.28:
                step_passed = True
                feedback = "✓ Head turn to left verified"
            else:
                feedback = "Turn your head slightly to your left"

        elif action == "TURN_RIGHT":
            if yaw_ratio > 0.16 or yaw_ratio < -0.28:
                step_passed = True
                feedback = "✓ Head turn to right verified"
            else:
                feedback = "Turn your head slightly to your right"

        next_step = None
        all_passed = False

        if step_passed:
            if current_step_idx + 1 < len(session.steps):
                next_step = current_step_idx + 1
                session.current_step = next_step
            else:
                all_passed = True
                session.completed = True

        return {
            "step_passed": step_passed,
            "current_step": current_step_idx,
            "next_step": next_step,
            "all_challenges_passed": all_passed,
            "feedback": feedback,
            "face_detected": True,
            "landmarks_detected": True,
            "face_box": bbox,
            "yaw_ratio": round(yaw_ratio, 3)
        }

liveness_engine = LivenessEngine()

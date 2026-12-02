import unittest
import os
os.environ.setdefault("DATABASE_URL", "sqlite://")
import base64
import numpy as np
import cv2
from fastapi.testclient import TestClient
from app.main import app
from app.database import SessionLocal, init_db
from app.models.user import User
from app.models.biometric import BiometricCredential
from app.biometrics import face_recognizer, liveness_engine

class TestBiometricFullFlow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        init_db()
        cls.client = TestClient(app)
        cls.db = SessionLocal()

        # Generate artificial test face image for predictable test runs
        cls.test_img = np.full((320, 320, 3), 128, dtype=np.uint8)
        # Draw eyes and mouth for landmark tracking
        cv2.circle(cls.test_img, (110, 110), 12, (30, 30, 30), -1)
        cv2.circle(cls.test_img, (210, 110), 12, (30, 30, 30), -1)
        cv2.circle(cls.test_img, (160, 170), 8, (40, 40, 40), -1)
        cv2.line(cls.test_img, (120, 230), (200, 230), (20, 20, 20), 4)

        _, buf = cv2.imencode(".jpg", cls.test_img)
        cls.frame_b64 = "data:image/jpeg;base64," + base64.b64encode(buf).decode("utf-8")

    @classmethod
    def tearDownClass(cls):
        cls.db.close()

    def test_complete_biometric_enrollment_and_auth(self):
        email = "flow_tester@example.com"
        # 1. Start liveness challenge
        res_start = self.client.post("/api/biometric/liveness/start", json={"email": email, "purpose": "enroll"})
        self.assertEqual(res_start.status_code, 200)
        ch_data = res_start.json()
        cid = ch_data["challenge_id"]

        # Mark session completed directly for simulation
        sess = liveness_engine.get_session(cid)
        sess.completed = True
        sample_emb = np.random.randn(128).astype(np.float32)
        sample_emb = sample_emb / np.linalg.norm(sample_emb)
        sess.best_embedding = sample_emb

        # 2. Enroll biometrics
        res_enroll = self.client.post("/api/biometric/enroll", json={
            "challenge_id": cid,
            "email": email,
            "full_name": "Flow Tester",
            "password": "Password12345!",
            "selected_demo": "student",
            "sample_frames": [self.frame_b64]
        })
        self.assertEqual(res_enroll.status_code, 200)
        self.assertIn("sl_session", res_enroll.cookies)

        # Verify credential created in DB
        user = self.db.query(User).filter(User.email == email).first()
        self.assertIsNotNone(user)
        bio = self.db.query(BiometricCredential).filter(BiometricCredential.user_id == user.id).first()
        self.assertIsNotNone(bio)
        self.assertEqual(bio.embedding_dim, 128)

        # 3. Test Biometric Login with MATCHING embedding
        res_login_start = self.client.post("/api/biometric/liveness/start", json={"email": email, "purpose": "login"})
        self.assertEqual(res_login_start.status_code, 200)
        login_cid = res_login_start.json()["challenge_id"]
        login_sess = liveness_engine.get_session(login_cid)
        login_sess.completed = True
        login_sess.best_embedding = sample_emb  # Same embedding -> Match!

        res_verify = self.client.post("/api/biometric/verify-login", json={
            "challenge_id": login_cid,
            "email": email,
            "frame_base64": self.frame_b64
        })
        self.assertEqual(res_verify.status_code, 200)
        verify_data = res_verify.json()
        self.assertTrue(verify_data["authenticated"])
        self.assertIn("sl_session", res_verify.cookies)

        # 4. Test Biometric Login with MISMATCHING embedding (Rejection test)
        res_fail_start = self.client.post("/api/biometric/liveness/start", json={"email": email, "purpose": "login"})
        fail_cid = res_fail_start.json()["challenge_id"]
        fail_sess = liveness_engine.get_session(fail_cid)
        fail_sess.completed = True
        # Completely different vector
        mismatch_emb = np.random.randn(128).astype(np.float32)
        mismatch_emb = mismatch_emb / np.linalg.norm(mismatch_emb)
        fail_sess.best_embedding = mismatch_emb

        res_fail_verify = self.client.post("/api/biometric/verify-login", json={
            "challenge_id": fail_cid,
            "email": email,
            "frame_base64": self.frame_b64
        })
        self.assertEqual(res_fail_verify.status_code, 200)
        fail_data = res_fail_verify.json()
        self.assertFalse(fail_data["authenticated"])
        self.assertIn("does not match", fail_data["message"])

if __name__ == "__main__":
    unittest.main()

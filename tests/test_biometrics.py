import unittest
import numpy as np
from app.biometrics import face_detector, face_recognizer, liveness_engine

class TestBiometricsPipeline(unittest.TestCase):
    def test_detector_initialization(self):
        self.assertIsNotNone(face_detector)
        # Verify detector handles null / empty frames gracefully
        self.assertEqual(face_detector.detect(None), [])

    def test_recognizer_initialization(self):
        self.assertIsNotNone(face_recognizer)

    def test_vector_matching_math(self):
        # Generate two identical normalized vectors
        v1 = np.random.randn(128).astype(np.float32)
        v1 = v1 / np.linalg.norm(v1)
        v2 = v1.copy()

        # Identical match
        is_match, dist, conf = face_recognizer.match(v1, v2)
        self.assertTrue(is_match)
        self.assertAlmostEqual(dist, 0.0, places=3)
        self.assertEqual(conf, 100.0)

        # Generate orthogonal/different vector
        v3 = np.random.randn(128).astype(np.float32)
        v3 = v3 / np.linalg.norm(v3)
        is_match_diff, dist_diff, conf_diff = face_recognizer.match(v1, v3)
        # Random high-dimension vectors have cosine distance ~ 1.0
        self.assertFalse(is_match_diff)
        self.assertGreater(dist_diff, 0.40)

    def test_serialization(self):
        vec = np.random.randn(128).astype(np.float32)
        b64 = face_recognizer.serialize_embedding(vec)
        self.assertIsInstance(b64, str)
        self.assertGreater(len(b64), 50)

        restored = face_recognizer.deserialize_embedding(b64)
        np.testing.assert_array_almost_equal(vec, restored)

    def test_liveness_challenge_lifecycle(self):
        session = liveness_engine.create_challenge(email="test@example.com", purpose="login")
        self.assertIsNotNone(session.challenge_id)
        self.assertGreaterEqual(len(session.steps), 2)
        self.assertEqual(session.steps[0]["action"], "LOOK_STRAIGHT")

        fetched = liveness_engine.get_session(session.challenge_id)
        self.assertEqual(fetched.challenge_id, session.challenge_id)
        self.assertFalse(fetched.is_expired())

if __name__ == "__main__":
    unittest.main()

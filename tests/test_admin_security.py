import unittest
import os
os.environ.setdefault("DATABASE_URL", "sqlite://")
from fastapi.testclient import TestClient
from app.main import app
from app.database import SessionLocal, init_db
from app.models.user import User
from app.security.auth import hash_password, create_user_session, verify_password

class TestAdminSecurity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        init_db()
        cls.client = TestClient(app)
        cls.db = SessionLocal()

        # Admin user
        cls.admin = cls.db.query(User).filter(User.email == "test_admin@securelogin.io").first()
        if not cls.admin:
            cls.admin = User(
                email="test_admin@securelogin.io",
                full_name="Test Admin",
                hashed_password=hash_password("AdminPass2026!"),
                role="admin",
                is_active=True
            )
            cls.db.add(cls.admin)

        # Normal user
        cls.normal_user = cls.db.query(User).filter(User.email == "regular_user@example.com").first()
        if not cls.normal_user:
            cls.normal_user = User(
                email="regular_user@example.com",
                full_name="Regular User",
                hashed_password=hash_password("NormalPass2026!"),
                role="user",
                is_active=True
            )
            cls.db.add(cls.normal_user)

        cls.db.commit()
        cls.db.refresh(cls.admin)
        cls.db.refresh(cls.normal_user)

    @classmethod
    def tearDownClass(cls):
        cls.db.close()

    def test_unauthenticated_admin_access(self):
        # Unauthenticated access to /secure-admin-panel displays admin login
        self.client.cookies.clear()
        res = self.client.get("/secure-admin-panel")
        self.assertEqual(res.status_code, 200)
        self.assertIn("Administrative Portal", res.text)

    def test_normal_user_blocked_from_admin(self):
        # CRITICAL SECURITY TEST: Normal user must get 403 Forbidden!
        # Log in normal user
        login_res = self.client.post("/api/auth/login-password", json={
            "email": "regular_user@example.com",
            "password": "NormalPass2026!"
        })
        self.assertEqual(login_res.status_code, 200)
        session_cookie = login_res.cookies.get("sl_session")

        # Attempt to access admin panel
        admin_res = self.client.get("/secure-admin-panel", cookies={"sl_session": session_cookie})
        self.assertEqual(admin_res.status_code, 403)

        # Attempt to call admin API
        api_res = self.client.get("/api/admin/stats", cookies={"sl_session": session_cookie})
        self.assertEqual(api_res.status_code, 403)

    def test_homepage_links_to_admin_console(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn('href="/secure-admin-panel"', response.text)

    def test_other_public_pages_contain_no_admin_links(self):
        pages = ["/login", "/register", "/security", "/developer"]
        for p in pages:
            res = self.client.get(p)
            self.assertEqual(res.status_code, 200)
            self.assertNotIn("/secure-admin-panel", res.text)
            self.assertNotIn("Admin Dashboard", res.text)
            self.assertNotIn("Admin Panel", res.text)

    def test_hash_password_handles_long_passwords(self):
        long_password = "a" * 200
        hashed = hash_password(long_password)
        self.assertIsInstance(hashed, str)
        self.assertTrue(hashed.startswith("$2"))
        self.assertTrue(verify_password(long_password, hashed))

if __name__ == "__main__":
    unittest.main()

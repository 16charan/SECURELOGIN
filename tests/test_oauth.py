import unittest
import os
os.environ.setdefault("DATABASE_URL", "sqlite://")
from datetime import datetime, timedelta
from fastapi.testclient import TestClient
from app.main import app
from app.database import SessionLocal, init_db
from app.models.user import User
from app.models.oauth import AuthorizationCode, OAuthClient
from app.security.auth import decode_jwt_token, hash_password, hash_token, generate_authorization_code, generate_client_credentials

class TestOAuthFlow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        init_db()
        cls.client = TestClient(app)
        cls.db = SessionLocal()

        # Create test user
        cls.test_user = cls.db.query(User).filter(User.email == "oauth_tester@example.com").first()
        if not cls.test_user:
            cls.test_user = User(
                email="oauth_tester@example.com",
                full_name="OAuth Tester",
                hashed_password=hash_password("Password123!"),
                role="user",
                is_active=True
            )
            cls.db.add(cls.test_user)
            cls.db.commit()
            cls.db.refresh(cls.test_user)

        # Create test OAuth client
        cls.c_id, cls.c_secret = generate_client_credentials()
        cls.oauth_client = OAuthClient(
            client_id=cls.c_id,
            client_secret_hash=hash_token(cls.c_secret),
            client_name="Test Integration App",
            redirect_uris="http://localhost:9999/callback",
            owner_user_id=cls.test_user.id,
            is_active=True
        )
        cls.db.add(cls.oauth_client)
        cls.db.commit()

    @classmethod
    def tearDownClass(cls):
        cls.db.close()

    def test_openid_configuration(self):
        res = self.client.get("/.well-known/openid-configuration")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIn("authorization_endpoint", data)
        self.assertIn("token_endpoint", data)
        self.assertIn("userinfo_endpoint", data)

    def test_oauth_authorize_redirect_uri_validation(self):
        # Invalid redirect URI should fail
        res = self.client.get(f"/oauth/authorize?client_id={self.c_id}&redirect_uri=http://attacker.com/steal&response_type=code")
        self.assertEqual(res.status_code, 400)

    def test_oauth_authorize_unauthenticated_redirects_to_login(self):
        # Unauthenticated user redirected to login
        res = self.client.get(
            f"/oauth/authorize?client_id={self.c_id}&redirect_uri=http://localhost:9999/callback&response_type=code&state=teststate",
            follow_redirects=False
        )
        self.assertEqual(res.status_code, 302)
        self.assertIn("/login", res.headers["location"])

    def test_authenticated_login_rejects_external_return_target(self):
        auth_client = TestClient(app)
        login = auth_client.post("/api/auth/login-password", json={
            "email": "oauth_tester@example.com",
            "password": "Password123!"
        })
        self.assertEqual(login.status_code, 200)
        redirect = auth_client.get(
            "/login?return_to=%2F%5C%5Cattacker.example&client_id=untrusted",
            follow_redirects=False
        )
        self.assertEqual(redirect.status_code, 302)
        self.assertEqual(redirect.headers["location"], "/dashboard")

    def test_oauth_token_invalid_client(self):
        res = self.client.post("/oauth/token", data={
            "grant_type": "authorization_code",
            "code": "fake_code",
            "client_id": "invalid_client",
            "client_secret": "invalid_secret",
            "redirect_uri": "http://localhost:9999/callback"
        })
        self.assertEqual(res.status_code, 401)

    def test_tokens_are_client_bound_revocable_and_refresh_rotates(self):
        code = generate_authorization_code()
        redirect_uri = "http://localhost:9999/callback"
        self.db.add(AuthorizationCode(
            code_hash=hash_token(code),
            client_id=self.c_id,
            user_id=self.test_user.id,
            redirect_uri=redirect_uri,
            scope="openid profile email",
            expires_at=datetime.utcnow() + timedelta(minutes=5),
            is_used=False
        ))
        self.db.commit()

        token_response = self.client.post("/oauth/token", data={
            "grant_type": "authorization_code",
            "code": code,
            "client_id": self.c_id,
            "client_secret": self.c_secret,
            "redirect_uri": redirect_uri
        })
        self.assertEqual(token_response.status_code, 200)
        first_tokens = token_response.json()
        id_claims = decode_jwt_token(
            first_tokens["id_token"],
            audience=self.c_id,
            signing_key=self.c_secret
        )
        self.assertEqual(id_claims["sub"], str(self.test_user.id))
        userinfo = self.client.get(
            "/oauth/userinfo",
            headers={"Authorization": f"Bearer {first_tokens['access_token']}"}
        )
        self.assertEqual(userinfo.status_code, 200)
        self.assertEqual(userinfo.json()["sub"], str(self.test_user.id))

        refresh_response = self.client.post("/oauth/token", data={
            "grant_type": "refresh_token",
            "refresh_token": first_tokens["refresh_token"],
            "client_id": self.c_id,
            "client_secret": self.c_secret
        })
        self.assertEqual(refresh_response.status_code, 200)
        self.assertNotEqual(refresh_response.json()["refresh_token"], first_tokens["refresh_token"])

        reused_refresh = self.client.post("/oauth/token", data={
            "grant_type": "refresh_token",
            "refresh_token": first_tokens["refresh_token"],
            "client_id": self.c_id,
            "client_secret": self.c_secret
        })
        self.assertEqual(reused_refresh.status_code, 400)

        revoke = self.client.post("/oauth/revoke", data={
            "token": first_tokens["access_token"],
            "client_id": self.c_id,
            "client_secret": self.c_secret
        })
        self.assertEqual(revoke.status_code, 200)
        revoked_userinfo = self.client.get(
            "/oauth/userinfo",
            headers={"Authorization": f"Bearer {first_tokens['access_token']}"}
        )
        self.assertEqual(revoked_userinfo.status_code, 401)

if __name__ == "__main__":
    unittest.main()

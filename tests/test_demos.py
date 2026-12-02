import unittest
import os
os.environ.setdefault("DATABASE_URL", "sqlite://")
import secrets
import tempfile
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from unittest.mock import patch
from fastapi.testclient import TestClient
from app.main import app, seed_initial_data
from app.database import SessionLocal, init_db
from app.models.user import User
from app.models.demo import DemoAppSession, DemoLoginTransaction, EmployeeLeaveRequest, VaultDocument
from app.security.auth import hash_password, hash_token
from app.config import settings

class TestDemoPortals(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        init_db()
        seed_initial_data()
        cls.client = TestClient(app, base_url="http://127.0.0.1:8000")
        cls.db = SessionLocal()

    def test_demo_student_page_renders(self):
        res = self.client.get("/demo/student")
        self.assertEqual(res.status_code, 200)
        self.assertIn("Student Portal", res.text)
        self.assertIn("Login with Secure-Login", res.text)

    def test_demo_employee_page_renders(self):
        res = self.client.get("/demo/employee")
        self.assertEqual(res.status_code, 200)
        self.assertIn("Employee Portal", res.text)
        self.assertIn("Login with Secure-Login", res.text)

    def test_demo_vault_page_renders(self):
        res = self.client.get("/demo/vault")
        self.assertEqual(res.status_code, 200)
        self.assertIn("Cryptographic Asset Vault", res.text)
        self.assertIn("Unlock with Secure-Login", res.text)

    def test_demo_oauth_flow_validates_state_pkce_and_isolates_sessions(self):
        user = self.db.query(User).filter(User.email == "demo_flow_user@example.com").first()
        if not user:
            user = User(
                email="demo_flow_user@example.com",
                full_name="Demo Flow User",
                hashed_password=hash_password("DemoFlowPassword2026!"),
                role="user",
                selected_demo="student",
                is_active=True,
                is_verified=True
            )
            self.db.add(user)
            self.db.commit()
        else:
            user.selected_demo = "student"
            self.db.commit()

        flow_client = TestClient(app, base_url="http://127.0.0.1:8000")
        login = flow_client.post("/api/auth/login-password", json={
            "email": "demo_flow_user@example.com",
            "password": "DemoFlowPassword2026!"
        })
        self.assertEqual(login.status_code, 200)

        start = flow_client.get("/demo/student/login", follow_redirects=False)
        self.assertEqual(start.status_code, 302)
        authorize_url = urlsplit(start.headers["location"])
        auth_params = parse_qs(authorize_url.query)
        self.assertTrue(auth_params["state"][0])
        self.assertTrue(auth_params["nonce"][0])
        self.assertEqual(auth_params["code_challenge_method"], ["S256"])

        consent = flow_client.get(f"{start.headers['location']}&prompt=consent", follow_redirects=False)
        self.assertEqual(consent.status_code, 200)
        authorize = flow_client.post("/oauth/consent", data={
            "client_id": auth_params["client_id"][0],
            "redirect_uri": auth_params["redirect_uri"][0],
            "scope": auth_params["scope"][0],
            "state": auth_params["state"][0],
            "nonce": auth_params["nonce"][0],
            "code_challenge": auth_params["code_challenge"][0],
            "code_challenge_method": "S256",
            "action": "authorize"
        }, follow_redirects=False)
        self.assertEqual(authorize.status_code, 302)
        callback_url = urlsplit(authorize.headers["location"])
        callback_params = parse_qs(callback_url.query)
        self.assertEqual(callback_params["state"], auth_params["state"])

        transaction = self.db.query(DemoLoginTransaction).filter(
            DemoLoginTransaction.state_hash == hash_token(auth_params["state"][0])
        ).first()
        verifier = transaction.code_verifier
        token_error = flow_client.post("/oauth/token", data={
            "grant_type": "authorization_code",
            "code": callback_params["code"][0],
            "client_id": auth_params["client_id"][0],
            "client_secret": settings.DEMO_STUDENT_CLIENT_SECRET,
            "redirect_uri": auth_params["redirect_uri"][0],
            "code_verifier": "x" * len(verifier)
        })
        self.assertEqual(token_error.status_code, 400)

        callback = flow_client.get(
            f"{callback_url.path}?{callback_url.query}",
            follow_redirects=False
        )
        self.assertEqual(callback.status_code, 303, callback.text)
        self.assertIn("demo_flow_user@example.com", flow_client.get("/demo/student").text)
        self.assertIn("Login with Secure-Login", flow_client.get("/demo/employee").text)

        flow_client.get("/demo/student/logout", follow_redirects=False)
        self.assertIn("Login with Secure-Login", flow_client.get("/demo/student").text)
        invalid_state = self.client.get(
            "/demo/student/callback?code=not-a-code&state=invalid",
            follow_redirects=False
        )
        self.assertEqual(invalid_state.status_code, 400)

    def test_vault_files_are_private_and_owner_scoped(self):
        users = []
        for email, name in (
            ("vault_owner@example.com", "Vault Owner"),
            ("vault_other@example.com", "Other User")
        ):
            user = self.db.query(User).filter(User.email == email).first()
            if not user:
                user = User(
                    email=email,
                    full_name=name,
                    hashed_password=hash_password("VaultTestPassword2026!"),
                    role="user",
                    selected_demo="vault",
                    is_active=True,
                    is_verified=True
                )
                self.db.add(user)
                self.db.commit()
                self.db.refresh(user)
            else:
                user.selected_demo = "vault"
                self.db.commit()
            users.append(user)

        clients = []
        for user in users:
            client = TestClient(app, base_url="http://127.0.0.1:8000")
            raw_token = secrets.token_urlsafe(32)
            csrf_token = secrets.token_urlsafe(32)
            self.db.add(DemoAppSession(
                session_hash=hash_token(raw_token),
                app_key="vault",
                user_id=user.id,
                csrf_token=csrf_token,
                expires_at=datetime.utcnow() + timedelta(hours=1),
                is_active=True
            ))
            self.db.commit()
            client.cookies.set("secure_login_demo_vault", raw_token, path="/demo/vault")
            clients.append((client, csrf_token))

        with tempfile.TemporaryDirectory() as storage_root:
            with patch("app.main.settings.BASE_DIR", Path(storage_root)):
                upload = clients[0][0].post(
                    "/demo/vault/upload",
                    data={"category": "Identity", "csrf_token": clients[0][1]},
                    files={"file": ("sample.pdf", b"%PDF-1.4\ndemo file", "application/pdf")},
                    follow_redirects=False
                )
                self.assertEqual(upload.status_code, 303)
                document = self.db.query(VaultDocument).filter(
                    VaultDocument.user_id == users[0].id,
                    VaultDocument.original_name == "sample.pdf"
                ).order_by(VaultDocument.id.desc()).first()
                self.assertIsNotNone(document)
                vault_page = clients[0][0].get("/demo/vault")
                self.assertEqual(vault_page.status_code, 200)
                self.assertIn("sample.pdf", vault_page.text)

                download = clients[0][0].get(f"/demo/vault/documents/{document.id}")
                self.assertEqual(download.status_code, 200)
                self.assertEqual(download.content, b"%PDF-1.4\ndemo file")
                self.assertIn("Recent document access", clients[0][0].get("/demo/vault").text)
                self.assertEqual(clients[1][0].get(f"/demo/vault/documents/{document.id}").status_code, 404)

                invalid_type = clients[0][0].post(
                    "/demo/vault/upload",
                    data={"category": "Identity", "csrf_token": clients[0][1]},
                    files={"file": ("payload.exe", b"not allowed", "application/octet-stream")}
                )
                self.assertEqual(invalid_type.status_code, 400)

                storage_path = Path(storage_root) / "secure_vault_storage" / document.storage_key
                self.assertTrue(storage_path.is_file())

    def test_employee_leave_requests_require_and_follow_employee_session(self):
        user = self.db.query(User).filter(User.email == "employee_leave_user@example.com").first()
        if not user:
            user = User(
                email="employee_leave_user@example.com",
                full_name="Leave Demo User",
                hashed_password=hash_password("LeaveTestPassword2026!"),
                role="user",
                selected_demo="employee",
                is_active=True,
                is_verified=True
            )
            self.db.add(user)
            self.db.commit()
            self.db.refresh(user)
        else:
            user.selected_demo = "employee"
            self.db.commit()
        raw_token = secrets.token_urlsafe(32)
        csrf_token = secrets.token_urlsafe(32)
        self.db.add(DemoAppSession(
            session_hash=hash_token(raw_token),
            app_key="employee",
            user_id=user.id,
            csrf_token=csrf_token,
            expires_at=datetime.utcnow() + timedelta(hours=1),
            is_active=True
        ))
        self.db.commit()

        employee_client = TestClient(app, base_url="http://127.0.0.1:8000")
        employee_client.cookies.set("secure_login_demo_employee", raw_token, path="/demo/employee")
        response = employee_client.post("/demo/employee/leave", data={
            "start_date": "2026-12-01",
            "end_date": "2026-12-02",
            "reason": "Family event",
            "csrf_token": csrf_token
        }, follow_redirects=False)
        self.assertEqual(response.status_code, 303)
        self.assertEqual(employee_client.get("/demo/employee").status_code, 200)
        leave = self.db.query(EmployeeLeaveRequest).filter(
            EmployeeLeaveRequest.user_id == user.id
        ).first()
        self.assertIsNotNone(leave)
        self.assertEqual(leave.status, "Pending")

        invalid_range = employee_client.post("/demo/employee/leave", data={
            "start_date": "2026-12-03",
            "end_date": "2026-12-02",
            "reason": "Invalid dates",
            "csrf_token": csrf_token
        }, follow_redirects=False)
        self.assertEqual(invalid_range.status_code, 400)
        self.assertEqual(self.client.post("/demo/employee/leave", data={
            "start_date": "2026-12-01",
            "end_date": "2026-12-02",
            "reason": "Family event",
            "csrf_token": csrf_token
        }).status_code, 401)

    @classmethod
    def tearDownClass(cls):
        cls.db.close()

if __name__ == "__main__":
    unittest.main()


import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.main import app
from backend.database import SessionLocal
from backend.models import User, LoginAttempt, AuditLog, RiskEvaluation
from backend.auth.password import hash_password


class TestAuthRiskIntegration(unittest.TestCase):

    def setUp(self):
        self.db = SessionLocal()

        self.username = "risk_api_test"
        self.password = "Temporary-Test-Password-2026!"

        # Remove leftovers from an interrupted previous test.
        old_user = self.db.query(User).filter(
            User.username == self.username
        ).first()

        if old_user:
            self.db.query(LoginAttempt).filter(
                LoginAttempt.user_id == old_user.id
            ).delete(synchronize_session=False)

            self.db.query(AuditLog).filter(
                AuditLog.user_id == old_user.id
            ).delete(synchronize_session=False)

            self.db.delete(old_user)
            self.db.commit()

        # Create a temporary test user.
        self.user = User(
            username=self.username,
            email="risk_api_test@example.test",
            password_hash=hash_password(self.password),
            role="employee",
            is_active=True,
        )

        self.db.add(self.user)
        self.db.commit()
        self.db.refresh(self.user)

        # Simulate previous successful login from Bengaluru.
        previous_login = LoginAttempt(
            user_id=self.user.id,
            username=self.username,
            source_ip="192.0.2.10",
            country_code="IN",
            latitude=12.9716,
            longitude=77.5946,
            risk_score=0,
            risk_level="LOW",
            decision="ALLOW",
            authentication_method="PASSKEY",
            success=True,
            created_at=datetime.now(timezone.utc)
            - timedelta(hours=1),
        )

        self.db.add(previous_login)
        self.db.commit()

        # Simulate current request from a suspicious documentation IP.
        self.client = TestClient(
            app,
            client=("203.0.113.10", 50000),
        )

    def tearDown(self):
        self.client.close()

        self.db.query(LoginAttempt).filter(
            LoginAttempt.user_id == self.user.id
        ).delete(synchronize_session=False)

        self.db.query(AuditLog).filter(
            AuditLog.user_id == self.user.id
        ).delete(synchronize_session=False)

        self.db.query(RiskEvaluation).filter(
            RiskEvaluation.user_id == self.user.id
        ).delete(synchronize_session=False)

        self.db.delete(self.user)
        self.db.commit()
        self.db.close()

    def test_high_risk_login_returns_403(self):

        # Mock geolocation to simulate a login from Delhi.
        # Previous login: Bengaluru, one hour ago.
        # Current login: Delhi.
        with patch(
            "backend.routes.auth.get_ip_geolocation",
            return_value={
                "country_code": "IN",
                "latitude": 28.6139,
                "longitude": 77.2090,
            },
        ):
            response = self.client.post(
                "/auth/login",
                json={
                    "username": self.username,
                    "password": self.password,
                },
            )

        print("\nHTTP status:", response.status_code)
        print("Response:", response.json())

        # Verify HTTP response.
        self.assertEqual(response.status_code, 403)

        body = response.json()["detail"]

        self.assertEqual(body["decision"], "DENY")
        # Phase 4 weights (15/20/25/20/20): threat IP 25 + unknown device 20
        # + impossible travel 20 = 65. The policy's mandatory threat-IP rule
        # denies it; the score itself is MEDIUM.
        self.assertEqual(body["risk_score"], 65)
        self.assertIn("threat_ip_deny", body["policy"]["rules_applied"])

        # Verify login attempt was saved in PostgreSQL.
        attempt = (
            self.db.query(LoginAttempt)
            .filter(
                LoginAttempt.user_id == self.user.id,
                LoginAttempt.authentication_method == "PASSWORD",
            )
            .order_by(LoginAttempt.id.desc())
            .first()
        )

        self.assertIsNotNone(attempt)
        self.assertEqual(attempt.decision, "DENY")
        self.assertEqual(attempt.risk_score, 65)

        # Verify risk audit event was saved.
        audit = (
            self.db.query(AuditLog)
            .filter(
                AuditLog.user_id == self.user.id,
                AuditLog.event_type == "LOGIN_BLOCKED_BY_RISK",
            )
            .first()
        )

        self.assertIsNotNone(audit)


if __name__ == "__main__":
    unittest.main()

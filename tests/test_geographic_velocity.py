
import unittest
from datetime import datetime, timedelta, timezone

from backend.database import SessionLocal
from backend.models import User, LoginAttempt
from backend.risk_engine.evaluator import detect_impossible_travel


class GeographicVelocityTests(unittest.TestCase):

    def setUp(self):
        self.db = SessionLocal()

        self.user = User(
            username="geo_test_user",
            email="geo_test_user@example.test",
            password_hash="test-only-hash",
            role="employee",
        )

        self.db.add(self.user)
        self.db.commit()
        self.db.refresh(self.user)

        self.now = datetime.now(timezone.utc)

    def tearDown(self):
        self.db.query(LoginAttempt).filter(
            LoginAttempt.user_id == self.user.id
        ).delete()

        self.db.delete(self.user)
        self.db.commit()
        self.db.close()

    def add_previous_login(self, latitude, longitude, minutes_ago):
        previous = LoginAttempt(
            user_id=self.user.id,
            username=self.user.username,
            source_ip="192.0.2.10",
            latitude=latitude,
            longitude=longitude,
            country_code="IN",
            risk_score=0,
            risk_level="LOW",
            decision="ALLOW",
            authentication_method="PASSKEY",
            success=True,
            created_at=self.now - timedelta(minutes=minutes_ago),
        )

        self.db.add(previous)
        self.db.commit()

    def test_impossible_travel_detected(self):
        # Previous login: Bengaluru
        self.add_previous_login(
            12.9716,
            77.5946,
            60,
        )

        # Current login: Delhi, one hour later
        result = detect_impossible_travel(
            db=self.db,
            user_id=self.user.id,
            current_latitude=28.6139,
            current_longitude=77.2090,
            now=self.now,
        )

        self.assertTrue(result)

    def test_normal_travel_not_detected(self):
        # Previous login: Bengaluru, 24 hours ago
        self.add_previous_login(
            12.9716,
            77.5946,
            1440,
        )

        # Current login: Delhi
        result = detect_impossible_travel(
            db=self.db,
            user_id=self.user.id,
            current_latitude=28.6139,
            current_longitude=77.2090,
            now=self.now,
        )

        self.assertFalse(result)

    def test_missing_coordinates_not_detected(self):
        result = detect_impossible_travel(
            db=self.db,
            user_id=self.user.id,
            current_latitude=None,
            current_longitude=None,
            now=self.now,
        )

        self.assertFalse(result)


if __name__ == "__main__":
    unittest.main()

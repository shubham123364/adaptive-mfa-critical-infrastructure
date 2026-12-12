
from datetime import datetime, timezone

from backend.database import SessionLocal
from backend.models import User, LoginAttempt

db = SessionLocal()

try:
    user = db.query(User).filter(
        User.username == "employee01"
    ).first()

    if not user:
        raise RuntimeError("Test user not found")

    now = datetime.now(timezone.utc)

    for _ in range(5):
        db.add(LoginAttempt(
            user_id=user.id,
            username=user.username,
            source_ip="192.0.2.10",
            risk_score=0,
            risk_level="LOW",
            decision="DENY",
            authentication_method="TEST",
            success=False,
            created_at=now
        ))

    db.commit()
    print("Created 5 controlled failed-login test records.")

except Exception:
    db.rollback()
    raise

finally:
    db.close()

"""
Test configuration.

The suite runs ONLY against TEST_DATABASE_URL and TEST_REDIS_URL, never the
demonstration database. Both must be set in .env (see .env.example). The
test database schema is built with the project's Alembic migrations, so the
migrations themselves are exercised on every run.

This module sets the environment before any backend module is imported.
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest
from dotenv import dotenv_values

PROJECT_ROOT = Path(__file__).resolve().parents[1]
_env = {**dotenv_values(PROJECT_ROOT / ".env"), **os.environ}

TEST_DATABASE_URL = _env.get("TEST_DATABASE_URL")
TEST_REDIS_URL = _env.get("TEST_REDIS_URL", "redis://localhost:6379/15")

if not TEST_DATABASE_URL:
    pytest.exit(
        "TEST_DATABASE_URL is not set. Add it to .env (see .env.example); "
        "tests never run against the demo database.",
        returncode=2,
    )

if TEST_DATABASE_URL == _env.get("DATABASE_URL"):
    pytest.exit("TEST_DATABASE_URL must differ from DATABASE_URL.", returncode=2)

if TEST_REDIS_URL == _env.get("REDIS_URL", "redis://localhost:6379/0"):
    pytest.exit("TEST_REDIS_URL must differ from REDIS_URL.", returncode=2)

# Point every backend module at the test services.
os.environ["DATABASE_URL"] = TEST_DATABASE_URL
os.environ["REDIS_URL"] = TEST_REDIS_URL
os.environ.setdefault("BASELINE_METHOD", "PASSWORD")
# A throwaway push-simulator token for tests only.
os.environ["PUSH_SIMULATOR_TOKEN"] = "pytest-only-simulator-token"

TEST_PASSWORD = "Lab-Test-Password-2026!"


def _reset_database():
    from sqlalchemy import create_engine, text

    engine = create_engine(TEST_DATABASE_URL)
    with engine.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    engine.dispose()

    result = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=PROJECT_ROOT,
        env={**os.environ},
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        pytest.exit("Alembic migration of the test database failed:\n" + result.stderr, returncode=2)


@pytest.fixture(scope="session", autouse=True)
def test_environment():
    _reset_database()

    import redis
    redis.Redis.from_url(TEST_REDIS_URL).flushdb()

    # Some legacy tests expect at least one user to exist.
    from backend.database import SessionLocal
    from backend.models import User
    from backend.auth.password import hash_password

    db = SessionLocal()
    db.add(User(
        username="fixture_employee",
        email="fixture_employee@mfa-lab.org",
        password_hash=hash_password(TEST_PASSWORD),
        role="employee",
        is_active=True,
    ))
    db.commit()
    db.close()
    yield


@pytest.fixture(autouse=True)
def clean_redis():
    """Each test starts with empty counters and challenges (test Redis DB only)."""
    import redis
    redis.Redis.from_url(TEST_REDIS_URL).flushdb()
    yield


@pytest.fixture
def db():
    from backend.database import SessionLocal
    session = SessionLocal()
    yield session
    session.rollback()
    session.close()


@pytest.fixture
def make_user(db):
    """Create a user directly in the test database."""
    import secrets
    from backend.models import User
    from backend.auth.password import hash_password

    def _make(role="employee", is_active=True, password=TEST_PASSWORD):
        name = f"t_{role}_{secrets.token_hex(4)}"
        user = User(
            username=name,
            email=f"{name}@mfa-lab.org",
            password_hash=hash_password(password),
            role=role,
            is_active=is_active,
        )
        db.add(user)
        db.commit()
        db.refresh(user)
        return user

    return _make


@pytest.fixture
def client():
    from fastapi.testclient import TestClient
    from backend.main import app
    with TestClient(app) as c:
        yield c


@pytest.fixture
def new_client():
    """Factory for extra independent clients (separate cookie jars)."""
    from fastapi.testclient import TestClient
    from backend.main import app
    clients = []

    def _new():
        c = TestClient(app)
        clients.append(c)
        return c

    yield _new
    for c in clients:
        c.close()


@pytest.fixture
def mfa_required():
    """Force the fixed-MFA policy so every login returns an MFA challenge."""
    from unittest.mock import patch
    with patch("backend.routes.auth.BASELINE_METHOD", "MFA"):
        yield


def login_for_challenge(client, username, password=TEST_PASSWORD):
    """Log in under an MFA-requiring policy and return the login challenge id."""
    r = client.post("/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    body = r.json()
    assert "challenge" in body, body
    return body["challenge"]["challenge_id"]


@pytest.fixture
def low_risk():
    """Pin the risk engine to a LOW score (for tests about sessions, not risk)."""
    from unittest.mock import patch
    from backend.risk_engine.scoring import RiskResult
    with patch("backend.routes.auth.evaluate_login_risk",
               return_value=RiskResult(score=0, decision="ALLOW", reasons=["pinned LOW for test"])):
        yield


@pytest.fixture
def lab_mode():
    """Enable LAB_MODE so X-Lab-Client-IP simulates fixture source addresses."""
    from unittest.mock import patch
    with patch("backend.config.LAB_MODE", True):
        yield

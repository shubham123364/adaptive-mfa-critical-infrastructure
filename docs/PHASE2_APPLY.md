# Phase 2: core authentication repair

Status: the full suite passed in the lab (41 passed, 0 failed, 0 skipped) on
Python 3.13, PostgreSQL 16 and Redis, starting from a clean
`pip install -r requirements.txt`.

## What changed

| File | Change | Purpose |
| --- | --- | --- |
| `requirements.txt` | modified | adds `httpx` (missing, so a clean install crashed), `alembic`, `pytest` |
| `backend/config.py` | new | one place for settings from `.env` (`BASELINE_METHOD`, session lifetime, privileged roles) |
| `.env.example` | new | placeholders for every setting; no real secrets |
| `.gitignore` | modified | ignores `.env.*`, backup files, `totp_qr.png` |
| `backend/database.py` | modified | reads `DATABASE_URL` through `config.py` |
| `backend/models.py` | modified | `sessions` gains `authentication_method`, `source_ip`, `last_seen_at`, `revoked_at`, `revoked_reason`; two composite indexes |
| `alembic.ini`, `alembic/` | new | migrations: `0001_baseline` (idempotent, only adds what is missing), `0002_session_tracking` |
| `backend/auth/password_policy.py` | new | NIST-style policy: 12+ chars, blocklist, no username, at least 5 distinct chars |
| `backend/schemas.py` | modified | registration runs the policy; session response schemas |
| `backend/main.py` | modified | 422 errors no longer echo submitted passwords; registers the sessions router |
| `backend/auth/session_service.py` | rewritten (same `issue_authenticated_session` signature) | session validation, revocation, logout, safe session listing |
| `backend/routes/sessions.py` | new | `GET /auth/me`, `POST /auth/logout`, `GET /auth/sessions`, `POST /auth/sessions/{id}/revoke`, `POST /auth/sessions/revoke-others` |
| `backend/routes/auth.py` | modified | LOW-risk, non-privileged login gets a password-only session when `BASELINE_METHOD=PASSWORD`; admins and MEDIUM risk still need a factor; audit severity stored in its column |
| `backend/routes/webauthn.py` | modified | `/mfa/webauthn/session` and `/logout` kept, now delegating to the shared session service |
| `backend/risk_engine/evaluator.py` | modified | privileged roles read from `config.py` |
| `pytest.ini`, `tests/conftest.py` | new | tests run only against `TEST_DATABASE_URL` and Redis DB 15, never the demo DB |
| `tests/test_auth.py`, `tests/test_sessions.py` | new | 27 tests for registration, password login, baseline policy and sessions |

The 14 original tests are unchanged and still pass.

## Still open (fixed in later phases)

- **Phase 3:** enrolling a factor needs only the password, so a stolen password can still add an attacker's passkey. TOTP guesses are not limited, and push number matching does not yet work.
- **Phase 4:** the device factor is always "unknown"; real step-up rules.
- **Phase 5:** password and IP rate limiting.

## Apply on Kali

```bash
cd ~/Downloads

# 1. Back up the code and the database first
cp -r adaptive-mfa-critical-infrastructure-main adaptive-mfa-backup-before-phase2
pg_dump -U mfa_user -h localhost adaptive_mfa > adaptive_mfa_before_phase2.sql

# 2. Unpack over the project (your .env and venv are not in the zip)
unzip -o adaptive-mfa-phase2.zip

# 3. Add the new settings to your existing .env
cd adaptive-mfa-critical-infrastructure-main
cat >> .env <<'ENV'
BASELINE_METHOD=PASSWORD
TEST_DATABASE_URL=postgresql+psycopg2://mfa_user:YOUR_DB_PASSWORD@localhost:5432/adaptive_mfa_test
TEST_REDIS_URL=redis://localhost:6379/15
ENV
nano .env        # replace YOUR_DB_PASSWORD with the mfa_user password

# 4. Create the separate test database (one time)
sudo -u postgres psql -c "CREATE DATABASE adaptive_mfa_test OWNER mfa_user;"

# 5. Install dependencies
source venv/bin/activate
pip install -r requirements.txt

# 6. Migrate the demo database (adds columns only, keeps all data)
alembic upgrade head
alembic current            # expect: 0002_session_tracking (head)

# 7. Run the tests
python -m pytest
# expect: 41 passed

# 8. Start the app
uvicorn backend.main:app --reload
```

Optional clean-up of leftovers. These commands move files, they do not delete them:

```bash
mkdir -p archive
mv backend/routes/*.bak backend/routes/*.backup testss.py archive/ 2>/dev/null
shred -u totp_qr.png     # then re-enroll TOTP for the account it belonged to
```

## Check it works

```bash
curl -s localhost:8000/health
# 1. Register an account (any password that passes the policy)
curl -s -c /tmp/jar -H 'Content-Type: application/json' \
  -d '{"username":"demo_employee","email":"demo_employee@mfa-lab.org","password":"Demo-Employee-Pass-2026"}' \
  localhost:8000/auth/register
# 2. Low-risk login: expect "next_step":"AUTHENTICATED" and "required":"PASSWORD"
curl -s -c /tmp/jar -b /tmp/jar -H 'Content-Type: application/json' \
  -d '{"username":"demo_employee","password":"Demo-Employee-Pass-2026"}' localhost:8000/auth/login
curl -s -b /tmp/jar localhost:8000/auth/me          # 200 with session details
curl -s -b /tmp/jar localhost:8000/auth/sessions    # list, no tokens
curl -s -b /tmp/jar -X POST localhost:8000/auth/logout
curl -s -b /tmp/jar localhost:8000/auth/me          # 401: revoked session is rejected
```

## Common problems

| Symptom | Fix |
| --- | --- |
| `TEST_DATABASE_URL is not set` | add step 3's lines to `.env` |
| `database "adaptive_mfa_test" does not exist` | run step 4 |
| `permission denied for schema public` on the test DB | `sudo -u postgres psql -d adaptive_mfa_test -c "ALTER SCHEMA public OWNER TO mfa_user;"` |
| `alembic: command not found` | `source venv/bin/activate`, then `pip install -r requirements.txt` |
| `Connection refused` on 6379 | `sudo systemctl start redis-server` |
| `Connection refused` on 5432 | `sudo systemctl start postgresql` |

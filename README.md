# Risk-Based Adaptive Multi-Factor Authentication for Critical Infrastructure

**A comparative security evaluation of passwords, TOTP, push MFA and WebAuthn**

> Academic prototype for a controlled local demonstration. It is not a production-certified security system for critical infrastructure. Push MFA is a local simulator, and IP reputation and geolocation come from lab fixture files.

## Quick start (clone and run on Kali)

```bash
git clone https://github.com/<you>/<repo>.git adaptive-mfa-critical-infrastructure
cd adaptive-mfa-critical-infrastructure
chmod +x scripts/setup_kali.sh
./scripts/setup_kali.sh            # packages, venv, .env with generated keys, PostgreSQL role and databases, migrations
source venv/bin/activate
python -m pytest                   # expect: 190 passed
python -m scripts.seed_demo_users  # demo accounts (you choose the passwords at a hidden prompt)
uvicorn backend.main:app --reload  # open http://localhost:8000/infrastructure-portal
```

The script asks for one thing, a new password for the PostgreSQL user `mfa_user`. It writes it into `.env`, which is never committed. The manual steps are under [Installation](#installation-on-kali-linux).

## Abstract

Applying the same MFA prompt to every login either annoys users or leaves weak paths open. This project builds a working adaptive authentication platform for a representative critical-infrastructure portal. Every login is scored on five contextual signals: role, device trust, IP reputation, location anomaly and request frequency. A policy engine then allows the login, requires a stronger factor, or denies it. Four methods run in the same application: password, TOTP, push with number matching, and WebAuthn passkeys. Six scripted attack scenarios and a measurement harness compare them on the same accounts and environment.

The main measured results, from one lab machine, are below. They are lab figures, not production ones, and the full report lists what was **not measured**.

- Passkeys were the only method that stopped a real-time phishing relay. TOTP and push were relayed.
- The adaptive policy asked for a factor on 37.5 of every 100 legitimate logins, against 100 for fixed MFA. In exchange, 6 of 39 attack cases got in, against 4 of 39 under fixed MFA.
- The risk engine adds about 3 ms per login.

## Objectives

1. Authenticate users with password, TOTP, push and WebAuthn in one application.
2. Score every login on five explainable factors and connect the decision to session issuance.
3. Enforce stronger factors for privileged accounts regardless of score.
4. Test six attacks in an isolated lab and measure security, latency and friction from real runs.

## Architecture

```
Browser pages (frontend/)            FastAPI (backend/)                         Stores
 infrastructure-portal  ─┐   routes/auth.py ── risk_engine/evaluator.py ──┐    PostgreSQL
 register, dashboard     ├─▶ routes/mfa.py (TOTP)   │  providers (fixtures)│    users, mfa_methods,
 push-approval (phone)   │   routes/push.py         │  scoring.py          ├──▶ trusted_devices, sessions,
 security-monitoring    ─┘   routes/webauthn.py     └─ policy.py           │    login_attempts, audit_logs,
                             routes/sessions.py, devices.py, factors.py    │    push_challenges,
                             routes/monitoring.py (dashboards, audit)      │    risk_evaluations,
                             auth/ session_service, device_trust,          │    authentication_transactions
                                   login_throttle, enrollment_guard,       │
                                   correlation, push, totp, webauthn_*  ───┴──▶ Redis: challenges, counters,
                                                                                lockouts, replay markers
```

A login runs in this order:

1. The lock check runs, then the password is verified with Argon2id.
2. Client context is collected: device cookie, address, fixture reputation and location, counters.
3. The five factors are scored and the policy is applied. The evaluation is stored in `risk_evaluations` with a correlation ID.
4. The outcome is one of three:
   - Allow: a session is issued (the password-only baseline).
   - Step-up: an `authentication_transactions` row is created, and a factor bound to that transaction must succeed before the session is issued.
   - Deny: HTTP 403, audited, and no session.

## Technology

Python 3.13, FastAPI, SQLAlchemy 2, Alembic, PostgreSQL 16, Redis, argon2-cffi, pyotp, py_webauthn, cryptography (Fernet for TOTP secrets at rest) and matplotlib (charts). The frontend is plain HTML, CSS and JS. The newer pages run under a strict Content Security Policy and never use `innerHTML`. Tests use pytest. The browser walkthrough uses Playwright, which is optional.

## Components

| Area | Status | Where |
| --- | --- | --- |
| Registration, password policy, Argon2id | Repaired (Phase 2) | `routes/auth.py`, `auth/password*.py` |
| Sessions (random token, SHA-256 digest stored, HttpOnly cookie, expiry, idle timeout, device binding, revoke, logout) | Rewritten (Phases 2, 5) | `auth/session_service.py`, `routes/sessions.py` |
| TOTP (encrypted secret, QR, ±1 step, replay block, attempt limits, disable) | Completed (Phase 3) | `routes/mfa.py`, `auth/totp.py` |
| Push simulator (number matching, device-bound approval, expiry, cancel, pending cap, bombing alert) | Rewritten (Phase 3) | `auth/push.py`, `routes/push.py`, `frontend/push-approval.html` |
| WebAuthn (registration and authentication, origin, RP ID, challenge, counter, revoke) | Completed (Phase 3) | `routes/webauthn.py`, `auth/webauthn_*.py` |
| Enrollment guard (factor changes need a factor session and the password; first factor is a bootstrap, audited) | New (Phase 3) | `auth/enrollment_guard.py` |
| Risk engine (5 factors) and policy | New (Phase 4) | `risk_engine/` |
| Device trust (signed cookie, trust after a completed factor, revoke) | New (Phase 4) | `auth/device_trust.py`, `routes/devices.py` |
| Throttling and lockout, correlation IDs, security headers | New (Phase 5) | `auth/login_throttle.py`, `auth/correlation.py`, `security_headers.py` |
| Dashboard, monitoring, audit viewer, simulation results | New (Phases 6, 9) | `routes/monitoring.py`, `frontend/*.html`, `frontend/static/` |
| Attack simulations (6 scenarios) | New (Phase 7) | `attack_simulations/` |
| Experimental evaluation | New (Phase 8) | `evaluation/` |

## Installation on Kali Linux

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-dev build-essential libpq-dev postgresql redis-server git
cd ~/Downloads/adaptive-mfa-critical-infrastructure-main
python3 -m venv venv
source venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

### PostgreSQL

```bash
sudo systemctl enable --now postgresql
sudo -u postgres psql -c "CREATE USER mfa_user WITH PASSWORD 'choose-your-own';"      # skip if it exists
sudo -u postgres psql -c "CREATE DATABASE adaptive_mfa OWNER mfa_user;"               # skip if it exists
sudo -u postgres psql -c "CREATE DATABASE adaptive_mfa_test OWNER mfa_user;"          # used only by pytest
alembic upgrade head          # adds missing tables and columns only; existing data is kept
alembic current               # expect: 0005_session_security (head)
psql "postgresql://mfa_user@localhost/adaptive_mfa" -c '\dt'                           # verify connectivity
```

Migrations `0001` to `0005` are written to be idempotent and add what is missing. They never drop a table or a column. Back up first anyway: `pg_dump -U mfa_user -h localhost adaptive_mfa > backup.sql`.

### Redis

```bash
sudo systemctl enable --now redis-server
redis-cli ping                # expect: PONG
```

Redis holds short-lived state only: rate-limit and lockout counters, login and WebAuthn challenges, and replay markers. The app uses DB 0 by default. The tests use DB 15 and flush it.

### Environment

```bash
cp .env.example .env
python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"   # TOTP_ENCRYPTION_KEY
python3 -c "import secrets; print(secrets.token_urlsafe(32))"                               # SECRET_KEY, SESSION_SECRET, PUSH_SIMULATOR_TOKEN
nano .env      # paste the values and your database password; never commit .env
```

`.env` is in `.gitignore`, and `.env.example` holds placeholders only. The main switches are:

| Setting | Default | Meaning |
| --- | --- | --- |
| `BASELINE_METHOD` | `PASSWORD` | `PASSWORD`: password alone at LOW risk (adaptive). `MFA`: a factor on every login (fixed MFA, for comparison) |
| `STEP_UP_UNTRUSTED_DEVICE` | `true` | An account with a factor must use it on any untrusted device, even at LOW risk (your decision). `false` follows the original specification |
| `LAB_MODE` | `false` | `true` lets the `X-Lab-Client-IP` header and the portal's **Lab context** list simulate fixture networks. Use it for demos and simulations only |
| `SESSION_COOKIE_SECURE` | `false` | Set `true` behind HTTPS. Any non-local deployment must use HTTPS |
| `WEBAUTHN_RP_ID` / `WEBAUTHN_ORIGIN` | `localhost` / `http://localhost:8000` | Open the app at exactly this origin for passkeys to work |

### Start and verify

```bash
uvicorn backend.main:app --reload
curl -s http://localhost:8000/health          # {"status":"healthy",...}
```

- Portal: http://localhost:8000/infrastructure-portal
- API docs: http://localhost:8000/docs
- Registration: http://localhost:8000/register
- Personal dashboard: http://localhost:8000/dashboard
- Monitoring (administrators): http://localhost:8000/security-monitoring
- Push device simulator: http://localhost:8000/push-approval

### Troubleshooting

First run `./scripts/doctor.sh`. It starts PostgreSQL and Redis, makes the database role, password and databases match `.env`, applies migrations, clears lab counters and runs the tests. It never drops data. Use `--no-tests` to skip the tests.


| Symptom | Check |
| --- | --- |
| `connection refused` on 5432 | `sudo systemctl status postgresql`; `pg_lsclusters` |
| `password authentication failed for user "mfa_user"` | the password in `DATABASE_URL`; `sudo -u postgres psql -c "ALTER USER mfa_user PASSWORD '...';"` |
| HTTP 500 on login, `column ... does not exist` | `alembic upgrade head`, then restart uvicorn |
| `Redis connection error` | `redis-cli ping`; `REDIS_URL` in `.env` |
| `TOTP_ENCRYPTION_KEY` error at start | generate a Fernet key (see above); do not change it once TOTP is enrolled |
| Passkey fails with "invalid domain" | open `http://localhost:8000`, not `127.0.0.1` |
| "temporarily locked; retry in N s" | wait, or in a lab: `redis-cli --scan --pattern 'adaptive_mfa:limit:*' \| xargs -r redis-cli del` |
| Lab context has no effect | `LAB_MODE=true` in `.env`, then restart |
| Logs | `uvicorn` terminal output; `journalctl -u postgresql`; `sudo tail /var/log/redis/redis-server.log` |

## API

All request and response bodies have Pydantic schemas, listed at `/docs`. Errors use consistent JSON (`{"detail": ...}`), and validation errors never echo passwords.

| Purpose | Endpoint |
| --- | --- |
| Register, login, logout, current user | `POST /auth/register`, `POST /auth/login`, `POST /auth/logout`, `GET /auth/me` |
| Risk evaluation | returned by `POST /auth/login` (score, band, factors with points and reasons, policy, correlation ID); history in `GET /dashboard/me`; full trace in `GET /audit/trace/{correlation_id}` |
| TOTP | `POST /mfa/totp/enroll`, `/confirm`, `/verify`, `/disable` |
| Push | `POST /mfa/push/enroll`, `/request`, `/cancel`, `/complete`, `/disable`; `GET /mfa/push/status/{id}`; device: `GET /mfa/push/device/pending`, `POST /mfa/push/device/respond` |
| WebAuthn | `POST /mfa/webauthn/register/options`, `/register/verify`, `/login/options`, `/login/verify` |
| Factors and devices | `GET /mfa/methods`, `POST /mfa/methods/{id}/revoke`, `GET /devices`, `POST /devices/{id}/revoke` |
| Sessions | `GET /auth/sessions`, `POST /auth/sessions/{id}/revoke`, `POST /auth/sessions/revoke-others` |
| Monitoring and audit | `GET /dashboard/stats` (privileged), `GET /dashboard/simulations` (privileged), `GET /audit`, `GET /audit/trace/{id}` |
| Health | `GET /health` |

Device trust is established when a factor completes on that browser. No separate device-registration call exists.

## Risk scoring model

Score = sum of factor points, capped at 100. Each factor reports its value (0 to 1), points, maximum and reason. Missing context counts as **unknown**, never as trusted.

| Factor | Max | Signals |
| --- | --- | --- |
| Role | 15 | employee 0, engineer or operator partial, administrator 15 |
| Device trust | 20 | trusted 0, trusted but stale partial, unknown 20, revoked 20 (and a mandatory step-up) |
| IP reputation | 25 | organisation network 0, remote office partial, unknown partial, suspicious 20, threat 25 (and a mandatory deny) |
| Location anomaly | 20 | usual 0, unknown (for example loopback) 10, unusual partial, impossible travel 20 |
| Request frequency | 20 | recent failures on the account or the address, and bursts of login requests (Redis counters) |

Bands: **0 to 29 LOW**, **30 to 69 MEDIUM**, **70 to 100 HIGH**.

| Situation | Action |
| --- | --- |
| HIGH, or a threat-listed address | DENY: no session, audited with reasons |
| MEDIUM | STEP_UP: the strongest enrolled factor class (no downgrade to TOTP when push or passkey exists); privileged accounts need push or passkey |
| LOW, privileged | a factor is always required |
| LOW, untrusted device, account has a factor | a factor is required (`untrusted_device_requires_mfa`) |
| LOW, trusted device, non-privileged | the password alone (`BASELINE_METHOD=PASSWORD`) |

**How the adaptive policy changes requirements:** the same employee signs in with the password alone on their trusted laptop in the office (score 0). They must use their factor on a new browser (score 20, rule) or when travelling (score 46, MEDIUM). From a threat-listed address they are refused even with the right password. An administrator always needs a factor. The weights live in `backend/risk_engine/scoring.py` and the policy in `policy.py`. Both have unit tests at every band boundary.

## Testing

```bash
python -m pytest                 # expect: 190 passed (about 2 minutes)
python -m pytest tests/test_risk_engine.py tests/test_policy.py -v    # scoring and policy boundaries
```

The tests run only against `TEST_DATABASE_URL` and Redis DB 15, never the demo database. They cover registration, password login and limits, TOTP (valid, invalid, replay, window, lock), push (create, approve, deny, expiry, replay, number matching, bombing), WebAuthn (registration, authentication, wrong origin, challenge and RP ID, replay), risk factors and boundaries, unknown device, suspicious IP, excessive attempts, mandatory privileged MFA, sessions (creation, expiry, idle, revocation, reuse), audit events, no session while MFA is incomplete, monitoring access rules, the attack simulations and the evaluation harness.

## Attack simulations

```bash
# .env: LAB_MODE=true, server running
python -m attack_simulations.run_all
```

Six scenarios (stolen password, brute force, real-time TOTP and push phishing relay simulated in-script with no web page, push bombing, unauthorized device, session theft and reuse) give 39 cases against local simulated accounts only. The runner refuses non-local targets. See `attack_simulations/README.md`. The latest results also appear on the monitoring page.

## Experimental evaluation

```bash
python -m evaluation.run_evaluation          # writes evaluation/results/<timestamp>/
```

The run produces latency per method (median and p95, with server-side risk-evaluation time), risk scores for ten login contexts, the attack matrix under three policies (adaptive, original specification, fixed MFA), and friction for a synthetic legitimate workload. The output is CSV files, PNG and SVG charts, and `report.md` with NOT MEASURED items and threats to validity. See `evaluation/README.md` and `docs/PHASE8_APPLY.md`.

## Demonstration

See **[docs/DEMO_GUIDE.md](docs/DEMO_GUIDE.md)**: Demos 1 to 9 with the accounts `demo_employee`, `demo_engineer` and `demo_admin` (created by `python -m scripts.seed_demo_users`), URLs, steps and expected results. `scripts/e2e/demo_walkthrough.mjs` replays the whole guide in a browser.

## Security limitations

- **Bootstrap enrollment:** an account with no factor can add its first factor with the password alone, so a stolen password for such an account can register the attacker's factor. It is audited (`MFA_BOOTSTRAP_ENROLLMENT`) but not prevented. Real deployments should enroll factors through an out-of-band, verified process.
- **TOTP and push are relayable:** both were defeated by a simulated real-time relay. Number matching does not stop a relay that shows the number to the victim. Only passkeys were phishing-resistant.
- **Device trust is a cookie:** copying the whole browser profile defeats device and session binding. A network change is logged (`SESSION_IP_CHANGED`) but not blocked.
- **Fixture intelligence:** IP reputation and geolocation come from `fixtures/lab_network.json`. The provider interface allows a real feed, but none is integrated. An optional `IPINFO_TOKEN` gives geolocation of public addresses only.
- **Push is a simulator:** no APNs or FCM, no device attestation.
- **Lab mode:** `LAB_MODE=true` trusts a client header for the address. It must stay off outside the lab.
- **Single node:** behaviour under concurrent load, availability and cost were not measured.
- **Evaluation scope:** no user study, so usability, human task time and real false-positive rates are NOT MEASURED. Latency comes from one machine over loopback.
- The original project's backup files (`backend/routes/*.backup`, `*.bak`, `testss.py`) are still in the tree and unused. You can move them to an `archive/` folder.

## Future work

Verified out-of-band enrollment and account recovery; a real reputation and geolocation provider; device binding with platform attestation or DBSC-style key-bound cookies; real push through a mobile app with attestation; passkey-only policy for privileged roles; risk-weight tuning on real (consented) traffic; a user study for usability metrics; and HTTPS deployment with CSRF tokens on state-changing forms beyond SameSite cookies.

## Project phases

The work was delivered in nine phases. Each phase has an apply guide in `docs/` (`PHASE2_APPLY.md` to `PHASE9_APPLY.md`), with what changed, test results, and exact commands.

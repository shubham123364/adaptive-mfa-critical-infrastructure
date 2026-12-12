# Phase 4: adaptive risk engine

Status: the full suite passed in the lab (132 passed, 0 failed, 0 skipped).
The portal was also driven in a real Chrome browser with a virtual WebAuthn authenticator: new device → MEDIUM step-up → passkey → session; same device again → LOW, password-only; threat lab IP → denied, no session.

## What changed

| Area | Change |
| --- | --- |
| Risk model | `backend/risk_engine/scoring.py` rewritten. Score R = min(100, Σ wᵢ·fᵢ), weights role 15, device 20, IP 25, location 20, frequency 20. Each factor has a graded value from 0 to 1 and a reason. Bands: 0–29 LOW, 30–69 MEDIUM, 70–100 HIGH. Missing or unknown information is never treated as trusted. |
| Factor evaluation | `backend/risk_engine/evaluator.py`. **Role:** employee 0, engineer 0.4, operator 0.6, privileged 1.0. **Device:** trusted 0, trusted but unused for 30+ days 0.25, unknown, missing or revoked 1.0. **IP:** seen in a successful login in the last 30 days 0, known-good range 0, unknown 0.4, suspicious 0.8, threat 1.0. **Location:** normal 0, no geolocation 0.5, country never seen in 90 days 0.6, impossible travel 1.0. **Frequency:** recent failures for the user (password + TOTP, 15 min), failures from the IP, and request bursts (5 min), counted in Redis. Each evaluation records its latency in ms. |
| Policy engine | `backend/risk_engine/policy.py` (new) turns a score into ALLOW, STEP_UP or DENY. Mandatory rules on top of the bands: HIGH → deny; IP in a threat range → deny; revoked device → step-up; privileged roles always need MFA; privileged at MEDIUM needs a strong factor (passkey or push); never downgrade to TOTP when a strong factor is required. LOW for non-privileged users follows `BASELINE_METHOD` (`PASSWORD` by default, as you chose). |
| Login flow | `POST /auth/login` now runs the real engine on every login. A correlation id links the login attempt, risk evaluation, audit events and the factor step. DENY returns 403 with score, band, factors, the rules applied and the correlation id, and creates no session or challenge. |
| Device trust | `backend/auth/device_trust.py` (new). An HttpOnly `adaptive_mfa_device` cookie (180 days) holds a random identifier; the database stores its SHA-256 only. A device becomes trusted only after a completed MFA factor, never after a password-only login. A revoked device stays revoked. `GET /devices` and `POST /devices/{id}/revoke` (new). |
| IP reputation and geolocation | `backend/risk_engine/providers.py` (new) and `fixtures/lab_network.json`. Lab ranges use the RFC 5737 documentation networks only: 192.0.2.0/25 HQ (known-good, Carson CA), 192.0.2.128/25 remote office (Sacramento), 198.51.100.0/24 suspicious (Frankfurt), 203.0.113.0/24 threat (Singapore). Other public addresses use ipinfo.io if `IPINFO_TOKEN` is set, otherwise "location unknown". Loopback and private addresses get no location. |
| Lab mode | `LAB_MODE` in `.env` (default `false`). When `true`, login honours an `X-Lab-Client-IP` header so the demo can pretend to come from the fixture networks. `backend/auth/client_context.py` ignores the header when `LAB_MODE` is off. Use it only on the isolated lab machine. |
| Database | Migration `0004_risk_engine`: new tables `risk_evaluations` (every factor and contribution, decision, latency) and `authentication_transactions` (login → factor → session, challenge stored as SHA-256). New columns: `trusted_devices.revoked_at`, `trusted_via`, `user_agent`; `login_attempts.correlation_id`, `device_status`; `audit_logs.correlation_id`. Adds tables, columns and indexes only; existing data is kept. Tested on a fresh database and on the existing demo database. |
| Frontend | The portal shows each factor's contribution and the policy rules, including on a denial. A **Lab context** selector sends the lab IP header. |
| Tests | New: `test_adaptive_login.py` (13 end-to-end logins from HQ, remote office, suspicious and threat IPs, impossible travel, trusted, stale and revoked devices, privileged accounts) and `test_policy.py` (7). Rewritten for the new model: `test_risk_engine.py`, `test_risk_evaluator.py`, `test_high_risk_login.py`, `test_auth_risk_integration.py`. |

## Calibration notes for the report

- With the specified weights, the three strongest non-role signals together (unknown device 20 + threat IP 25 + unusual location 12) give 57–65, which is MEDIUM. That is why a threat-range IP is a mandatory deny rule rather than relying on the score alone. The portal shows this case as "MEDIUM, decision DENY, rule threat_ip_deny".
- An unknown device from HQ alone scores 20 (LOW, password-only). The same device from the remote office scores 30 (MEDIUM, step-up), because that office's range is deliberately not in the known-good list.
- HIGH (70+) is reached when several strong signals combine. The tested case (Demo 4 in `test_adaptive_login.py`) is 5 wrong passwords followed by the correct one from an unknown device and the suspicious lab IP (frequency 20/20, score 70 or more).
- These values are taken from the passing tests, not estimated.

## Behavior change to know about

- **Run `alembic upgrade head` before you start the server.** Without migration 0004, every login fails with HTTP 500 (the new `correlation_id` column is missing).
- A new user on a new device is no longer automatically LOW. Expect step-up on the first login from a new device; the device is trusted after that login completes with a factor.
- If an account has no factor enrolled and the policy requires MFA, login is refused (403) with a message. Enroll a factor first (bootstrap rule from Phase 3).

## Limitations (documented, not hidden)

- The device cookie is a bearer identifier, not cryptographic device identity. Someone who copies the cookie copies the trust.
- Lab IP reputation and geolocation come from a fixture file, not a threat-intelligence feed.
- The lab header is a demo tool. Keep `LAB_MODE=false` anywhere outside the isolated lab.
- First-factor bootstrap and the push simulator limitations from Phase 3 still apply.

## Apply on Kali

Apply Phases 2 and 3 first if you have not already done so (or use the cumulative zip).

```bash
cd ~/Downloads
cp -r adaptive-mfa-critical-infrastructure-main adaptive-mfa-backup-before-phase4
pg_dump -U mfa_user -h localhost adaptive_mfa > adaptive_mfa_before_phase4.sql
unzip -o adaptive-mfa-phase4.zip
cd adaptive-mfa-critical-infrastructure-main
source venv/bin/activate
pip install -r requirements.txt
alembic upgrade head
alembic current          # expect: 0004_risk_engine (head)
python -m pytest         # expect: 132 passed
```

For the demo, add `LAB_MODE=true` to your `.env` (not `.env.example`), then:

```bash
uvicorn backend.main:app --reload
```

## Check it in the browser

1. Open `http://localhost:8000/infrastructure-portal`. Register a passkey for a test employee from the **Passkey enrollment** card (that is the bootstrap enrollment).
2. Sign in with **Lab context** set to "This machine". Expect MEDIUM and the list of factor contributions, with only the enrolled factor enabled. Choose **Use passkey**. You get a session, and this browser becomes a trusted device.
3. Sign out and sign in again. Expect LOW and a password-only session.
4. Set **Lab context** to the threat fixture (203.0.113.50) and sign in. Expect "Access blocked", decision DENY, rule `threat_ip_deny`, and no session.
5. Complete a login from the **Lab HQ network**, then within a few minutes sign in from the **Suspicious fixture** (Frankfurt). The IP factor rises to 20/25 and the location factor shows impossible travel (20/20).

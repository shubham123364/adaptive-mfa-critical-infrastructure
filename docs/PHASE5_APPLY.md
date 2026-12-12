# Phase 5: security controls

Status: the full suite passed in the lab (153 passed, 0 failed, 0 skipped), including 21 new tests in `tests/test_security_controls.py`.
Five mutation checks (switching off the lock check, device binding, idle timeout, backoff doubling and username normalisation) each made at least one test fail; each mutation was then restored.
Checked in a real Chrome browser: a session cookie copied into another browser profile was refused and the session ended for both; 10 wrong passwords through the portal locked the account and the correct password then got "retry in 59 s". The portal showed no Content-Security-Policy violations.

## What changed

| Area | Change |
| --- | --- |
| Login throttling | `backend/auth/login_throttle.py` (new). **Per username:** 10 failed passwords in 15 min lock the username for 60 s. Each further lockout within 24 h doubles the lock (60, 120, 240, 480, then a 900 s cap). Usernames are counted whether or not the account exists, and case-insensitively, so lockouts don't reveal which accounts exist. **Per source IP:** 30 failures in 15 min across any usernames lock that IP for 15 min (password spraying). While a lock is active the password is **not checked**, so a correct guess during a lock gets the same 429 as a wrong one. The 429 response carries `Retry-After`. A completed login clears the username's history. All limits are `.env` settings (see `.env.example`). |
| Layering with the risk engine | Failures below the lockout threshold still feed the risk engine's frequency factor (Phase 4), so 5–9 failures escalate the next login to step-up or deny before the hard lockout at 10. |
| Registration limit | 10 registrations per source IP per hour (`REGISTRATIONS_PER_IP_PER_HOUR`). |
| Audit events | `ACCOUNT_TEMPORARILY_LOCKED` and `SOURCE_IP_TEMPORARILY_LOCKED` (CRITICAL, with lock length and level), `LOGIN_THROTTLED` (each refused attempt), plus a `THROTTLED` login-attempt row. |
| Correlation ids | `backend/auth/correlation.py` (new). Every response carries `X-Correlation-ID` (a valid incoming UUID is kept; anything else is replaced). Every audit and login-attempt row written during a request gets that id automatically, unless it already has one: the factor step of a login keeps the login's id, so one id links password → risk evaluation → factor → session. |
| Security headers | `backend/security_headers.py` (new): `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cache-Control: no-store` on API responses, a same-origin Content-Security-Policy on the app's HTML pages, and HSTS when `SESSION_COOKIE_SECURE=true`. Swagger (`/docs`) is left without CSP because it loads from a CDN. |
| Session device binding | Every session is bound to the browser's device identifier (the `adaptive_mfa_device` cookie; the database stores its SHA-256). A password-only login now gives the browser an identifier too, but that does **not** make it trusted. A session cookie presented without its device identifier is treated as stolen: the session is revoked for everyone and `SESSION_REUSE_DETECTED` (CRITICAL) is logged. |
| Idle timeout | A session unused for 30 min (`SESSION_IDLE_TIMEOUT_SECONDS`) is revoked (`SESSION_IDLE_TIMEOUT`). The 8 h absolute lifetime still applies. |
| Network change | Using a session from a threat-listed address revokes it (`SESSION_REVOKED_THREAT_IP`). Any other new address is allowed and logged once (`SESSION_IP_CHANGED`). |
| Session replacement | A new login in a browser revokes the session that browser was holding (`replaced`), so no orphaned live session is left behind. |
| Device revocation | Revoking a trusted device now also ends every session bound to it (`device_revoked`). |
| Replay protection (already in place, re-verified) | TOTP codes cannot be reused within their time step; login challenges, WebAuthn challenges and push approvals are single-use; WebAuthn signature counters are checked. Existing tests cover each, and a new test shows a cloned authenticator (counter going backwards) is refused. |
| Portal | A lockout shows "The account (or source address) is temporarily locked; retry in N s". |
| Database | Migration `0005_session_security`: `sessions.device_binding` and `sessions.last_seen_ip`, both nullable. Tested on a fresh database (no schema differences from the models) and on the existing demo database (all rows kept). Sessions created before the upgrade have no binding and keep working until they expire. |

## Behavior change to know about

- Lockout and the per-IP limit apply to the whole lab machine when everything runs on `localhost`. If a demo run locks you out, wait for the `Retry-After` time, or flush the lab Redis counters: `redis-cli --scan --pattern 'adaptive_mfa:limit:*' | xargs -r redis-cli del` (lab only).
- Failed passwords from `localhost` also raise the frequency factor for any account signing in from `localhost` for 15 minutes. This is the risk engine working as designed, but it can make a demo login score higher right after a brute-force demo. Run the brute-force demo last, or flush the counters as above.
- Creating many test accounts through the API from one machine hits the registration limit (10 per hour). Raise `REGISTRATIONS_PER_IP_PER_HOUR` in your `.env` for setup if needed.
- Clearing the browser's cookies ends the session (the device identifier is gone).

## Limitations (documented, not hidden)

- **Lockout can be abused for denial of service:** someone who knows a username can keep it locked. The locks are short and progressive, rather than permanent, to limit this. A production system would add CAPTCHA or proof-of-work challenges, or risk-based unlock.
- **Device binding is cookie-based:** an attacker who copies the whole browser profile (both cookies) passes the binding check. Phishing-resistant protection comes from WebAuthn, not from this check.
- **Shared IPs:** users behind the same NAT share the per-IP counter.
- The inline scripts in the HTML pages still need `'unsafe-inline'` in the CSP. Moving them to separate files would allow a strict CSP.

## Apply on Kali

Apply Phases 2–4 first if you have not already done so (or use the cumulative zip).

```bash
cd ~/Downloads
cp -r adaptive-mfa-critical-infrastructure-main adaptive-mfa-backup-before-phase5
pg_dump -U mfa_user -h localhost adaptive_mfa > adaptive_mfa_before_phase5.sql
unzip -o adaptive-mfa-phase5.zip
cd adaptive-mfa-critical-infrastructure-main
source venv/bin/activate
pip install -r requirements.txt
alembic upgrade head
alembic current          # expect: 0005_session_security (head)
python -m pytest         # expect: 153 passed
uvicorn backend.main:app --reload
```

No new required `.env` values; the defaults are listed in `.env.example`.

## Check it in the browser

1. **Lockout:** in `http://localhost:8000/infrastructure-portal`, enter a test username and a wrong password 10 times, then the right one. Expect "temporarily locked; retry in … s" and no session.
2. **Stolen session:** sign in, open your browser's developer tools, copy the `adaptive_mfa_session` cookie value, and add it to a private window or another browser. Open `http://localhost:8000/auth/me` there: expect `401 Session is not valid on this device`. Back in the first window, **Validate session** now shows the session as revoked.
3. **Headers:** `curl -s -D - -o /dev/null http://localhost:8000/health` shows `X-Correlation-ID`, `X-Frame-Options: DENY` and `Cache-Control: no-store`.

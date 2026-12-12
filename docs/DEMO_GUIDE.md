# Demonstration guide

Nine demos that show the adaptive policy working in the real application, with its real database. The whole sequence below was run end to end in Chrome against a freshly migrated database (36 of 36 checks passed). The script that did it is `scripts/e2e/demo_walkthrough.mjs`, so you can rerun it before presenting.

Scores in the "Expect" lines are from that fresh-database run. Your numbers can differ by a few points if the accounts already have sign-in history. The decision (allowed, step-up or denied) is what matters.

> This is a controlled academic prototype on a local lab. It is not a production-certified system for critical infrastructure. The push factor is a local simulator, not a mobile push service.

## Before the presentation

### 1. Start the services and the app

```bash
cd ~/Downloads/adaptive-mfa-critical-infrastructure-main
source venv/bin/activate
sudo systemctl start postgresql redis-server
alembic upgrade head                 # expect: 0005_session_security (head)
grep -E '^(LAB_MODE|BASELINE_METHOD|STEP_UP_UNTRUSTED_DEVICE)=' .env
# expect: LAB_MODE=true, BASELINE_METHOD=PASSWORD, STEP_UP_UNTRUSTED_DEVICE=true
uvicorn backend.main:app --reload
```

`LAB_MODE=true` lets the portal's **Lab context** list simulate the HQ, remote-office, suspicious and threat networks from `backend/risk_engine/fixtures/lab_network.json`. Turn it off again after the demo.

### 2. Create the three test accounts

```bash
python -m scripts.seed_demo_users
```

| Account | Role | What it shows |
| --- | --- | --- |
| `demo_employee` | employee | Password-only sign-in at LOW risk on a trusted device; TOTP as its factor |
| `demo_engineer` | engineer | Higher role weight; push (simulator) as its factor |
| `demo_admin` | administrator | Always needs a factor; passkey as its factor; can open security monitoring |

The script asks for each password with a hidden prompt, or reads `DEMO_EMPLOYEE_PASSWORD`, `DEMO_ENGINEER_PASSWORD` and `DEMO_ADMIN_PASSWORD`. Choose your own generated passwords (12+ characters, not containing the username). They are never printed or stored in plain text. Keep them in your password manager for the demo.

### 3. Reset counters if you have been testing

```bash
redis-cli --scan --pattern 'adaptive_mfa:limit:*' | xargs -r redis-cli del
```

This clears the lab rate-limit and lockout counters only. It does not touch accounts, factors or the audit log.

### 4. Enrol one factor per account (bootstrap)

An account with no factor can add its first one with its password. That step is recorded as `MFA_BOOTSTRAP_ENROLLMENT`. After that, adding or removing factors needs a factor-verified session and the password.

- **demo_employee, TOTP:** open `http://localhost:8000/infrastructure-portal`. Enter the username and password and set **Lab context** to *Lab HQ network*. Choose **Start TOTP enrollment** and scan the QR code with an authenticator app (Google Authenticator, Microsoft Authenticator, Aegis or similar). Enter `000000` and choose **Confirm enrollment**. *Expect:* "Invalid or expired OTP". Then enter the real code. *Expect:* "TOTP authentication enabled successfully". This is Demo 5, part 1.
- **demo_engineer, push:** in a second browser window, open `http://localhost:8000/push-approval`. This page is the simulated phone. Enter the engineer's username and password and choose **Register device**. *Expect:* "Device registered."
- **demo_admin, passkey:** use Chrome or Edge on Kali. With no hardware key, open DevTools, then ⋮ › More tools › WebAuthn, and tick **Enable virtual authenticator environment** (protocol ctap2, internal, resident key and user verification on). Back in the portal, enter the admin username and password and choose **Register passkey**. *Expect:* "Passkey registered."
- **First sign-in for demo_employee:** sign in once from *Lab HQ network*. *Expect:* score 30 MEDIUM and "Extra verification required", because it is a new browser with no history. Choose **Use TOTP**, enter the code and verify. This browser is now trusted. Choose **Logout and revoke session**.

## Demo 1: normal login

1. In the portal, as `demo_employee` with **Lab context** *Lab HQ network*, choose **Authenticate & assess risk**.
2. *Expect:* score **0, LOW**. Every factor line reads +0 and "Trusted device". The decision is ALLOW with the PASSWORD baseline, and the page shows "You're in. Your session is live" with the authentication method PASSWORD.
3. Choose **Validate session**. *Expect:* the server-side session details, with no token shown.
4. Open `http://localhost:8000/dashboard`. *Expect:* the risk evaluation you just made, with factor contributions, your active session and the audit events `PASSWORD_VERIFIED` and `AUTHENTICATION_COMPLETED`. Choose a correlation ID to see the whole login traced end to end.

## Demo 2: unknown device

1. Open a **private window**, which has no device cookie, and go to the portal. Sign in as `demo_employee` from *Lab HQ network*.
2. *Expect:* score **20**, with device +20/20 "Unknown device". That is LOW, but the rule `untrusted_device_requires_mfa` requires the factor. You confirmed this rule; the original specification would allow the password alone here.
3. Before completing the factor, choose **Validate session**. *Expect:* not authenticated. No session exists yet.
4. Choose **Use TOTP**, enter `123456` and verify. *Expect:* "Invalid, expired or already used OTP", and still no session.
5. Enter the real code. *Expect:* the session is created. The risk engine is in the real login path: the password alone did not issue a session.

To show a MEDIUM score instead, set **Lab context** to *This machine*. Loopback has no known location, so it adds 10 points and the score is 30, MEDIUM.

## Demo 3: suspicious IP

1. In the first (trusted) window, sign in as `demo_employee` with **Lab context** *Suspicious fixture 198.51.100.23 (Frankfurt)*.
2. *Expect:* score **about 46, MEDIUM**, STEP_UP. Contributions: ip_reputation +20/25 "IP in configured suspicious range" and location +20/20 "Impossible travel since the last successful login". Some frequency points can appear if you signed in several times in the last few minutes.
3. Switch to *Threat fixture 203.0.113.50* and sign in again. *Expect:* score **about 54** and **DENY**, rule `threat_ip_deny`, with no session. This shows a mandatory rule overriding the numeric band.

The reputation data is a local fixture file behind a provider interface (`backend/risk_engine/providers.py`). No external threat-intelligence service is called.

## Demo 4: excessive login attempts

Use `demo_engineer`. The lock lasts 60 seconds and affects only this account.

1. In the portal (*Lab HQ network*), sign in as `demo_engineer` with a wrong password five times. Each attempt shows "Invalid username or password".
2. Sign in with the correct password. *Expect:* the frequency factor shows **+20/20** "5 recent failed attempts on this account". In the fresh-database run the score was 56, MEDIUM, with step-up required.
3. Enter wrong passwords again. *Expect:* from the 11th failed attempt, "Too many failed attempts… The account is temporarily locked; retry in 59 s." The server returns HTTP 429 with `Retry-After`.
4. Enter the correct password while locked. *Expect:* still refused. The lock is checked before the password.
5. As `demo_admin`, open `/security-monitoring` (Demo 9). *Expect:* `LOGIN_FAILED`, `LOGIN_THROTTLED` and `ACCOUNT_TEMPORARILY_LOCKED` (CRITICAL) events. Wait 60 seconds, or run the reset command from step 3 of the preparation, before continuing.

Repeated lockouts double the lock time (60 s, 120 s, up to 900 s). A source address is locked after 30 failures across accounts.

## Demo 5: TOTP

Part 1, enrolment with a wrong and then a right code, was done in the preparation.

1. **Valid code:** Demo 2 step 5 completed a login with TOTP.
2. **Invalid code:** Demo 2 step 4 was rejected.
3. **Reused code:** right after a successful TOTP login, open another private window, sign in as `demo_employee`, choose **Use TOTP** and enter **the same code again**. *Expect:* "Invalid, expired or already used OTP", with no session. Replay is blocked because each 30-second step can be used only once per account.
4. Optional: `python -m pytest tests/test_totp.py -v` shows the time window (±1 step), the replay test, and the five-failure lock.

## Demo 6: push MFA (simulator)

1. In the portal, sign in as `demo_engineer` from *Lab HQ network*. *Expect:* step-up, because it is a new device for this account.
2. Choose **Request push**. *Expect:* "Number to enter on your push device: NNNNNN (expires in 60 s)".
3. On the `/push-approval` window, the pending request appears within 3 seconds. It shows the account, source IP, risk and expiry, but **not** the number. Type the number and choose **Approve**.
4. Back in the portal, choose **Complete approved login**. *Expect:* signed in, method PASSWORD_PUSH.
5. **Wrong or missing number:** request another push and approve with a different number. *Expect:* rejected. Three wrong numbers lock the request.
6. **Throttling:** log out, sign in again with *Suspicious fixture* (step-up), and choose **Request push** four times. *Expect:* the fourth gives "Too many pending push requests" (at most 3 pending and 5 per 10 minutes). Monitoring shows `PUSH_MFA_THROTTLED`, and `PUSH_BOMBING_SUSPECTED` if the rate continues.
7. **Expiry:** wait 60 seconds. *Expect:* the requests disappear from the device, and **Refresh status** reports them expired (`PUSH_MFA_EXPIRED` in the audit log).

## Demo 7: WebAuthn / passkey

1. In the window with the virtual authenticator, sign in as `demo_admin` from *Lab HQ network*. *Expect:* the factor is required even at LOW risk (rule `privileged_requires_mfa`). In the fresh run the score was 45 MEDIUM for a new administrator account.
2. Choose **Use passkey**. *Expect:* signed in, method WEBAUTHN, with the session shown.
3. **Origin validation, browser side:** open `http://127.0.0.1:8000/infrastructure-portal`, which is the same server on a different origin. Sign in as `demo_admin` and choose **Use passkey**. *Expect:* the browser refuses ("This is an invalid domain"), because the passkey is bound to the relying party `localhost`, and no session is created.
4. **Origin and challenge validation, server side:** the server checks them as well:

   ```bash
   python -m pytest tests/test_webauthn.py -v
   # includes: wrong origin, wrong challenge, wrong RP ID, replayed assertion, unknown credential
   python -m attack_simulations.run_all --only totp_phishing_relay
   # the passkey relay case is BLOCKED; the TOTP and push relay cases succeed
   ```

## Demo 8: session security

1. Make sure `demo_employee` is signed in in two windows (the trusted window and a private window).
2. In the first window, open `/dashboard`. *Expect:* two active sessions, marked "current" and "active", with no tokens shown.
3. Choose **Sign out all other sessions**. Then, in the private window, choose **Validate session**. *Expect:* not authenticated. The revoked session no longer reaches a protected endpoint.
4. In the first window, choose **Sign out**, or **Logout and revoke session** in the portal. Then reload `/dashboard`. *Expect:* "You are not signed in, or your session ended". The old cookie is refused, and presenting it is logged as `REVOKED_SESSION_PRESENTED`.
5. Optional, covering idle and absolute expiry, device binding and replay of a stolen cookie:

   ```bash
   python -m pytest tests/test_sessions.py tests/test_security_controls.py -v
   python -m attack_simulations.run_all --only session_reuse
   ```

## Demo 9: security monitoring

1. As `demo_admin` (signed in with the passkey), open `http://localhost:8000/security-monitoring`.
2. *Expect:* KPI tiles (login attempts, authenticated, blocked, step-up, active sessions, risk latency), the login timeline (hover for values or choose **Show table**), risk bands, policy actions, mean factor contributions, rules fired, security events, critical events, and the audit log with filters and correlation traces. Every number is computed from PostgreSQL at request time.
3. Scroll to **Attack simulation results (latest run)**. *Expect:* the newest `attack_simulations/results` run: 39 cases, which ones got in, and which alert events were raised. To refresh it before the demo, run `python -m attack_simulations.run_all`.
4. In another browser, sign in as `demo_employee` and open `/security-monitoring`. *Expect:* "Security monitoring is limited to privileged roles". The attempt is logged as `MONITORING_ACCESS_DENIED`.

For the comparative charts (latency, risk contexts, security matrix, friction against exposure), run `python -m evaluation.run_evaluation` and open `evaluation/results/<timestamp>/report.md`.

## Rerunning the whole guide automatically

```bash
# fresh database with only the seeded demo accounts, server running with LAB_MODE=true
npm install playwright && npx playwright install chromium
export DEMO_EMPLOYEE_PASSWORD=... DEMO_ENGINEER_PASSWORD=... DEMO_ADMIN_PASSWORD=...
node scripts/e2e/demo_walkthrough.mjs e2e-results
# expect: 36 passed, 0 failed (takes about 3 minutes; one step waits for push expiry)
```

Use a throwaway database for this, not your demo database. For example: `sudo -u postgres createdb -O mfa_user adaptive_mfa_e2e`, point `DATABASE_URL` at it, run `alembic upgrade head` and `python -m scripts.seed_demo_users`, then start the server.

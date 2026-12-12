# Phase 3: complete MFA

Status: the full suite passed in the lab (81 passed, 0 failed, 0 skipped).
The Phase 1 stolen-password attack was replayed against a live server and now fails at its first step.

## What changed

| Area | Change |
| --- | --- |
| Enrollment security (critical fix) | `backend/auth/enrollment_guard.py` (new). If an account already has a factor, adding, replacing or removing one needs (a) a session created with a factor, not a password-only session, and (b) the password. The first factor on an account with none can still be enrolled with the password; this is audited as `MFA_BOOTSTRAP_ENROLLMENT` (see Limitations). Applies to TOTP enroll, confirm and disable, push enroll and disable, WebAuthn registration, and factor revoke. |
| Attempt counters | `backend/auth/attempt_limits.py` (new): atomic Redis counters with time windows. |
| TOTP | 5 wrong codes on one login challenge cancel that challenge (429, `TOTP_CHALLENGE_LOCKED`). 10 wrong codes per user in 15 min block TOTP. Enrollment confirmation allows 5 tries per 5 min. New `POST /mfa/totp/disable` deletes the encrypted secret. |
| Push (simulator) | `backend/auth/push.py` and `backend/routes/push.py` rewritten, with the same paths plus new ones. **Number matching now works:** `/mfa/push/request` returns the number to the login screen only, and the approver must type it. 3 wrong numbers lock the request (423). **Device-bound approval:** enrollment issues a per-user device token, shown once and stored as SHA-256; `/mfa/push/device/pending` and `/device/respond` only see that user's requests. **Also new:** `POST /mfa/push/cancel`; denial ends the login; expiry is audited. **Anti-bombing:** at most 3 pending, at most 5 requests per 10 min, with `PUSH_MFA_THROTTLED` and `PUSH_BOMBING_SUSPECTED` events. The operator console (`/simulator/*`, global token) still works, but it no longer sees the number. |
| WebAuthn | Registration goes through the enrollment guard and excludes credentials that are already registered. Transports and `last_used_at` are stored. |
| Factor management | `GET /mfa/methods` lists factors with no secrets. `POST /mfa/methods/{id}/revoke` removes a lost passkey or device. Privileged accounts cannot remove their last factor. |
| Frontend | New `/push-approval` page (`frontend/push-approval.html`): a simulated phone that registers itself, polls pending requests, and requires the number. In the portal, the push panel now shows the number, and the operator console asks for it instead of filling it in. |
| Database | Migration `0003_mfa_hardening`: `mfa_methods.device_token_digest`, `device_name`, `last_used_at`; `push_challenges.attempts`. Adds columns only. |
| Tests | New: `test_totp.py` (12), `test_push.py` (14), `test_webauthn.py` (9, real ES256 signatures from `tests/softkey.py`), `test_enrollment_security.py` (5). |

## Behavior change to know about

- Push devices enrolled before this phase have no device token. Re-enroll push once, from the `/push-approval` page, to get one.
- If an account already has a factor, sign in with that factor before registering another one. The portal's enrollment buttons keep working, because they send the session cookie.

## Limitations (documented, not hidden)

- **First-factor bootstrap:** an account with no factor yet can have its first factor enrolled with the password alone. Production systems use an out-of-band enrollment code or an admin-issued invite. Seed demo accounts with their factors before the demo.
- **Push is a simulator:** a browser holding a device token stands in for a phone. There is no APNs/FCM, no device attestation and no secure enclave.

## Apply on Kali

Apply Phase 2 first if you have not already done so.

```bash
cd ~/Downloads
cp -r adaptive-mfa-critical-infrastructure-main adaptive-mfa-backup-before-phase3
pg_dump -U mfa_user -h localhost adaptive_mfa > adaptive_mfa_before_phase3.sql
unzip -o adaptive-mfa-phase3.zip
cd adaptive-mfa-critical-infrastructure-main
source venv/bin/activate
pip install -r requirements.txt
alembic upgrade head
alembic current          # expect: 0003_mfa_hardening (head)
python -m pytest         # expect: 81 passed
uvicorn backend.main:app --reload
```

## Check it in the browser

1. Open `http://localhost:8000/infrastructure-portal` and sign in as a test employee. At LOW risk this gives a password-only session.
2. Open `http://localhost:8000/push-approval` in a second window, then register that account's device.
3. To see push in action, set `BASELINE_METHOD=MFA` in `.env`, restart, and sign in again. Choose **Request push** and note the 6-digit number. Type it on the push-approval page, approve, then choose **Complete approved login**.
4. Approve with a wrong number three times to see the request get locked.

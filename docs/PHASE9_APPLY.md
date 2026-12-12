# Phase 9: final validation

Status:

- Full suite: **190 passed, 0 failed, 0 skipped.**
- Demos 1 to 9 ran end to end in Chrome against a freshly migrated and freshly seeded database: **36 of 36 checks passed**, with no console or CSP errors.

## What changed

| File | Change |
| --- | --- |
| `README.md` | New. Abstract, architecture, installation on Kali, PostgreSQL and Redis setup, environment, start and verify, troubleshooting, API, risk model, testing, simulations, evaluation, limitations, future work. |
| `docs/DEMO_GUIDE.md` | New. Preparation plus Demos 1 to 9, with URLs, accounts, steps and expected results taken from the validated run. |
| `scripts/e2e/demo_walkthrough.mjs` | New, optional (needs Node and Playwright). Replays the demo guide in a browser and reports pass or fail per step. It refuses any URL other than localhost. |
| `backend/routes/monitoring.py` | New `GET /dashboard/simulations` (privileged only; refusals audited). It reads the newest `attack_simulations/results/*/results.json` at request time. |
| `frontend/security-monitoring.html`, `frontend/static/monitoring.js` | New **Attack simulation results** panel: per-scenario totals and per-case outcome, alert events and time to alert. |
| `tests/test_monitoring.py` | 2 new tests: latest run selected, totals exclude NOT RUN cases, employee refused and audited. |
| `.gitignore` | Ignores `attack_simulations/results/` and `evaluation/results/`. These are run outputs; keep the ones you quote. |
| `docs/PHASE7_APPLY.md`, `docs/PHASE8_APPLY.md` | Record your decision to keep `STEP_UP_UNTRUSTED_DEVICE=true`. |

No database migration in this phase.

## Acceptance criteria

| Criterion | Status | Evidence |
| --- | --- | --- |
| Existing project audited | Done | Phase 1 audit and plan |
| Environment setup documented | Done | `README.md`: installation, environment, troubleshooting |
| PostgreSQL working | Verified | Migrations 0001 to 0005 from an empty database (Phase 9 fresh run) and on the existing database |
| Redis working, role documented | Verified | Counters, challenges and replay markers; tests use DB 15 |
| Registration and password login | Verified | `test_auth.py`, Demo 1 |
| TOTP enrollment and verification | Verified | `test_totp.py`, Demo 5 (browser) |
| TOTP replay prevention | Verified | `test_totp_replay_rejected`, Demo 5 step 3 (browser) |
| Push challenge and approval | Verified | `test_push.py`, Demo 6 (browser) |
| Push expiry and throttling | Verified | `test_expired_challenge_cannot_be_approved`, `test_pending_cap_and_throttle_event`, Demo 6 steps 6 and 7 (browser) |
| WebAuthn registration | Verified | `test_registration_stores_public_key_and_counter`, Demo 7 (browser, virtual authenticator) |
| WebAuthn authentication | Verified | `test_passkey_login_issues_session_and_updates_counter`, Demo 7 (browser) |
| Risk engine evaluates all five factors | Verified | `test_risk_engine.py`, `test_risk_evaluator.py`, E2 risk contexts |
| Risk engine drives real login decisions | Verified | `test_adaptive_login.py`, Demos 2 and 3 |
| High-risk login gets no session | Verified | `test_high_risk_login.py`, Demo 3 threat address (403) |
| Privileged accounts always need a stronger factor | Verified | `test_policy.py`, Demo 7 step 1 |
| Session expiry and revocation | Verified | `test_sessions.py`, `test_security_controls.py`, Demo 8 (browser) |
| Audit events persisted in PostgreSQL | Verified | `audit_logs` rows for every demo step; `test_monitoring.py` |
| Monitoring dashboard uses real records | Verified | Computed per request; `test_stats_reflect_real_events`; Demo 9 |
| Six attack scenarios implemented and tested | Verified | `attack_simulations/`, `test_attack_simulations.py`, live run of 39 cases |
| Automated tests passing | Verified | 190 passed |
| Experimental measurements collected | Verified | `evaluation/`, Phase 8 results |
| Comparative charts from real data | Verified | `latency_by_method`, `risk_contexts`, `security_matrix`, `policy_tradeoff` |
| README and demonstration guide | Done | `README.md`, `docs/DEMO_GUIDE.md` |
| Known limitations documented | Done | README "Security limitations", Phase 8 report "Not measured" |

Items from the brief that were not measured, because they need a user study or real traffic: usability and task time, false-positive rate on real users, and performance under load. They are labelled NOT MEASURED in the evaluation report.

## Apply on Kali

Apply Phases 2 to 8 first, or use the cumulative zip.

```bash
cd ~/Downloads
cp -r adaptive-mfa-critical-infrastructure-main adaptive-mfa-backup-before-phase9
unzip -o adaptive-mfa-phase9.zip
cd adaptive-mfa-critical-infrastructure-main
source venv/bin/activate
pip install -r requirements.txt
alembic upgrade head              # no new migration; confirms 0005_session_security (head)
python -m pytest                  # expect: 190 passed
uvicorn backend.main:app --reload
```

Then follow `docs/DEMO_GUIDE.md`. To fill the monitoring page's simulation panel, run `python -m attack_simulations.run_all` once with `LAB_MODE=true`.

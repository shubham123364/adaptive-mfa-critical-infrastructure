# Phase 7: attack simulations

Status: the full suite passed in the lab (183 passed, 0 failed, 0 skipped), including `tests/test_attack_simulations.py`, which runs all six scenarios against the test database.
The simulations were also run over HTTP against the live lab server. That run (39 cases) is in `results/` next to this file.

## What changed

| Area | Change |
| --- | --- |
| Simulations | New `attack_simulations/` package. `lab.py` is the harness: local-only target check, simulated victims, attacker clients with documentation-range addresses, evidence collection. `scenarios.py` holds the six scenarios. `run_all.py` is the runner, which writes `results.json` and `summary.md`. See `attack_simulations/README.md`. |
| Untrusted-device rule (finding; default confirmed by you in Phase 8) | `STEP_UP_UNTRUSTED_DEVICE` in `.env`, default `true`. An account that has a factor must use it on any device that is not yet trusted, even at LOW risk. Accounts with no factor, and trusted devices, are unaffected. The policy records it as rule `untrusted_device_requires_mfa`. Set `false` to reproduce the original specification exactly. |
| Severity scale | Three events used a stray severity `HIGH`: `PUSH_BOMBING_SUSPECTED`, `TOTP_CHALLENGE_LOCKED`, and `PUSH_NUMBER_MISMATCH` when locked. The monitoring page's critical list missed them, and so did the simulations at first. They now use `CRITICAL`, like every other event. Rows already stored as `HIGH` still appear in the critical lists. |
| Revoked session replay | Presenting a revoked session token again is now logged as `REVOKED_SESSION_PRESENTED` (WARNING), once per session per hour. Before this, a cookie replayed after logout was refused but left no trace. |
| Client address recording | The TOTP, push, passkey, session, device and factor routes recorded the raw connection address while the login route used the lab-aware one. That made `SESSION_IP_CHANGED` appear right after a login in lab mode. All routes now use the same helper (`backend/auth/client_context.py`). This changes nothing outside lab mode. |

No database migration in this phase.

## Results of the live lab run (default settings)

> **Updated in Phase 8.** The harness now gives simulated victims an established sign-in history (one earlier login from their usual address two days before), because a real employee is not a brand-new account. With that change, a stolen password for a victim with **no** factor succeeds from the organisation network: the score is 20 (LOW) and the baseline is password-only. The live rerun has 39 cases with 6 successes; see `docs/PHASE8_APPLY.md` and `phase8/attack_results/`. The table below is the original Phase 7 run and is kept for the record.

`BASELINE_METHOD=PASSWORD`, `STEP_UP_UNTRUSTED_DEVICE=true`. 39 cases, 5 of which ended with the attacker holding a session:

| Attack | Result |
| --- | --- |
| Stolen password, victim has a factor (TOTP, push or passkey) | Blocked from all four locations (organisation network, unlisted, suspicious, threat). Attempts to register the attacker's own passkey were refused (`MFA_CHANGE_DENIED`). |
| Stolen password, victim has **no** factor | Blocked at sign-in, because a brand-new account has no location history, which scores 30 (step-up), and it has no factor. **But the attacker can register their own passkey with the password and then sign in: succeeded** (bootstrap rule, documented limitation; logged as `MFA_BOOTSTRAP_ENROLLMENT`). |
| Brute force | Correct password guessed after lockout: refused (429 from attempt 11). Guessed before lockout (attempt 6): risk rose to step-up, so no session. Spraying 35 usernames: the source address was locked after 30 failures. |
| TOTP phishing (real-time relay) | **TOTP relay succeeded. Push relay succeeded too**: number matching does not stop a relay that shows the number to the victim. **Passkey relay failed**, because the assertion is bound to the relay's origin. From a threat-listed address, every relay was denied before the factor step. |
| Push bombing | No session. 3 requests accepted, then refused (pending cap). Approvals without the number, or with a wrong number, were rejected, and requests locked after 3 wrong numbers. `PUSH_BOMBING_SUSPECTED` was raised. |
| Unauthorized device | Blocked on the organisation network (untrusted-device rule) and on the remote office network (score 30), and for an administrator. A revoked device's cookie triggers step-up. **A copied device cookie plus the password succeeded, with no alert**: the device cookie is a familiarity signal, not cryptographic identity (documented limitation). |
| Session reuse | Cookie alone from another browser: refused, session revoked, `SESSION_REUSE_DETECTED`. After logout: refused, `REVOKED_SESSION_PRESENTED`. Whole profile from a threat address: revoked. Idle session: refused. **Whole profile (both cookies) from an ordinary address: succeeded**, with only `SESSION_IP_CHANGED` logged (documented limitation). |

Time to the first alert was roughly 10–120 ms in every detected case on this machine. This is a lab measurement, not a production figure.

### Without the untrusted-device rule (the original specification)

With `STEP_UP_UNTRUSTED_DEVICE=false`, a stolen password used from the organisation network on a new device scores 20 (LOW). It gets a password-only session even when the victim has a passkey, and no WARNING or CRITICAL event is written. `tests/test_attack_simulations.py::test_original_specification_lets_insider_in` demonstrates this.

## Apply on Kali

Apply Phases 2–6 first (or use the cumulative zip).

```bash
cd ~/Downloads
cp -r adaptive-mfa-critical-infrastructure-main adaptive-mfa-backup-before-phase7
unzip -o adaptive-mfa-phase7.zip
cd adaptive-mfa-critical-infrastructure-main
source venv/bin/activate
pip install -r requirements.txt
python -m pytest            # expect: 183 passed (takes about a minute; one case waits for a new TOTP step)
```

Run the simulations against your own server:

```bash
# in .env: LAB_MODE=true
uvicorn backend.main:app
# second terminal
python -m attack_simulations.run_all
```

Your results appear in `attack_simulations/results/<timestamp>/summary.md`. Use your own run's numbers in the report. Timings will differ on your machine.

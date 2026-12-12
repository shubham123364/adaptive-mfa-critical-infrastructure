# Phase 8: experimental evaluation

Status: the full suite passed in the lab (188 passed, 0 failed, 0 skipped). That includes the new `tests/test_evaluation.py`, which recomputes the risk-context scores on every run. The evaluation and a fresh attack-simulation run were done against the live lab server. Their output is in `results/` and `attack_results/` next to this file.

## What changed

| Area | Change |
| --- | --- |
| Evaluation package | New `evaluation/`. `experiments.py` runs E1 latency, E2 risk contexts, E3 the security matrix and E4 friction. `charts.py` draws the charts with matplotlib, each as PNG and SVG with text labels. `run_evaluation.py` writes the CSVs, the charts and `report.md`. Anything that did not run is written as NOT MEASURED. See `evaluation/README.md`. |
| Dependencies | `requirements.txt` adds matplotlib 3.11.2 and its pinned dependencies (numpy, contourpy, cycler, fonttools, kiwisolver, pyparsing, python-dateutil). |
| Simulated victims | `create_victim(..., history=True)` seeds one successful office login two days earlier, so victims behave like established employees and not brand-new accounts. |
| Address counters | `Lab.next_ip` clears the per-address failure and lock counters before an address is reused. Before this, counters from one experiment leaked into the next one and changed its result. |
| Unauthorized device | That scenario's victims start without history, and a missing trusted device is reported as NOT RUN, not as a crash. |
| Tests | New `tests/test_evaluation.py` (5 tests). The Phase 7 test now expects the password-only insider case to succeed (see below). |

No database migration and no backend change in this phase.

## Results (lab run, default settings)

All numbers come from `results/report.md`. They are from one machine over loopback and vary between runs (the PASSWORD median was 125 ms in an earlier run and 108 ms in this one).

**E1, latency (30 logins per method, all 30 succeeded each time):**

| Method | Median total | p95 | Factor step (median) | Risk evaluation (median) |
| --- | --- | --- | --- | --- |
| Password (trusted device, LOW risk) | 107.7 ms | 118.7 ms | none | 3.7 ms |
| TOTP | 116.6 ms | 134.0 ms | 14.7 ms | 2.7 ms |
| Push (simulator) | 149.8 ms | 174.9 ms | 40.5 ms | 3.0 ms |
| Passkey (software authenticator) | 120.8 ms | 147.2 ms | 17.7 ms | 3.0 ms |

Argon2id password checking dominates. The risk engine adds about 3 ms.

**E3 and E4, the trade-off between policies:**

| Policy | Factor prompts per 100 legitimate logins | Legitimate logins refused | Attack cases where the attacker got in |
| --- | --- | --- | --- |
| Adaptive (project default) | 37.5 | 0 of 80 | 6 of 39 |
| Adaptive, original specification | 25.0 | 0 of 80 | 10 of 39 |
| Fixed MFA on every login | 100 | 0 of 80 | 4 of 39 |

Findings:

1. **Passkeys were the only method that stopped the real-time relay.** TOTP and push (even with number matching) were relayed successfully under every policy. The passkey assertion was bound to the relay's origin and refused.
2. **The default adaptive policy asks for a factor on 37.5 of 100 logins, against 100 for fixed MFA,** at the cost of 2 more successful attack cases: a password-only account used from the office network, and a copied device cookie.
3. **The original specification lets an insider in.** With password-only whenever the score is LOW, a stolen password used on a new device on the organisation network scores 20 and gets a session even when the victim has a passkey. That case and three others are why `STEP_UP_UNTRUSTED_DEVICE=true` is the default, which you confirmed.
4. **Accounts with no factor are the weak point under every policy.** With only the password, an attacker can register their own first factor (the enrolment bootstrap). Fixed MFA does not prevent this.
5. **Copying a whole browser profile defeats cookie-based device and session binding.** The network change is logged (`SESSION_IP_CHANGED`) but not blocked.
6. **Two E2 results worth knowing:** after 5 wrong passwords on a trusted device the score is 20 (LOW, password allowed), and a threat-listed address scores only 37 but is still denied by the mandatory threat rule.

**Not measured:** human task time and error rate, usability (SUS), real-world phishing success, false-positive and false-negative rates on real traffic, behaviour under concurrent load, real push delivery (APNs or FCM), hardware authenticators, and cost. The report explains each one.

### Attack simulations rerun

The Phase 7 simulations were rerun over HTTP against the live server with the corrected harness: 39 cases, 6 ended with the attacker holding a session, and 35 wrote at least one WARNING or CRITICAL audit event. The six are the same as the adaptive column above. `docs/PHASE7_APPLY.md` now carries a note that this run replaces the original Phase 7 table.

### Untrusted-device rule: decided

You chose to keep `STEP_UP_UNTRUSTED_DEVICE=true`: an account with a factor must use it on any device that is not yet trusted, even at LOW risk. Setting it to `false` follows the original specification; the evaluation compares both.

## Apply on Kali

Apply Phases 2 to 7 first (or use the cumulative zip).

```bash
cd ~/Downloads
cp -r adaptive-mfa-critical-infrastructure-main adaptive-mfa-backup-before-phase8
unzip -o adaptive-mfa-phase8.zip
cd adaptive-mfa-critical-infrastructure-main
source venv/bin/activate
pip install -r requirements.txt   # installs matplotlib and its dependencies
python -m pytest                  # expect: 188 passed (about 2 minutes)
```

Run the evaluation and the simulations against your own server:

```bash
# .env: LAB_MODE=true, then start the server
uvicorn backend.main:app
# second terminal, from the project root
redis-cli --scan --pattern 'adaptive_mfa:limit:*' | xargs -r redis-cli del   # clear lab counters
python -m evaluation.run_evaluation          # writes evaluation/results/<timestamp>/
python -m attack_simulations.run_all         # writes attack_simulations/results/<timestamp>/
```

Use your own run's numbers in the report. Timings will differ on your machine; who got in should not.

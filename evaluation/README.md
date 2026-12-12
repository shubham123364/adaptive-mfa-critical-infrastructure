# Experimental evaluation

`python -m evaluation.run_evaluation` measures the prototype and writes CSV files, charts and a report. Every number in the output comes from that run. If an experiment did not run, its file and its report section say **NOT MEASURED**. Nothing is filled in by hand.

## Experiments

| ID | Question | How it is measured | Output |
| --- | --- | --- | --- |
| E1 | How long does a login take with each method? | 30 logins per method (PASSWORD, TOTP, PUSH, WEBAUTHN) over HTTP to the running server, one at a time. Server-side risk evaluation time is read from the `risk_evaluations` table by correlation ID. | `latency_trials.csv`, `latency_summary.csv`, `latency_by_method.png` |
| E2 | What score and decision does the risk engine give for typical login contexts? | Ten scripted contexts in-process through the real login route (trusted device, new device, remote office, suspicious and threat addresses, failed attempts, engineer, administrator). | `risk_contexts.csv`, `risk_contexts.png` |
| E3 | Which attacks succeed against which method, under which policy? | The six Phase 7 attack scenarios (39 cases), run in-process under three policies. | `security_matrix.csv`, `security_matrix.png` |
| E4 | How often do legitimate users get a factor prompt, and is anyone refused? | A synthetic workload of 8 logins per user (new laptop, office, remote office, second browser, travel) for 10 users per policy. | `friction.csv`, `policy_tradeoff.csv`, `policy_tradeoff.png` |

The three policies compared:

| Policy | `BASELINE_METHOD` | `STEP_UP_UNTRUSTED_DEVICE` | Meaning |
| --- | --- | --- | --- |
| `adaptive` | PASSWORD | true | Project default. Password-only only on a trusted device at LOW risk. |
| `adaptive_original_spec` | PASSWORD | false | The specification as written: password-only whenever the score is LOW. |
| `fixed_mfa` | MFA | true | A factor on every login. The risk engine still denies HIGH risk and threat addresses. |

The harness switches policy by patching those two settings inside the process. Your `.env` is not changed.

## Run

```bash
source venv/bin/activate
pip install -r requirements.txt          # adds matplotlib for the charts
# .env: LAB_MODE=true (needed for the simulated addresses), then start the server
uvicorn backend.main:app
# second terminal, from the project root
python -m evaluation.run_evaluation                 # about 5 to 10 minutes
python -m evaluation.run_evaluation --skip-latency  # E2 to E4 only, no server needed
python -m evaluation.run_evaluation --trials 50 --friction-users 20 --out evaluation/results/my_run
```

Results go to `evaluation/results/<UTC timestamp>/` unless `--out` is given. The runner refuses non-local targets, the same way the attack simulations do. Accounts it creates (`eval_*`, `sim_*`) have random passwords that are never printed, and are disabled at the end. Reset the lab counters before a run if you have just run other tests from 127.0.0.1:

```bash
redis-cli --scan --pattern 'adaptive_mfa:limit:*' | xargs -r redis-cli del
```

## Reading the numbers

- Latency covers server and loopback network time only. Human time (typing a code, finding a phone, touching a key) is **NOT MEASURED**.
- Factor responses are produced by software: `pyotp` for TOTP, the push simulator's approve call, and an ES256 software authenticator for passkeys. Real devices and real push delivery are **NOT MEASURED**.
- The PASSWORD row's single request also issues the session and device cookie, so its median can be higher than the password step of the factor methods, whose session is issued in the factor step.
- "Attacks that got in" counts scripted cases that ended with the attacker holding a working session. It is not a probability of compromise.
- The report's "Not measured" and "Threats to validity" sections list what this lab cannot show. Keep them when you quote the results.

# Attack simulations

Six attack scenarios from the project brief, run against **your local lab server only**. The runner refuses any target other than `localhost`, `127.0.0.1` or `::1`.

| Scenario | What the simulated attacker does | Cases |
| --- | --- | --- |
| `stolen_password` | Has the victim's correct password but no factor and no trusted device. Signs in from the organisation network, an unlisted address, a suspicious-listed address and a threat-listed address. Also tries to register their own passkey with the password. | 4 victim types (password only, TOTP, push, passkey) × 5 |
| `brute_force` | Online guessing from one address, with the correct password guessed on attempt 13 (after lockout) or on attempt 6 (before lockout). Password spraying: one guess against 35 usernames, then the correct password for a real account. | 4 |
| `totp_phishing_relay` | Real-time relay (adversary in the middle), simulated inside the script with no web page. The attacker holds a captured password, and the victim's live factor response is relayed into the attacker's login. For passkeys, the victim's authenticator signs for the relay's origin, as a real browser would. | TOTP, push, passkey from a suspicious address; TOTP from a threat address |
| `push_bombing` | Eight push requests in a row. The "fatigued" victim taps approve on everything, first without the number and then with a guessed number. | 1 |
| `unauthorized_device` | Password plus an unknown device on the organisation and remote-office networks; an unknown device for an administrator; a copied device cookie; the copied cookie after the victim revokes that device. | 5 |
| `session_reuse` | A stolen session cookie replayed alone; replayed after logout; both cookies (whole browser profile) from a threat address and from an ordinary address; an idle session. | 5 |

## How results are decided

Nothing is assumed. For each case the runner records the HTTP responses and checks whether the attacker's client holds a working session at the end (`GET /auth/me` returns 200). It then reads the audit rows the server wrote for the victim or the attacker's address during the case.

- `ATTACK SUCCEEDED`: the attacker ended with a working session. `(detected)` or `(not detected)` says whether any WARNING or CRITICAL audit event was written.
- `BLOCKED AND DETECTED` or `BLOCKED (no alert)`: no session for the attacker, with or without such an event.
- **Time to first alert:** milliseconds from the start of the case to the first WARNING or CRITICAL audit row.

A step-up flag (`RISK_STEP_UP_REQUIRED`) counts as a signal, but it shows elevated risk, not that this specific attack was recognised.

## Safety

- Victims are established employees: each account is seeded with one successful office login two days earlier, so all four methods start from the same history. They are named `sim_<scenario>_<random>`. Their passwords are random, exist only in memory, and are never printed or saved. The accounts are disabled at the end of the run.
- TOTP secrets, push device tokens and session cookies stay in memory and are not written to the results.
- Attacker addresses come from the documentation ranges (RFC 5737 and RFC 3849) through the `X-Lab-Client-IP` header. The server honours that header only with `LAB_MODE=true`. Without it, the runner stops and runs nothing.
- No external website, real user or production system is involved, and no phishing page is built.

## Run

```bash
# .env: LAB_MODE=true, then restart the server
uvicorn backend.main:app
# in a second terminal, from the project root
python -m attack_simulations.run_all
python -m attack_simulations.run_all --only push_bombing session_reuse
```

Results are written to `attack_simulations/results/<UTC timestamp>/` as `results.json` (every step and audit event) and `summary.md` (tables).

The brute-force cases lock their own victim accounts and their own simulated addresses only, so they do not affect your demo accounts.

The same scenarios run in the test suite (`tests/test_attack_simulations.py`) against the test database. The TOTP relay case waits up to 30 s, because a person cannot reuse the code from the time step they just used.

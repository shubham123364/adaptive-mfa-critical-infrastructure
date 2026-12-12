# Phase 6: frontend, dashboard and security monitoring

Status: the full suite passed in the lab (175 passed, 0 failed, 0 skipped), including 22 new tests in `tests/test_monitoring.py`.
Four mutation checks (removing the administrator check, the own-events filter on `/audit`, the owner check on traces, and the redaction of secret-like keys) each made a test fail; each mutation was then restored.
All three new pages were driven in a real Chrome browser against the live server. The screenshots in `screenshots/` come from that run. They show no Content-Security-Policy violations and no JavaScript errors; the only 404 was `/favicon.ico`.

## What changed

| Area | Change |
| --- | --- |
| Monitoring and audit API | `backend/routes/monitoring.py` (new). Every number is computed from the database on each request; nothing is hardcoded or cached. **`GET /dashboard/me`:** your own sign-in history (last 20), risk evaluations with each factor's points (last 10), warning and critical events, and counts. **`GET /dashboard/stats?hours=1..720`:** organisation-wide figures for administrators only, covering login outcomes (authenticated, step-up required, wrong password, failed factor, denied by risk, throttled) with an hourly or daily timeline, risk bands, policy decisions, mean score, evaluation latency (mean, p95, max), mean contribution per factor, mandatory rules fired, step-up completion, sessions by method and end reason, active sessions, security event counts and recent critical events. **`GET /audit`:** filter by severity, event type, username or correlation id, with paging. Administrators see all users; everyone else sees only their own events. **`GET /audit/trace/{correlation_id}`:** one login end to end (risk evaluation, attempts, step-up transaction, audit events). It returns the same 404 for "does not exist" and "not yours". |
| Access control | Monitoring needs a privileged role (`administrator`, `admin`, `superadmin`, `security_admin`). Privileged accounts always need a factor to sign in (Phase 4), so monitoring is never reachable with a password alone. A refused request is logged as `MONITORING_ACCESS_DENIED`. |
| Defence in depth | Audit details pass through a filter that replaces any field whose name looks secret (password, secret, token, otp_code, number_code, digest, cookie) with `[redacted]`. A test confirms that monitoring responses contain no session token and no password. |
| Registration page | `/register` (`frontend/register.html`): the form checks length and confirmation in the browser, and the server enforces the full password policy and shows its messages. It also handles 409 (already registered) and 429 (registration limit). |
| Security dashboard | `/dashboard` (`frontend/dashboard.html`): current session, idle timeout, counts, recent risk evaluations as per-factor bars (points out of each factor's weight) with a **Trace** button, sign-in history, your security events, sessions (revoke one or all others), MFA factors (removal asks for your password, as the Phase 3 guard requires), and trusted devices (revoke). |
| Security monitoring page | `/security-monitoring` (`frontend/security-monitoring.html`): KPI tiles, a stacked bar chart of login outcomes over time (hover for exact values, with a table view of the same data), risk bands, policy decisions, factor contributions, rules fired, event counts, sessions, recent critical events, and a filterable audit log with paging and login traces. The window is 1 h, 24 h, 7 days or 30 days, with optional auto-refresh. Employees see a clear "administrators only" message with a link to their own dashboard. |
| Chart colours | The four series colours were checked with a colour-vision-deficiency validator against the page background, and all checks passed. Status colours (LOW, MEDIUM, HIGH, and INFO, WARNING, CRITICAL) always come with a text label, never colour alone. |
| Strict CSP for the new pages | The new pages keep all code in `frontend/static/` (`app.css`, `common.js`, `register.js`, `dashboard.js`, `monitoring.js`). Their CSP has no `'unsafe-inline'`. Pages build HTML with `textContent` only (no `innerHTML`), so text from the API is never parsed as HTML. Tests check all of this. |
| Portal | Adds a "Register" link next to sign-in. After sign-in, links to the security dashboard and security monitoring. |
| Demo accounts | `scripts/seed_demo_users.py` (new) creates `demo_employee` (employee), `demo_engineer` (engineer) and `demo_admin` (administrator). Passwords come from `DEMO_EMPLOYEE_PASSWORD`, `DEMO_ENGINEER_PASSWORD` and `DEMO_ADMIN_PASSWORD` if set, otherwise from a hidden prompt. They must pass the password policy and are never printed. Existing accounts are left alone unless you pass `--reset-password <user>` or `--set-role`. This is the only way to get a non-employee role: the API never lets anyone choose a role. |

No database migration in this phase.

## Behavior to know about

- The dashboards show everything in the database, including data from your earlier lab testing. For clean figures in a demo or report, use a fresh database or a short time window.
- With `LAB_MODE=true`, if you sign in with a simulated lab IP and the pages then load from your real address, the session records `SESSION_IP_CHANGED` (Phase 5). This is expected in the lab.
- `demo_admin` needs a factor before it can sign in. Enroll a passkey first from the portal's **Passkey enrollment** card; that is the bootstrap rule from Phase 3. For an account with no factor, a step-up login is refused with "no factor enrolled".

## Apply on Kali

Apply Phases 2–5 first (or use the cumulative zip).

```bash
cd ~/Downloads
cp -r adaptive-mfa-critical-infrastructure-main adaptive-mfa-backup-before-phase6
unzip -o adaptive-mfa-phase6.zip
cd adaptive-mfa-critical-infrastructure-main
source venv/bin/activate
pip install -r requirements.txt
alembic current          # expect: 0005_session_security (head), unchanged
python -m pytest         # expect: 175 passed
python -m scripts.seed_demo_users     # asks for each demo password (hidden)
uvicorn backend.main:app --reload
```

## Check it in the browser

1. Open `http://localhost:8000/register` and create an account. A short password shows the policy message.
2. In the portal, sign in as `demo_admin`. Enroll a passkey first if it has none. Complete the passkey step, then choose **Security monitoring (administrators)**. Hover over a bar for the exact values, and choose **Show table** for the numbers.
3. Sign in as `demo_employee` in another browser and open `/security-monitoring`. Expect the "administrators only" message. Then open `/dashboard` to see your own risk evaluations, sessions, factors and devices.
4. On the monitoring page, select a correlation id button in the audit log to see the whole login trace.

#!/usr/bin/env bash
# One command to prepare and start the demo:   ./scripts/start_demo.sh
# Enables everything the demo needs: services (now and at boot), clock sync
# (TOTP depends on it), database repair and migrations, LAB_MODE, cleared lab
# lockouts, demo accounts. Then shows which accounts still need a factor and
# starts the server. Stop it with Ctrl+C.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== Enabling services and clock sync"
sudo systemctl enable --now postgresql redis-server >/dev/null 2>&1 || true
sudo timedatectl set-ntp true 2>/dev/null || true
echo "  OK   PostgreSQL and Redis enabled; clock: $(timedatectl show -p NTPSynchronized --value 2>/dev/null | sed 's/yes/synchronized/;s/no/syncing (wait a minute if TOTP codes fail)/')"

./scripts/doctor.sh --no-tests

if grep -q '^LAB_MODE=' .env; then sed -i 's/^LAB_MODE=.*/LAB_MODE=true/' .env; else echo 'LAB_MODE=true' >> .env; fi
grep -q '^BASELINE_METHOD=' .env || echo 'BASELINE_METHOD=PASSWORD' >> .env
grep -q '^STEP_UP_UNTRUSTED_DEVICE=' .env || echo 'STEP_UP_UNTRUSTED_DEVICE=true' >> .env
echo "  OK   LAB_MODE=true (set it back to false after the demo)"

venv/bin/python -m scripts.seed_demo_users

echo
echo "== Factors per demo account (each needs one enabled before its first sign-in)"
venv/bin/python - <<'PY'
from backend.database import SessionLocal
from backend.models import MFAMethod, User
db = SessionLocal()
for name in ("demo_employee", "demo_engineer", "demo_admin"):
    u = db.query(User).filter_by(username=name).first()
    m = [x.method_type for x in db.query(MFAMethod).filter_by(user_id=u.id, is_enabled=True)] if u else []
    print(f"  {name:14} {', '.join(m) if m else 'NONE -> enrol in the portal first (Register passkey or TOTP)'}")
db.close()
PY

echo
echo "Starting the server. Open http://localhost:8000/infrastructure-portal in Chrome (Ctrl+C to stop)."
echo "Passkeys without a security key: F12 > menu > More tools > WebAuthn > Enable virtual authenticator > Add."
exec venv/bin/uvicorn backend.main:app --reload

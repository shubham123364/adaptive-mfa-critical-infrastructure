#!/usr/bin/env bash
# One-time setup after cloning, on Kali / Debian / Ubuntu.
#
#   chmod +x scripts/setup_kali.sh && ./scripts/setup_kali.sh
#
# What it does (each step is skipped if already done):
#   1. installs system packages (python3-venv, PostgreSQL, Redis, build deps)
#   2. creates venv/ and installs requirements.txt
#   3. creates .env from .env.example with freshly generated keys
#      (asks for a database password with a hidden prompt; nothing is printed)
#   4. creates the PostgreSQL role mfa_user and the databases adaptive_mfa and
#      adaptive_mfa_test (existing ones are left untouched)
#   5. applies the Alembic migrations
#
# Set SKIP_APT=1 to skip step 1. PGHOST may point to a non-default socket dir.
set -euo pipefail
cd "$(dirname "$0")/.."

say() { printf '\n==> %s\n' "$*"; }

if [ "${SKIP_APT:-0}" != "1" ]; then
  say "Installing system packages (sudo)"
  sudo apt-get update -y
  sudo apt-get install -y python3 python3-venv python3-dev build-essential libpq-dev postgresql redis-server
  sudo systemctl enable --now postgresql redis-server || true
fi

say "Python virtual environment"
[ -d venv ] || python3 -m venv venv
venv/bin/pip install --upgrade pip -q
venv/bin/pip install -r requirements.txt -q

say "Environment file"
if [ -f .env ]; then
  echo ".env already exists: left unchanged."
  DB_PASS=""
else
  read -r -s -p "Choose a password for the PostgreSQL user mfa_user: " DB_PASS; echo
  [ -n "$DB_PASS" ] || { echo "Empty password, aborting."; exit 1; }
  DB_PASS="$DB_PASS" venv/bin/python - <<'PY'
import os, secrets, urllib.parse
from cryptography.fernet import Fernet
text = open(".env.example").read()
pw = urllib.parse.quote(os.environ["DB_PASS"], safe="")
values = {
    "TOTP_ENCRYPTION_KEY": Fernet.generate_key().decode(),
    "SECRET_KEY": secrets.token_urlsafe(32),
    "SESSION_SECRET": secrets.token_urlsafe(32),
    "PUSH_SIMULATOR_TOKEN": secrets.token_urlsafe(24),
}
out = []
for line in text.splitlines():
    key = line.split("=", 1)[0]
    if key in values:
        line = f"{key}={values[key]}"
    elif key in ("DATABASE_URL", "TEST_DATABASE_URL"):
        line = line.replace("CHANGE_ME", pw)
    out.append(line)
old = os.umask(0o077)
open(".env", "w").write("\n".join(out) + "\n")
os.umask(old)
print(".env written (permissions 600). Keys were generated and not displayed.")
PY
fi

say "PostgreSQL role and databases"
PSQL=(sudo -u postgres env ${PGHOST:+PGHOST=$PGHOST} psql -v ON_ERROR_STOP=1 -qAt)
if [ -z "$("${PSQL[@]}" -c "SELECT 1 FROM pg_roles WHERE rolname='mfa_user'")" ]; then
  if [ -z "$DB_PASS" ]; then
    read -r -s -p "Password for the new PostgreSQL user mfa_user (must match .env): " DB_PASS; echo
  fi
  "${PSQL[@]}" -v pw="$DB_PASS" <<'SQL'
CREATE ROLE mfa_user LOGIN PASSWORD :'pw';
SQL
  echo "role mfa_user created"
else
  echo "role mfa_user already exists."
  if [ -n "$DB_PASS" ]; then
    echo "The new .env uses the password you just typed. The existing role may have an older one."
    read -r -p "Set mfa_user's password to the one you just typed? Other projects using mfa_user would need it too. [y/N] " ans
    if [ "${ans,,}" = "y" ]; then
      "${PSQL[@]}" -v pw="$DB_PASS" <<'SQL'
ALTER ROLE mfa_user PASSWORD :'pw';
SQL
      echo "mfa_user password updated"
    else
      echo "Left unchanged. Put mfa_user's existing password in .env (DATABASE_URL and TEST_DATABASE_URL)."
    fi
  fi
fi
for db in adaptive_mfa adaptive_mfa_test; do
  if [ -z "$("${PSQL[@]}" -c "SELECT 1 FROM pg_database WHERE datname='$db'")" ]; then
    "${PSQL[@]}" -c "CREATE DATABASE $db OWNER mfa_user"; echo "database $db created"
  else
    echo "database $db exists: left unchanged"
  fi
done

say "Migrations"
venv/bin/alembic upgrade head
venv/bin/alembic current

cat <<'TXT'

Setup complete. Next:
  source venv/bin/activate
  python -m pytest                      # expect: 190 passed
  python -m scripts.seed_demo_users     # demo_employee, demo_engineer, demo_admin (hidden password prompts)
  uvicorn backend.main:app --reload     # http://localhost:8000/infrastructure-portal
For the demos and attack simulations set LAB_MODE=true in .env (see docs/DEMO_GUIDE.md).
TXT

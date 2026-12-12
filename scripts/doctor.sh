#!/usr/bin/env bash
# Check and repair the local setup, then run the tests.
#
#   chmod +x scripts/doctor.sh && ./scripts/doctor.sh          # check, fix, migrate, test
#   ./scripts/doctor.sh --no-tests                             # check, fix, migrate only
#
# It reads DATABASE_URL and TEST_DATABASE_URL from .env and makes PostgreSQL
# match them: starts the services, creates the role if missing, sets the role's
# password to the one in .env, creates any missing database and gives it to that
# role, then applies the migrations and runs pytest. It never drops a database
# and never prints a password. Run it from anywhere inside the project.
set -uo pipefail
cd "$(dirname "$0")/.."
RUN_TESTS=1; [ "${1:-}" = "--no-tests" ] && RUN_TESTS=0

ok()   { printf '  \033[32mOK\033[0m   %s\n' "$*"; }
fix()  { printf '  \033[33mFIX\033[0m  %s\n' "$*"; }
fail() { printf '  \033[31mFAIL\033[0m %s\n' "$*"; exit 1; }
step() { printf '\n== %s\n' "$*"; }

step "Project files"
[ -f .env ] || fail ".env is missing. Run ./scripts/setup_kali.sh first."
ok ".env present"
if [ ! -x venv/bin/python ]; then
  fix "creating venv and installing requirements"
  python3 -m venv venv && venv/bin/pip install -q --upgrade pip && venv/bin/pip install -q -r requirements.txt || fail "pip install failed"
fi
venv/bin/python -c "import fastapi, sqlalchemy, psycopg2, alembic, pytest" 2>/dev/null \
  || { fix "installing missing Python packages"; venv/bin/pip install -q -r requirements.txt || fail "pip install failed"; }
ok "venv ready ($(venv/bin/python -V))"

step "Services"
if command -v systemctl >/dev/null && [ "${SKIP_SYSTEMCTL:-0}" != "1" ]; then
  sudo systemctl start postgresql redis-server 2>/dev/null || true
fi
redis-cli ping >/dev/null 2>&1 && ok "Redis answers" || fail "Redis is not running: sudo systemctl start redis-server"

# Parse the two URLs from .env (values stay inside this script, never printed)
read_url() {
  venv/bin/python - "$1" <<'PY'
import sys, urllib.parse
key = sys.argv[1]
url = next((l.split("=", 1)[1].strip() for l in open(".env") if l.startswith(key + "=")), "")
u = urllib.parse.urlsplit(url.replace("postgresql+psycopg2://", "postgresql://"))
print(urllib.parse.unquote(u.username or ""), u.port or 5432, (u.path or "/").lstrip("/"), sep="\t")
PY
}
IFS=$'\t' read -r DB_USER DB_PORT DB_NAME < <(read_url DATABASE_URL)
IFS=$'\t' read -r T_USER T_PORT T_NAME < <(read_url TEST_DATABASE_URL)
[ -n "$DB_USER" ] && [ -n "$DB_NAME" ] || fail "DATABASE_URL in .env is missing or malformed"
[ -n "$T_NAME" ] || fail "TEST_DATABASE_URL in .env is missing or malformed"
DB_PASS=$(venv/bin/python - <<'PY'
import urllib.parse
url = next((l.split("=", 1)[1].strip() for l in open(".env") if l.startswith("DATABASE_URL=")), "")
print(urllib.parse.unquote(urllib.parse.urlsplit(url.replace("postgresql+psycopg2://", "postgresql://")).password or ""))
PY
)
[ -n "$DB_PASS" ] && [ "$DB_PASS" != "CHANGE_ME" ] || fail "No real password in DATABASE_URL in .env"
ok ".env points to $DB_NAME and $T_NAME as $DB_USER on port $DB_PORT"

step "PostgreSQL"
PSQL=(sudo -u postgres env ${PGHOST:+PGHOST=$PGHOST} psql -p "$DB_PORT" -v ON_ERROR_STOP=1 -qAtX)
if ! "${PSQL[@]}" -c "SELECT 1" >/dev/null 2>&1; then
  command -v pg_lsclusters >/dev/null && pg_lsclusters
  fail "No PostgreSQL server on port $DB_PORT. Start it (sudo systemctl start postgresql) or fix the port in .env"
fi
ok "server on port $DB_PORT ($("${PSQL[@]}" -c "SHOW server_version" 2>/dev/null))"

# After an OS (glibc) upgrade, PostgreSQL refuses to copy template1 and warns on
# every connection. Rebuild the indexes and record the new collation version.
STALE=$("${PSQL[@]}" -c "SELECT datname FROM pg_database WHERE datallowconn
         AND datcollversion IS DISTINCT FROM pg_database_collation_actual_version(oid)" 2>/dev/null)
for db in $STALE; do
  sudo -u postgres env ${PGHOST:+PGHOST=$PGHOST} psql -p "$DB_PORT" -d "$db" -qAtX \
    -c "REINDEX DATABASE \"$db\"" -c "ALTER DATABASE \"$db\" REFRESH COLLATION VERSION" >/dev/null 2>&1 \
    && fix "collation version refreshed for $db (OS library was upgraded)" \
    || fail "could not refresh the collation version of $db"
done

if [ -z "$("${PSQL[@]}" -c "SELECT 1 FROM pg_roles WHERE rolname = '$DB_USER'")" ]; then
  "${PSQL[@]}" -v u="$DB_USER" -v pw="$DB_PASS" >/dev/null <<'SQL' || fail "could not create role"
CREATE ROLE :"u" LOGIN PASSWORD :'pw';
SQL
  fix "created role $DB_USER"
else
  "${PSQL[@]}" -v u="$DB_USER" -v pw="$DB_PASS" >/dev/null <<'SQL' || fail "could not update role"
ALTER ROLE :"u" WITH LOGIN PASSWORD :'pw';
SQL
  ok "role $DB_USER exists; password set to the one in .env"
fi

for db in "$DB_NAME" "$T_NAME"; do
  owner=$("${PSQL[@]}" -c "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = '$db'")
  if [ -z "$owner" ]; then
    "${PSQL[@]}" -c "CREATE DATABASE \"$db\" OWNER \"$DB_USER\"" >/dev/null || fail "could not create $db"
    fix "created database $db"
  elif [ "$owner" != "$DB_USER" ]; then
    "${PSQL[@]}" -c "ALTER DATABASE \"$db\" OWNER TO \"$DB_USER\"" >/dev/null || fail "could not change owner of $db"
    fix "database $db now owned by $DB_USER (was $owner)"
  else
    ok "database $db exists"
  fi
  # the tests reset the public schema of the test database, so its owner must own that schema
  sudo -u postgres env ${PGHOST:+PGHOST=$PGHOST} psql -p "$DB_PORT" -d "$db" -qAtX \
    -c "ALTER SCHEMA public OWNER TO \"$DB_USER\"" >/dev/null 2>&1 || true
done

step "Connection test with the .env settings"
venv/bin/python - <<'PY' || fail "the app still cannot log in with .env; check DATABASE_URL host and port"
import os
from dotenv import load_dotenv
from sqlalchemy import create_engine, text
load_dotenv(".env")
for key in ("DATABASE_URL", "TEST_DATABASE_URL"):
    e = create_engine(os.environ[key])
    with e.connect() as c:
        c.execute(text("SELECT 1"))
    e.dispose()
    print(f"  \033[32mOK\033[0m   {key} connects")
PY

step "Migrations"
venv/bin/alembic upgrade head >/tmp/adaptive_mfa_alembic.log 2>&1 || { tail -20 /tmp/adaptive_mfa_alembic.log; fail "alembic upgrade failed"; }
ok "$(venv/bin/alembic current 2>/dev/null | tail -1)"

step "Lab counters"
redis-cli --scan --pattern 'adaptive_mfa:limit:*' | xargs -r redis-cli del >/dev/null
ok "rate-limit and lockout counters cleared"

if [ "$RUN_TESTS" = "1" ]; then
  step "Tests"
  venv/bin/python -m pytest -q -x 2>&1 | tail -15
  [ "${PIPESTATUS[0]}" = "0" ] || fail "tests failed (output above)"
  ok "all tests passed"
fi

cat <<'TXT'

Everything is ready. Next:
  source venv/bin/activate
  python -m scripts.seed_demo_users       # demo accounts (skip if already created)
  uvicorn backend.main:app --reload       # http://localhost:8000/infrastructure-portal
TXT

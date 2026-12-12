#!/usr/bin/env bash
# One command to prepare and start the demo:
#   ./scripts/start_demo.sh
# Repairs the database setup (doctor.sh, without tests), turns on LAB_MODE,
# clears lab lockouts, creates any missing demo account (asks for its password
# once), then starts the server. Stop the server with Ctrl+C.
set -euo pipefail
cd "$(dirname "$0")/.."

./scripts/doctor.sh --no-tests

if grep -q '^LAB_MODE=' .env; then sed -i 's/^LAB_MODE=.*/LAB_MODE=true/' .env; else echo 'LAB_MODE=true' >> .env; fi
echo "  OK   LAB_MODE=true (set it back to false after the demo)"

venv/bin/python -m scripts.seed_demo_users

echo
echo "Starting the server. Open http://localhost:8000/infrastructure-portal in Chrome (Ctrl+C to stop)."
exec venv/bin/uvicorn backend.main:app --reload

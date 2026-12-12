#!/usr/bin/env bash
# Reset the three demo accounts to a first-run state (lab database only):
# removes their factors (TOTP, push device, passkeys), trusted browsers,
# open sessions and pending push requests, and clears lockout counters.
# Accounts, passwords and the audit log are kept.
set -euo pipefail
cd "$(dirname "$0")/.."
DB=$(grep -E '^DATABASE_URL=' .env | sed -E 's#.*/([^/?]+).*#\1#')
sudo -u postgres psql -d "${DB:-adaptive_mfa}" -v ON_ERROR_STOP=1 -q <<'SQL'
BEGIN;
CREATE TEMP TABLE demo_ids AS
  SELECT id FROM users WHERE username IN ('demo_employee','demo_engineer','demo_admin');
UPDATE sessions SET is_revoked = TRUE, revoked_at = COALESCE(revoked_at, now()),
       revoked_reason = COALESCE(revoked_reason, 'demo_reset'), device_id = NULL
 WHERE user_id IN (SELECT id FROM demo_ids);
DELETE FROM push_challenges WHERE user_id IN (SELECT id FROM demo_ids);
DELETE FROM trusted_devices  WHERE user_id IN (SELECT id FROM demo_ids);
DELETE FROM mfa_methods      WHERE user_id IN (SELECT id FROM demo_ids);
COMMIT;
SQL
redis-cli --scan --pattern 'adaptive_mfa:*' | xargs -r redis-cli del >/dev/null
echo "Demo accounts reset: no factors, no trusted browsers, no sessions."
echo "In Chrome: clear cookies for localhost (or use a new Incognito window), then enrol again."

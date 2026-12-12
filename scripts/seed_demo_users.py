"""
Create the three demo accounts used in the demo guide:

    demo_employee   role employee       (adaptive: password-only at LOW risk)
    demo_engineer   role engineer       (higher role factor in the risk score)
    demo_admin      role administrator  (privileged: always needs a factor,
                                         sees /security-monitoring)

Passwords are never hardcoded or printed. For each account the script reads
DEMO_EMPLOYEE_PASSWORD, DEMO_ENGINEER_PASSWORD or DEMO_ADMIN_PASSWORD from the
environment, and otherwise asks for it with a hidden prompt. Each password
must pass the project's password policy.

Existing accounts are left unchanged unless --reset-password or --set-role is
given. Run from the project root:

    python -m scripts.seed_demo_users
    python -m scripts.seed_demo_users --reset-password demo_admin
"""

import argparse
import getpass
import os
import sys

from backend.auth.password import hash_password
from backend.auth.password_policy import validate_password
from backend.database import SessionLocal
from backend.models import AuditLog, User

ACCOUNTS = [
    ("demo_employee", "employee", "DEMO_EMPLOYEE_PASSWORD"),
    ("demo_engineer", "engineer", "DEMO_ENGINEER_PASSWORD"),
    ("demo_admin", "administrator", "DEMO_ADMIN_PASSWORD"),
]
EMAIL_DOMAIN = os.getenv("DEMO_EMAIL_DOMAIN", "mfa-lab.org")


def read_password(username: str, env_name: str) -> str:
    value = os.getenv(env_name)
    if value:
        source = env_name
    else:
        if not sys.stdin.isatty():
            raise SystemExit(f"{env_name} is not set and no terminal is available to ask for it.")
        value = getpass.getpass(f"Password for {username}: ")
        if value != getpass.getpass(f"Repeat password for {username}: "):
            raise SystemExit("Passwords do not match.")
        source = "prompt"
    problems = validate_password(value, username, f"{username}@{EMAIL_DOMAIN}")
    if problems:
        raise SystemExit(f"Password for {username} ({source}) rejected: " + "; ".join(problems))
    return value


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--reset-password", nargs="*", default=[], metavar="USERNAME",
                        help="set a new password for these existing demo accounts")
    parser.add_argument("--set-role", action="store_true",
                        help="restore the expected role on existing demo accounts")
    args = parser.parse_args(argv)

    db = SessionLocal()
    try:
        for username, role, env_name in ACCOUNTS:
            user = db.query(User).filter(User.username == username).first()
            if user is None:
                user = User(username=username, email=f"{username}@{EMAIL_DOMAIN}",
                            password_hash=hash_password(read_password(username, env_name)),
                            role=role, is_active=True)
                db.add(user)
                db.flush()
                action = "created"
            else:
                changes = []
                if username in args.reset_password:
                    user.password_hash = hash_password(read_password(username, env_name))
                    changes.append("password reset")
                if args.set_role and user.role != role:
                    user.role = role
                    changes.append(f"role set to {role}")
                action = ", ".join(changes) or "already exists, unchanged"
            if action != "already exists, unchanged":
                db.add(AuditLog(user_id=user.id, event_type="DEMO_ACCOUNT_SEEDED",
                                description=f"Demo account {action} by seed script",
                                severity="INFO", details={"role": user.role, "action": action}))
            print(f"{username:15} role={user.role:14} {action}")
        db.commit()
    finally:
        db.close()
    print("Done. Sign in at /infrastructure-portal and enroll a factor for each account.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

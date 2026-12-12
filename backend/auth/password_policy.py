"""
Password policy aligned with NIST SP 800-63B-4:

- minimum 12 characters (the project's existing minimum), maximum 128;
- no arbitrary composition rules (no "must contain a symbol");
- reject passwords found in a blocklist of common/compromised passwords;
- reject passwords that contain the username or e-mail local part;
- reject trivially repetitive passwords (fewer than 5 distinct characters).

The blocklist is a small embedded sample for the laboratory prototype.
A deployment would check a full breached-password corpus instead.
"""

MIN_LENGTH = 12
MAX_LENGTH = 128
MIN_DISTINCT_CHARACTERS = 5

COMMON_PASSWORDS = frozenset(p.lower() for p in """
123456789012 1234567890123 password1234 password12345 passwordpassword
qwertyuiop12 qwerty123456 qwertyuiopasdf 1q2w3e4r5t6y iloveyou1234
administrator admin1234567 adminadmin123 welcome12345 welcome2024!
welcome2025! welcome2026! letmein12345 changeme1234 changeme123!
p@ssw0rd1234 passw0rd1234 password123! password2024 password2025
password2026 summer2024!! winter2024!! spring2025!! autumn2025!!
monkey123456 dragon123456 football1234 baseball1234 sunshine1234
princess1234 trustno11234 superman1234 abcdefghijkl abc123456789
000000000000 111111111111 999999999999 asdfghjkl123 zxcvbnm12345
""".split())


def validate_password(password: str, username: str | None = None, email: str | None = None) -> list[str]:
    """Return a list of policy violations (empty list = acceptable)."""

    problems: list[str] = []

    if len(password) < MIN_LENGTH:
        problems.append(f"Password must be at least {MIN_LENGTH} characters")

    if len(password) > MAX_LENGTH:
        problems.append(f"Password must be at most {MAX_LENGTH} characters")

    lowered = password.lower()

    if lowered in COMMON_PASSWORDS:
        problems.append("Password is too common")

    if len(set(password)) < MIN_DISTINCT_CHARACTERS:
        problems.append(
            f"Password must contain at least {MIN_DISTINCT_CHARACTERS} different characters"
        )

    for identifier in (username, (email or "").split("@")[0]):
        if identifier and len(identifier) >= 3 and identifier.lower() in lowered:
            problems.append("Password must not contain the username or e-mail name")
            break

    return problems

from argon2 import PasswordHasher
from argon2.exceptions import (
    VerifyMismatchError,
    VerificationError,
    InvalidHashError
)

# Initialize Argon2 password hasher
password_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=2
)


def hash_password(password: str) -> str:
    """
    Hash employee password using Argon2id.
    """

    return password_hasher.hash(password)


def verify_password(
    plain_password: str,
    stored_hash: str
) -> bool:
    """
    Verify password against stored Argon2 hash.
    """

    try:
        return password_hasher.verify(
            stored_hash,
            plain_password
        )

    except (
        VerifyMismatchError,
        VerificationError,
        InvalidHashError
    ):
        return False

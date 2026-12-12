import os
import time
import pyotp

from cryptography.fernet import Fernet
from dotenv import load_dotenv

load_dotenv()

ENCRYPTION_KEY = os.getenv("TOTP_ENCRYPTION_KEY")

if not ENCRYPTION_KEY:
    raise RuntimeError("TOTP_ENCRYPTION_KEY is missing")

cipher = Fernet(ENCRYPTION_KEY.encode())


def generate_secret():
    """
    Generate a new random TOTP secret.
    """
    return pyotp.random_base32()


def encrypt_secret(secret: str) -> str:
    """
    Encrypt TOTP secret before database storage.
    """
    return cipher.encrypt(
        secret.encode()
    ).decode()


def decrypt_secret(encrypted_secret: str) -> str:
    """
    Decrypt stored TOTP secret.
    """
    return cipher.decrypt(
        encrypted_secret.encode()
    ).decode()


def generate_provisioning_uri(
    username: str,
    secret: str
):
    """
    Generate Google Authenticator-compatible URI.
    """

    totp = pyotp.TOTP(
        secret,
        interval=30,
        digits=6
    )

    return totp.provisioning_uri(
        name=username,
        issuer_name="Adaptive MFA"
    )


def verify_totp(
    secret: str,
    code: str
):
    """
    Verify six-digit TOTP.
    Allows one 30-second time-step of clock skew.
    """

    if not code.isdigit() or len(code) != 6:
        return False

    totp = pyotp.TOTP(
        secret,
        interval=30,
        digits=6
    )

    return totp.verify(
        code,
        valid_window=1
    )


def get_current_totp_step():
    """
    Return the current TOTP time-step.
    """

    return int(time.time() // 30)

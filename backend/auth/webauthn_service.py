
import os

from dotenv import load_dotenv

from webauthn import (
    generate_registration_options,
    verify_registration_response,
    generate_authentication_options,
    verify_authentication_response,
)

from webauthn.helpers import (
    options_to_json,
    parse_registration_credential_json,
    parse_authentication_credential_json,
)

from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    ResidentKeyRequirement,
    UserVerificationRequirement,
    AttestationConveyancePreference,
    PublicKeyCredentialDescriptor,
)

load_dotenv()

RP_ID = os.getenv("WEBAUTHN_RP_ID", "localhost")
RP_NAME = os.getenv("WEBAUTHN_RP_NAME", "Adaptive MFA")
ORIGIN = os.getenv("WEBAUTHN_ORIGIN", "http://localhost:8000")


# ==========================================
# REGISTRATION
# ==========================================

def generate_registration_challenge(
    username: str,
    user_id: int,
    existing_credentials=None
):
    """Generate WebAuthn registration options."""

    options = generate_registration_options(
        rp_id=RP_ID,
        rp_name=RP_NAME,
        user_id=str(user_id).encode("utf-8"),
        user_name=username,
        user_display_name=username,
        exclude_credentials=existing_credentials or [],
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.PREFERRED,
            user_verification=UserVerificationRequirement.REQUIRED
        ),
        attestation=AttestationConveyancePreference.NONE
    )

    return options


def verify_registration(
    credential_response: dict,
    expected_challenge: bytes
):
    """Verify the browser's WebAuthn registration response."""

    credential = parse_registration_credential_json(
        credential_response
    )

    verification = verify_registration_response(
        credential=credential,
        expected_challenge=expected_challenge,
        expected_rp_id=RP_ID,
        expected_origin=ORIGIN,
        require_user_verification=True
    )

    return verification


# ==========================================
# AUTHENTICATION
# ==========================================

def generate_authentication_challenge(
    credential_ids: list[str]
):
    """
    Generate WebAuthn authentication options.

    credential_ids must contain the stored credential IDs
    in hexadecimal format.
    """

    allow_credentials = [
        PublicKeyCredentialDescriptor(
            id=bytes.fromhex(credential_id)
        )
        for credential_id in credential_ids
    ]

    options = generate_authentication_options(
        rp_id=RP_ID,
        allow_credentials=allow_credentials,
        user_verification=UserVerificationRequirement.REQUIRED
    )

    return options


def verify_authentication(
    credential_response: dict,
    expected_challenge: bytes,
    stored_public_key: str,
    stored_sign_count: int
):
    """
    Verify a WebAuthn authentication assertion.

    The public key is stored in hexadecimal format.
    """

    credential = parse_authentication_credential_json(
        credential_response
    )

    verification = verify_authentication_response(
        credential=credential,
        expected_challenge=expected_challenge,
        expected_rp_id=RP_ID,
        expected_origin=ORIGIN,
        credential_public_key=bytes.fromhex(stored_public_key),
        credential_current_sign_count=stored_sign_count,
        require_user_verification=True
    )

    return verification

import time
import base64
import secrets
from cryptography.hazmat.primitives.asymmetric import ed25519


def generate_challenge(user_id: str) -> dict:
    return {
        "user_id": user_id,
        "nonce": secrets.token_urlsafe(24),
        "issued_at": int(time.time()),
    }


def sign_challenge(private_key: ed25519.Ed25519PrivateKey, challenge: dict) -> str:
    payload = f"{challenge['user_id']}:{challenge['nonce']}:{challenge['issued_at']}".encode()
    signature = private_key.sign(payload)
    return base64.b64encode(signature).decode()


def verify_challenge_response(
    public_key: ed25519.Ed25519PublicKey,
    challenge: dict,
    signature_b64: str,
    max_age_seconds: int = 30,
) -> tuple[bool, str]:
    now = int(time.time())
    if now - challenge["issued_at"] > max_age_seconds:
        return False, "Challenge expired"

    payload = f"{challenge['user_id']}:{challenge['nonce']}:{challenge['issued_at']}".encode()
    try:
        signature = base64.b64decode(signature_b64.encode(), validate=True)
        public_key.verify(signature, payload)
        return True, "Authenticated"
    except Exception:
        return False, "Invalid signature"

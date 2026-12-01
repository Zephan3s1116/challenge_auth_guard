from cryptography.hazmat.primitives.asymmetric import ed25519
from auth.challenge import generate_challenge, verify_challenge_response
from auth.replay_cache import ReplayCache


class AuthServer:
    def __init__(self):
        self.users: dict[str, ed25519.Ed25519PublicKey] = {}
        self.replay_cache = ReplayCache()

    def register_user(self, user_id: str, public_key: ed25519.Ed25519PublicKey):
        self.users[user_id] = public_key

    def issue_challenge(self, user_id: str) -> dict:
        if user_id not in self.users:
            raise ValueError("Unknown user")
        return generate_challenge(user_id)

    def authenticate(self, challenge: dict, signature_b64: str) -> tuple[bool, str]:
        user_id = challenge["user_id"]
        if user_id not in self.users:
            return False, "Unknown user"

        if not self.replay_cache.record_if_fresh(challenge["nonce"]):
            return False, "Replay detected"

        return verify_challenge_response(self.users[user_id], challenge, signature_b64)

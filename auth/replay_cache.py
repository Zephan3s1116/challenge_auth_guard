import time


class ReplayCache:
    def __init__(self):
        self._seen_nonces: dict[str, int] = {}

    def _cleanup(self, now: int):
        expired = [nonce for nonce, exp in self._seen_nonces.items() if exp <= now]
        for nonce in expired:
            del self._seen_nonces[nonce]

    def record_if_fresh(self, nonce: str, ttl_seconds: int = 60) -> bool:
        now = int(time.time())
        self._cleanup(now)
        if nonce in self._seen_nonces:
            return False
        self._seen_nonces[nonce] = now + ttl_seconds
        return True

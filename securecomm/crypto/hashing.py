"""SHA-256 helpers for message integrity checks."""
import hashlib


def compute_hash(data: str | bytes) -> str:
    """Return the SHA-256 hex digest of text or bytes."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    if not isinstance(data, bytes):
        raise TypeError("data must be str or bytes")
    return hashlib.sha256(data).hexdigest()

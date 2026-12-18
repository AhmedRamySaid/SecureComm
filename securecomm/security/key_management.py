
import re
import threading

from securecomm.crypto import rsa


USERNAME = re.compile(r"[A-Za-z0-9_]{3,20}")

# Temporary public-key registry (no disk storage).
_public_keys = {}
_keys_lock = threading.Lock()


def generate_server_keys():
    """Generate a fresh server RSA keypair in memory."""
    return rsa.generate_keypair()


def register_key(username: str, public_key: bytes) -> bool:
    """Register a client's public key for the current server session."""
    if not isinstance(username, str) or not USERNAME.fullmatch(username):
        return False

    if not isinstance(public_key, bytes) or not public_key:
        return False

    try:
        # Ensure the supplied key is a valid RSA public key.
        from Crypto.PublicKey import RSA
        key = RSA.import_key(public_key)

        if key.has_private():
            return False
    except (ValueError, TypeError, IndexError):
        return False

    with _keys_lock:
        if username in _public_keys:
            return False

        _public_keys[username] = public_key
        return True


def get_key(username: str, server_private_key: bytes):
    """Return a peer public key and its server-generated signature."""
    with _keys_lock:
        public_key = _public_keys.get(username)

    if public_key is None:
        return None

    signature = rsa.sign(
        server_private_key,
        _message(username, public_key)
    )

    return public_key, signature


def verify_key(
    username: str,
    public_key: bytes,
    signature: bytes,
    server_public_key: bytes
) -> bool:
    """Verify that the server signed this username/public-key pair."""
    return rsa.verify(
        server_public_key,
        _message(username, public_key),
        signature
    )


def remove_key(username: str) -> None:
    """Remove a disconnected client's public key."""
    with _keys_lock:
        _public_keys.pop(username, None)


def clear_keys() -> None:
    """Clear all temporary peer keys."""
    with _keys_lock:
        _public_keys.clear()


def _message(username: str, public_key: bytes) -> bytes:
    return username.encode("utf-8") + b"|" + public_key
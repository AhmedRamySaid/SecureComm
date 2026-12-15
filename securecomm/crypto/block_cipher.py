"""AES-EAX helpers used by the SecureComm client.

The EAX mode provides authenticated encryption: a receiver must verify the
returned tag before accepting the plaintext.
"""
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes


def generate_key(key_size: int = 32) -> bytes:
    """Generate an AES key. key_size must be 16, 24, or 32 bytes."""
    if key_size not in (16, 24, 32):
        raise ValueError("AES key size must be 16, 24, or 32 bytes")
    return get_random_bytes(key_size)


def encrypt(plaintext: str | bytes, key: bytes, digest: str | None = None):
    """Return (ciphertext, nonce, tag). Optionally authenticate a SHA-256 digest."""
    if isinstance(plaintext, str):
        plaintext = plaintext.encode("utf-8")
    if not isinstance(plaintext, bytes):
        raise TypeError("plaintext must be str or bytes")
    if len(key) not in (16, 24, 32):
        raise ValueError("Invalid AES key length")

    cipher = AES.new(key, AES.MODE_EAX)
    if digest is not None:
        cipher.update(digest.encode("ascii"))
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return ciphertext, cipher.nonce, tag


def decrypt(ciphertext: bytes, key: bytes, nonce: bytes, tag: bytes,
            digest: str | None = None) -> bytes:
    """Authenticate and decrypt an AES-EAX payload; raises ValueError if invalid."""
    if len(key) not in (16, 24, 32):
        raise ValueError("Invalid AES key length")
    cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)
    if digest is not None:
        cipher.update(digest.encode("ascii"))
    return cipher.decrypt_and_verify(ciphertext, tag)

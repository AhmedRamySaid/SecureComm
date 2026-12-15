import pytest
from securecomm.crypto.block_cipher import generate_key, encrypt, decrypt
from securecomm.crypto.hashing import compute_hash


def test_aes_eax_round_trip():
    key = generate_key()
    message = "Hello Bob"
    digest = compute_hash(message)
    ciphertext, nonce, tag = encrypt(message, key, digest=digest)
    assert decrypt(ciphertext, key, nonce, tag, digest=digest).decode() == message


def test_tampered_ciphertext_is_rejected():
    key = generate_key()
    message = "Do not change this message"
    digest = compute_hash(message)
    ciphertext, nonce, tag = encrypt(message, key, digest=digest)
    tampered = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
    with pytest.raises(ValueError):
        decrypt(tampered, key, nonce, tag, digest=digest)


def test_hash_changes_when_message_changes():
    assert compute_hash("hello") != compute_hash("Hello")


def test_invalid_key_size_rejected():
    with pytest.raises(ValueError):
        generate_key(10)

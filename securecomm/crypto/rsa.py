from pathlib import Path

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Signature import pss


def generate_keypair():
    key = RSA.generate(2048)
    return key.export_key(), key.publickey().export_key()


def save_private_key(private_key, path, password):
    if not password:
        raise ValueError("password is required")
    data = RSA.import_key(private_key).export_key(
        passphrase=password,
        pkcs=8,
        protection="PBKDF2WithHMAC-SHA512AndAES256-CBC",
        prot_params={"iteration_count": 210_000},
    )
    Path(path).write_bytes(data)


def load_private_key(path, password):
    return RSA.import_key(Path(path).read_bytes(), passphrase=password).export_key()


def wrap_key(public_key, data):
    cipher = PKCS1_OAEP.new(RSA.import_key(public_key), hashAlgo=SHA256)
    return cipher.encrypt(data)


def unwrap_key(private_key, data):
    cipher = PKCS1_OAEP.new(RSA.import_key(private_key), hashAlgo=SHA256)
    return cipher.decrypt(data)


def create_session_key(recipient_public_key):
    session_key = get_random_bytes(32)
    return session_key, wrap_key(recipient_public_key, session_key)


def sign(private_key, data):
    return pss.new(RSA.import_key(private_key)).sign(SHA256.new(data))


def verify(public_key, data, signature):
    try:
        pss.new(RSA.import_key(public_key)).verify(SHA256.new(data), signature)
        return True
    except (ValueError, TypeError):
        return False
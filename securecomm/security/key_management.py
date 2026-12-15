import json
import re
from pathlib import Path

from securecomm.crypto import public_key as rsa

DB_FILE = Path("data/public_keys.json")
KEYS_DIR = Path("keys")
USERNAME = re.compile(r"[A-Za-z0-9_]{3,20}")


def generate_server_keys(password):
    private_path = KEYS_DIR / "server_private.pem"
    if private_path.exists():
        raise FileExistsError("server keys already exist")
    KEYS_DIR.mkdir(parents=True, exist_ok=True)
    private_key, public_key = rsa.generate_keypair()
    rsa.save_private_key(private_key, private_path, password)
    (KEYS_DIR / "server_public.pem").write_bytes(public_key)
    return public_key


def _load_db():
    return json.loads(DB_FILE.read_text()) if DB_FILE.exists() else {}


def register_key(username, public_key):
    if not USERNAME.fullmatch(username):
        return False
    db = _load_db()
    if username in db:
        return False
    db[username] = public_key.decode()
    DB_FILE.parent.mkdir(parents=True, exist_ok=True)
    DB_FILE.write_text(json.dumps(db, indent=2))
    return True


def _message(username, public_key):
    return username.encode() + b"|" + public_key


def get_key(username, server_private_key):
    stored = _load_db().get(username)
    if stored is None:
        return None
    public_key = stored.encode()
    signature = rsa.sign(server_private_key, _message(username, public_key))
    return public_key, signature


def verify_key(username, public_key, signature, server_public_key):
    return rsa.verify(server_public_key, _message(username, public_key), signature)
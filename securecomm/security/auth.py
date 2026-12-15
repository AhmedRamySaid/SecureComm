import hashlib
import hmac
import json
import os
import secrets
from typing import Tuple


class AuthManager:
    """Handles secure user registration and login using salted SHA-256 password hashes."""

    def __init__(self, db_path: str = "users.json"):
        self.db_path = db_path
        self.users = self._load_users()

    def _load_users(self) -> dict:
        if not os.path.exists(self.db_path):
            return {}
        try:
            with open(self.db_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except (json.JSONDecodeError, OSError):
            return {}

    def _save_users(self) -> None:
        with open(self.db_path, "w", encoding="utf-8") as f:
            json.dump(self.users, f, indent=2)

    @staticmethod
    def _hash_password(password: str, salt: str) -> str:
        return hashlib.sha256((salt + password).encode("utf-8")).hexdigest()

    def register_user(self, username: str, password: str) -> Tuple[bool, str]:
        username = username.strip()
        if not username or not password:
            return False, "Username and password cannot be empty."
        if len(password) < 4:
            return False, "Password must be at least 4 characters."
        if username in self.users:
            return False, f"Username '{username}' is already registered."

        salt = secrets.token_hex(16)
        pwd_hash = self._hash_password(password, salt)
        self.users[username] = {"salt": salt, "password_hash": pwd_hash}
        self._save_users()
        return True, f"User '{username}' registered successfully."

    def login_user(self, username: str, password: str) -> Tuple[bool, str]:
        record = self.users.get(username.strip())
        if not record:
            return False, "Invalid username or password."

        expected_hash = record["password_hash"]
        actual_hash = self._hash_password(password, record["salt"])

        if hmac.compare_digest(expected_hash, actual_hash):
            return True, f"Welcome back, {username}!"
        return False, "Invalid username or password."
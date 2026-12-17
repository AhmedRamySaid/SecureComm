import base64
import json
import os
import socket
import struct
import tempfile
import threading
import time
import unittest

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes

from securecomm.network.server import SecureServer, _FallbackAuthManager

try:
    from securecomm.security.auth import AuthManager
except ImportError:
    AuthManager = _FallbackAuthManager


# =====================================================================
# Lightweight Mock Client (Matches Updated server.py Wire Protocol)
# =====================================================================
class MockSecureClient:
    """Test client for verifying SecureServer without needing client.py."""

    def __init__(self, host: str, port: int):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.settimeout(3.0)
        self.sock.connect((host, port))
        self.session_key = get_random_bytes(32)  # AES-256

    def send_packet(self, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.sock.sendall(struct.pack(">I", len(raw)) + raw)

    def recv_packet(self) -> dict:
        header = self._recv_exact(4)
        (length,) = struct.unpack(">I", header)
        body = self._recv_exact(length)
        return json.loads(body.decode("utf-8"))

    def _recv_exact(self, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("Socket closed by server")
            buf.extend(chunk)
        return bytes(buf)

    def handshake(self) -> None:
        pkt = self.recv_packet()
        assert pkt["type"] == "PUBLIC_KEY"
        server_pub = RSA.import_key(pkt["public_key"].encode("utf-8"))

        # RSA-OAEP with SHA-256 (matches server.py & public_key.py)
        rsa_cipher = PKCS1_OAEP.new(server_pub, hashAlgo=SHA256)
        enc_key = rsa_cipher.encrypt(self.session_key)
        self.send_packet(
            {
                "type": "SESSION_KEY",
                "encrypted_key": base64.b64encode(enc_key).decode("utf-8"),
            }
        )

    def send_encrypted(
        self,
        data: dict,
        corrupt_hash: bool = False,
        corrupt_ciphertext: bool = False,
    ) -> None:
        plaintext = json.dumps(data).encode("utf-8")
        digest = SHA256.new(plaintext).hexdigest()

        cipher = AES.new(self.session_key, AES.MODE_EAX)
        cipher.update(digest.encode("ascii"))
        ciphertext, tag = cipher.encrypt_and_digest(plaintext)

        if corrupt_ciphertext:
            tampered = bytearray(ciphertext)
            tampered[0] ^= 0xFF
            ciphertext = bytes(tampered)

        self.send_packet(
            {
                "type": "SECURE_DATA",
                "nonce": base64.b64encode(cipher.nonce).decode("utf-8"),
                "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
                "tag": base64.b64encode(tag).decode("utf-8"),
                "sha256": ("0" * 64) if corrupt_hash else digest,
            }
        )

    def recv_encrypted(self) -> dict:
        pkt = self.recv_packet()
        assert pkt["type"] == "SECURE_DATA"
        nonce = base64.b64decode(pkt["nonce"])
        ciphertext = base64.b64decode(pkt["ciphertext"])
        tag = base64.b64decode(pkt["tag"])
        expected_hash = pkt["sha256"]

        cipher = AES.new(self.session_key, AES.MODE_EAX, nonce=nonce)
        cipher.update(expected_hash.encode("ascii"))
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
        assert SHA256.new(plaintext).hexdigest() == expected_hash
        return json.loads(plaintext.decode("utf-8"))

    def register_and_login(self, username: str, password: str) -> None:
        self.handshake()
        self.send_encrypted(
            {"action": "REGISTER", "username": username, "password": password}
        )
        reg_resp = self.recv_encrypted()
        assert reg_resp["status"] == "OK", reg_resp

        self.send_encrypted(
            {"action": "LOGIN", "username": username, "password": password}
        )
        login_resp = self.recv_encrypted()
        assert login_resp["status"] == "OK", login_resp

    def close(self) -> None:
        self.sock.close()


# =====================================================================
# 1. Unit Tests for AuthManager (securecomm/security/auth.py)
# =====================================================================
class TestAuthManager(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp_dir.name, "test_users.json")
        self.auth = AuthManager(db_path=self.db_path)

    def tearDown(self):
        self.tmp_dir.cleanup()

    def test_register_and_login_success(self):
        ok, msg = self.auth.register_user("alice", "pass1234")
        self.assertTrue(ok, msg)

        ok, msg = self.auth.login_user("alice", "pass1234")
        self.assertTrue(ok, msg)

    def test_reject_duplicate_username(self):
        self.auth.register_user("alice", "pass1234")
        ok, msg = self.auth.register_user("alice", "otherpass")
        self.assertFalse(ok)
        self.assertIn("already registered", msg.lower())

    def test_reject_empty_or_short_credentials(self):
        ok, _ = self.auth.register_user("", "pass1234")
        self.assertFalse(ok)
        ok, _ = self.auth.register_user("bob", "")
        self.assertFalse(ok)
        ok, _ = self.auth.register_user("bob", "123")
        self.assertFalse(ok)

    def test_reject_wrong_password_and_unknown_user(self):
        self.auth.register_user("alice", "pass1234")

        ok, _ = self.auth.login_user("alice", "wrongpass")
        self.assertFalse(ok)

        ok, _ = self.auth.login_user("ghost", "pass1234")
        self.assertFalse(ok)

    def test_salted_hashing_and_no_plaintext_storage(self):
        self.auth.register_user("user1", "same_password")
        self.auth.register_user("user2", "same_password")

        with open(self.db_path, "r", encoding="utf-8") as f:
            raw_content = f.read()
            saved = json.loads(raw_content)

        # Plaintext password must never appear in users.json
        self.assertNotIn("same_password", raw_content)
        # Same password must produce different salts and different hashes
        self.assertNotEqual(saved["user1"]["salt"], saved["user2"]["salt"])
        self.assertNotEqual(
            saved["user1"]["password_hash"], saved["user2"]["password_hash"]
        )

    def test_persistence_across_reloads(self):
        self.auth.register_user("persisted", "secret99")
        reloaded_auth = AuthManager(db_path=self.db_path)

        ok, _ = reloaded_auth.login_user("persisted", "secret99")
        self.assertTrue(ok)


# =====================================================================
# 2. Integration Tests for SecureServer (securecomm/network/server.py)
# =====================================================================
class TestSecureServer(unittest.TestCase):
    HOST = "127.0.0.1"
    PORT = 9443

    @classmethod
    def setUpClass(cls):
        cls.tmp_dir = tempfile.TemporaryDirectory()
        cls.db_path = os.path.join(cls.tmp_dir.name, "server_users.json")
        cls.server = SecureServer(
            host=cls.HOST, port=cls.PORT, db_path=cls.db_path
        )
        cls.server_thread = threading.Thread(target=cls.server.start, daemon=True)
        cls.server_thread.start()
        time.sleep(0.2)

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        cls.tmp_dir.cleanup()

    def test_01_register_login_echo_and_quit(self):
        client = MockSecureClient(self.HOST, self.PORT)
        try:
            client.register_and_login("alice", "alice123")

            client.send_encrypted({"action": "ECHO", "message": "Hello CSE461"})
            echo_resp = client.recv_encrypted()
            self.assertEqual(echo_resp["status"], "OK")
            self.assertEqual(echo_resp["data"], "Hello CSE461")

            client.send_encrypted({"action": "QUIT"})
            bye_resp = client.recv_encrypted()
            self.assertEqual(bye_resp["status"], "OK")
        finally:
            client.close()

    def test_02_invalid_login_and_duplicate_session_blocked(self):
        c1 = MockSecureClient(self.HOST, self.PORT)
        c2 = MockSecureClient(self.HOST, self.PORT)
        try:
            c1.handshake()
            c1.send_encrypted(
                {"action": "REGISTER", "username": "bob", "password": "bobpassword"}
            )
            self.assertEqual(c1.recv_encrypted()["status"], "OK")

            # Wrong password must return ERROR
            c1.send_encrypted(
                {"action": "LOGIN", "username": "bob", "password": "wrong"}
            )
            self.assertEqual(c1.recv_encrypted()["status"], "ERROR")

            # Correct password succeeds
            c1.send_encrypted(
                {"action": "LOGIN", "username": "bob", "password": "bobpassword"}
            )
            self.assertEqual(c1.recv_encrypted()["status"], "OK")

            # Second simultaneous login as same user must be rejected
            c2.handshake()
            c2.send_encrypted(
                {"action": "LOGIN", "username": "bob", "password": "bobpassword"}
            )
            dup_resp = c2.recv_encrypted()
            self.assertEqual(dup_resp["status"], "ERROR")
            self.assertIn("already logged in", dup_resp["message"].lower())
        finally:
            c1.close()
            c2.close()
            time.sleep(0.05)

    def test_03_direct_message_and_offline_recipient(self):
        sender = MockSecureClient(self.HOST, self.PORT)
        receiver = MockSecureClient(self.HOST, self.PORT)
        try:
            sender.register_and_login("charlie", "pass1234")
            receiver.register_and_login("dana", "pass1234")

            # Direct message to online user
            sender.send_encrypted(
                {"action": "SEND_MSG", "to": "dana", "message": "Secret DM!"}
            )
            delivery_ack = sender.recv_encrypted()
            self.assertEqual(delivery_ack["status"], "OK")

            received = receiver.recv_encrypted()
            self.assertEqual(received["action"], "DIRECT_MESSAGE")
            self.assertEqual(received["from"], "charlie")
            self.assertEqual(received["message"], "Secret DM!")

            # Direct message to offline user
            sender.send_encrypted(
                {"action": "SEND_MSG", "to": "offline_user", "message": "Hello?"}
            )
            err_resp = sender.recv_encrypted()
            self.assertEqual(err_resp["status"], "ERROR")
            self.assertIn("offline", err_resp["message"].lower())
        finally:
            sender.close()
            receiver.close()
            time.sleep(0.05)

    def test_04_broadcast_and_list_users(self):
        u1 = MockSecureClient(self.HOST, self.PORT)
        u2 = MockSecureClient(self.HOST, self.PORT)
        try:
            u1.register_and_login("eve", "pass1234")
            u2.register_and_login("frank", "pass1234")

            u1.send_encrypted({"action": "LIST_USERS"})
            users_resp = u1.recv_encrypted()
            self.assertEqual(users_resp["status"], "OK")
            self.assertIn("eve", users_resp["users"])
            self.assertIn("frank", users_resp["users"])

            u1.send_encrypted({"action": "BROADCAST", "message": "Hi everyone!"})
            received = u2.recv_encrypted()
            self.assertEqual(received["from"], "eve")
            self.assertEqual(received["message"], "Hi everyone!")
        finally:
            u1.close()
            u2.close()
            time.sleep(0.05)

    def test_05_tampered_hash_rejected(self):
        mallory = MockSecureClient(self.HOST, self.PORT)
        try:
            mallory.handshake()
            mallory.send_encrypted(
                {"action": "LOGIN", "username": "alice", "password": "alice123"},
                corrupt_hash=True,
            )
            with self.assertRaises((ConnectionError, OSError)):
                mallory.recv_packet()
        finally:
            mallory.close()

    def test_06_tampered_ciphertext_rejected(self):
        mallory = MockSecureClient(self.HOST, self.PORT)
        try:
            mallory.handshake()
            mallory.send_encrypted(
                {"action": "LOGIN", "username": "alice", "password": "alice123"},
                corrupt_ciphertext=True,
            )
            with self.assertRaises((ConnectionError, OSError)):
                mallory.recv_packet()
        finally:
            mallory.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
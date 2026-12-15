import base64
import json
import socket
import struct
import threading
import time
import unittest

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes

from securecomm.network.server import SecureServer


class MockSecureClient:
    """Lightweight test client implementing the SecureComm wire protocol."""

    def __init__(self, host: str, port: int):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.settimeout(3.0)
        self.sock.connect((host, port))
        self.session_key = get_random_bytes(16)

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
                raise ConnectionError("Socket closed prematurely")
            buf.extend(chunk)
        return bytes(buf)

    def handshake(self) -> None:
        # 1. Receive server's RSA public key
        pkt = self.recv_packet()
        assert pkt["type"] == "PUBLIC_KEY"
        server_pub = RSA.import_key(pkt["public_key"].encode("utf-8"))

        # 2. Encrypt AES session key with RSA-OAEP and send it back
        rsa_cipher = PKCS1_OAEP.new(server_pub)
        enc_key = rsa_cipher.encrypt(self.session_key)
        self.send_packet(
            {
                "type": "SESSION_KEY",
                "encrypted_key": base64.b64encode(enc_key).decode("utf-8"),
            }
        )

    def send_encrypted(self, data: dict, corrupt_hash: bool = False) -> None:
        plaintext = json.dumps(data).encode("utf-8")
        digest = SHA256.new(plaintext).hexdigest()
        if corrupt_hash:
            digest = "0" * 64  # Force integrity failure

        cipher = AES.new(self.session_key, AES.MODE_EAX)
        ciphertext, tag = cipher.encrypt_and_digest(plaintext)

        self.send_packet(
            {
                "type": "SECURE_DATA",
                "nonce": base64.b64encode(cipher.nonce).decode("utf-8"),
                "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
                "tag": base64.b64encode(tag).decode("utf-8"),
                "sha256": digest,
            }
        )

    def recv_encrypted(self) -> dict:
        pkt = self.recv_packet()
        assert pkt["type"] == "SECURE_DATA"
        nonce = base64.b64decode(pkt["nonce"])
        ciphertext = base64.b64decode(pkt["ciphertext"])
        tag = base64.b64decode(pkt["tag"])

        cipher = AES.new(self.session_key, AES.MODE_EAX, nonce=nonce)
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
        assert SHA256.new(plaintext).hexdigest() == pkt["sha256"]
        return json.loads(plaintext.decode("utf-8"))

    def close(self) -> None:
        self.sock.close()


class TestSecureServer(unittest.TestCase):
    HOST = "127.0.0.1"
    PORT = 9443

    @classmethod
    def setUpClass(cls):
        cls.server = SecureServer(host=cls.HOST, port=cls.PORT)
        cls.server_thread = threading.Thread(target=cls.server.start, daemon=True)
        cls.server_thread.start()
        time.sleep(0.2)  # Give socket time to bind

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()

    def test_01_handshake_auth_and_echo(self):
        client = MockSecureClient(self.HOST, self.PORT)
        try:
            client.handshake()
            client.send_encrypted(
                {"action": "AUTH", "username": "alice", "password": "secret"}
            )
            auth_resp = client.recv_encrypted()
            self.assertEqual(auth_resp["status"], "OK")

            client.send_encrypted({"action": "ECHO", "message": "Hello CSE461"})
            echo_resp = client.recv_encrypted()
            self.assertEqual(echo_resp["data"], "Hello CSE461")

            client.send_encrypted({"action": "QUIT"})
            bye_resp = client.recv_encrypted()
            self.assertEqual(bye_resp["status"], "OK")
        finally:
            client.close()

    def test_02_multi_client_broadcast(self):
        alice = MockSecureClient(self.HOST, self.PORT)
        bob = MockSecureClient(self.HOST, self.PORT)
        try:
            for user, client in [("alice", alice), ("bob", bob)]:
                client.handshake()
                client.send_encrypted(
                    {"action": "AUTH", "username": user, "password": "pw"}
                )
                self.assertEqual(client.recv_encrypted()["status"], "OK")

            alice.send_encrypted({"action": "BROADCAST", "message": "Ping Bob!"})
            received = bob.recv_encrypted()
            self.assertEqual(received["from"], "alice")
            self.assertEqual(received["message"], "Ping Bob!")
        finally:
            alice.close()
            bob.close()

    def test_03_tampered_hash_rejected(self):
        mallory = MockSecureClient(self.HOST, self.PORT)
        try:
            mallory.handshake()
            mallory.send_encrypted(
                {"action": "AUTH", "username": "mallory", "password": "pw"},
                corrupt_hash=True,
            )
            # Server should drop the connection upon SHA-256 mismatch
            with self.assertRaises((ConnectionError, OSError)):
                mallory.recv_packet()
        finally:
            mallory.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
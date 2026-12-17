import base64
import hashlib
import hmac
import json
import os
import queue
import secrets
import socket
import struct
import threading
from typing import Any, Dict, Optional, Tuple

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA

# Import teammates' modules (with fallback so server.py can still run standalone)
try:
    from securecomm.crypto import block_cipher, hashing, public_key
except ImportError:
    block_cipher = None
    hashing = None
    public_key = None

try:
    from securecomm.security import auth, key_management
except ImportError:
    auth = None
    key_management = None


# =====================================================================
# 1. Fallback Authentication Manager (Used until auth.py is populated)
# =====================================================================
class _FallbackAuthManager:
    """Thread-safe user registration & login using salted SHA-256 hashes."""

    def __init__(self, db_path: str = "users.json"):
        self.db_path = db_path
        self._lock = threading.Lock()
        self.users = self._load_users()

    def _load_users(self) -> Dict[str, Dict[str, str]]:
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

        with self._lock:
            if username in self.users:
                return False, f"Username '{username}' is already registered."

            salt = secrets.token_hex(16)
            pwd_hash = self._hash_password(password, salt)
            self.users[username] = {"salt": salt, "password_hash": pwd_hash}
            self._save_users()
            return True, f"User '{username}' registered successfully."

    def login_user(self, username: str, password: str) -> Tuple[bool, str]:
        username = username.strip()
        with self._lock:
            record = self.users.get(username)

        if not record:
            return False, "Invalid username or password."

        expected_hash = record["password_hash"]
        actual_hash = self._hash_password(password, record["salt"])

        if hmac.compare_digest(expected_hash, actual_hash):
            return True, f"Welcome back, {username}!"
        return False, "Invalid username or password."


# =====================================================================
# 2. Queue-Based Encryption Worker (Aligned with Project Skeleton Code)
# =====================================================================
class EncryptionWorker(threading.Thread):
    """Worker thread that encrypts outgoing payloads from a queue using AES-EAX."""

    def __init__(
        self,
        session_key: bytes,
        plaintext_queue: queue.Queue,
        ciphertext_queue: queue.Queue,
    ):
        super().__init__(daemon=True)
        self.session_key = session_key
        self.plaintext_queue = plaintext_queue
        self.ciphertext_queue = ciphertext_queue

    def run(self) -> None:
        while True:
            plaintext = self.plaintext_queue.get()
            if plaintext is None:  # Shutdown sentinel
                break

            if isinstance(plaintext, str):
                plaintext = plaintext.encode("utf-8")

            # 1. Compute SHA-256 digest (Member 1: hashing.compute_hash)
            try:
                if hashing and hasattr(hashing, "compute_hash"):
                    digest = hashing.compute_hash(plaintext)
                else:
                    raise NotImplementedError
            except (NotImplementedError, TypeError):
                digest = SHA256.new(plaintext).hexdigest()

            # 2. Encrypt with AES-EAX & bind digest as AAD (Member 1: block_cipher.encrypt)
            #    Returns (ciphertext, nonce, tag)
            try:
                if block_cipher and hasattr(block_cipher, "encrypt"):
                    ciphertext, nonce, tag = block_cipher.encrypt(
                        plaintext, self.session_key, digest=digest
                    )
                else:
                    raise NotImplementedError
            except (NotImplementedError, TypeError):
                cipher = AES.new(self.session_key, AES.MODE_EAX)
                cipher.update(digest.encode("ascii"))
                ciphertext, tag = cipher.encrypt_and_digest(plaintext)
                nonce = cipher.nonce

            self.ciphertext_queue.put(
                {
                    "nonce": base64.b64encode(nonce).decode("utf-8"),
                    "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
                    "tag": base64.b64encode(tag).decode("utf-8"),
                    "sha256": digest,
                }
            )


# =====================================================================
# 3. Per-Client Secure Session Handler
# =====================================================================
class ClientHandler(threading.Thread):
    """Handles key exchange, authentication, and encrypted messaging for one client."""

    def __init__(
        self,
        client_sock: socket.socket,
        client_addr: tuple,
        server_private_key: bytes,
        server_public_pem: bytes,
        auth_manager: Any,
        active_clients: Dict[str, "ClientHandler"],
        clients_lock: threading.Lock,
    ):
        super().__init__(daemon=True)
        self.sock = client_sock
        self.addr = client_addr
        self.server_private_key = server_private_key  # PEM bytes
        self.server_public_pem = server_public_pem    # PEM bytes
        self.auth_manager = auth_manager
        self.active_clients = active_clients
        self.clients_lock = clients_lock

        self.session_key: Optional[bytes] = None
        self.username: Optional[str] = None
        self.out_plain_q: queue.Queue = queue.Queue()
        self.out_cipher_q: queue.Queue = queue.Queue()
        self.send_lock = threading.Lock()
        self.enc_worker: Optional[EncryptionWorker] = None
        self.running = True

    # --- Length-Prefixed Framing Helpers ---
    def send_packet(self, payload: Dict[str, Any]) -> None:
        raw = json.dumps(payload).encode("utf-8")
        header = struct.pack(">I", len(raw))
        self.sock.sendall(header + raw)

    def recv_packet(self) -> Optional[Dict[str, Any]]:
        header = self._recv_exact(4)
        if not header:
            return None
        (length,) = struct.unpack(">I", header)
        body = self._recv_exact(length)
        if not body:
            return None
        return json.loads(body.decode("utf-8"))

    def _recv_exact(self, num_bytes: int) -> Optional[bytes]:
        buf = bytearray()
        while len(buf) < num_bytes:
            chunk = self.sock.recv(num_bytes - len(buf))
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf)

    # --- Cryptographic Helpers ---
    def decrypt_and_verify(self, packet: Dict[str, Any]) -> bytes:
        if not self.session_key:
            raise ValueError("Session key not established.")

        nonce = base64.b64decode(packet["nonce"])
        ciphertext = base64.b64decode(packet["ciphertext"])
        tag = base64.b64decode(packet["tag"])
        expected_hash = packet["sha256"]

        # 1. Authenticated decryption (Member 1: block_cipher.decrypt)
        #    Signature: decrypt(ciphertext, key, nonce, tag, digest=None)
        try:
            if block_cipher and hasattr(block_cipher, "decrypt"):
                plaintext = block_cipher.decrypt(
                    ciphertext, self.session_key, nonce, tag, digest=expected_hash
                )
            else:
                raise NotImplementedError
        except (NotImplementedError, TypeError):
            cipher = AES.new(self.session_key, AES.MODE_EAX, nonce=nonce)
            cipher.update(expected_hash.encode("ascii"))
            plaintext = cipher.decrypt_and_verify(ciphertext, tag)

        # 2. SHA-256 integrity verification (Member 1: hashing.compute_hash)
        try:
            if hashing and hasattr(hashing, "compute_hash"):
                actual_hash = hashing.compute_hash(plaintext)
            else:
                raise NotImplementedError
        except (NotImplementedError, TypeError):
            actual_hash = SHA256.new(plaintext).hexdigest()

        if actual_hash != expected_hash:
            raise ValueError("Integrity check failed: SHA-256 mismatch!")

        return plaintext

    def send_encrypted(self, data: Dict[str, Any]) -> None:
        with self.send_lock:
            self.out_plain_q.put(json.dumps(data))
            encrypted_envelope = self.out_cipher_q.get()
            encrypted_envelope["type"] = "SECURE_DATA"
            self.send_packet(encrypted_envelope)

    # --- Protocol Stages ---
    def perform_key_exchange(self) -> bool:
        """Stage 1: Send RSA public key and receive RSA-OAEP(SHA-256) wrapped AES key."""
        self.send_packet(
            {
                "type": "PUBLIC_KEY",
                "public_key": self.server_public_pem.decode("utf-8"),
            }
        )

        response = self.recv_packet()
        if not response or response.get("type") != "SESSION_KEY":
            return False

        encrypted_session_key = base64.b64decode(response["encrypted_key"])

        # Member 4: public_key.unwrap_key(private_key, data) using OAEP + SHA-256
        try:
            if public_key and hasattr(public_key, "unwrap_key"):
                self.session_key = public_key.unwrap_key(
                    self.server_private_key, encrypted_session_key
                )
            else:
                raise NotImplementedError
        except (NotImplementedError, TypeError):
            rsa_cipher = PKCS1_OAEP.new(
                RSA.import_key(self.server_private_key), hashAlgo=SHA256
            )
            self.session_key = rsa_cipher.decrypt(encrypted_session_key)

        if len(self.session_key) not in (16, 24, 32):
            raise ValueError("Invalid AES session key length.")

        self.enc_worker = EncryptionWorker(
            self.session_key, self.out_plain_q, self.out_cipher_q
        )
        self.enc_worker.start()
        return True

    def perform_authentication(self) -> bool:
        """Stage 2: Loop until client registers/logs in successfully or disconnects."""
        while self.running:
            packet = self.recv_packet()
            if not packet:
                return False
            if packet.get("type") != "SECURE_DATA":
                continue

            plaintext = self.decrypt_and_verify(packet)
            request = json.loads(plaintext.decode("utf-8"))
            action = request.get("action", "").upper()
            username = request.get("username", "").strip()
            password = request.get("password", "")

            if action == "REGISTER":
                ok, msg = self.auth_manager.register_user(username, password)
                self.send_encrypted({"status": "OK" if ok else "ERROR", "message": msg})

            elif action in ("LOGIN", "AUTH"):
                ok, msg = self.auth_manager.login_user(username, password)
                if not ok:
                    self.send_encrypted({"status": "ERROR", "message": msg})
                    continue

                with self.clients_lock:
                    if username in self.active_clients:
                        self.send_encrypted(
                            {"status": "ERROR", "message": "User already logged in."}
                        )
                        continue
                    self.username = username
                    self.active_clients[self.username] = self

                self.send_encrypted({"status": "OK", "message": msg})
                return True

            else:
                self.send_encrypted(
                    {"status": "ERROR", "message": "Please REGISTER or LOGIN first."}
                )
        return False

    def handle_service_requests(self) -> None:
        """Stage 3: Receive and route direct/broadcast messages & PKI key requests."""
        while self.running:
            packet = self.recv_packet()
            if not packet:
                break
            if packet.get("type") != "SECURE_DATA":
                continue

            plaintext = self.decrypt_and_verify(packet)
            request = json.loads(plaintext.decode("utf-8"))
            action = request.get("action", "").upper()

            if action == "SEND_MSG":
                recipient = request.get("to", "").strip()
                message = request.get("message", "")
                self._send_direct_message(recipient, message)

            elif action == "BROADCAST":
                self._broadcast_message(request.get("message", ""))

            elif action == "LIST_USERS":
                with self.clients_lock:
                    users = list(self.active_clients.keys())
                self.send_encrypted(
                    {"status": "OK", "action": "USER_LIST", "users": users}
                )

            elif action == "REGISTER_KEY":
                self._handle_register_key(request.get("public_key", ""))

            elif action == "GET_KEY":
                self._handle_get_key(request.get("username", "").strip())

            elif action == "ECHO":
                self.send_encrypted(
                    {
                        "status": "OK",
                        "action": "ECHO_REPLY",
                        "data": request.get("message", ""),
                    }
                )

            elif action == "QUIT":
                self.send_encrypted({"status": "OK", "message": "Goodbye"})
                break

            else:
                self.send_encrypted(
                    {"status": "ERROR", "message": f"Unknown action: {action}"}
                )

    def _handle_register_key(self, pub_pem_str: str) -> None:
        """Register the logged-in user's RSA public key via Member 4's key_management."""
        if not (key_management and hasattr(key_management, "register_key")):
            self.send_encrypted(
                {"status": "ERROR", "message": "Key management module unavailable."}
            )
            return
        ok = key_management.register_key(self.username, pub_pem_str.encode("utf-8"))
        self.send_encrypted(
            {
                "status": "OK" if ok else "ERROR",
                "message": "Public key registered."
                if ok
                else "Key registration failed (invalid username or already exists).",
            }
        )

    def _handle_get_key(self, target_user: str) -> None:
        """Return a user's public key signed by the server via Member 4's key_management."""
        if not (key_management and hasattr(key_management, "get_key")):
            self.send_encrypted(
                {"status": "ERROR", "message": "Key management module unavailable."}
            )
            return
        result = key_management.get_key(target_user, self.server_private_key)
        if result is None:
            self.send_encrypted(
                {"status": "ERROR", "message": f"No public key found for '{target_user}'."}
            )
            return
        pub_key_bytes, signature = result
        self.send_encrypted(
            {
                "status": "OK",
                "action": "KEY_RESPONSE",
                "username": target_user,
                "public_key": pub_key_bytes.decode("utf-8"),
                "signature": base64.b64encode(signature).decode("utf-8"),
            }
        )

    def _send_direct_message(self, recipient: str, message: str) -> None:
        with self.clients_lock:
            target = self.active_clients.get(recipient)

        if not target:
            self.send_encrypted(
                {"status": "ERROR", "message": f"User '{recipient}' is offline."}
            )
            return

        try:
            target.send_encrypted(
                {
                    "status": "OK",
                    "action": "DIRECT_MESSAGE",
                    "from": self.username,
                    "message": message,
                }
            )
            self.send_encrypted(
                {"status": "OK", "message": f"Delivered to {recipient}"}
            )
        except OSError:
            self.send_encrypted(
                {"status": "ERROR", "message": f"Failed to deliver to {recipient}"}
            )

    def _broadcast_message(self, message: str) -> None:
        with self.clients_lock:
            recipients = [
                client
                for user, client in self.active_clients.items()
                if user != self.username
            ]
        for client in recipients:
            try:
                client.send_encrypted(
                    {
                        "status": "OK",
                        "action": "MESSAGE",
                        "from": self.username,
                        "message": message,
                    }
                )
            except OSError:
                pass

    def run(self) -> None:
        print(f"[+] Connection from {self.addr}")
        try:
            if not self.perform_key_exchange():
                print(f"[-] Key exchange failed for {self.addr}")
                return

            if not self.perform_authentication():
                print(f"[-] Authentication failed for {self.addr}")
                return

            print(f"[*] {self.username} authenticated from {self.addr}")
            self.handle_service_requests()
        except Exception as exc:
            print(f"[!] Error with {self.addr}: {exc}")
        finally:
            self.cleanup()

    def cleanup(self) -> None:
        self.running = False
        if self.enc_worker:
            self.out_plain_q.put(None)
        if self.username:
            with self.clients_lock:
                self.active_clients.pop(self.username, None)
        try:
            self.sock.close()
        except OSError:
            pass
        print(f"[-] Disconnected: {self.username or self.addr}")


# =====================================================================
# 4. Main Secure Server Class
# =====================================================================
class SecureServer:
    """Multi-threaded TCP server for the Secure Communication Suite."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8443,
        db_path: str = "users.json",
        key_password: Optional[str] = None,
    ):
        self.host = host
        self.port = port
        self.server_sock: Optional[socket.socket] = None
        self.active_clients: Dict[str, ClientHandler] = {}
        self.clients_lock = threading.Lock()
        self.running = False

        # Initialize AuthManager (prefer securecomm/security/auth.py if available)
        if auth and hasattr(auth, "AuthManager"):
            self.auth_manager = auth.AuthManager(db_path=db_path)
        else:
            self.auth_manager = _FallbackAuthManager(db_path=db_path)

        # Load or generate server 2048-bit RSA keypair via Member 4's modules
        self.private_key, self.public_pem = self._init_server_keys(
            key_password or os.environ.get("SERVER_KEY_PASSWORD", "securecomm_server_key")
        )

    @staticmethod
    def _init_server_keys(password: str) -> Tuple[bytes, bytes]:
        # Prefer Member 4's key_management.py + public_key.py persistent storage
        try:
            if (
                key_management
                and public_key
                and hasattr(key_management, "generate_server_keys")
                and hasattr(public_key, "load_private_key")
            ):
                priv_path = key_management.KEYS_DIR / "server_private.pem"
                pub_path = key_management.KEYS_DIR / "server_public.pem"
                if not priv_path.exists():
                    key_management.generate_server_keys(password)
                private_pem = public_key.load_private_key(priv_path, password)
                public_pem = pub_path.read_bytes()
                return private_pem, public_pem

            if public_key and hasattr(public_key, "generate_keypair"):
                return public_key.generate_keypair()
        except (NotImplementedError, TypeError):
            pass

        # Standalone fallback
        rsa_key = RSA.generate(2048)
        return rsa_key.export_key(), rsa_key.publickey().export_key()

    def start(self) -> None:
        self.server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_sock.bind((self.host, self.port))
        self.server_sock.listen(10)
        self.running = True
        print(f"[*] SecureComm Server listening on {self.host}:{self.port}")

        try:
            while self.running:
                try:
                    client_sock, client_addr = self.server_sock.accept()
                except OSError:
                    if not self.running:
                        break
                    raise

                handler = ClientHandler(
                    client_sock=client_sock,
                    client_addr=client_addr,
                    server_private_key=self.private_key,
                    server_public_pem=self.public_pem,
                    auth_manager=self.auth_manager,
                    active_clients=self.active_clients,
                    clients_lock=self.clients_lock,
                )
                handler.start()
        except KeyboardInterrupt:
            print("\n[*] Shutting down server...")
        finally:
            self.stop()

    def stop(self) -> None:
        self.running = False
        if self.server_sock:
            try:
                self.server_sock.close()
            except OSError:
                pass


if __name__ == "__main__":
    server = SecureServer(host="127.0.0.1", port=8443)
    server.start()
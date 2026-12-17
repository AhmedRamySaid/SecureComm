import argparse
import base64
import getpass
import json
import socket
import struct
import threading
from typing import Any, Dict, Optional

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Signature import pss

# Import teammates' modules (with fallback so client.py runs standalone too)
try:
    from securecomm.crypto import block_cipher, hashing, public_key
except ImportError:
    block_cipher = None
    hashing = None
    public_key = None

try:
    from securecomm.security import key_management
except ImportError:
    key_management = None


class SecureClient:
    """Multi-client-capable TCP client matching SecureServer's exact protocol."""

    def __init__(self, host: str = "127.0.0.1", port: int = 8443):
        self.host = host
        self.port = port
        self.sock: Optional[socket.socket] = None

        self.server_public_pem: Optional[bytes] = None
        self.session_key: Optional[bytes] = None
        self.username: Optional[str] = None

        # Optional per-client RSA keypair for REGISTER_KEY / GET_KEY (kept in memory
        # so launching multiple clients from the same folder never overwrites files)
        self.client_private_key: Optional[bytes] = None
        self.client_public_pem: Optional[bytes] = None

        self.send_lock = threading.Lock()
        self.print_lock = threading.Lock()
        self.recv_thread: Optional[threading.Thread] = None
        self.running = False
        self._quit_requested = False

    # =================================================================
    # 1. Length-Prefixed Framing Helpers (4-byte big-endian + UTF-8 JSON)
    # =================================================================
    def send_packet(self, payload: Dict[str, Any]) -> None:
        if not self.sock:
            raise ConnectionError("Not connected to server.")
        raw = json.dumps(payload).encode("utf-8")
        header = struct.pack(">I", len(raw))
        with self.send_lock:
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
        if not self.sock:
            return None
        buf = bytearray()
        while len(buf) < num_bytes:
            chunk = self.sock.recv(num_bytes - len(buf))
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf)

    # =================================================================
    # 2. Cryptographic Helpers (AES-256-EAX + SHA-256 AAD + Dual Check)
    # =================================================================
    def encrypt_packet(self, data: Dict[str, Any]) -> Dict[str, Any]:
        if not self.session_key:
            raise ValueError("Session key not established.")

        plaintext = json.dumps(data).encode("utf-8")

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

        return {
            "type": "SECURE_DATA",
            "nonce": base64.b64encode(nonce).decode("utf-8"),
            "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
            "tag": base64.b64encode(tag).decode("utf-8"),
            "sha256": digest,
        }

    def decrypt_and_verify(self, packet: Dict[str, Any]) -> Dict[str, Any]:
        if not self.session_key:
            raise ValueError("Session key not established.")

        nonce = base64.b64decode(packet["nonce"])
        ciphertext = base64.b64decode(packet["ciphertext"])
        tag = base64.b64decode(packet["tag"])
        expected_hash = packet["sha256"]

        # 1. Authenticated decryption (Member 1: block_cipher.decrypt)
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

        return json.loads(plaintext.decode("utf-8"))

    def send_encrypted(self, data: Dict[str, Any]) -> None:
        self.send_packet(self.encrypt_packet(data))

    def recv_encrypted(self) -> Optional[Dict[str, Any]]:
        while True:
            packet = self.recv_packet()
            if packet is None:
                return None
            if packet.get("type") != "SECURE_DATA":
                continue
            return self.decrypt_and_verify(packet)

    # =================================================================
    # 3. Stage 1: TCP Connection & RSA-OAEP(SHA-256) Key Exchange
    # =================================================================
    def connect_and_handshake(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.connect((self.host, self.port))

        # Receive server's RSA public key
        pkt = self.recv_packet()
        if not pkt or pkt.get("type") != "PUBLIC_KEY":
            raise ConnectionError("Server did not send a valid PUBLIC_KEY packet.")
        self.server_public_pem = pkt["public_key"].encode("utf-8")

        # Generate AES-256 session key and wrap with RSA-OAEP (SHA-256)
        try:
            if public_key and hasattr(public_key, "create_session_key"):
                self.session_key, encrypted_key = public_key.create_session_key(
                    self.server_public_pem
                )
            else:
                raise NotImplementedError
        except (NotImplementedError, TypeError):
            try:
                if block_cipher and hasattr(block_cipher, "generate_key"):
                    self.session_key = block_cipher.generate_key(32)
                else:
                    raise NotImplementedError
            except (NotImplementedError, TypeError):
                self.session_key = get_random_bytes(32)

            rsa_cipher = PKCS1_OAEP.new(
                RSA.import_key(self.server_public_pem), hashAlgo=SHA256
            )
            encrypted_key = rsa_cipher.encrypt(self.session_key)

        self.send_packet(
            {
                "type": "SESSION_KEY",
                "encrypted_key": base64.b64encode(encrypted_key).decode("utf-8"),
            }
        )
        self.running = True
        print(f"[+] Connected securely to {self.host}:{self.port} (AES-256-EAX + RSA-OAEP-SHA256)")

    # =================================================================
    # 4. Stage 2: Authentication (Synchronous before Receiver Thread Starts)
    # =================================================================
    def register(self, username: str, password: str) -> Dict[str, Any]:
        self.send_encrypted(
            {"action": "REGISTER", "username": username, "password": password}
        )
        resp = self.recv_encrypted()
        if resp is None:
            raise ConnectionError("Connection closed during registration.")
        return resp

    def login(self, username: str, password: str) -> Dict[str, Any]:
        self.send_encrypted(
            {"action": "LOGIN", "username": username, "password": password}
        )
        resp = self.recv_encrypted()
        if resp is None:
            raise ConnectionError("Connection closed during login.")
        if resp.get("status") == "OK":
            self.username = username.strip()
        return resp

    def authenticate_cli(self) -> bool:
        while self.running:
            print("\n=== Authentication ===")
            print("1. Register")
            print("2. Login")
            print("3. Quit")
            choice = input("Select option (1-3): ").strip()

            if choice == "3":
                return False
            if choice not in ("1", "2"):
                print("[!] Please enter 1, 2, or 3.")
                continue

            username = input("Username: ").strip()
            password = getpass.getpass("Password (hidden): ")

            if choice == "1":
                resp = self.register(username, password)
                tag = "[OK]" if resp.get("status") == "OK" else "[ERROR]"
                print(f"{tag} {resp.get('message', '')}")
                if resp.get("status") == "OK":
                    print("[*] Now select option 2 to log in.")
            else:
                resp = self.login(username, password)
                if resp.get("status") == "OK":
                    print(f"[OK] {resp.get('message', '')}")
                    return True
                print(f"[ERROR] {resp.get('message', '')}")
        return False

    # =================================================================
    # 5. Stage 3: Service Actions & Asynchronous Receiver Thread
    # =================================================================
    def start_receiver(self) -> None:
        self.recv_thread = threading.Thread(target=self._receive_loop, daemon=True)
        self.recv_thread.start()

    def _safe_print(self, text: str) -> None:
        with self.print_lock:
            prompt = f"[{self.username}] > " if self.username else "> "
            print(f"\r{text}\n{prompt}", end="", flush=True)

    def _verify_user_key(self, msg: Dict[str, Any]) -> bool:
        """Verify server's RSA-PSS signature on a returned user public key."""
        target = msg.get("username", "")
        pub_bytes = msg.get("public_key", "").encode("utf-8")
        sig_bytes = base64.b64decode(msg.get("signature", ""))
        if not self.server_public_pem:
            return False

        try:
            if key_management and hasattr(key_management, "verify_key"):
                return key_management.verify_key(
                    target, pub_bytes, sig_bytes, self.server_public_pem
                )
            raise NotImplementedError
        except (NotImplementedError, TypeError):
            signed_payload = target.encode("utf-8") + b"|" + pub_bytes
            try:
                pss.new(RSA.import_key(self.server_public_pem)).verify(
                    SHA256.new(signed_payload), sig_bytes
                )
                return True
            except (ValueError, TypeError):
                return False

    def _receive_loop(self) -> None:
        while self.running:
            try:
                msg = self.recv_encrypted()
            except ValueError as exc:
                self._safe_print(f"[SECURITY ALERT] Packet rejected: {exc}")
                self.running = False
                break
            except (OSError, json.JSONDecodeError) as exc:
                if self.running and not self._quit_requested:
                    self._safe_print(f"[!] Connection error: {exc}")
                self.running = False
                break

            if msg is None:
                if not self._quit_requested:
                    self._safe_print("[!] Server closed the connection.")
                self.running = False
                break

            action = msg.get("action")
            status = msg.get("status")

            if action == "DIRECT_MESSAGE":
                self._safe_print(f"[DM from {msg.get('from')}] {msg.get('message', '')}")
            elif action == "MESSAGE":
                self._safe_print(
                    f"[BROADCAST from {msg.get('from')}] {msg.get('message', '')}"
                )
            elif action == "USER_LIST":
                users = ", ".join(msg.get("users", [])) or "(none)"
                self._safe_print(f"[ONLINE USERS] {users}")
            elif action == "ECHO_REPLY":
                self._safe_print(f"[ECHO] {msg.get('data', '')}")
            elif action == "KEY_RESPONSE":
                verified = self._verify_user_key(msg)
                state = "VERIFIED" if verified else "INVALID SIGNATURE"
                self._safe_print(
                    f"[KEY {state}] Public key received for '{msg.get('username')}'"
                )
            elif status == "ERROR":
                self._safe_print(f"[ERROR] {msg.get('message', 'Unknown error')}")
            else:
                self._safe_print(f"[SERVER] {msg.get('message', msg)}")

    # --- Outgoing Service Commands ---
    def send_direct_message(self, recipient: str, message: str) -> None:
        self.send_encrypted(
            {"action": "SEND_MSG", "to": recipient, "message": message}
        )

    def broadcast(self, message: str) -> None:
        self.send_encrypted({"action": "BROADCAST", "message": message})

    def list_users(self) -> None:
        self.send_encrypted({"action": "LIST_USERS"})

    def echo(self, message: str) -> None:
        self.send_encrypted({"action": "ECHO", "message": message})

    def register_own_key(self) -> None:
        if not self.client_public_pem:
            try:
                if public_key and hasattr(public_key, "generate_keypair"):
                    self.client_private_key, self.client_public_pem = (
                        public_key.generate_keypair()
                    )
                else:
                    raise NotImplementedError
            except (NotImplementedError, TypeError):
                rsa_key = RSA.generate(2048)
                self.client_private_key = rsa_key.export_key()
                self.client_public_pem = rsa_key.publickey().export_key()

        self.send_encrypted(
            {
                "action": "REGISTER_KEY",
                "public_key": self.client_public_pem.decode("utf-8"),
            }
        )

    def request_user_key(self, target_username: str) -> None:
        self.send_encrypted({"action": "GET_KEY", "username": target_username})

    def quit(self) -> None:
        self._quit_requested = True
        try:
            self.send_encrypted({"action": "QUIT"})
        except OSError:
            pass

    # --- Interactive CLI Loop ---
    @staticmethod
    def print_help() -> None:
        print(
            "\nCommands:\n"
            "  /msg <user> <message>   Send an encrypted direct message\n"
            "  /all <message>          Broadcast a message to all online users\n"
            "  /users                  List currently online users\n"
            "  /echo <message>         Test encrypted echo with the server\n"
            "  /regkey                 Generate & register your RSA public key\n"
            "  /getkey <user>          Fetch & verify another user's public key\n"
            "  /help                   Show this command list\n"
            "  /quit                   Disconnect cleanly\n"
        )

    def chat_loop(self) -> None:
        self.start_receiver()
        self.print_help()

        while self.running:
            try:
                raw = input(f"[{self.username}] > ")
            except (EOFError, KeyboardInterrupt):
                self.quit()
                break

            if not self.running:
                break

            line = raw.strip()
            if not line:
                continue

            if line.startswith("/msg "):
                parts = line.split(maxsplit=2)
                if len(parts) < 3:
                    print("[!] Usage: /msg <user> <message>")
                    continue
                self.send_direct_message(parts[1], parts[2])

            elif line.startswith("/all "):
                self.broadcast(line[5:])

            elif line.startswith("/broadcast "):
                self.broadcast(line[11:])

            elif line == "/users":
                self.list_users()

            elif line.startswith("/echo "):
                self.echo(line[6:])

            elif line == "/regkey":
                self.register_own_key()

            elif line.startswith("/getkey "):
                target = line[8:].strip()
                if not target:
                    print("[!] Usage: /getkey <user>")
                    continue
                self.request_user_key(target)

            elif line == "/help":
                self.print_help()

            elif line == "/quit":
                self.quit()
                break

            else:
                print("[!] Unknown command. Type /help to see available commands.")

    def close(self) -> None:
        if self.recv_thread and self.recv_thread.is_alive():
            self.recv_thread.join(timeout=1.0)
        self.running = False
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
        print("[*] Disconnected.")


def main() -> None:
    parser = argparse.ArgumentParser(description="SecureComm Multi-Client CLI")
    parser.add_argument("--host", default="127.0.0.1", help="Server IP/host")
    parser.add_argument("--port", type=int, default=8443, help="Server TCP port")
    args = parser.parse_args()

    client = SecureClient(host=args.host, port=args.port)
    try:
        client.connect_and_handshake()
        if client.authenticate_cli():
            client.chat_loop()
    except (ConnectionError, OSError, ValueError) as exc:
        print(f"[!] Client error: {exc}")
    except KeyboardInterrupt:
        print("\n[*] Exiting...")
    finally:
        client.close()


if __name__ == "__main__":
    main()
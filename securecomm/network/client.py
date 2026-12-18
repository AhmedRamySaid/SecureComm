import argparse
import base64
import binascii
import getpass
import hashlib
import hmac
import json
import secrets
import socket
import struct
import threading
from typing import Any, Dict, List, Optional, Tuple

from securecomm.crypto import block_cipher, hashing, rsa
from securecomm.security import key_management

MAX_PACKET_BYTES = 1024 * 1024
PROTOCOL_VERSION = 1
HANDSHAKE_CONTEXT = b"SecureComm server handshake v1|"


def normalize_fingerprint(value: str) -> str:
    """Accept a SHA256: prefix and colon-separated hex fingerprint."""
    value = value.strip()
    if value.lower().startswith("sha256:"):
        value = value[7:]
    return value.replace(":", "").replace(" ", "").lower()


def fingerprint(public_key: bytes) -> str:
    return hashlib.sha256(public_key).hexdigest()


class SecureClient:
    def __init__(self, host: str, port: int, trusted_fingerprint: str = ""):
        self.host = host
        self.port = port
        # Optional pinning. If omitted, the server's self-signature is checked,
        # but its identity is not authenticated against an out-of-band trust anchor.
        self.trusted_fingerprint = normalize_fingerprint(trusted_fingerprint)
        if self.trusted_fingerprint and (
            len(self.trusted_fingerprint) != 64 or any(
                c not in "0123456789abcdef" for c in self.trusted_fingerprint
            )
        ):
            raise ValueError("Fingerprint must be a 64-character SHA-256 value.")

        self.sock: Optional[socket.socket] = None
        self.server_public_pem: Optional[bytes] = None
        self.session_key: Optional[bytes] = None
        self.username: Optional[str] = None
        self.client_private_key: Optional[bytes] = None
        self.client_public_pem: Optional[bytes] = None
        self.peer_keys: Dict[str, bytes] = {}
        self.peer_keys_lock = threading.Lock()
        self.pending_e2ee: Dict[str, List[str]] = {}
        self.send_lock = threading.Lock()
        self.print_lock = threading.Lock()
        self.recv_thread: Optional[threading.Thread] = None
        self.running = False
        self._quit_requested = False

    # ---------------------------------------------------------------
    # TCP framing
    # ---------------------------------------------------------------
    def send_packet(self, payload: Dict[str, Any]) -> None:
        if self.sock is None:
            raise ConnectionError("Not connected to server.")
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        if not raw or len(raw) > MAX_PACKET_BYTES:
            raise ValueError("Outgoing packet has an invalid size.")
        with self.send_lock:
            self.sock.sendall(struct.pack(">I", len(raw)) + raw)

    def _recv_exact(self, size: int) -> Optional[bytes]:
        if self.sock is None:
            return None
        data = bytearray()
        while len(data) < size:
            chunk = self.sock.recv(size - len(data))
            if not chunk:
                return None
            data.extend(chunk)
        return bytes(data)

    def recv_packet(self) -> Optional[Dict[str, Any]]:
        header = self._recv_exact(4)
        if header is None:
            return None
        (length,) = struct.unpack(">I", header)
        if length == 0 or length > MAX_PACKET_BYTES:
            raise ValueError(f"Invalid packet length: {length}")
        body = self._recv_exact(length)
        if body is None:
            return None
        packet = json.loads(body.decode("utf-8"))
        if not isinstance(packet, dict):
            raise ValueError("Packet must contain a JSON object.")
        return packet

    # ---------------------------------------------------------------
    # AES transport encryption
    # ---------------------------------------------------------------
    def encrypt_packet(self, data: Dict[str, Any]) -> Dict[str, str]:
        if self.session_key is None:
            raise ValueError("AES session key has not been established.")
        plaintext = json.dumps(data, separators=(",", ":")).encode("utf-8")
        digest = hashing.compute_hash(plaintext)
        ciphertext, nonce, tag = block_cipher.encrypt(
            plaintext, self.session_key, digest=digest
        )
        return {
            "type": "SECURE_DATA",
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
            "tag": base64.b64encode(tag).decode("ascii"),
            "sha256": digest,
        }

    def decrypt_packet(self, packet: Dict[str, Any]) -> Dict[str, Any]:
        if self.session_key is None:
            raise ValueError("AES session key has not been established.")
        nonce = base64.b64decode(packet["nonce"], validate=True)
        ciphertext = base64.b64decode(packet["ciphertext"], validate=True)
        tag = base64.b64decode(packet["tag"], validate=True)
        expected_hash = packet["sha256"]
        if not isinstance(expected_hash, str) or len(expected_hash) != 64:
            raise ValueError("Invalid SHA-256 digest field.")
        plaintext = block_cipher.decrypt(
            ciphertext, self.session_key, nonce, tag, digest=expected_hash
        )
        actual_hash = hashing.compute_hash(plaintext)
        if not hmac.compare_digest(actual_hash, expected_hash):
            raise ValueError("SHA-256 integrity check failed.")
        data = json.loads(plaintext.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Decrypted payload must be a JSON object.")
        return data

    def send_encrypted(self, data: Dict[str, Any]) -> None:
        self.send_packet(self.encrypt_packet(data))

    def recv_encrypted(self) -> Optional[Dict[str, Any]]:
        while self.running:
            packet = self.recv_packet()
            if packet is None:
                return None
            if packet.get("type") != "SECURE_DATA":
                raise ValueError("Unexpected unencrypted packet after handshake.")
            return self.decrypt_packet(packet)
        return None

    # ---------------------------------------------------------------
    # Server-authenticated RSA -> AES handshake
    # ---------------------------------------------------------------
    def connect_and_handshake(self) -> None:
        self.sock = socket.create_connection((self.host, self.port), timeout=15)
        self.sock.settimeout(None)

        hello = self.recv_packet()
        if not hello or hello.get("type") != "SERVER_HELLO":
            raise ConnectionError("Server did not send a valid SERVER_HELLO.")
        if hello.get("version") != PROTOCOL_VERSION:
            raise ConnectionError("Unsupported server protocol version.")

        public_pem = hello["public_key"].encode("ascii")
        received_fingerprint = fingerprint(public_pem)
        if self.trusted_fingerprint and not hmac.compare_digest(
            received_fingerprint, self.trusted_fingerprint
        ):
            raise ConnectionError(
                "SERVER IDENTITY VERIFICATION FAILED.\n"
                f"Expected: {self.trusted_fingerprint}\n"
                f"Received: {received_fingerprint}"
            )

        challenge = base64.b64decode(hello["challenge"], validate=True)
        signature = base64.b64decode(hello["signature"], validate=True)
        signed_data = HANDSHAKE_CONTEXT + challenge + public_pem
        if not rsa.verify(public_pem, signed_data, signature):
            raise ConnectionError("Server RSA-PSS signature verification failed.")

        # The server's signature proves possession of its private key. Without
        # a configured pin, this does not authenticate which server is on the other end.
        self.server_public_pem = public_pem
        self.session_key, encrypted_key = rsa.create_session_key(public_pem)
        if len(self.session_key) != 32:
            raise ValueError("Generated AES session key is not 256 bits.")
        self.send_packet({
            "type": "SESSION_KEY",
            "encrypted_key": base64.b64encode(encrypted_key).decode("ascii"),
        })

        self.running = True
        self.send_encrypted({
            "action": "CLIENT_FINISHED",
            "challenge": base64.b64encode(challenge).decode("ascii"),
        })
        finished = self.recv_encrypted()
        if not finished or finished.get("action") != "SERVER_FINISHED":
            raise ConnectionError("Server did not complete AES key confirmation.")
        server_challenge = base64.b64decode(
            finished.get("challenge", ""), validate=True
        )
        if not hmac.compare_digest(server_challenge, challenge):
            raise ConnectionError("Server handshake confirmation did not match.")

        if self.trusted_fingerprint:
            print("[+] Pinned server identity verified.")
        else:
            print("[!] Server key accepted without identity pinning.")
        print(f"[+] AES-256-EAX session established with {self.host}:{self.port}")

    def join(self, username: str) -> Dict[str, Any]:
        self.send_encrypted({"action": "JOIN", "username": username})
        response = self.recv_encrypted()
        if response is None:
            raise ConnectionError("Server closed connection while joining.")
        if response.get("status") == "OK" and response.get("action") == "JOINED":
            self.username = username.strip()
        return response

    # ---------------------------------------------------------------
    # E2EE direct-message helpers
    # ---------------------------------------------------------------
    def _ensure_client_keypair(self) -> None:
        if self.client_private_key is None or self.client_public_pem is None:
            self.client_private_key, self.client_public_pem = rsa.generate_keypair()

    def _build_e2ee_envelope(self, peer_public_key: bytes, message: str) -> Dict[str, str]:
        self._ensure_client_keypair()
        peer_aes_key = block_cipher.generate_key(32)
        wrapped_key = rsa.wrap_key(peer_public_key, peer_aes_key)
        inner = json.dumps({"from": self.username, "message": message}).encode("utf-8")
        digest = hashing.compute_hash(inner)
        ciphertext, nonce, tag = block_cipher.encrypt(inner, peer_aes_key, digest=digest)
        return {
            "wrapped_key": base64.b64encode(wrapped_key).decode("ascii"),
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
            "tag": base64.b64encode(tag).decode("ascii"),
            "sha256": digest,
        }

    def _decrypt_e2ee_envelope(self, envelope: Dict[str, Any]) -> Tuple[str, str]:
        if self.client_private_key is None:
            raise ValueError("No local RSA private key. Register your key using /regkey first.")
        wrapped_key = base64.b64decode(envelope["wrapped_key"], validate=True)
        nonce = base64.b64decode(envelope["nonce"], validate=True)
        ciphertext = base64.b64decode(envelope["ciphertext"], validate=True)
        tag = base64.b64decode(envelope["tag"], validate=True)
        expected_hash = envelope["sha256"]
        peer_aes_key = rsa.unwrap_key(self.client_private_key, wrapped_key)
        plaintext = block_cipher.decrypt(
            ciphertext, peer_aes_key, nonce, tag, digest=expected_hash
        )
        if not hmac.compare_digest(hashing.compute_hash(plaintext), expected_hash):
            raise ValueError("E2EE SHA-256 integrity check failed.")
        data = json.loads(plaintext.decode("utf-8"))
        return str(data.get("from", "")), str(data.get("message", ""))

    def register_own_key(self) -> None:
        self._ensure_client_keypair()
        assert self.client_public_pem is not None
        self.send_encrypted({
            "action": "REGISTER_KEY",
            "public_key": self.client_public_pem.decode("ascii"),
        })

    def request_user_key(self, username: str) -> None:
        self.send_encrypted({"action": "GET_KEY", "username": username})

    def _verify_and_cache_key(self, msg: Dict[str, Any]) -> bool:
        username = str(msg.get("username", ""))
        public_key = str(msg.get("public_key", "")).encode("ascii")
        try:
            signature = base64.b64decode(msg.get("signature", ""), validate=True)
        except (binascii.Error, TypeError):
            return False
        if self.server_public_pem is None:
            return False
        if not key_management.verify_key(
            username, public_key, signature, self.server_public_pem
        ):
            return False

        with self.peer_keys_lock:
            existing = self.peer_keys.get(username)
            if existing is not None and existing != public_key:
                self._safe_print(
                    f"[SECURITY WARNING] Public key for '{username}' changed; refusing replacement."
                )
                return False
            self.peer_keys[username] = public_key
            queued = self.pending_e2ee.pop(username, [])

        for message in queued:
            self._deliver_e2ee_now(username, message)
        return True

    def _deliver_e2ee_now(self, recipient: str, message: str) -> None:
        with self.peer_keys_lock:
            peer_public_key = self.peer_keys.get(recipient)
        if peer_public_key is None:
            return
        envelope = self._build_e2ee_envelope(peer_public_key, message)
        self.send_encrypted({"action": "E2EE_MSG", "to": recipient, "envelope": envelope})

    def send_direct_message(self, recipient: str, message: str) -> None:
        with self.peer_keys_lock:
            has_key = recipient in self.peer_keys
            if not has_key:
                self.pending_e2ee.setdefault(recipient, []).append(message)
        if not has_key:
            self._safe_print(f"[*] No verified key for '{recipient}'. Requesting it from the server...")
            self.request_user_key(recipient)
            return
        self._deliver_e2ee_now(recipient, message)

    # ---------------------------------------------------------------
    # Commands and receiver
    # ---------------------------------------------------------------
    def broadcast(self, message: str) -> None:
        self.send_encrypted({"action": "BROADCAST", "message": message})

    def list_users(self) -> None:
        self.send_encrypted({"action": "LIST_USERS"})

    def echo(self, message: str) -> None:
        self.send_encrypted({"action": "ECHO", "message": message})

    def quit(self) -> None:
        self._quit_requested = True
        try:
            self.send_encrypted({"action": "QUIT"})
        except (OSError, ValueError):
            pass
        self.running = False

    def _safe_print(self, message: str) -> None:
        with self.print_lock:
            prompt = f"[{self.username}] > " if self.username else "> "
            print(f"\r{message}\n{prompt}", end="", flush=True)

    def _receive_loop(self) -> None:
        while self.running:
            try:
                msg = self.recv_encrypted()
            except (OSError, ValueError, KeyError, TypeError, binascii.Error,
                    json.JSONDecodeError) as exc:
                if self.running and not self._quit_requested:
                    self._safe_print(f"[SECURITY/CONNECTION ERROR] {exc}")
                self.running = False
                break
            if msg is None:
                if not self._quit_requested:
                    self._safe_print("[!] Server closed the connection.")
                self.running = False
                break

            action = msg.get("action")
            if action == "E2EE_DIRECT_MESSAGE":
                sender_hint = str(msg.get("from", "unknown"))
                try:
                    inner_from, plaintext = self._decrypt_e2ee_envelope(msg.get("envelope", {}))
                    self._safe_print(f"[E2EE DM from {inner_from or sender_hint}] {plaintext}")
                except Exception as exc:
                    self._safe_print(f"[SECURITY ALERT] Could not decrypt E2EE message from {sender_hint}: {exc}")
            elif action == "DIRECT_MESSAGE":
                self._safe_print(f"[DM from {msg.get('from')}] {msg.get('message', '')}")
            elif action == "MESSAGE":
                self._safe_print(f"[BROADCAST from {msg.get('from')}] {msg.get('message', '')}")
            elif action == "USER_LIST":
                users = ", ".join(msg.get("users", [])) or "(none)"
                self._safe_print(f"[ONLINE USERS] {users}")
            elif action == "ECHO_REPLY":
                self._safe_print(f"[ECHO] {msg.get('data', '')}")
            elif action == "KEY_RESPONSE":
                valid = self._verify_and_cache_key(msg)
                state = "VERIFIED & CACHED" if valid else "INVALID SIGNATURE / KEY"
                self._safe_print(f"[KEY {state}] Public key for '{msg.get('username')}'")
            elif msg.get("status") == "ERROR":
                self._safe_print(f"[ERROR] {msg.get('message', 'Unknown error')}")
            elif msg.get("message"):
                self._safe_print(f"[SERVER] {msg['message']}")

    @staticmethod
    def print_help() -> None:
        print(
            "\nCommands:\n"
            "  /msg <user> <message>   Send an E2EE direct message\n"
            "  /all <message>          Broadcast to online users\n"
            "  /users                  List online users\n"
            "  /echo <message>         Test encrypted echo\n"
            "  /regkey                 Generate and register your RSA public key\n"
            "  /getkey <user>          Request and verify another user's public key\n"
            "  /help                   Show commands\n"
            "  /quit                   Disconnect\n"
        )

    def chat_loop(self) -> None:
        self.recv_thread = threading.Thread(target=self._receive_loop, daemon=True)
        self.recv_thread.start()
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
                if len(parts) != 3:
                    print("[!] Usage: /msg <user> <message>")
                else:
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
                if target:
                    self.request_user_key(target)
                else:
                    print("[!] Usage: /getkey <user>")
            elif line == "/help":
                self.print_help()
            elif line == "/quit":
                self.quit()
                break
            else:
                print("[!] Unknown command. Type /help.")

    def close(self) -> None:
        self.running = False
        if self.sock:
            try:
                self.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
        if self.recv_thread and self.recv_thread.is_alive():
            self.recv_thread.join(timeout=1.0)
        print("[*] Disconnected.")


def main() -> None:
    parser = argparse.ArgumentParser(description="SecureComm client")
    parser.add_argument("--host", default="127.0.0.1", help="Server IP/host")
    parser.add_argument("--port", type=int, default=8443, help="Server TCP port")
    parser.add_argument(
        "--fingerprint", required=True,
        help="Trusted server SHA-256 fingerprint printed by the server (verify out-of-band)",
    )
    args = parser.parse_args()

    client = SecureClient(args.host, args.port, args.fingerprint)
    try:
        client.connect_and_handshake()
        while client.running and client.username is None:
            username = input("Choose a temporary username (3-20 letters, numbers, underscores): ").strip()
            response = client.join(username)
            if response.get("status") == "OK":
                print(f"[+] {response.get('message', 'Joined.')}")
                break
            print(f"[!] {response.get('message', 'Could not join.')}")
        if client.username:
            client.chat_loop()
    except (ConnectionError, OSError, ValueError, KeyError, binascii.Error) as exc:
        print(f"[!] Client error: {exc}")
    except KeyboardInterrupt:
        print("\n[*] Exiting...")
    finally:
        client.close()


if __name__ == "__main__":
    main()
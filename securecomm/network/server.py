import argparse
import base64
import binascii
import hashlib
import hmac
import json
import secrets
import socket
import struct
import threading
from typing import Any, Dict, Optional

from securecomm.crypto import block_cipher, hashing, rsa
from securecomm.security import auth, key_management

MAX_PACKET_BYTES = 1024 * 1024
PROTOCOL_VERSION = 1
HANDSHAKE_CONTEXT = b"SecureComm server handshake v1|"


def fingerprint(public_key: bytes) -> str:
    """SHA-256 fingerprint of the exact PEM bytes sent by the server."""
    return hashlib.sha256(public_key).hexdigest()


class ClientHandler(threading.Thread):
    """One TCP connection with an RSA-authenticated AES transport session."""

    def __init__(
        self,
        client_sock: socket.socket,
        client_addr: tuple,
        server_private_key: bytes,
        server_public_key: bytes,
        active_clients: Dict[str, "ClientHandler"],
        clients_lock: threading.Lock,
    ):
        super().__init__(daemon=True)
        self.sock = client_sock
        self.addr = client_addr
        self.server_private_key = server_private_key
        self.server_public_key = server_public_key
        self.active_clients = active_clients
        self.clients_lock = clients_lock
        self.session_key: Optional[bytes] = None
        self.username: Optional[str] = None
        self.send_lock = threading.Lock()
        self.running = True

    # ---------------------------------------------------------------
    # TCP framing
    # ---------------------------------------------------------------
    def send_packet(self, payload: Dict[str, Any]) -> None:
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        if not raw or len(raw) > MAX_PACKET_BYTES:
            raise ValueError("Outgoing packet has an invalid size.")
        packet = struct.pack(">I", len(raw)) + raw
        with self.send_lock:
            self.sock.sendall(packet)

    def _recv_exact(self, size: int) -> Optional[bytes]:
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
    # Authenticated RSA -> AES handshake
    # ---------------------------------------------------------------
    def perform_handshake(self) -> bool:
        challenge = secrets.token_bytes(32)
        signed_data = HANDSHAKE_CONTEXT + challenge + self.server_public_key
        signature = rsa.sign(self.server_private_key, signed_data)

        self.send_packet({
            "type": "SERVER_HELLO",
            "version": PROTOCOL_VERSION,
            "public_key": self.server_public_key.decode("ascii"),
            "challenge": base64.b64encode(challenge).decode("ascii"),
            "signature": base64.b64encode(signature).decode("ascii"),
        })

        response = self.recv_packet()
        if not response or response.get("type") != "SESSION_KEY":
            return False

        encrypted_key = base64.b64decode(response["encrypted_key"], validate=True)
        self.session_key = rsa.unwrap_key(self.server_private_key, encrypted_key)
        if len(self.session_key) != 32:
            raise ValueError("Client supplied an invalid AES-256 session key.")

        # Key confirmation: the client proves it received the challenge and
        # possesses the newly negotiated AES key.
        client_finished = self.recv_encrypted()
        if not client_finished or client_finished.get("action") != "CLIENT_FINISHED":
            return False
        supplied_challenge = base64.b64decode(
            client_finished.get("challenge", ""), validate=True
        )
        if not hmac.compare_digest(supplied_challenge, challenge):
            raise ValueError("Handshake challenge confirmation failed.")

        self.send_encrypted({
            "action": "SERVER_FINISHED",
            "challenge": base64.b64encode(challenge).decode("ascii"),
        })
        return True

    def perform_join(self) -> bool:
        # Allow the user to correct an invalid or already-taken nickname
        # without repeating the cryptographic handshake.
        while self.running:
            request = self.recv_encrypted()
            if not request or request.get("action") != "JOIN":
                self.send_encrypted({"status": "ERROR", "message": "Expected JOIN request."})
                return False

            valid, result = auth.validate_username(request.get("username"))
            if not valid:
                self.send_encrypted({"status": "ERROR", "message": result})
                continue
            username = result

            with self.clients_lock:
                if username in self.active_clients:
                    already_online = True
                else:
                    already_online = False
                    self.username = username
                    self.active_clients[username] = self

            if already_online:
                self.send_encrypted({
                    "status": "ERROR",
                    "message": f"Username '{username}' is already online.",
                })
                continue

            self.send_encrypted({
                "status": "OK",
                "action": "JOINED",
                "message": f"Welcome, {username}!",
            })
            print(f"[+] {username} joined from {self.addr}")
            return True
        return False

    # ---------------------------------------------------------------
    # Messaging services
    # ---------------------------------------------------------------
    def handle_service_requests(self) -> None:
        while self.running:
            request = self.recv_encrypted()
            if request is None:
                break
            action = str(request.get("action", "")).upper()

            if action == "BROADCAST":
                self._broadcast_message(str(request.get("message", "")))

            elif action == "SEND_MSG":
                self._send_plain_direct_message(
                    str(request.get("to", "")).strip(),
                    str(request.get("message", "")),
                )

            elif action == "LIST_USERS":
                with self.clients_lock:
                    users = sorted(self.active_clients.keys())
                self.send_encrypted({"status": "OK", "action": "USER_LIST", "users": users})

            elif action == "REGISTER_KEY":
                public_key_text = request.get("public_key", "")
                if not isinstance(public_key_text, str):
                    ok = False
                else:
                    ok = key_management.register_key(
                        self.username, public_key_text.encode("ascii", errors="strict")
                    )
                self.send_encrypted({
                    "status": "OK" if ok else "ERROR",
                    "message": "Public key registered." if ok else "Public key registration failed.",
                })

            elif action == "GET_KEY":
                self._handle_get_key(str(request.get("username", "")).strip())

            elif action == "E2EE_MSG":
                self._send_e2ee_message(
                    str(request.get("to", "")).strip(), request.get("envelope")
                )

            elif action == "ECHO":
                self.send_encrypted({
                    "status": "OK",
                    "action": "ECHO_REPLY",
                    "data": request.get("message", ""),
                })

            elif action == "QUIT":
                self.send_encrypted({"status": "OK", "message": "Goodbye."})
                break

            else:
                self.send_encrypted({
                    "status": "ERROR",
                    "message": f"Unknown action: {action}",
                })

    def _handle_get_key(self, target_username: str) -> None:
        result = key_management.get_key(target_username, self.server_private_key)
        if result is None:
            self.send_encrypted({
                "status": "ERROR",
                "message": f"No registered public key for '{target_username}'.",
            })
            return
        public_key, signature = result
        self.send_encrypted({
            "status": "OK",
            "action": "KEY_RESPONSE",
            "username": target_username,
            "public_key": public_key.decode("ascii"),
            "signature": base64.b64encode(signature).decode("ascii"),
        })

    def _send_plain_direct_message(self, recipient: str, message: str) -> None:
        with self.clients_lock:
            target = self.active_clients.get(recipient)
        if target is None:
            self.send_encrypted({"status": "ERROR", "message": f"User '{recipient}' is offline."})
            return
        target.send_encrypted({
            "status": "OK", "action": "DIRECT_MESSAGE",
            "from": self.username, "message": message,
        })
        self.send_encrypted({"status": "OK", "message": f"Delivered to {recipient}."})

    def _broadcast_message(self, message: str) -> None:
        with self.clients_lock:
            recipients = [c for name, c in self.active_clients.items() if name != self.username]
        for client in recipients:
            try:
                client.send_encrypted({
                    "status": "OK", "action": "MESSAGE",
                    "from": self.username, "message": message,
                })
            except (OSError, ValueError):
                pass

    def _send_e2ee_message(self, recipient: str, envelope: Any) -> None:
        required = {"wrapped_key", "nonce", "ciphertext", "tag", "sha256"}
        if not isinstance(envelope, dict) or not required.issubset(envelope):
            self.send_encrypted({"status": "ERROR", "message": "Malformed E2EE envelope."})
            return
        with self.clients_lock:
            target = self.active_clients.get(recipient)
        if target is None:
            self.send_encrypted({"status": "ERROR", "message": f"User '{recipient}' is offline."})
            return
        target.send_encrypted({
            "status": "OK", "action": "E2EE_DIRECT_MESSAGE",
            "from": self.username, "envelope": envelope,
        })
        self.send_encrypted({"status": "OK", "message": f"E2EE envelope delivered to {recipient}."})

    # ---------------------------------------------------------------
    # Thread lifecycle
    # ---------------------------------------------------------------
    def run(self) -> None:
        try:
            if not self.perform_handshake():
                return
            if not self.perform_join():
                return
            self.handle_service_requests()
        except (
            OSError, ValueError, KeyError, TypeError, binascii.Error,
            json.JSONDecodeError,
        ) as exc:
            print(f"[!] Connection {self.addr} rejected/closed: {exc}")
        except Exception as exc:
            print(f"[!] Unexpected error for {self.addr}: {exc}")
        finally:
            self.cleanup()

    def cleanup(self) -> None:
        self.running = False
        if self.username:
            with self.clients_lock:
                if self.active_clients.get(self.username) is self:
                    del self.active_clients[self.username]
            key_management.remove_key(self.username)
            print(f"[-] {self.username} disconnected")
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


class SecureServer:
    def __init__(self, host: str = "0.0.0.0", port: int = 8443):
        self.host = host
        self.port = port
        self.server_sock: Optional[socket.socket] = None
        self.active_clients: Dict[str, ClientHandler] = {}
        self.clients_lock = threading.Lock()
        self.running = False
        # Ephemeral server identity: generated in memory on every start.
        self.private_key, self.public_key = key_management.generate_server_keys()
        self.server_fingerprint = fingerprint(self.public_key)

    def start(self) -> None:
        self.server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_sock.bind((self.host, self.port))
        self.server_sock.listen(20)
        self.running = True
        print(f"[*] SecureComm listening on {self.host}:{self.port}")
        print("[!] Verify this fingerprint through a trusted, separate channel:")
        print(f"    SHA256:{self.server_fingerprint}")
        print("[!] This fingerprint changes whenever the server restarts.")
        try:
            while self.running:
                try:
                    client_sock, client_addr = self.server_sock.accept()
                except OSError:
                    if not self.running:
                        break
                    raise
                ClientHandler(
                    client_sock, client_addr, self.private_key, self.public_key,
                    self.active_clients, self.clients_lock,
                ).start()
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
        with self.clients_lock:
            clients = list(self.active_clients.values())
        for client in clients:
            client.running = False
            try:
                client.sock.shutdown(socket.SHUT_RDWR)
                client.sock.close()
            except OSError:
                pass
        key_management.clear_keys()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SecureComm server")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8443)
    args = parser.parse_args()
    SecureServer(args.host, args.port).start()
# SecureComm — Member 1 Client

A Python desktop client for the CSE461 Secure Communication Suite project.

## Run

Python 3.10+ is recommended.

```bash
python -m venv .venv
# Windows:
.venv\\Scripts\\activate
# macOS/Linux:
source .venv/bin/activate
pip install -r requirements.txt
python main.py
```

The interface currently runs in **LOCAL DEMO MODE**. It encrypts a message, displays a transport-ready JSON envelope, and locally verifies/decrypts it. It does not claim to send data over a network until Member 3 connects the transport layer.

## Member 1 implementation

- Desktop UI: `main.py` (Tkinter; no extra UI package required).
- AES-256-EAX: `securecomm/crypto/block_cipher.py`.
- SHA-256: `securecomm/crypto/hashing.py`.
- Tests: `tests/test_crypto.py`.

AES-EAX provides authenticated encryption (confidentiality and tag verification). SHA-256 is also computed as a message fingerprint. The digest is included as authenticated associated data in EAX, so changing the digest also causes tag verification to fail. SHA-256 alone is not a message authentication code.

## Integration contract — please share with Members 3 and 4

### Member 3 — Server / Internet / protocol

The client creates a JSON-compatible envelope with these fields:

```json
{
  "version": 1,
  "type": "secure_message",
  "sender": "Alice",
  "recipient": "Bob",
  "algorithm": "AES-256-EAX",
  "hash_algorithm": "SHA-256",
  "nonce": "<base64>",
  "ciphertext": "<base64>",
  "tag": "<base64>",
  "sha256": "<64-character-hex-digest>",
  "sent_at": "<ISO-8601 timestamp>"
}
```

- Transport the envelope as JSON (UTF-8); do not convert Base64 fields back to text or alter them.
- The server should route using `sender` and `recipient` and forward the full envelope unchanged.
- The receiver needs the same AES session key to call `open_envelope(envelope, key)`.
- Suggested transport boundary: Member 3 exposes `send_envelope(envelope: dict)`, and a receive callback/queue that delivers `dict` envelopes to the client. Replace the LOCAL DEMO echo with that adapter.
- Do not log plaintext, AES keys, private keys, or passwords.

### Member 4 — Public Key Distribution / Key Management

- This client currently creates a temporary local demo key in `get_demo_session_key()`.
- Replace that function's use with Member 4's session-key API; do not keep local random-key generation in production mode.
- Suggested interface: `get_session_key(recipient: str) -> bytes` for the sender, with a matching recipient-side unwrap/retrieval operation.
- The returned key must be exactly 16, 24, or 32 bytes (this UI labels the default algorithm AES-256, so use 32 bytes).
- Member 4 should securely generate/store the RSA key pair, distribute/authenticate public keys, wrap the AES session key for the recipient, and unwrap it only with the recipient's private key.
- Never send a private key or raw AES key through the server. The server only forwards the wrapped session key / encrypted message envelope as agreed by the team.

## Important security / scope notes

- AES-EAX is used here because PyCryptodome supports authenticated encryption and returns a nonce and tag.
- A fresh nonce is generated for each message. Keep the nonce, tag, ciphertext, and digest together in the envelope.
- The demo session key is temporary and is not shared with another process or user. Real client-to-client messaging is not complete until Members 3 and 4 integrate their parts.
- Authentication (login/register), server networking, RSA key exchange, and persistent secure key storage are outside this Member 1 client slice and must be integrated by the responsible teammates.

## Tests

```bash
pytest -q
```

"""SecureComm desktop client (Member 1).

Run with: python main.py
The current build uses LOCAL DEMO mode until Member 3 connects the transport
and Member 4 supplies the recipient's session-key exchange implementation.
"""
import base64
import json
import tkinter as tk
from tkinter import ttk, messagebox
from datetime import datetime

from securecomm.crypto.block_cipher import generate_key, encrypt, decrypt
from securecomm.crypto.hashing import compute_hash


# Replace this demo key provider with Member 4's Key Management integration.
def get_demo_session_key() -> bytes:
    return generate_key(32)


def make_envelope(message: str, sender: str, recipient: str, key: bytes) -> dict:
    """Create the agreed transport-ready message envelope."""
    digest = compute_hash(message)
    ciphertext, nonce, tag = encrypt(message, key, digest=digest)
    b64 = lambda value: base64.b64encode(value).decode("ascii")
    return {
        "version": 1,
        "type": "secure_message",
        "sender": sender,
        "recipient": recipient,
        "algorithm": "AES-256-EAX",
        "hash_algorithm": "SHA-256",
        "nonce": b64(nonce),
        "ciphertext": b64(ciphertext),
        "tag": b64(tag),
        "sha256": digest,
        "sent_at": datetime.now().astimezone().isoformat(timespec="seconds"),
    }


def open_envelope(envelope: dict, key: bytes) -> str:
    """Verify the EAX tag and SHA-256 digest, then return the plaintext."""
    unb64 = lambda value: base64.b64decode(value, validate=True)
    plaintext = decrypt(
        unb64(envelope["ciphertext"]), key,
        unb64(envelope["nonce"]), unb64(envelope["tag"]),
        digest=envelope["sha256"],
    )
    actual_digest = compute_hash(plaintext)
    if actual_digest != envelope["sha256"]:
        raise ValueError("SHA-256 verification failed: message content was changed")
    return plaintext.decode("utf-8")


class SecureCommApp:
    # Calm light theme with high-contrast text and larger controls.
    BG = "#F5F3EE"
    PANEL = "#FFFFFF"
    FIELD = "#F8F8F6"
    BORDER = "#E2DED5"
    TEXT = "#252B31"
    MUTED = "#68727B"
    ACCENT = "#286B63"
    ACCENT_DARK = "#1E554F"
    GREEN = "#26734D"
    RED = "#B64242"

    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("SecureComm | Secure messaging")
        self.root.geometry("1180x820")
        self.root.minsize(1000, 720)
        self.root.configure(bg=self.BG)
        self.session_key = get_demo_session_key()
        self.last_envelope = None
        self._build_ui()

    def _label(self, parent, text, color=None, size=12, weight="normal"):
        return tk.Label(parent, text=text, bg=parent.cget("bg"),
                        fg=color or self.TEXT, font=("Segoe UI", size, weight),
                        anchor="w", justify="left")

    def _button(self, parent, text, command, primary=False):
        bg = self.ACCENT if primary else "#EAE8E2"
        fg = "#FFFFFF" if primary else self.TEXT
        return tk.Button(parent, text=text, command=command, bg=bg, fg=fg,
                         activebackground=self.ACCENT_DARK if primary else "#DCD9D1",
                         activeforeground="#FFFFFF" if primary else self.TEXT,
                         relief="flat", bd=0, padx=18, pady=13,
                         cursor="hand2", font=("Segoe UI", 12, "bold"))

    def _card(self, parent, padx=22, pady=20):
        return tk.Frame(parent, bg=self.PANEL, highlightbackground=self.BORDER,
                        highlightthickness=1, padx=padx, pady=pady)

    def _build_ui(self):
        header = tk.Frame(self.root, bg=self.PANEL, padx=34, pady=22,
                          highlightbackground=self.BORDER, highlightthickness=1)
        header.pack(fill="x")
        title_area = tk.Frame(header, bg=self.PANEL)
        title_area.pack(side="left")
        tk.Label(title_area, text="SecureComm", bg=self.PANEL, fg=self.TEXT,
                 font=("Segoe UI", 23, "bold")).pack(anchor="w")
        tk.Label(title_area, text="A simple workspace for encrypted messages",
                 bg=self.PANEL, fg=self.MUTED, font=("Segoe UI", 12)).pack(anchor="w", pady=(3, 0))
        badge = tk.Label(header, text="LOCAL DEMO", bg="#E7F1EC", fg=self.GREEN,
                         font=("Segoe UI", 10, "bold"), padx=14, pady=9)
        badge.pack(side="right", anchor="center")

        intro = tk.Frame(self.root, bg=self.BG, padx=34, pady=18)
        intro.pack(fill="x")
        self._label(intro, "Send a secure message", size=18, weight="bold").pack(anchor="w")
        self._label(intro, "Follow the steps from left to right. You can encrypt a message, review the encrypted data, then decrypt it to test it.", self.MUTED, 11).pack(anchor="w", pady=(5, 0))

        body = tk.Frame(self.root, bg=self.BG, padx=34, pady=2)
        body.pack(fill="both", expand=True)
        left = tk.Frame(body, bg=self.BG, width=470)
        left.pack(side="left", fill="both", padx=(0, 18))
        left.pack_propagate(False)
        right = tk.Frame(body, bg=self.BG)
        right.pack(side="left", fill="both", expand=True)

        # Step 1: message input
        compose = self._card(left)
        compose.pack(fill="x", pady=(0, 16))
        self._label(compose, "1. Write your message", size=16, weight="bold").pack(anchor="w")
        self._label(compose, "Who is sending the message and who should receive it?", self.MUTED, 11).pack(anchor="w", pady=(5, 16))
        self._label(compose, "SENDER", self.MUTED, 10, "bold").pack(anchor="w")
        self.sender_var = tk.StringVar(value="Alice")
        self.sender_entry = self._entry(compose, self.sender_var)
        self.sender_entry.pack(fill="x", pady=(6, 14), ipady=7)
        self._label(compose, "RECIPIENT", self.MUTED, 10, "bold").pack(anchor="w")
        self.recipient_var = tk.StringVar(value="Bob")
        self.recipient_entry = self._entry(compose, self.recipient_var)
        self.recipient_entry.pack(fill="x", pady=(6, 14), ipady=7)
        self._label(compose, "MESSAGE", self.MUTED, 10, "bold").pack(anchor="w")
        self.message_text = tk.Text(compose, height=7, wrap="word", bg=self.FIELD,
                                    fg=self.TEXT, insertbackground=self.TEXT,
                                    relief="flat", bd=0, padx=12, pady=11,
                                    font=("Segoe UI", 12), highlightthickness=1,
                                    highlightbackground=self.BORDER)
        self.message_text.pack(fill="x", pady=(6, 16))
        self._button(compose, "Encrypt message", self.send_message, True).pack(fill="x")
        self._label(compose, "The message is encrypted locally in this demo.", self.MUTED, 10).pack(anchor="w", pady=(11, 0))

        # What the security terms mean
        info = self._card(left, pady=17)
        info.pack(fill="x")
        self._label(info, "What protects the message?", size=14, weight="bold").pack(anchor="w", pady=(0, 10))
        for heading, explanation in [
            ("AES-256-EAX", "Locks the message and checks that it was not changed."),
            ("SHA-256", "Creates a fixed fingerprint for the original message."),
        ]:
            self._label(info, heading, self.ACCENT, 11, "bold").pack(anchor="w", pady=(5, 1))
            self._label(info, explanation, self.MUTED, 10).pack(anchor="w")

        # Step 2: encrypted envelope
        encrypted = self._card(right)
        encrypted.pack(fill="both", expand=True, pady=(0, 16))
        self._label(encrypted, "2. Encrypted message", size=16, weight="bold").pack(anchor="w")
        self._label(encrypted, "This is the protected data that can be passed to the server.", self.MUTED, 11).pack(anchor="w", pady=(5, 12))
        self.verify_status = self._label(encrypted, "Waiting for you to encrypt a message", self.MUTED, 11, "bold")
        self.verify_status.pack(anchor="w", pady=(0, 9))
        self.envelope_text = tk.Text(encrypted, height=13, wrap="word", bg=self.FIELD,
                                     fg="#35434A", relief="flat", bd=0,
                                     padx=13, pady=12, font=("Consolas", 10),
                                     state="disabled", highlightthickness=1,
                                     highlightbackground=self.BORDER)
        self.envelope_text.pack(fill="both", expand=True)
        self._button(encrypted, "Copy encrypted data", self.copy_envelope).pack(anchor="w", pady=(12, 0))

        # Step 3: decrypt and see result
        received = self._card(right)
        received.pack(fill="x")
        self._label(received, "3. Verify and decrypt", size=16, weight="bold").pack(anchor="w")
        self._label(received, "In this local demo, the same message is used to test the receiver side.", self.MUTED, 11).pack(anchor="w", pady=(5, 12))
        actions = tk.Frame(received, bg=self.PANEL)
        actions.pack(fill="x")
        self._button(actions, "Verify & decrypt", self.verify_and_decrypt, True).pack(side="left")
        self._button(actions, "Clear screen", self.clear_all).pack(side="left", padx=(10, 0))
        self.result_text = tk.Text(received, height=4, wrap="word", bg="#F0F5F1",
                                   fg=self.TEXT, relief="flat", bd=0,
                                   padx=12, pady=10, font=("Segoe UI", 12),
                                   state="disabled", highlightthickness=1,
                                   highlightbackground="#D8E6DC")
        self.result_text.pack(fill="x", pady=(13, 0))

        footer = tk.Frame(self.root, bg=self.BG, padx=34, pady=12)
        footer.pack(fill="x")
        self._label(footer, "CSE461 • Cryptography & Security", self.MUTED, 10).pack(side="left")
        self._label(footer, "AES-256-EAX  |  SHA-256", self.MUTED, 10).pack(side="right")

    def _entry(self, parent, variable):
        return tk.Entry(parent, textvariable=variable, bg=self.FIELD, fg=self.TEXT,
                        insertbackground=self.TEXT, relief="flat", bd=0,
                        font=("Segoe UI", 12), highlightthickness=1,
                        highlightbackground=self.BORDER, highlightcolor=self.ACCENT)

    def _set_text(self, widget, value):
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", value)
        widget.configure(state="disabled")

    def send_message(self):
        message = self.message_text.get("1.0", "end").strip()
        sender = self.sender_var.get().strip()
        recipient = self.recipient_var.get().strip()
        if not sender or not recipient or not message:
            messagebox.showwarning("Missing information", "Please enter the sender, recipient, and message.")
            return
        try:
            self.last_envelope = make_envelope(message, sender, recipient, self.session_key)
            self._set_text(self.envelope_text, json.dumps(self.last_envelope, indent=2, ensure_ascii=False))
            self.verify_status.configure(text="Message encrypted successfully", fg=self.GREEN)
            self._set_text(self.result_text, "Your encrypted message is ready. Select 'Verify & decrypt' to test the receiver side.")
            self.message_text.delete("1.0", "end")
        except Exception as exc:
            messagebox.showerror("Encryption error", str(exc))

    def verify_and_decrypt(self):
        if not self.last_envelope:
            messagebox.showinfo("No message yet", "First write a message and click 'Encrypt message'.")
            return
        try:
            plaintext = open_envelope(self.last_envelope, self.session_key)
            self.verify_status.configure(text="Verification successful", fg=self.GREEN)
            self._set_text(self.result_text, "Message received and verified:\n\n" + plaintext)
        except Exception as exc:
            self.verify_status.configure(text="Verification failed", fg=self.RED)
            self._set_text(self.result_text, "The message could not be verified.\n" + str(exc))
            messagebox.showerror("Verification failed", str(exc))

    def copy_envelope(self):
        if not self.last_envelope:
            messagebox.showinfo("No encrypted data", "Encrypt a message first.")
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(json.dumps(self.last_envelope, ensure_ascii=False))
        self.verify_status.configure(text="Encrypted data copied", fg=self.GREEN)

    def clear_all(self):
        self.last_envelope = None
        self.message_text.delete("1.0", "end")
        self._set_text(self.envelope_text, "No encrypted message yet.")
        self._set_text(self.result_text, "The decrypted message will appear here.")
        self.verify_status.configure(text="Waiting for you to encrypt a message", fg=self.MUTED)

def main():
    root = tk.Tk()
    SecureCommApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()

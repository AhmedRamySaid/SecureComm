"""
SecureComm GUI dashboard.

Run from the project root:
    python dashboard.py

Requires the updated SecureClient and SecureServer implementation:
    securecomm.network.client
    securecomm.network.server

The GUI performs the authenticated RSA -> AES handshake before JOIN.
No registration, passwords, or persistent user storage are used.
"""
import queue
import threading
import tkinter as tk
from tkinter import messagebox, scrolledtext, ttk
from typing import Any, Dict, Optional

from securecomm.network.client import SecureClient
from securecomm.network.server import SecureServer


COLORS = {
    "bg": "#20232D",
    "panel": "#292D38",
    "panel2": "#343947",
    "input": "#1B1E27",
    "border": "#414656",

    "text": "#F4F5FA",
    "muted": "#A9ADBD",

    "accent": "#9B8AFF",
    "accent_dark": "#393254",

    "green": "#55D6A5",
    "red": "#FF7185",
    "amber": "#FFC66D",

    "white": "#FFFFFF",
}


def apply_theme(root: tk.Misc) -> None:
    style = ttk.Style(root)
    if "clam" in style.theme_names():
        style.theme_use("clam")
    style.configure(".", font=("Segoe UI", 10), background=COLORS["bg"],
                    foreground=COLORS["text"])
    style.configure("TFrame", background=COLORS["bg"])
    style.configure("Panel.TFrame", background=COLORS["panel"])
    style.configure("TLabel", background=COLORS["panel"], foreground=COLORS["text"])
    style.configure("Muted.TLabel", background=COLORS["panel"], foreground=COLORS["muted"])
    style.configure("Title.TLabel", background=COLORS["bg"], foreground=COLORS["text"],
                    font=("Segoe UI Semibold", 19))
    style.configure("Sub.TLabel", background=COLORS["bg"], foreground=COLORS["muted"])
    style.configure("TLabelframe", background=COLORS["panel"], foreground=COLORS["text"],
                    bordercolor=COLORS["border"], padding=10)
    style.configure("TLabelframe.Label", background=COLORS["panel"],
                    foreground=COLORS["accent"], font=("Segoe UI Semibold", 10))
    style.configure("TEntry", fieldbackground=COLORS["input"], foreground=COLORS["text"],
                    insertcolor=COLORS["text"], bordercolor=COLORS["border"], padding=7)
    style.configure("TButton", background=COLORS["panel2"], foreground=COLORS["text"],
                    bordercolor=COLORS["border"], padding=(12, 7))
    style.map("TButton", background=[("active", "#243854"), ("disabled", "#172338")],
              foreground=[("disabled", "#64748b")])
    style.configure("Accent.TButton", background=COLORS["accent"],
                    foreground="#06202a", bordercolor=COLORS["accent"],
                    font=("Segoe UI Semibold", 10), padding=(14, 8))
    style.map("Accent.TButton", background=[("active", "#78def2"),
                                            ("disabled", "#244454")])
    style.configure("Danger.TButton", background="#512631", foreground="#ffe5e8",
                    bordercolor="#743341", padding=(12, 7))
    style.configure("TNotebook", background=COLORS["bg"], bordercolor=COLORS["border"])
    style.configure("TNotebook.Tab", background=COLORS["panel2"],
                    foreground=COLORS["muted"], padding=(14, 8))
    style.map("TNotebook.Tab", background=[("selected", COLORS["panel"])],
              foreground=[("selected", COLORS["accent"])])


class GuiSecureClient(SecureClient):
    """Adapt the console client to Tkinter without touching Tk from worker threads."""

    def __init__(self, host: str, port: int, events: queue.Queue):
        super().__init__(host, port)
        self.events = events

    def _safe_print(self, message: str) -> None:
        self.events.put(("message", {"text": message}))

    def send_encrypted(self, data: Dict[str, Any]) -> None:
        # Log protocol metadata only; never display plaintext or key material.
        self.events.put(("packet", {"direction": "TX", "action": data.get("action", "?")}))
        super().send_encrypted(data)

    def recv_encrypted(self):
        data = super().recv_encrypted()
        if data is not None:
            self.events.put(("packet", {
                "direction": "RX", "action": data.get("action", data.get("status", "?"))
            }))
        return data


class ClientPanel(tk.Frame):
    def __init__(self, master: tk.Misc, host: str, port: int, number: int):
        super().__init__(master, bg=COLORS["bg"])
        self.host, self.port = host, port
        self.events: queue.Queue = queue.Queue()
        self.client: Optional[GuiSecureClient] = None
        self.connected = False
        self.joined = False
        self.closing = False
        self.poll_id = None
        self._build()
        self.poll_id = self.after(100, self._poll)

    def _text(self, parent, height=12):
        w = scrolledtext.ScrolledText(
            parent, height=height, wrap=tk.WORD, state=tk.DISABLED,
            bg=COLORS["input"], fg=COLORS["text"], insertbackground=COLORS["text"],
            selectbackground="#245b7a", relief="flat", borderwidth=0,
            font=("Segoe UI", 10), padx=12, pady=10
        )
        return w

    def _append(self, widget, text):
        widget.configure(state=tk.NORMAL)
        widget.insert(tk.END, text + "\n")
        widget.see(tk.END)
        widget.configure(state=tk.DISABLED)

    def _build(self):
        header = ttk.Frame(self)
        header.pack(fill=tk.X, padx=18, pady=(16, 10))
        ttk.Label(header, text="Secure chat", style="Title.TLabel").pack(side=tk.LEFT)
        self.state_var = tk.StringVar(value="NOT CONNECTED")
        self.state_badge = tk.Label(header, textvariable=self.state_var,
            bg=COLORS["panel2"], fg=COLORS["amber"], padx=12, pady=6,
            font=("Segoe UI Semibold", 9))
        self.state_badge.pack(side=tk.RIGHT)

        connection = ttk.LabelFrame(self, text="Client connection")
        connection.pack(fill=tk.X, padx=18, pady=(0, 10))
        row = ttk.Frame(connection)
        row.pack(fill=tk.X)
        self.host_var = tk.StringVar(value=self.host)
        self.port_var = tk.StringVar(value=str(self.port))
        self.name_var = tk.StringVar()
        self._field(row, "Server host", self.host_var, 16)
        self._field(row, "Port", self.port_var, 7)
        self._field(row, "Temporary name", self.name_var, 15)
        self.connect_btn = ttk.Button(row, text="Connect + Verify", style="Accent.TButton",
                                       command=self.connect)
        self.connect_btn.pack(side=tk.LEFT, padx=(8, 0), pady=(18, 0))
        self.disconnect_btn = ttk.Button(row, text="Disconnect", style="Danger.TButton",
                                         command=self.disconnect, state=tk.DISABLED)
        self.disconnect_btn.pack(side=tk.LEFT, padx=(6, 0), pady=(18, 0))
        self.connection_note = ttk.Label(
            connection,
            text="Connect first. Your temporary name is active only for this server session.",
            style="Muted.TLabel"
        )
        self.connection_note.pack(anchor=tk.W, pady=(8, 0))

        body = ttk.Frame(self)
        body.pack(fill=tk.BOTH, expand=True, padx=18, pady=(0, 16))
        body.columnconfigure(0, weight=1)
        body.rowconfigure(0, weight=1)

        # Use the full client area for chat; the non-functional online-users
        # sidebar has been removed. Recipients can be entered by username.
        chat = ttk.Frame(body)
        chat.grid(row=0, column=0, sticky="nsew")
        chat.rowconfigure(0, weight=1)
        chat.columnconfigure(0, weight=1)
        self.chat_log = self._text(chat, 20)
        self.chat_log.grid(row=0, column=0, sticky="nsew")

        compose = ttk.LabelFrame(chat, text="Message")
        compose.grid(row=1, column=0, sticky="ew", pady=(10, 0))
        compose.columnconfigure(1, weight=1)
        self.recipient_var = tk.StringVar()
        self.message_var = tk.StringVar()
        ttk.Label(compose, text="To").grid(row=0, column=0, padx=(0, 8), pady=6)
        self.recipient_entry = ttk.Entry(compose, textvariable=self.recipient_var)
        self.recipient_entry.grid(row=0, column=1, sticky="ew", pady=6)
        ttk.Label(compose, text="Message").grid(row=1, column=0, padx=(0, 8), pady=6)
        self.message_entry = ttk.Entry(compose, textvariable=self.message_var)
        self.message_entry.grid(row=1, column=1, sticky="ew", pady=6)
        self.message_entry.bind("<Return>", lambda _e: self.send_dm())
        actions = ttk.Frame(compose)
        actions.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(5, 2))
        self.send_btn = ttk.Button(actions, text="Send E2EE message", style="Accent.TButton",
                                   command=self.send_dm, state=tk.DISABLED)
        self.send_btn.pack(side=tk.LEFT)
        self.broadcast_btn = ttk.Button(actions, text="Broadcast (server-readable)",
                                        command=self.broadcast, state=tk.DISABLED)
        self.broadcast_btn.pack(side=tk.LEFT, padx=7)
        self.getkey_btn = ttk.Button(actions, text="Get peer RSA key",
                                     command=self.get_peer_key, state=tk.DISABLED)
        self.getkey_btn.pack(side=tk.LEFT)
        self.echo_btn = ttk.Button(actions, text="Echo test", command=self.echo,
                                   state=tk.DISABLED)
        self.echo_btn.pack(side=tk.RIGHT)

        bottom = ttk.Notebook(self)
        # Keep protocol diagnostics available without exposing plaintext/key bytes.
        # The compact packet tab helps demonstrate handshake and encrypted actions.
        # It is below the main chat in a separate window area.
        # Notebook is intentionally placed after chat layout for discoverability.
        bottom.pack(fill=tk.X, padx=18, pady=(0, 12))
        diag = ttk.Frame(bottom, padding=6)
        bottom.add(diag, text="Protocol activity")
        self.packet_log = self._text(diag, 5)
        self.packet_log.pack(fill=tk.X)

        self._append(self.chat_log, "Connect to the server first. Your temporary name joins the live chat after the encrypted handshake.")
        self._set_chat_enabled(False)

    def _field(self, parent, label, variable, width):
        box = ttk.Frame(parent)
        box.pack(side=tk.LEFT, padx=(0, 8), anchor=tk.N)
        ttk.Label(box, text=label, style="Muted.TLabel").pack(anchor=tk.W)
        ttk.Entry(box, textvariable=variable, width=width).pack(anchor=tk.W, pady=(4, 0))

    def _set_chat_enabled(self, enabled):
        state = tk.NORMAL if enabled else tk.DISABLED
        for button in (self.send_btn, self.broadcast_btn, self.getkey_btn, self.echo_btn):
            button.configure(state=state)

    def connect(self):
        if self.client:
            return
        host = self.host_var.get().strip()
        try:
            port = int(self.port_var.get().strip())
            if not (1 <= port <= 65535):
                raise ValueError
        except ValueError:
            messagebox.showerror("Invalid port", "Enter a port between 1 and 65535.", parent=self)
            return
        username = self.name_var.get().strip()
        if not username:
            messagebox.showwarning("Temporary name required", "Enter your temporary username.", parent=self)
            return
        self.connect_btn.configure(state=tk.DISABLED)
        self.state_var.set("VERIFYING SERVER…")
        self.state_badge.configure(fg=COLORS["amber"])
        self._append(self.chat_log, f"Connecting to {host}:{port}…")

        def worker():
            client = None
            try:
                client = GuiSecureClient(host, port, self.events)
                client.connect_and_handshake()
                self.events.put(("message", {"text": "RSA handshake completed; AES-256-EAX transport established. Server identity is not pinned."}))
                response = client.join(username)
                if response.get("status") != "OK":
                    raise RuntimeError(response.get("message", "Could not join server."))
                client.recv_thread = threading.Thread(target=client._receive_loop, daemon=True)
                client.recv_thread.start()
                # Publish the ephemeral RSA public key automatically so peers can
                # start E2EE DMs without an extra manual setup step.
                client.register_own_key()
                client.list_users()
                self.events.put(("connected", {"username": client.username, "client": client}))
            except Exception as exc:
                if client:
                    try:
                        client.close()
                    except Exception:
                        pass
                self.events.put(("connect_error", {"error": str(exc)}))

        threading.Thread(target=worker, daemon=True).start()

    def disconnect(self):
        client = self.client
        self.client = None
        self.connected = self.joined = False
        self._set_chat_enabled(False)
        self.disconnect_btn.configure(state=tk.DISABLED)
        self.connect_btn.configure(state=tk.NORMAL)
        self.state_var.set("DISCONNECTED")
        self.state_badge.configure(fg=COLORS["amber"])
        if client:
            try:
                client.quit()
            except Exception:
                pass
            try:
                client.close()
            except Exception:
                pass
        self._append(self.chat_log, "Disconnected. Temporary session ended.")

    def get_peer_key(self):
        peer = self.recipient_var.get().strip()
        if self.client and peer:
            self.client.request_user_key(peer)

    def send_dm(self):
        if not self.client or not self.joined:
            return
        peer = self.recipient_var.get().strip()
        message = self.message_var.get().strip()
        if not peer or not message:
            return
        self.message_var.set("")
        try:
            self.client.send_direct_message(peer, message)
            self._append(self.chat_log, f"You → {peer}: {message}  [E2EE]")
        except Exception as exc:
            self._append(self.chat_log, f"Send failed: {exc}")

    def broadcast(self):
        if not self.client or not self.joined:
            return
        message = self.message_var.get().strip()
        if not message:
            return
        self.message_var.set("")
        try:
            self.client.broadcast(message)
            self._append(self.chat_log, f"You → everyone: {message}  [AES transport; server can read]")
        except Exception as exc:
            self._append(self.chat_log, f"Broadcast failed: {exc}")

    def echo(self):
        if self.client:
            try:
                self.client.echo("SecureComm GUI ping")
            except Exception as exc:
                self._append(self.chat_log, f"Echo failed: {exc}")

    def _poll(self):
        try:
            while True:
                kind, payload = self.events.get_nowait()
                if kind == "connected":
                    self.client = payload["client"]
                    self.connected = self.joined = True
                    self.connect_btn.configure(state=tk.DISABLED)
                    self.disconnect_btn.configure(state=tk.NORMAL)
                    self._set_chat_enabled(True)
                    self.state_var.set(f"SECURE · {payload['username']}")
                    self.state_badge.configure(fg=COLORS["green"])
                    self._append(self.chat_log, f"Joined as {payload['username']}. Your RSA public key was published for this session.")
                elif kind == "connect_error":
                    self.connect_btn.configure(state=tk.NORMAL)
                    self.state_var.set("CONNECTION FAILED")
                    self.state_badge.configure(fg=COLORS["red"])
                    self._append(self.chat_log, f"Connection failed: {payload['error']}")
                    messagebox.showerror("Connection failed", payload["error"], parent=self)
                elif kind == "message":
                    self._append(self.chat_log, payload["text"])
                elif kind == "packet":
                    self._append(self.packet_log,
                        f"{payload['direction']}  ·  {payload['action']}")
                elif kind == "error":
                    self._append(self.chat_log, "Error: " + payload["text"])
        except queue.Empty:
            pass
        if not self.closing and self.winfo_exists():
            self.poll_id = self.after(100, self._poll)

    def shutdown(self):
        self.closing = True
        if self.poll_id:
            try:
                self.after_cancel(self.poll_id)
            except tk.TclError:
                pass
        self.disconnect()


class SecureCommDashboard(tk.Tk):
    """Relay launcher that can open multiple independent client windows."""

    def __init__(self):
        super().__init__()
        apply_theme(self)
        self.title("SecureComm · Secure Messaging Dashboard")
        self.geometry("1120x900")
        self.minsize(900, 720)
        self.configure(bg=COLORS["bg"])
        self.server: Optional[SecureServer] = None
        self.server_thread: Optional[threading.Thread] = None
        self.client_windows = []
        self._build()
        self.protocol("WM_DELETE_WINDOW", self.close_app)

    def _build(self):
        outer = ttk.Frame(self)
        outer.pack(fill=tk.BOTH, expand=True, padx=24, pady=22)
        ttk.Label(outer, text="SecureComm", style="Title.TLabel").pack(anchor=tk.W)
        ttk.Label(outer, text="RSA handshake  →  AES-256 transport  →  E2EE peer messaging",
                  style="Sub.TLabel").pack(anchor=tk.W, pady=(4, 18))

        server_card = ttk.LabelFrame(outer, text="Relay server · in-memory only")
        server_card.pack(fill=tk.X, pady=(0, 12))
        row = ttk.Frame(server_card)
        row.pack(fill=tk.X)
        self.server_host = tk.StringVar(value="127.0.0.1")
        self.server_port = tk.StringVar(value="8443")
        self._server_field(row, "Bind address", self.server_host, 18)
        self._server_field(row, "Port", self.server_port, 8)
        self.start_btn = ttk.Button(row, text="Start relay", style="Accent.TButton",
                                    command=self.start_server)
        self.start_btn.pack(side=tk.LEFT, padx=(10, 5), pady=(18, 0))
        self.stop_btn = ttk.Button(row, text="Stop relay", style="Danger.TButton",
                                   command=self.stop_server, state=tk.DISABLED)
        self.stop_btn.pack(side=tk.LEFT, pady=(18, 0))
        self.open_client_btn = ttk.Button(row, text="Open client window",
                                          command=self.open_client_window)
        self.open_client_btn.pack(side=tk.LEFT, padx=(10, 0), pady=(18, 0))

        self.server_status = tk.StringVar(value="Relay stopped")
        ttk.Label(server_card, textvariable=self.server_status, style="Muted.TLabel").pack(
            anchor=tk.W, pady=(12, 3))

        ttk.Label(outer,
            text="Open one client window per participant. Each window connects independently; "
                 "you can run multiple clients from this dashboard.",
            style="Sub.TLabel", wraplength=900).pack(anchor=tk.W, pady=(2, 12))

        security_card = ttk.LabelFrame(outer, text="Security model")
        security_card.pack(fill=tk.BOTH, expand=True)
        ttk.Label(security_card,
            text="• Handshake: RSA key exchange and server self-signature (identity is not pinned)\n"
                 "• Transport: per-client AES-256-EAX session key\n"
                 "• Direct messages: E2EE with recipient RSA public key wrapping a one-use AES key\n"
                 "• Usernames and peer keys: temporary RAM-only state\n"
                 "• Broadcasts: AES-encrypted in transit, but readable by the relay",
            style="Muted.TLabel", justify=tk.LEFT).pack(anchor=tk.W)

    def _server_field(self, parent, label, variable, width):
        box = ttk.Frame(parent)
        box.pack(side=tk.LEFT, padx=(0, 8))
        ttk.Label(box, text=label, style="Muted.TLabel").pack(anchor=tk.W)
        ttk.Entry(box, textvariable=variable, width=width).pack(anchor=tk.W, pady=(4, 0))

    def start_server(self):
        if self.server:
            return
        try:
            host = self.server_host.get().strip()
            port = int(self.server_port.get().strip())
            if not (1 <= port <= 65535):
                raise ValueError
            server = SecureServer(host=host, port=port)
            self.server = server
            self.server_status.set(f"Starting relay on {host}:{port}…")
            self.start_btn.configure(state=tk.DISABLED)
            self.stop_btn.configure(state=tk.NORMAL)

            def run():
                try:
                    server.start()
                    self.after(0, lambda: self.server_status.set("Relay stopped"))
                except Exception as exc:
                    self.after(0, lambda e=str(exc): self.server_failed(e))

            self.server_thread = threading.Thread(target=run, daemon=True)
            self.server_thread.start()
            self.after(250, self._check_server_started)
        except Exception as exc:
            self.server = None
            messagebox.showerror("Relay error", str(exc), parent=self)

    def _check_server_started(self):
        if not self.server:
            return
        if self.server.running:
            self.server_status.set(f"Relay listening on {self.server.host}:{self.server.port} · RAM only")
        elif self.server_thread and self.server_thread.is_alive():
            self.after(250, self._check_server_started)

    def server_failed(self, error):
        self.server = None
        self.start_btn.configure(state=tk.NORMAL)
        self.stop_btn.configure(state=tk.DISABLED)
        self.server_status.set("Relay failed to start")
        messagebox.showerror("Relay error", error, parent=self)

    def open_client_window(self):
        host = self.server_host.get().strip()
        try:
            port = int(self.server_port.get().strip())
            if not (1 <= port <= 65535):
                raise ValueError
        except ValueError:
            messagebox.showerror("Invalid port", "Enter a port between 1 and 65535.", parent=self)
            return

        window = tk.Toplevel(self)
        window.title(f"SecureComm Client · {len(self.client_windows) + 1}")
        window.geometry("1050x820")
        window.minsize(850, 680)
        window.configure(bg=COLORS["bg"])
        panel = ClientPanel(window, host, port, len(self.client_windows) + 1)
        panel.pack(fill=tk.BOTH, expand=True)
        self.client_windows.append((window, panel))

        def close_client_window():
            panel.shutdown()
            try:
                self.client_windows.remove((window, panel))
            except ValueError:
                pass
            window.destroy()

        window.protocol("WM_DELETE_WINDOW", close_client_window)

    def stop_server(self):
        if self.server:
            self.server.stop()
            self.server = None
        self.server_thread = None
        self.server_status.set("Relay stopped")
        self.start_btn.configure(state=tk.NORMAL)
        self.stop_btn.configure(state=tk.DISABLED)

    def close_app(self):
        for window, panel in list(self.client_windows):
            panel.shutdown()
            try:
                window.destroy()
            except tk.TclError:
                pass
        self.client_windows.clear()
        self.stop_server()
        self.destroy()


def main():
    app = SecureCommDashboard()
    app.mainloop()


if __name__ == "__main__":
    main()
import argparse
import importlib
import os
from typing import Optional

from securecomm.network.client import SecureClient
from securecomm.network.server import SecureServer


def run_server(
    host: str,
    port: int,
    db_path: str,
    key_password: Optional[str] = None,
) -> None:
    """Start the multi-threaded SecureServer."""
    server = SecureServer(
        host=host,
        port=port,
        db_path=db_path,
        key_password=key_password,
    )
    server.start()


def run_client(host: str, port: int) -> None:
    """Connect one interactive CLI SecureClient to the server."""
    client = SecureClient(host=host, port=port)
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


def run_gui() -> None:
    """Launch Member 1's local Tkinter GUI demo (renamed to gui_demo.py)."""
    try:
        import gui_demo
    except ImportError:
        print(
            "[!] gui_demo.py not found. Rename Member 1's original main.py "
            "to gui_demo.py if you want to run the local Tkinter demo."
        )
        return
    gui_demo.main()


def _prompt_mode() -> str:
    print("=== SecureComm Launcher ===")
    print("1. Start Server")
    print("2. Start Client (CLI)")
    print("3. Launch GUI Demo (local)")
    choice = input("Select mode (1-3): ").strip()
    return {"1": "server", "2": "client", "3": "gui"}.get(choice, "")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="SecureComm — Unified Server & Multi-Client Launcher"
    )
    parser.add_argument(
        "--mode",
        choices=["server", "client", "gui"],
        help="Run as 'server', 'client', or 'gui' (omit for menu).",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Server bind/connect IP address (default: 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8443,
        help="Server TCP port (default: 8443).",
    )
    parser.add_argument(
        "--db",
        default="users.json",
        help="Path to the users JSON database (server mode only).",
    )
    parser.add_argument(
        "--key-password",
        default=os.environ.get("SERVER_KEY_PASSWORD"),
        help="Password for the server RSA private key (or set SERVER_KEY_PASSWORD).",
    )
    args = parser.parse_args()

    mode = args.mode or _prompt_mode()

    if mode == "server":
        run_server(
            host=args.host,
            port=args.port,
            db_path=args.db,
            key_password=args.key_password,
        )
    elif mode == "client":
        run_client(host=args.host, port=args.port)
    elif mode == "gui":
        run_gui()
    else:
        print("[!] Invalid choice. Use --mode server, --mode client, or --mode gui.")


if __name__ == "__main__":
    main()
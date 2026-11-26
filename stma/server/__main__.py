"""Start the STMA server:  python -m stma.server [--port 5050] [--create-admin NAME]"""

import argparse
import getpass
import sys
import time

from ..common import config
from .server import STMAServer


def main() -> None:
    parser = argparse.ArgumentParser(description="STMA - Summer Training Management server")
    parser.add_argument("--host", default=config.SERVER_BIND_HOST, help="bind address")
    parser.add_argument("--port", type=int, default=config.SERVER_PORT)
    parser.add_argument("--data-dir", default=None, help="folder for DB, storage and keys")
    parser.add_argument("--create-admin", metavar="USERNAME",
                        help="create a Sysadmin account and exit")
    parser.add_argument("--admin-password", help="password for --create-admin (non-interactive)")
    args = parser.parse_args()

    server = STMAServer(args.host, args.port, args.data_dir)

    if args.create_admin:
        pwd = args.admin_password or getpass.getpass(f"Password for sysadmin '{args.create_admin}': ")
        try:
            server.create_sysadmin(args.create_admin, pwd)
        except ValueError as exc:
            sys.exit(f"Error: {exc}")
        print(f"Sysadmin '{args.create_admin}' created.")
        return

    if not server.has_sysadmin():
        print("No Sysadmin account exists yet - let's create one.")
        while True:
            name = input("Sysadmin username [admin]: ").strip() or "admin"
            pwd = getpass.getpass("Password (min 8 chars): ")
            if pwd != getpass.getpass("Repeat password: "):
                print("Passwords do not match.")
                continue
            try:
                server.create_sysadmin(name, pwd)
                break
            except ValueError as exc:
                print(f"Error: {exc}")

    server.start()
    print("=" * 78)
    print(f" STMA server listening on {server.host}:{server.port}")
    print(f" Server RSA key v{server.keys.version}  fingerprint {server.keys.fingerprint}")
    print(f" Data folder: {server.data_dir}")
    print(" Clients must enter this computer's IP address. Press Ctrl+C to stop.")
    print("=" * 78)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nShutting down...")
        server.stop()


if __name__ == "__main__":
    main()

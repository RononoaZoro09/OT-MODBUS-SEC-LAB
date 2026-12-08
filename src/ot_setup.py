"""Initialize private lab state and manage named HMI accounts locally."""

import argparse
import getpass
import os
import re
import secrets
import sqlite3
import warnings

from werkzeug.security import check_password_hash, generate_password_hash

from ot_pki import init_pki, runtime_dir, verify_runtime_dir
from ot_state import Conflict, State, generate_totp_secret
from ot_zone import ASSETS, WORKLOADS

WEB_HOST = os.environ.get("OT_WEB_HOST", "127.0.0.1")
SESSION_KEY = "hmi-session.key"
PASSWORD_METHOD = "scrypt:65536:8:2"
USERNAME = re.compile(r"[a-z][a-z0-9_-]{2,31}", re.ASCII)


def initialize(root):
    old_mask = os.umask(0o077)
    try:
        root.mkdir(mode=0o700, exist_ok=True)
        os.chmod(root, 0o700)
        server_ips = {name: cfg["ip"] for name, cfg in ASSETS.items()}
        init_pki(root, {**server_ips, "HMI-WEB": WEB_HOST}, WORKLOADS)
        key_path = root / SESSION_KEY
        if not key_path.exists():
            with key_path.open("xb") as key:
                key.write(secrets.token_bytes(32))
        state = State.initialize(root)
        # Enroll TOTP for default accounts if they exist and don't have one yet
        for username in ("operator", "engineer", "soc"):
            if state.get_user(username) is not None and not state.get_totp_secret(username):
                secret = generate_totp_secret()
                state.set_totp_secret(username, secret)
                print(f"TOTP secret for {username}: {secret}")
        return state
    finally:
        os.umask(old_mask)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    commands = ap.add_subparsers(dest="command", required=True)
    commands.add_parser("init", help="create a new runtime, TLS identities and ledger")
    user = commands.add_parser("set-user", help="add a user or reset their role and password")
    user.add_argument("username")
    user.add_argument("--role", required=True, choices=("viewer", "operator", "engineer", "soc"))
    user.add_argument("--password", help="non-interactive password (for scripts/containers)")
    disable = commands.add_parser("disable-user", help="disable a user and withdraw active changes")
    disable.add_argument("username")
    totp = commands.add_parser("set-totp", help="enroll TOTP multi-factor authentication for a user")
    totp.add_argument("username")
    totp.add_argument("--secret", help="TOTP secret (base32). If omitted, a random secret is generated.")
    gen = commands.add_parser("gen-code", help="SOC only: generate a temporary MFA code for a user from the terminal")
    gen.add_argument("--target", required=True, help="Target username to receive the temporary code")
    gen.add_argument("--soc", default="soc", help="SOC account username (default: soc)")
    gen.add_argument("--soc-password", required=True, help="SOC account password (authorizes terminal code generation)")
    args = ap.parse_args()

    root = runtime_dir()
    try:
        if args.command == "init":
            initialize(root)
            print(f"Initialized {root}. Add named HMI accounts with set-user before starting the console.")
            return

        if args.command == "gen-code":
            # Terminal code generation is restricted to the SOC role.
            # The SOC password authorizes the request; no network peer check applies locally.
            verify_runtime_dir(root)
            state = State(root)
            soc = state.get_user(args.soc)
            if not soc or not soc["enabled"]:
                ap.exit(1, f"gen-code: SOC account {args.soc!r} not found or disabled.\n")
            if not check_password_hash(soc["password_hash"], args.soc_password):
                state.audit("soc", "code_gen", "denied", args.soc, args.target, "invalid_soc_password")
                ap.exit(1, "gen-code: invalid SOC password.\n")
            try:
                code, code_length = state.generate_temp_code_for_user(
                    args.target, args.soc, "127.0.0.1", 0, local=True
                )
                print(f"Temporary {code_length}-digit code for {args.target}: {code}")
                print("Share it securely with the user. Code expires in 5 minutes.")
            except Conflict as exc:
                ap.exit(1, f"gen-code: {exc}\n")
            return

        if not USERNAME.fullmatch(args.username):
            ap.error("usernames are 3..32 lowercase ASCII letters, digits, underscores or hyphens, starting with a letter")
        verify_runtime_dir(root)
        state = State(root)
        if args.command == "disable-user":
            state.disable_user(args.username)
            print(f"Disabled {args.username}. Active changes and sessions revoked.")
            return
        if args.command == "set-totp":
            secret = args.secret or generate_totp_secret()
            state.set_totp_secret(args.username, secret)
            print(f"TOTP enrolled for {args.username}.")
            print(f"Secret: {secret}")
            print("Add this secret to your authenticator app (Google Authenticator, Authy, etc.).")
            return

        if args.password:
            password = args.password
        else:
            with warnings.catch_warnings():
                warnings.simplefilter("error", getpass.GetPassWarning)
                password = getpass.getpass("New HMI password (14-128 characters): ")
                if not 14 <= len(password) <= 128:
                    ap.error("password length must be 14..128 characters")
                if getpass.getpass("Confirm HMI password: ") != password:
                    ap.error("passwords do not match")
        state.set_user(args.username, args.role, generate_password_hash(password, method=PASSWORD_METHOD))
        # Auto-enroll TOTP for the new account
        totp_secret = generate_totp_secret()
        state.set_totp_secret(args.username, totp_secret)
        print(f"TOTP secret for {args.username}: {totp_secret}")
        print("Add this secret to your authenticator app (Google Authenticator, Authy, etc.).")
        print(f"Account {args.username} has role {args.role}. Prior sessions and active changes revoked.")
    except getpass.GetPassWarning:
        ap.exit(1, "OT lab setup: a terminal with hidden password input is required.\n")
    except (OSError, RuntimeError, ValueError, sqlite3.Error, Conflict, EOFError) as exc:
        ap.exit(1, f"OT lab setup: {exc}\n")


if __name__ == "__main__":
    main()

"""Private SQLite ledger shared by the C1 HMI and PLCs."""

import base64
import hashlib
import hmac
import json
import os
import secrets
import socket
import sqlite3
import stat
import time
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
import base64
import struct


# Fail-safe: forward audit events to an independent audit logger container.
# If the logger is unreachable, events are still written locally; the forward
# is best-effort so a network blip never blocks control operations.
AUDIT_LOGGER_HOST = os.environ.get("OT_AUDIT_LOGGER_HOST", "127.0.0.1")
AUDIT_LOGGER_PORT = int(os.environ.get("OT_AUDIT_LOGGER_PORT", "9900"))
_AUDIT_SOCKET_TIMEOUT = 1.0


def _forward_audit(layer, action, outcome, actor, asset="", detail=""):
    """Send an audit event to the independent audit logger. Best-effort only."""
    try:
        payload = json.dumps({
            "layer": layer,
            "action": action,
            "outcome": outcome,
            "actor": actor,
            "asset": asset,
            "detail": detail,
        }).encode("utf-8") + b"\n"
        with socket.create_connection(
            (AUDIT_LOGGER_HOST, AUDIT_LOGGER_PORT), timeout=_AUDIT_SOCKET_TIMEOUT
        ) as sock:
            sock.sendall(payload)
    except (OSError, ConnectionRefusedError, TimeoutError):
        pass  # Local ledger still has the event; forward is best-effort.


class Conflict(Exception):
    """A state transition was rejected by a business rule."""


_ROLES = ("viewer", "operator", "engineer", "soc")
_ACTIVE = "state IN ('pending', 'approved', 'dispatching')"
_SCHEMA = f"""
CREATE TABLE users (
    username TEXT PRIMARY KEY NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('viewer', 'operator', 'engineer', 'soc')),
    password_hash TEXT NOT NULL,
    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    totp_secret TEXT
);
CREATE TABLE sessions (
    token_hash BLOB PRIMARY KEY NOT NULL,
    username TEXT NOT NULL REFERENCES users(username),
    expires_at REAL NOT NULL
);
CREATE INDEX sessions_user ON sessions(username);
CREATE INDEX sessions_expiry ON sessions(expires_at);
CREATE TABLE changes (
    id INTEGER PRIMARY KEY,
    asset TEXT NOT NULL,
    address INTEGER NOT NULL,
    value INTEGER NOT NULL,
    reason TEXT NOT NULL,
    requested_by TEXT NOT NULL REFERENCES users(username),
    approved_by TEXT REFERENCES users(username) CHECK (approved_by <> requested_by),
    state TEXT NOT NULL CHECK (state IN (
        'pending', 'approved', 'dispatching', 'applied', 'revoked', 'unconfirmed'
    )),
    source_port INTEGER CHECK (source_port BETWEEN 1 AND 65535),
    expires_at REAL NOT NULL,
    created_at REAL NOT NULL
);
CREATE INDEX active_changes ON changes(asset, expires_at) WHERE {_ACTIVE};
CREATE TABLE plc_requests (
    id INTEGER PRIMARY KEY,
    asset_name TEXT NOT NULL,
    ip TEXT NOT NULL,
    zone TEXT NOT NULL CHECK (zone IN ('Z2', 'Z3', 'Z4', 'Z5')),
    label TEXT NOT NULL,
    reason TEXT NOT NULL,
    requested_by TEXT NOT NULL REFERENCES users(username),
    evaluated_by TEXT REFERENCES users(username),
    provisioned_by TEXT REFERENCES users(username),
    validated_by TEXT REFERENCES users(username),
    automated_validated INTEGER NOT NULL CHECK (automated_validated IN (0, 1)),
    state TEXT NOT NULL CHECK (state IN (
        'pending', 'evaluating', 'approved', 'revoked', 'provisioned', 'validating', 'validated', 'active', 'shutdown'
    )),
    notes TEXT,
    writable_address INTEGER,
    writable_min INTEGER,
    writable_max INTEGER,
    is_writable INTEGER NOT NULL DEFAULT 1,
    register_count INTEGER,
    writable_count INTEGER,
    writable_approved INTEGER NOT NULL DEFAULT 0,
    register_definitions TEXT,
    created_at REAL NOT NULL,
    evaluated_at REAL,
    provisioned_at REAL,
    validated_at REAL
);
CREATE INDEX plc_requests_state ON plc_requests(state);
CREATE TABLE setpoints (
    asset TEXT NOT NULL,
    address INTEGER NOT NULL,
    value INTEGER NOT NULL,
    change_id INTEGER NOT NULL REFERENCES changes(id),
    PRIMARY KEY (asset, address)
);
CREATE TABLE events (
    id INTEGER PRIMARY KEY,
    timestamp REAL NOT NULL,
    layer TEXT NOT NULL,
    action TEXT NOT NULL,
    outcome TEXT NOT NULL,
    actor TEXT NOT NULL,
    asset TEXT NOT NULL,
    detail TEXT NOT NULL
);
CREATE TABLE temp_codes (
    username TEXT PRIMARY KEY NOT NULL,
    code TEXT NOT NULL,
    expires_at REAL NOT NULL
);
PRAGMA user_version = 1;
"""


def _state_path(root):
    root = Path(root).absolute()
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise PermissionError("The state directory must be owned by the current user and private.")
    return root / "state.sqlite3"


def _connect(path, mode):
    db = sqlite3.connect(f"{path.as_uri()}?mode={mode}", uri=True, timeout=0.5, isolation_level=None)
    db.row_factory = sqlite3.Row
    return db


def _utc(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat()


def _audit(db, layer, action, outcome, actor, asset="", detail=""):
    db.execute(
        "INSERT INTO events (timestamp, layer, action, outcome, actor, asset, detail) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (time.time(), layer, action, outcome, actor, asset, detail),
    )


def _invalidate_user(db, username):
    db.execute("DELETE FROM sessions WHERE username = ?", (username,))
    affected = db.execute(
        f"SELECT id, asset FROM changes WHERE {_ACTIVE} AND expires_at > ? "
        "AND (requested_by = ? OR approved_by = ?)",
        (time.time(), username, username),
    ).fetchall()
    for row in affected:
        db.execute("UPDATE changes SET state = 'revoked' WHERE id = ?", (row["id"],))
        _audit(db, "local", "revoke", "success", "local-admin", row["asset"],
               f"id={row['id']} account={username!r} reason=account_update")


def _require_role(db, actor, role):
    if db.execute(
        "SELECT 1 FROM users WHERE username = ? AND role = ? AND enabled = 1", (actor, role)
    ).fetchone() is None:
        raise Conflict(f"An enabled {role} account is required.")


def _approved_point(db, change_id, actor, now):
    row = db.execute(
        """SELECT c.id, c.asset, c.address, c.value, c.expires_at FROM changes AS c
        JOIN users AS u ON u.username = c.requested_by
        WHERE c.id = ? AND c.requested_by = ? AND u.enabled = 1 AND u.role = 'operator'
            AND c.state = 'approved' AND c.expires_at > ?""",
        (change_id, actor, now),
    ).fetchone()
    if row is None:
        raise Conflict("No approved, unexpired change for this operator.")
    return row


def _valid_port(port):
    return type(port) is int and 1 <= port <= 65535


def _register_definitions(definitions):
    if definitions is None or definitions == "":
        return []
    if isinstance(definitions, str):
        try:
            definitions = json.loads(definitions)
        except json.JSONDecodeError:
            definitions = [
                {"name": line.split(",", 1)[0].strip(),
                 "unit": line.split(",", 1)[1].strip() if "," in line else ""}
                for line in definitions.splitlines() if line.strip()
            ]
    if not isinstance(definitions, list):
        raise Conflict("Register definitions must be a list.")
    normalized = []
    for item in definitions:
        if not isinstance(item, dict):
            raise Conflict("Each register definition must be an object.")
        name = str(item.get("name", "")).strip()
        unit = str(item.get("unit", "")).strip()
        if not name or len(name) > 64 or len(unit) > 32:
            raise Conflict("Each register needs a name (up to 64 chars) and unit (up to 32 chars).")
        writable = bool(item.get("writable"))
        entry = {"name": name, "unit": unit, "writable": writable}
        for key in ("default", "min", "max"):
            value = item.get(key)
            if value is not None:
                if type(value) is not int or not 0 <= value <= 65535:
                    raise Conflict(f"Register {key} must be an integer from 0 to 65535.")
                entry[key] = value
        if "min" in entry and "max" in entry and entry["min"] > entry["max"]:
            raise Conflict("Register minimum cannot exceed maximum.")
        normalized.append(entry)
    return normalized


def generate_totp_secret(length=16):
    """Generate a random base32-encoded TOTP secret for MFA enrollment."""
    return base64.b32encode(os.urandom(length)).decode("ascii")


def verify_totp(token, secret, window=1):
    """Verify a 6-digit TOTP token against a base32 secret."""
    try:
        key = base64.b32decode(secret.upper() + "=" * ((8 - len(secret)) % 8))
    except Exception:
        return False
    try:
        token_int = int(token)
    except (ValueError, TypeError):
        return False
    if not 0 <= token_int <= 999999:
        return False
    for offset in range(-window, window + 1):
        msg = struct.pack(">q", int(time.time()) // 30 + offset)
        h = hmac.new(key, msg, hashlib.sha1).digest()
        offset_byte = h[-1] & 0x0F
        code = (
            ((h[offset_byte] & 0x7F) << 24)
            | ((h[offset_byte + 1] & 0xFF) << 16)
            | ((h[offset_byte + 2] & 0xFF) << 8)
            | (h[offset_byte + 3] & 0xFF)
        ) % 1000000
        if code == token_int:
            return True
    return False


class State:
    """Open short, independent connections to an initialized state database."""

    def __init__(self, root):
        self._path = _state_path(root)
        info = self._path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise PermissionError("The state database must be a private, owner-owned file.")
        with self._connection(write=True) as db:
            if (db.execute("PRAGMA user_version").fetchone()[0] != 1
                    or db.execute("PRAGMA journal_mode").fetchone()[0] != "wal"):
                raise sqlite3.DatabaseError("The OT state database is not initialized.")
            # Migration: add totp_secret column to users for MFA support.
            cols = [row[1] for row in db.execute("PRAGMA table_info(users)")]
            if "totp_secret" not in cols:
                db.execute("ALTER TABLE users ADD COLUMN totp_secret TEXT")
            # Migration: add temp_codes table for SOC-generated MFA codes.
            tables = [row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")]
            if "temp_codes" not in tables:
                db.execute(
                    """CREATE TABLE temp_codes (
                        username TEXT PRIMARY KEY NOT NULL,
                        code TEXT NOT NULL,
                        expires_at REAL NOT NULL
                    )"""
                )
            # Migration: add plc_requests table for PLC provisioning workflow.
            # Recreate the table if it exists but is missing expected columns
            # (schema evolution during development).
            expected_plc_cols = {
                "id", "asset_name", "ip", "zone", "label", "reason",
                "requested_by", "evaluated_by", "provisioned_by",
                "validated_by", "automated_validated", "state",
                "notes", "created_at", "evaluated_at", "provisioned_at",
                "validated_at", "writable_address", "writable_min",
                "writable_max", "is_writable", "register_count",
                "writable_count", "writable_approved", "register_definitions",
            }
            if "plc_requests" in tables:
                cols = {row[1] for row in db.execute("PRAGMA table_info(plc_requests)")}
                if not expected_plc_cols.issubset(cols):
                    db.execute("DROP TABLE plc_requests")
                    db.execute(
                        """CREATE TABLE plc_requests (
                            id INTEGER PRIMARY KEY,
                            asset_name TEXT NOT NULL,
                            ip TEXT NOT NULL,
                            zone TEXT NOT NULL CHECK (zone IN ('Z2', 'Z3', 'Z4', 'Z5')),
                            label TEXT NOT NULL,
                            reason TEXT NOT NULL,
                            requested_by TEXT NOT NULL REFERENCES users(username),
                            evaluated_by TEXT REFERENCES users(username),
                            provisioned_by TEXT REFERENCES users(username),
                            validated_by TEXT REFERENCES users(username),
                            automated_validated INTEGER NOT NULL CHECK (automated_validated IN (0, 1)),
                            state TEXT NOT NULL CHECK (state IN (
                                'pending', 'evaluating', 'approved', 'revoked', 'provisioned', 'validating', 'validated', 'active', 'shutdown'
                            )),
                            notes TEXT,
                            writable_address INTEGER,
                            writable_min INTEGER,
                            writable_max INTEGER,
                            is_writable INTEGER NOT NULL DEFAULT 1,
                            register_count INTEGER,
                            writable_count INTEGER,
                            writable_approved INTEGER NOT NULL DEFAULT 0,
                            register_definitions TEXT,
                            created_at REAL NOT NULL,
                            evaluated_at REAL,
                            provisioned_at REAL,
                            validated_at REAL
                        )"""
                    )
                    db.execute("CREATE INDEX plc_requests_state ON plc_requests(state)")
            else:
                db.execute(
                    """CREATE TABLE plc_requests (
                        id INTEGER PRIMARY KEY,
                        asset_name TEXT NOT NULL,
                        ip TEXT NOT NULL,
                        zone TEXT NOT NULL CHECK (zone IN ('Z2', 'Z3', 'Z4', 'Z5')),
                        label TEXT NOT NULL,
                        reason TEXT NOT NULL,
                        requested_by TEXT NOT NULL REFERENCES users(username),
                        evaluated_by TEXT REFERENCES users(username),
                        provisioned_by TEXT REFERENCES users(username),
                        validated_by TEXT REFERENCES users(username),
                        automated_validated INTEGER NOT NULL CHECK (automated_validated IN (0, 1)),
                        state TEXT NOT NULL CHECK (state IN (
                            'pending', 'evaluating', 'approved', 'revoked', 'provisioned', 'validating', 'validated', 'active', 'shutdown'
                        )),
                        notes TEXT,
                        writable_address INTEGER,
                        writable_min INTEGER,
                        writable_max INTEGER,
                        is_writable INTEGER NOT NULL DEFAULT 1,
                        register_count INTEGER,
                        writable_count INTEGER,
                        writable_approved INTEGER NOT NULL DEFAULT 0,
                        register_definitions TEXT,
                        created_at REAL NOT NULL,
                        evaluated_at REAL,
                        provisioned_at REAL,
                        validated_at REAL
                    )"""
                )
                db.execute("CREATE INDEX plc_requests_state ON plc_requests(state)")
            # Migration: enroll TOTP for all existing users who don't have one
            for row in db.execute("SELECT username FROM users WHERE enabled = 1").fetchall():
                username = row[0]
                has_totp = db.execute("SELECT totp_secret FROM users WHERE username = ?", (username,)).fetchone()
                if not has_totp or not has_totp[0]:
                    secret = generate_totp_secret()
                    db.execute("UPDATE users SET totp_secret = ? WHERE username = ?", (secret, username))
                    print(f"TOTP secret for {username}: {secret}")

    @classmethod
    def initialize(cls, root):
        """Create the ledger in an existing private directory, or open it unchanged."""
        path = _state_path(root)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            return cls(root)
        os.close(fd)
        with closing(_connect(path, "rw")) as db:
            if db.execute("PRAGMA journal_mode = WAL").fetchone()[0] != "wal":
                raise sqlite3.DatabaseError("Could not enable WAL for the OT state database.")
            db.execute("PRAGMA synchronous = FULL")
            db.executescript(f"BEGIN IMMEDIATE;\n{_SCHEMA}\nCOMMIT;")
        return cls(root)

    @contextmanager
    def _connection(self, *, write=False):
        with closing(_connect(self._path, "rw" if write else "ro")) as db:
            if write:
                db.execute("PRAGMA foreign_keys = ON")
                db.execute("PRAGMA synchronous = FULL")
                db.execute("BEGIN IMMEDIATE")
            with db:
                yield db

    def audit(self, layer, action, outcome, actor, asset="", detail=""):
        with self._connection(write=True) as db:
            _audit(db, layer, action, outcome, actor, asset, detail)
        _forward_audit(layer, action, outcome, actor, asset, detail)

    def events(self, limit=50):
        with self._connection() as db:
            rows = db.execute(
                "SELECT timestamp, layer, action, outcome, actor, asset, detail "
                "FROM events ORDER BY id DESC LIMIT ?", (max(0, limit),)
            ).fetchall()
        return [{**row, "timestamp": _utc(row["timestamp"])} for row in rows]

    def set_user(self, username, role, password_hash, created_by=None):
        if role not in _ROLES:
            raise Conflict("Role must be viewer, operator, engineer, or soc.")
        if not isinstance(username, str) or not username or not isinstance(password_hash, str) or not password_hash:
            raise Conflict("A username and password hash are required.")
        # Engineer-created accounts are limited to operator/viewer to prevent privilege escalation.
        if created_by is not None:
            creator = self.get_user(created_by)
            if creator is None:
                raise Conflict("Creator account does not exist.")
            if creator["role"] == "engineer" and role not in ("operator", "viewer"):
                raise Conflict("Engineers can only create operator or viewer accounts.")
            if creator["role"] not in ("engineer", "soc") and created_by != "init":
                raise Conflict("Only engineers and SOC can create accounts.")
        with self._connection(write=True) as db:
            db.execute(
                """INSERT INTO users (username, role, password_hash, enabled) VALUES (?, ?, ?, 1)
                ON CONFLICT (username) DO UPDATE SET role = excluded.role,
                    password_hash = excluded.password_hash, enabled = 1""",
                (username, role, password_hash),
            )
            _invalidate_user(db, username)
            _audit(db, "local", "set_user", "success", created_by or "local-admin", detail=f"username={username!r} role={role} created_by={created_by}")

    def set_totp_secret(self, username, secret):
        """Store a TOTP secret for MFA enrollment."""
        with self._connection(write=True) as db:
            updated = db.execute(
                "UPDATE users SET totp_secret = ? WHERE username = ? AND enabled = 1",
                (secret, username),
            )
            if updated.rowcount != 1:
                raise Conflict("No enabled account to enroll for MFA.")
            _audit(db, "local", "set_totp", "success", "local-admin", detail=f"username={username!r}")

    def get_totp_secret(self, username):
        """Return the TOTP secret for a user, or None if not enrolled."""
        with self._connection() as db:
            row = db.execute(
                "SELECT totp_secret FROM users WHERE username = ? AND enabled = 1",
                (username,),
            ).fetchone()
        return row["totp_secret"] if row is not None else None

    # --- SOC (Security Operations Center) methods --------------------------

    def is_peer_legitimate(self, source_ip, source_port):
        """Check if a peer requesting SOC-assisted MFA is legitimate.

        Factors checked:
        - Source IP must come from the Z2 SCADA network (10.30.0.0/24).
        - Source port must be a valid ephemeral port (1024-65535).
        - Time must be within business hours (06:00-22:00 UTC).
        - Source port must not be a privileged port (< 1024).
        """
        import ipaddress

        try:
            ip = ipaddress.ip_address(source_ip)
        except ValueError:
            return False, "Invalid source IP address."

        if not ip.is_private:
            return False, "Source IP must be a private (RFC1918) address."

        # Z2 SCADA subnet check.
        z2 = ipaddress.ip_network("10.30.0.0/24")
        if ip not in z2:
            return False, "Source IP must be in Z2 SCADA subnet (10.30.0.0/24)."

        if not (1024 <= source_port <= 65535):
            return False, "Source port must be in ephemeral range (1024-65535)."

        now = time.time()
        hour = time.gmtime(now).tm_hour
        if hour < 6 or hour >= 22:
            return False, "SOC code generation is restricted to business hours (06:00-22:00 UTC)."

        return True, "Peer legitimate."

    def _count_soc_code_gens(self, soc_username, hour_start):
        with self._connection() as db:
            row = db.execute(
                """SELECT count(*) FROM events
                WHERE actor = ? AND action = 'soc_code_gen' AND timestamp >= ?""",
                (soc_username, hour_start),
            ).fetchone()
        return row[0] if row else 0

    def _audit_soc(self, db, action, outcome, actor, asset="", detail=""):
        _audit(db, "soc", action, outcome, actor, asset, detail)

    def generate_temp_code_for_user(self, target_username, requesting_soc,
                                    source_ip, source_port, local=False):
        """Generate a temporary MFA code for another user.

        Peer legitimacy is checked before any code is generated unless local=True
        (terminal/local invocation, already authorized by SOC password).
        Operator accounts get a 6-digit code; engineer accounts get an 8-digit code.
        Returns (code, code_length) or raises Conflict.
        """
        if not local:
            ok, reason = self.is_peer_legitimate(source_ip, source_port)
            if not ok:
                with self._connection(write=True) as db:
                    self._audit_soc(db, "code_gen", "denied", requesting_soc, target_username,
                                   f"peer_illegitimate: {reason}; source_ip={source_ip}; source_port={source_port}")
                raise Conflict(f"Peer not legitimate: {reason}")

        now = time.time()
        hour_start = now - (now % 3600)
        if self._count_soc_code_gens(requesting_soc, hour_start) >= 5:
            with self._connection(write=True) as db:
                self._audit_soc(db, "code_gen", "denied", requesting_soc, target_username,
                               "rate_limited")
            raise Conflict("Rate limit exceeded: max 5 code generations per hour.")

        target = self.get_user(target_username)
        if target is None:
            raise Conflict(f"Target user {target_username!r} does not exist or is disabled.")

        secret = self.get_totp_secret(target_username)
        if not secret:
            raise Conflict(f"Target user {target_username!r} has no TOTP enrolled.")

        # Engineer gets 8 digits, everyone else gets 6.
        code_length = 8 if target["role"] == "engineer" else 6
        import random
        code = random.randint(0, 10**code_length - 1)
        code_str = f"{code:0{code_length}d}"

        # Store the temporary code with a short expiry (5 minutes).
        self._store_temp_code(target_username, code_str, now + 300)

        with self._connection(write=True) as db:
            self._audit_soc(db, "code_gen", "success", requesting_soc, target_username,
                           f"code_length={code_length}; source_ip={source_ip}; source_port={source_port}")
        return code_str, code_length

    def _store_temp_code(self, username, code, expires_at):
        with self._connection(write=True) as db:
            db.execute(
                """CREATE TABLE IF NOT EXISTS temp_codes (
                    username TEXT PRIMARY KEY NOT NULL,
                    code TEXT NOT NULL,
                    expires_at REAL NOT NULL
                )"""
            )
            db.execute(
                """INSERT INTO temp_codes (username, code, expires_at)
                VALUES (?, ?, ?)
                ON CONFLICT (username) DO UPDATE SET code = excluded.code, expires_at = excluded.expires_at""",
                (username, code, expires_at),
            )

    def verify_temp_code(self, username, code):
        """Verify and consume a temporary SOC-generated code."""
        with self._connection(write=True) as db:
            row = db.execute(
                "SELECT code, expires_at FROM temp_codes WHERE username = ?",
                (username,),
            ).fetchone()
            if row is None:
                return False
            if time.time() > row["expires_at"]:
                db.execute("DELETE FROM temp_codes WHERE username = ?", (username,))
                return False
            if row["code"] != code:
                return False
            db.execute("DELETE FROM temp_codes WHERE username = ?", (username,))
            return True

    def auto_generate_temp_code(self, target_username):
        """System-initiated temporary MFA code for login assistance.

        Unlike generate_temp_code_for_user, this is triggered by the lab
        itself when a user reaches the TOTP challenge, so no SOC peer
        legitimacy check applies. The SOC is notified via audit event and
        the pending-codes panel so they can share the code out-of-band.
        Operator accounts get a 6-digit code; engineer accounts get 8.
        Returns (code, code_length) or raises Conflict.
        """
        target = self.get_user(target_username)
        if target is None:
            raise Conflict(f"Target user {target_username!r} does not exist or is disabled.")

        secret = self.get_totp_secret(target_username)
        if not secret:
            raise Conflict(f"Target user {target_username!r} has no TOTP enrolled.")

        code_length = 8 if target["role"] == "engineer" else 6
        import random
        code = random.randint(0, 10**code_length - 1)
        code_str = f"{code:0{code_length}d}"

        now = time.time()
        self._store_temp_code(target_username, code_str, now + 300)

        with self._connection(write=True) as db:
            self._audit_soc(db, "auto_code_gen", "success", "system", target_username,
                           f"code_length={code_length}; auto_generated_for_login")
        return code_str, code_length

    def get_all_users(self):
        """SOC-only: list all users with their roles and MFA status."""
        with self._connection() as db:
            rows = db.execute(
                "SELECT username, role, enabled, totp_secret IS NOT NULL AS has_mfa "
                "FROM users ORDER BY username"
            ).fetchall()
        return [dict(row) for row in rows]

    def get_pending_temp_codes(self):
        """SOC-only: non-expired temporary MFA codes awaiting sharing.

        Returned so the SOC can see auto-generated login codes and share
        them out-of-band with the requesting operator or engineer.
        """
        now = time.time()
        with self._connection() as db:
            rows = db.execute(
                """SELECT username, code, expires_at
                FROM temp_codes
                WHERE expires_at > ?
                ORDER BY expires_at""",
                (now,),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_detection_alerts(self, limit=50):
        """SOC-only: recent detection alerts from the audit ledger.

        Flags potential anomalies:
        - Denied Modbus requests
        - Denied login attempts
        - SOC code generation events
        """
        with self._connection() as db:
            rows = db.execute(
                """SELECT timestamp, layer, action, outcome, actor, asset, detail
                FROM events
                WHERE outcome = 'denied'
                ORDER BY id DESC LIMIT ?""",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_user(self, username):
        with self._connection() as db:
            row = db.execute(
                "SELECT username, role, password_hash FROM users WHERE username = ? AND enabled = 1",
                (username,),
            ).fetchone()
        return dict(row) if row is not None else None

    def disable_user(self, username, actor=None):
        with self._connection(write=True) as db:
            updated = db.execute("UPDATE users SET enabled = 0 WHERE username = ? AND enabled = 1", (username,))
            if updated.rowcount != 1:
                raise Conflict("No enabled account to disable.")
            _invalidate_user(db, username)
            _audit(db, "local", "disable_user", "success", actor or "local-admin", detail=f"username={username!r}")

    def enable_user(self, username, actor=None):
        """Re-enable a disabled user account. Only SOC can do this."""
        with self._connection(write=True) as db:
            updated = db.execute("UPDATE users SET enabled = 1 WHERE username = ? AND enabled = 0", (username,))
            if updated.rowcount != 1:
                raise Conflict("No disabled account to enable.")
            _audit(db, "local", "enable_user", "success", actor or "local-admin", detail=f"username={username!r}")

    def new_session(self, username, password_hash):
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode()).digest()
        with self._connection(write=True) as db:
            now = time.time()
            db.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
            inserted = db.execute(
                """INSERT INTO sessions (token_hash, username, expires_at)
                SELECT ?, username, ? FROM users WHERE username = ? AND password_hash = ? AND enabled = 1""",
                (token_hash, now + 30 * 60, username, password_hash),
            )
            return token if inserted.rowcount == 1 else None

    def user_for_session(self, token):
        if not isinstance(token, str) or not token:
            return None
        with self._connection() as db:
            row = db.execute(
                """SELECT u.username, u.role FROM sessions AS s JOIN users AS u ON u.username = s.username
                WHERE s.token_hash = ? AND s.expires_at > ? AND u.enabled = 1""",
                (hashlib.sha256(token.encode()).digest(), time.time()),
            ).fetchone()
        return dict(row) if row is not None else None

    def end_session(self, token):
        if isinstance(token, str) and token:
            with self._connection(write=True) as db:
                db.execute("DELETE FROM sessions WHERE token_hash = ?", (hashlib.sha256(token.encode()).digest(),))

    def request_change(self, actor, asset, address, value, reason):
        if not isinstance(asset, str) or not asset or type(address) is not int or type(value) is not int:
            raise Conflict("A change must specify one asset, integer address and integer value.")
        if not isinstance(reason, str):
            raise Conflict("The change reason must be text.")
        with self._connection(write=True) as db:
            _require_role(db, actor, "operator")
            now = time.time()
            if db.execute(
                f"SELECT 1 FROM changes WHERE asset = ? AND {_ACTIVE} AND expires_at > ?",
                (asset, now),
            ).fetchone() is not None:
                raise Conflict("This asset already has an active change.")
            change_id = db.execute(
                """INSERT INTO changes (asset, address, value, reason, requested_by, state, expires_at, created_at)
                VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)""",
                (asset, address, value, reason, actor, now + 30 * 60, now),
            ).lastrowid
            _audit(db, "web", "request", "success", actor, asset, f"id={change_id} address={address} value={value}")
            return change_id

    def approve_change(self, change_id, actor):
        with self._connection(write=True) as db:
            _require_role(db, actor, "engineer")
            now = time.time()
            row = db.execute(
                "SELECT asset, requested_by FROM changes WHERE id = ? AND state = 'pending' AND expires_at > ?",
                (change_id, now),
            ).fetchone()
            if row is None:
                raise Conflict("Change is not pending or has expired.")
            if row["requested_by"] == actor:
                raise Conflict("A different user must approve the change.")
            db.execute(
                "UPDATE changes SET state = 'approved', approved_by = ?, expires_at = ? WHERE id = ?",
                (actor, now + 5 * 60, change_id),
            )
            _audit(db, "web", "approve", "success", actor, row["asset"], f"id={change_id}")

    def revoke_change(self, change_id, actor):
        with self._connection(write=True) as db:
            _require_role(db, actor, "engineer")
            row = db.execute(
                f"SELECT asset FROM changes WHERE id = ? AND {_ACTIVE} AND expires_at > ?",
                (change_id, time.time()),
            ).fetchone()
            if row is None:
                raise Conflict("Change is not active or has expired.")
            db.execute("UPDATE changes SET state = 'revoked' WHERE id = ?", (change_id,))
            _audit(db, "web", "revoke", "success", actor, row["asset"], f"id={change_id}")

    def preview_change(self, change_id, actor):
        with self._connection() as db:
            row = _approved_point(db, change_id, actor, time.time())
        return {key: row[key] for key in ("id", "asset", "address", "value")}

    def dispatch_change(self, change_id, actor, source_port):
        if not _valid_port(source_port):
            raise Conflict("A valid TCP source port is required.")
        with self._connection(write=True) as db:
            now = time.time()
            row = _approved_point(db, change_id, actor, now)
            db.execute(
                "UPDATE changes SET state = 'dispatching', source_port = ?, expires_at = ? WHERE id = ?",
                (source_port, min(row["expires_at"], now + 10), change_id),
            )
            _audit(db, "web", "dispatch", "success", actor, row["asset"], f"id={change_id} port={source_port}")

    def consume_change(self, asset, address, value, source_port, peer):
        """Apply a matching dispatch and its setpoint exactly once in the ledger."""
        if type(address) is not int or type(value) is not int or not _valid_port(source_port):
            return None
        with self._connection(write=True) as db:
            row = db.execute(
                """SELECT id, requested_by, approved_by FROM changes WHERE asset = ? AND address = ? AND value = ?
                AND source_port = ? AND state = 'dispatching' AND expires_at > ?""",
                (asset, address, value, source_port, time.time()),
            ).fetchone()
            if row is None:
                return None
            change_id = row["id"]
            db.execute("UPDATE changes SET state = 'applied' WHERE id = ?", (change_id,))
            db.execute(
                """INSERT INTO setpoints (asset, address, value, change_id) VALUES (?, ?, ?, ?)
                ON CONFLICT (asset, address) DO UPDATE SET value = excluded.value, change_id = excluded.change_id""",
                (asset, address, value, change_id),
            )
            _audit(db, "modbus", "apply", "success", row["requested_by"], asset,
                   f"id={change_id} approver={row['approved_by']!r} address={address} value={value} "
                   f"peer={peer!r} port={source_port}")
            return change_id

    def fail_dispatch(self, change_id, actor):
        with self._connection(write=True) as db:
            row = db.execute(
                "SELECT asset FROM changes WHERE id = ? AND requested_by = ? AND state = 'dispatching'",
                (change_id, actor),
            ).fetchone()
            if row is not None:
                db.execute("UPDATE changes SET state = 'unconfirmed' WHERE id = ?", (change_id,))
                _audit(db, "web", "dispatch_failed", "unconfirmed", actor, row["asset"], f"id={change_id}")

    # --- PLC provisioning workflow -----------------------------------------

    def request_plc(self, actor, asset_name, ip, zone, label, reason,
                    register_count=None, writable_count=None,
                    register_definitions=None):
        """Operator requests a new PLC (pump) be provisioned.

        Creates a pending provisioning request. The operator specifies how many
        registers the PLC should have, how many of those should be writable,
        and the name/measurement system for each register.
        The engineer then evaluates whether the existing infrastructure can absorb
        it and whether the writable request should be approved.
        """
        if zone not in ("Z2", "Z3", "Z4", "Z5"):
            raise Conflict("Zone must be one of Z2, Z3, Z4, Z5.")
        if not all(isinstance(v, str) and v for v in (asset_name, ip, label, reason)):
            raise Conflict("Asset name, IP, zone, label and reason are required.")
        if register_count is not None:
            if not isinstance(register_count, int) or register_count < 1:
                raise Conflict("Register count must be a positive integer.")
        if writable_count is not None:
            if not isinstance(writable_count, int) or writable_count < 0:
                raise Conflict("Writable count must be a non-negative integer.")
            if register_count is not None and writable_count > register_count:
                raise Conflict("Writable count cannot exceed register count.")
        defs = _register_definitions(register_definitions)
        if defs:
            register_count = len(defs)
            writable_count = sum(1 for item in defs if item["writable"])
            register_definitions = json.dumps(defs)
        with self._connection(write=True) as db:
            _require_role(db, actor, "operator")
            now = time.time()
            request_id = db.execute(
                """INSERT INTO plc_requests
                (asset_name, ip, zone, label, reason, requested_by, state,
                automated_validated, register_count, writable_count,
                register_definitions, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 'pending', 0, ?, ?, ?, ?)""",
                (asset_name, ip, zone, label, reason, actor,
                 register_count, writable_count, register_definitions, now),
            ).lastrowid
            _audit(db, "web", "plc_request", "success", actor, asset_name,
                   f"id={request_id} ip={ip} zone={zone} "
                   f"regs={register_count} writable={writable_count}")
            return request_id

    def evaluate_plc(self, request_id, actor, action, notes=None,
                     writable_approved=None):
        """Engineer evaluates a PLC provisioning request.

        action is 'approve' or 'revoke'. Revoking rejects the request
        (e.g. existing PLC has insufficient capacity or unsuitable
        architecture). Approving lets engineering proceed to provisioning.

        writable_approved (if provided) decides whether the operator's
        writable register request is approved:
          - 1: writable fields approved
          - 0: writable request revoked (PLC still approved, but no writable regs)
          - None: leave the writable decision pending
        """
        if action not in ("approve", "revoke"):
            raise Conflict("Action must be 'approve' or 'revoke'.")
        if writable_approved is not None and writable_approved not in (0, 1):
            raise Conflict("writable_approved must be 0 or 1.")
        with self._connection(write=True) as db:
            _require_role(db, actor, "engineer")
            now = time.time()
            row = db.execute(
                "SELECT state, asset_name FROM plc_requests WHERE id = ? AND state = 'pending'",
                (request_id,),
            ).fetchone()
            if row is None:
                raise Conflict("PLC request is not pending or has already been evaluated.")
            new_state = "approved" if action == "approve" else "revoked"
            updates = ["state = ?", "evaluated_by = ?", "evaluated_at = ?", "notes = ?"]
            params = [new_state, actor, now, notes]
            if writable_approved is not None:
                updates.append("writable_approved = ?")
                params.append(writable_approved)
            params.append(request_id)
            db.execute(
                f"UPDATE plc_requests SET {', '.join(updates)} WHERE id = ?",
                params,
            )
            _audit(db, "web", f"plc_{action}", "success", actor, row["asset_name"],
                   f"id={request_id} writable_approved={writable_approved}")
            return new_state

    def provision_plc(self, request_id, actor, notes=None,
                      writable_address=None, writable_count=None,
                      register_definitions=None):
        """Engineer installs, configures, tests and integrates the new PLC.

        Moves an approved request to provisioned. The engineer enters
        everything related to the new PLC into the platform here, including
        the register configuration: how many registers total and how many
        are writable (if writable was approved at evaluation), plus the
        name/measurement system for each register.
        """
        if writable_address is not None:
            if not isinstance(writable_address, int) or writable_address < 1:
                raise Conflict("Register address must be a positive integer.")
        if writable_count is not None:
            if not isinstance(writable_count, int) or writable_count < 0:
                raise Conflict("Writable count must be a non-negative integer.")
        defs = _register_definitions(register_definitions)
        if defs and any(item.get("default") is None for item in defs):
            raise Conflict("Each register needs a default value before provisioning.")
        with self._connection(write=True) as db:
            _require_role(db, actor, "engineer")
            now = time.time()
            row = db.execute(
                "SELECT state, writable_approved FROM plc_requests WHERE id = ? AND state = 'approved'",
                (request_id,),
            ).fetchone()
            if row is None:
                raise Conflict("PLC request is not approved for provisioning.")
            if defs:
                if not row["writable_approved"]:
                    for item in defs:
                        item["writable"] = False
                writable_indexes = [i + 1 for i, item in enumerate(defs) if item["writable"]]
                writable_address = writable_indexes[0] if writable_indexes else 1
                writable_count = len(writable_indexes)
                register_definitions = json.dumps(defs)
            # If writable was not approved at evaluation, force writable_count to 0
            effective_writable = writable_count if row["writable_approved"] else 0
            db.execute(
                """UPDATE plc_requests SET state = 'provisioned',
                provisioned_by = ?, provisioned_at = ?, notes = ?,
                register_count = COALESCE(?, register_count),
                writable_address = ?, writable_count = ?,
                register_definitions = ? WHERE id = ?""",
                (actor, now, notes, len(defs) or None, writable_address or 1,
                 effective_writable, register_definitions, request_id),
            )
            _audit(db, "web", "plc_provision", "success", actor, "plc",
                   f"id={request_id} addr={writable_address or 1} "
                   f"writable_count={effective_writable}")

    def validate_plc(self, request_id, actor, automated=True):
        """Operations (and automated checks) validate the new PLC before it
        takes control. Requires both an operations sign-off and an automated
        validation to mark the PLC active.
        """
        with self._connection(write=True) as db:
            _require_role(db, actor, "operator")
            now = time.time()
            row = db.execute(
                "SELECT state, automated_validated FROM plc_requests WHERE id = ? AND state = 'provisioned'",
                (request_id,),
            ).fetchone()
            if row is None:
                raise Conflict("PLC request is not provisioned and ready for validation.")
            if automated:
                db.execute(
                    """UPDATE plc_requests SET state = 'validated',
                    automated_validated = 1, validated_by = ?, validated_at = ?
                    WHERE id = ?""",
                    (actor, now, request_id),
                )
                _audit(db, "web", "plc_validate", "success", actor, "plc",
                       f"id={request_id} automated=1")
                return "validated"
            # Non-automated path: operations manual sign-off moves to validated.
            db.execute(
                "UPDATE plc_requests SET state = 'validated', validated_by = ?, validated_at = ? WHERE id = ?",
                (actor, now, request_id),
            )
            _audit(db, "web", "plc_validate", "success", actor, "plc", f"id={request_id}")
            return "validated"

    def activate_plc(self, request_id, actor):
        """Finalize a validated PLC so it takes control. Requires both
        automated validation and operations sign-off to have completed.
        Returns the request row so the caller can register the asset.
        """
        with self._connection(write=True) as db:
            _require_role(db, actor, "engineer")
            now = time.time()
            row = db.execute(
                """SELECT id, asset_name, ip, zone, label, reason, requested_by,
                evaluated_by, provisioned_by, validated_by, automated_validated,
                state, notes, writable_address, writable_count,
                register_definitions, created_at, evaluated_at, provisioned_at, validated_at
                FROM plc_requests WHERE id = ? AND state = 'validated'""",
                (request_id,),
            ).fetchone()
            if row is None:
                raise Conflict("PLC request is not validated and ready for activation.")
            if not row["automated_validated"]:
                raise Conflict("Automated validation must pass before a PLC can be activated.")
            result = dict(row)
            result["state"] = "active"
            db.execute(
                "UPDATE plc_requests SET state = 'active' WHERE id = ?", (request_id,),
            )
            _audit(db, "web", "plc_activate", "success", actor, "plc", f"id={request_id}")
            return result

    def shutdown_plc(self, request_id, actor):
        """Engineer shuts down an active PLC, removing it from service.

        Only an active PLC can be shut down. The request row is marked
        'shutdown' and the PLC is removed from the running ASSETS/WRITABLE
        maps by the HMI route.
        """
        with self._connection(write=True) as db:
            _require_role(db, actor, "engineer")
            row = db.execute(
                "SELECT state FROM plc_requests WHERE id = ? AND state = 'active'",
                (request_id,),
            ).fetchone()
            if row is None:
                raise Conflict("PLC is not active or has already been shut down.")
            db.execute(
                "UPDATE plc_requests SET state = 'shutdown' WHERE id = ?", (request_id,)
            )
            _audit(db, "web", "plc_shutdown", "success", actor, "plc", f"id={request_id}")
            return True

    def enable_plc(self, request_id, actor):
        """Engineer reactivates a shut down PLC.

        Only a shutdown PLC can be enabled. The request row is marked
        'active' and the PLC is restored in the running ASSETS/WRITABLE
        maps by the HMI route.
        """
        with self._connection(write=True) as db:
            _require_role(db, actor, "engineer")
            row = db.execute(
                "SELECT state FROM plc_requests WHERE id = ? AND state = 'shutdown'",
                (request_id,),
            ).fetchone()
            if row is None:
                raise Conflict("PLC is not shut down or does not exist.")
            db.execute(
                "UPDATE plc_requests SET state = 'active' WHERE id = ?", (request_id,)
            )
            _audit(db, "web", "plc_enable", "success", actor, "plc", f"id={request_id}")
            return True

    def get_plc_requests(self, limit=30):
        with self._connection() as db:
            rows = db.execute(
                """SELECT id, asset_name, ip, zone, label, reason, requested_by,
                evaluated_by, provisioned_by, validated_by, automated_validated,
                state, notes, writable_address, writable_count,
                is_writable, register_count, register_definitions,
                created_at, evaluated_at, provisioned_at, validated_at
                FROM plc_requests ORDER BY id DESC LIMIT ?""",
                (max(0, limit),),
            ).fetchall()
        return [
            {**row, "created_at": _utc(row["created_at"]),
             "evaluated_at": _utc(row["evaluated_at"]) if row["evaluated_at"] else None,
             "provisioned_at": _utc(row["provisioned_at"]) if row["provisioned_at"] else None,
             "validated_at": _utc(row["validated_at"]) if row["validated_at"] else None}
            for row in rows
        ]

    def get_active_plcs(self):
        """Return all active PLC requests for shutdown/enable selection."""
        with self._connection() as db:
            rows = db.execute(
                """SELECT id, asset_name, ip, zone, label, reason, requested_by,
                writable_address, writable_count, register_definitions,
                state, created_at, validated_at
                FROM plc_requests WHERE state = 'active'
                ORDER BY created_at DESC""",
            ).fetchall()
        return [dict(row) for row in rows]

    def get_shutdown_plcs(self):
        """Return all shutdown PLC requests for enable selection."""
        with self._connection() as db:
            rows = db.execute(
                """SELECT id, asset_name, ip, zone, label, reason, requested_by,
                writable_address, writable_count, register_definitions,
                state, created_at, validated_at
                FROM plc_requests WHERE state = 'shutdown'
                ORDER BY created_at DESC""",
            ).fetchall()
        return [dict(row) for row in rows]

    def get_plc_request(self, request_id):
        with self._connection() as db:
            row = db.execute(
                """SELECT id, asset_name, ip, zone, label, reason, requested_by,
                evaluated_by, provisioned_by, validated_by, automated_validated,
                state, notes, writable_address, writable_count,
                register_definitions, is_writable, writable_approved,
                created_at, evaluated_at, provisioned_at, validated_at
                FROM plc_requests WHERE id = ?""",
                (request_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def current_setpoint(self, asset, address):
        with self._connection() as db:
            row = db.execute(
                "SELECT value FROM setpoints WHERE asset = ? AND address = ?", (asset, address)
            ).fetchone()
        return row["value"] if row is not None else None

    def changes(self, username=None, limit=30):
        with self._connection() as db:
            rows = db.execute(
                f"""SELECT id, asset, address, value, reason, requested_by, approved_by,
                    CASE WHEN {_ACTIVE} AND expires_at <= ? THEN 'expired' ELSE state END AS state,
                    expires_at, created_at FROM changes
                WHERE (? IS NULL OR requested_by = ?) ORDER BY id DESC LIMIT ?""",
                (time.time(), username, username, max(0, limit)),
            ).fetchall()
        return [
            {**row, "expires_at": _utc(row["expires_at"]), "created_at": _utc(row["created_at"])}
            for row in rows
        ]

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


_ROLES = ("viewer", "operator", "engineer")
_ACTIVE = "state IN ('pending', 'approved', 'dispatching')"
_SCHEMA = f"""
CREATE TABLE users (
    username TEXT PRIMARY KEY NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('viewer', 'operator', 'engineer')),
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
        with self._connection() as db:
            if (db.execute("PRAGMA user_version").fetchone()[0] != 1
                    or db.execute("PRAGMA journal_mode").fetchone()[0] != "wal"):
                raise sqlite3.DatabaseError("The OT state database is not initialized.")
            # Migration: add totp_secret column to users for MFA support.
            cols = [row[1] for row in db.execute("PRAGMA table_info(users)")]
            if "totp_secret" not in cols:
                db.execute("ALTER TABLE users ADD COLUMN totp_secret TEXT")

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

    def set_user(self, username, role, password_hash):
        if role not in _ROLES:
            raise Conflict("Role must be viewer, operator, or engineer.")
        if not isinstance(username, str) or not username or not isinstance(password_hash, str) or not password_hash:
            raise Conflict("A username and password hash are required.")
        with self._connection(write=True) as db:
            db.execute(
                """INSERT INTO users (username, role, password_hash, enabled) VALUES (?, ?, ?, 1)
                ON CONFLICT (username) DO UPDATE SET role = excluded.role,
                    password_hash = excluded.password_hash, enabled = 1""",
                (username, role, password_hash),
            )
            _invalidate_user(db, username)
            _audit(db, "local", "set_user", "success", "local-admin", detail=f"username={username!r} role={role}")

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

    def get_user(self, username):
        with self._connection() as db:
            row = db.execute(
                "SELECT username, role, password_hash FROM users WHERE username = ? AND enabled = 1",
                (username,),
            ).fetchone()
        return dict(row) if row is not None else None

    def disable_user(self, username):
        with self._connection(write=True) as db:
            updated = db.execute("UPDATE users SET enabled = 0 WHERE username = ? AND enabled = 1", (username,))
            if updated.rowcount != 1:
                raise Conflict("No enabled account to disable.")
            _invalidate_user(db, username)
            _audit(db, "local", "disable_user", "success", "local-admin", detail=f"username={username!r}")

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

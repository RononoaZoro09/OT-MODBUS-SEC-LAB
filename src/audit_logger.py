"""Independent audit logger: receives audit events over TCP and stores them
in a separate SQLite database. Simulates off-device, tamper-resistant audit
storage that no single compromised service can alter or delete.
"""

import asyncio
import json
import os
import sqlite3
import sys
import time
from pathlib import Path


AUDIT_DB = "/audit/audit.sqlite3"
LISTEN_PORT = 9900


def init_db(path):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    db = sqlite3.connect(path)
    db.execute(
        """CREATE TABLE IF NOT EXISTS audit_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            received_at REAL NOT NULL,
            layer TEXT NOT NULL,
            action TEXT NOT NULL,
            outcome TEXT NOT NULL,
            actor TEXT NOT NULL,
            asset TEXT NOT NULL,
            detail TEXT NOT NULL,
            source_host TEXT NOT NULL
        )"""
    )
    db.execute("CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events(received_at)")
    db.execute("CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_events(actor)")
    db.commit()
    db.close()


async def handle_client(reader, writer):
    addr = writer.get_extra_info("peername")
    source_host = addr[0] if addr else "unknown"
    db = sqlite3.connect(AUDIT_DB)
    try:
        while True:
            line = await reader.readline()
            if not line:
                break
            try:
                event = json.loads(line.decode("utf-8").strip())
            except (json.JSONDecodeError, UnicodeDecodeError):
                continue
            db.execute(
                """INSERT INTO audit_events
                (received_at, layer, action, outcome, actor, asset, detail, source_host)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    time.time(),
                    event.get("layer", ""),
                    event.get("action", ""),
                    event.get("outcome", ""),
                    event.get("actor", ""),
                    event.get("asset", ""),
                    event.get("detail", ""),
                    source_host,
                ),
            )
            db.commit()
    except (ConnectionResetError, BrokenPipeError, asyncio.IncompleteReadError):
        pass
    finally:
        db.close()
        writer.close()


async def main():
    init_db(AUDIT_DB)
    server = await asyncio.start_server(handle_client, "0.0.0.0", LISTEN_PORT)
    print(f"Audit logger listening on port {LISTEN_PORT}", flush=True)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())

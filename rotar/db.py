"""Diario de Rotar (SQLite). Dueño: Nicolás.

Guarda incidentes y pasos. NUNCA guarda secretos: solo huellas.
"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path("rotar.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents (
  id           INTEGER PRIMARY KEY,
  secret_name  TEXT NOT NULL,
  fingerprint  TEXT NOT NULL,
  source       TEXT NOT NULL,
  leaked_at    TEXT NOT NULL,
  detected_at  TEXT NOT NULL,
  revoked_at   TEXT,
  status       TEXT NOT NULL,
  exposure_s   REAL
);
CREATE TABLE IF NOT EXISTS steps (
  id           INTEGER PRIMARY KEY,
  incident_id  INTEGER REFERENCES incidents(id),
  ts           TEXT NOT NULL,
  step         TEXT NOT NULL,
  ok           INTEGER NOT NULL,
  detail       TEXT
);
"""

STATES = [
    "DETECTED", "IDENTIFIED", "NEW_CREATED", "CONSUMERS_UPDATED",
    "DEPLOYED", "VERIFIED", "OLD_REVOKED", "CLOSED",
    "ROLLING_BACK", "ROLLED_BACK", "FAILED",
]


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def connect(path: Path = DB_PATH) -> sqlite3.Connection:
    con = sqlite3.connect(path)
    con.row_factory = sqlite3.Row
    con.executescript(SCHEMA)
    return con


def create_incident(con, secret_name: str, fingerprint: str, source: dict, leaked_at: str) -> int:
    cur = con.execute(
        "INSERT INTO incidents (secret_name, fingerprint, source, leaked_at, detected_at, status)"
        " VALUES (?, ?, ?, ?, ?, 'DETECTED')",
        (secret_name, fingerprint, json.dumps(source), leaked_at, now()),
    )
    con.commit()
    return cur.lastrowid


def add_step(con, incident_id: int, step: str, ok: bool, detail: dict | None = None) -> None:
    con.execute(
        "INSERT INTO steps (incident_id, ts, step, ok, detail) VALUES (?, ?, ?, ?, ?)",
        (incident_id, now(), step, int(ok), json.dumps(detail or {})),
    )
    con.commit()


def set_status(con, incident_id: int, status: str) -> None:
    assert status in STATES, status
    con.execute("UPDATE incidents SET status = ? WHERE id = ?", (status, incident_id))
    if status == "OLD_REVOKED":
        con.execute(
            "UPDATE incidents SET revoked_at = ?, exposure_s ="
            " (julianday(?) - julianday(leaked_at)) * 86400.0 WHERE id = ?",
            (now(), now(), incident_id),
        )
    con.commit()

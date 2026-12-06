"""Capa de persistencia SQLite (rotar.db) para incidentes y pasos."""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator

from rotar.plugins import sanitize_detail

STATUS_DETECTED = "DETECTED"
STATUS_IDENTIFIED = "IDENTIFIED"
STATUS_NEW_CREATED = "NEW_CREATED"
STATUS_CONSUMERS_UPDATED = "CONSUMERS_UPDATED"
STATUS_DEPLOYED = "DEPLOYED"
STATUS_VERIFIED = "VERIFIED"
STATUS_OLD_REVOKED = "OLD_REVOKED"
STATUS_CLOSED = "CLOSED"
STATUS_ROLLING_BACK = "ROLLING_BACK"
STATUS_ROLLED_BACK = "ROLLED_BACK"

NORMAL_FLOW = (
    STATUS_DETECTED,
    STATUS_IDENTIFIED,
    STATUS_NEW_CREATED,
    STATUS_CONSUMERS_UPDATED,
    STATUS_DEPLOYED,
    STATUS_VERIFIED,
    STATUS_OLD_REVOKED,
    STATUS_CLOSED,
)

TERMINAL_STATUSES = frozenset({STATUS_CLOSED, STATUS_ROLLED_BACK})
ROLLBACK_TRIGGER_STATUSES = frozenset({
    STATUS_NEW_CREATED,
    STATUS_CONSUMERS_UPDATED,
    STATUS_DEPLOYED,
    STATUS_VERIFIED,
    STATUS_ROLLING_BACK,
})

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS incidents (
    id          INTEGER PRIMARY KEY,
    secret_name TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    source      TEXT NOT NULL,
    leaked_at   TEXT NOT NULL,
    detected_at TEXT NOT NULL,
    revoked_at  TEXT,
    status      TEXT NOT NULL,
    exposure_s  REAL
);

CREATE TABLE IF NOT EXISTS steps (
    id          INTEGER PRIMARY KEY,
    incident_id INTEGER REFERENCES incidents(id),
    ts          TEXT NOT NULL,
    step        TEXT NOT NULL,
    ok          INTEGER NOT NULL,
    detail      TEXT
);

CREATE INDEX IF NOT EXISTS idx_steps_incident_id ON steps(incident_id, id);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);
"""


def resolve_db_path(db_path: str | Path | None = None) -> Path:
    """Resuelve la ruta de rotar.db respetando ROTAR_DB si no se pasa explícitamente."""
    if db_path is not None:
        return Path(db_path)
    return Path(os.environ.get("ROTAR_DB", "rotar.db"))


def utc_now_iso() -> str:
    """Timestamp UTC ISO-8601 con sufijo Z."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_iso(ts: str) -> datetime:
    """Parsea un timestamp ISO-8601 (con o sin Z) a datetime con timezone UTC."""
    normalized = ts.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def compute_exposure_s(leaked_at: str, end_at: str | None = None) -> float:
    """Calcula la ventana de exposición en segundos (end_at - leaked_at)."""
    start = parse_iso(leaked_at)
    end = parse_iso(end_at) if end_at else datetime.now(timezone.utc)
    return max(0.0, round((end - start).total_seconds(), 3))


def get_connection(db_path: str | Path | None = None) -> sqlite3.Connection:
    """Abre una conexión SQLite configurada para concurrencia entre detector, orquestador y dashboard."""
    path = resolve_db_path(db_path)
    if path.parent and not path.parent.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


@contextmanager
def _open_db(db_path: str | Path | None = None) -> Iterator[sqlite3.Connection]:
    conn = get_connection(db_path)
    try:
        yield conn
    finally:
        conn.close()


def init_db(db_path: str | Path | None = None) -> Path:
    """Inicializa las tablas incidents y steps si no existen."""
    path = resolve_db_path(db_path)
    with _open_db(path) as conn:
        conn.executescript(SCHEMA_SQL)
        conn.commit()
    return path


def _serialize_json(payload: Any, known_secrets: Iterable[str] = ()) -> str:
    cleaned = sanitize_detail(payload, known_secrets=known_secrets)
    return json.dumps(cleaned, ensure_ascii=False, sort_keys=True)


def _deserialize_json(raw: str | None) -> Any:
    if not raw:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return raw


def create_incident(
    secret_name: str,
    fingerprint: str,
    source: dict[str, Any] | str,
    leaked_at: str,
    detected_at: str | None = None,
    status: str = STATUS_DETECTED,
    db_path: str | Path | None = None,
    known_secrets: Iterable[str] = (),
) -> int:
    """Crea un incidente nuevo en rotar.db y registra su paso inicial."""
    init_db(db_path)
    detected = detected_at or utc_now_iso()
    source_json = source if isinstance(source, str) else _serialize_json(source, known_secrets)

    with _open_db(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO incidents (
                secret_name, fingerprint, source, leaked_at, detected_at,
                revoked_at, status, exposure_s
            ) VALUES (?, ?, ?, ?, ?, NULL, ?, NULL)
            """,
            (secret_name, fingerprint, source_json, leaked_at, detected, status),
        )
        incident_id = int(cursor.lastrowid)
        conn.execute(
            """
            INSERT INTO steps (incident_id, ts, step, ok, detail)
            VALUES (?, ?, ?, 1, ?)
            """,
            (
                incident_id,
                detected,
                status,
                _serialize_json({"fingerprint": fingerprint[:12]}, known_secrets),
            ),
        )
        conn.commit()
    return incident_id


def record_step(
    incident_id: int,
    step: str,
    ok: bool | int,
    detail: dict[str, Any] | str | None = None,
    ts: str | None = None,
    db_path: str | Path | None = None,
    known_secrets: Iterable[str] = (),
) -> int:
    """Registra un paso en la tabla steps (sanitizando cualquier secreto)."""
    init_db(db_path)
    step_ts = ts or utc_now_iso()
    ok_int = 1 if ok else 0
    if detail is None:
        detail_json = None
    elif isinstance(detail, str):
        detail_json = _serialize_json({"message": detail}, known_secrets)
    else:
        detail_json = _serialize_json(detail, known_secrets)

    with _open_db(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO steps (incident_id, ts, step, ok, detail)
            VALUES (?, ?, ?, ?, ?)
            """,
            (incident_id, step_ts, step, ok_int, detail_json),
        )
        conn.commit()
        return int(cursor.lastrowid)


def update_incident_status(
    incident_id: int,
    status: str,
    revoked_at: str | None = None,
    exposure_s: float | None = None,
    db_path: str | Path | None = None,
) -> None:
    """Actualiza el estado del incidente y opcionalmente revoked_at y exposure_s."""
    init_db(db_path)
    with _open_db(db_path) as conn:
        if revoked_at is not None or exposure_s is not None:
            conn.execute(
                """
                UPDATE incidents
                SET status = ?,
                    revoked_at = COALESCE(?, revoked_at),
                    exposure_s = COALESCE(?, exposure_s)
                WHERE id = ?
                """,
                (status, revoked_at, exposure_s, incident_id),
            )
        else:
            conn.execute(
                "UPDATE incidents SET status = ? WHERE id = ?",
                (status, incident_id),
            )
        conn.commit()


def _row_to_incident(row: sqlite3.Row) -> dict[str, Any]:
    item = dict(row)
    item["source"] = _deserialize_json(item.get("source"))
    return item


def _row_to_step(row: sqlite3.Row) -> dict[str, Any]:
    item = dict(row)
    item["ok"] = bool(item["ok"])
    item["detail"] = _deserialize_json(item.get("detail"))
    return item


def get_steps(incident_id: int, db_path: str | Path | None = None) -> list[dict[str, Any]]:
    """Devuelve todos los pasos de un incidente ordenados cronológicamente."""
    init_db(db_path)
    with _open_db(db_path) as conn:
        rows = conn.execute(
            "SELECT id, incident_id, ts, step, ok, detail FROM steps WHERE incident_id = ? ORDER BY id ASC",
            (incident_id,),
        ).fetchall()
    return [_row_to_step(row) for row in rows]


def get_incident(incident_id: int, db_path: str | Path | None = None) -> dict[str, Any] | None:
    """Obtiene un incidente por id junto con su lista de pasos."""
    init_db(db_path)
    with _open_db(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM incidents WHERE id = ?",
            (incident_id,),
        ).fetchone()
    if row is None:
        return None
    incident = _row_to_incident(row)
    incident["steps"] = get_steps(incident_id, db_path=db_path)
    return incident


def list_incidents(db_path: str | Path | None = None) -> list[dict[str, Any]]:
    """Lista los incidentes del más nuevo al más viejo."""
    init_db(db_path)
    with _open_db(db_path) as conn:
        rows = conn.execute("SELECT * FROM incidents ORDER BY id DESC").fetchall()
    return [_row_to_incident(row) for row in rows]


def get_live_incident(db_path: str | Path | None = None) -> dict[str, Any] | None:
    """Devuelve el incidente en curso más reciente con exposure_s calculado hasta ahora."""
    init_db(db_path)
    placeholders = ",".join("?" for _ in TERMINAL_STATUSES)
    with _open_db(db_path) as conn:
        row = conn.execute(
            f"SELECT * FROM incidents WHERE status NOT IN ({placeholders}) ORDER BY id DESC LIMIT 1",
            tuple(TERMINAL_STATUSES),
        ).fetchone()
    if row is None:
        return None
    incident = _row_to_incident(row)
    incident["exposure_s"] = compute_exposure_s(incident["leaked_at"])
    incident["steps"] = get_steps(incident["id"], db_path=db_path)
    return incident


def get_resumable_incidents(db_path: str | Path | None = None) -> list[dict[str, Any]]:
    """Devuelve incidentes interrumpidos que no llegaron a un estado terminal."""
    init_db(db_path)
    placeholders = ",".join("?" for _ in TERMINAL_STATUSES)
    with _open_db(db_path) as conn:
        rows = conn.execute(
            f"SELECT * FROM incidents WHERE status NOT IN ({placeholders}) ORDER BY id ASC",
            tuple(TERMINAL_STATUSES),
        ).fetchall()
    result = []
    for row in rows:
        inc = _row_to_incident(row)
        inc["steps"] = get_steps(inc["id"], db_path=db_path)
        result.append(inc)
    return result


# --- Compatibilidad con la API original (la usan dashboard/app.py y report.py) ---
# El núcleo nuevo renombró connect() -> get_connection() y STATES -> STATUS_*.
# Estos alias mantienen funcionando el código escrito contra la API anterior.
STATES = [*NORMAL_FLOW, STATUS_ROLLING_BACK, STATUS_ROLLED_BACK]
DB_PATH = resolve_db_path()


def connect(db_path: str | Path | None = None) -> sqlite3.Connection:
    """Alias de get_connection() que además crea el esquema si no existe."""
    init_db(db_path)
    return get_connection(db_path)

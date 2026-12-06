"""Dashboard de Rotar. Dueño: Joaquín.

Expone el estado de rotar.db para la demo. Nunca expone secretos, solo huellas.
"""
from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, JSONResponse

from rotar import db
from rotar.report import MARCOS, draft

app = FastAPI(title="Rotar Dashboard", docs_url=None, redoc_url=None)
HERE = Path(__file__).resolve().parent


def _db_path() -> Path:
    return Path(os.environ.get("ROTAR_DB", str(db.DB_PATH)))


def _connect() -> sqlite3.Connection:
    return db.connect(_db_path())


def _parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _exposure(incident: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    leaked = _parse_ts(incident["leaked_at"])
    revoked = _parse_ts(incident["revoked_at"])
    end = revoked or _now()
    seconds = max((end - leaked).total_seconds(), 0.0) if leaked else None
    fixed = revoked is not None or incident["status"] in {"CLOSED", "ROLLED_BACK", "FAILED"}
    stored = incident["exposure_s"]
    # Prefer stored final value when present; otherwise compute live.
    display_seconds = float(stored) if stored is not None else seconds
    return {
        "exposure_seconds": display_seconds,
        "exposure_ms": int(display_seconds * 1000) if display_seconds is not None else None,
        "running": (not fixed) and leaked is not None and stored is None,
        "leaked_at": incident["leaked_at"],
        "revoked_at": incident["revoked_at"],
    }


def _row_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {k: row[k] for k in row.keys()}


def _incident_payload(row: sqlite3.Row) -> dict[str, Any]:
    data = _row_dict(row)
    source = {}
    try:
        source = json.loads(data.get("source") or "{}")
    except json.JSONDecodeError:
        source = {"raw": data.get("source")}
    data["source"] = source
    data["fingerprint"] = (data.get("fingerprint") or "")[:12]   # la db guarda el sha256 completo; se sirve solo la huella corta
    data["exposure"] = _exposure(row)
    return data


def _steps_for(con: sqlite3.Connection, incident_id: int) -> list[dict[str, Any]]:
    rows = con.execute(
        "SELECT id, incident_id, ts, step, ok, detail FROM steps WHERE incident_id = ? ORDER BY ts, id",
        (incident_id,),
    ).fetchall()
    steps: list[dict[str, Any]] = []
    prev: datetime | None = None
    for row in rows:
        item = _row_dict(row)
        try:
            item["detail"] = json.loads(item.get("detail") or "{}")
        except json.JSONDecodeError:
            item["detail"] = {"raw": item.get("detail")}
        ts = _parse_ts(item.get("ts"))
        item["latency_ms"] = int((ts - prev).total_seconds() * 1000) if ts and prev else None
        prev = ts
        steps.append(item)
    return steps


def _consumer_status(steps: list[dict[str, Any]], incident_status: str) -> dict[str, Any]:
    updated = None
    count = None
    for step in steps:
        if step["step"] == "CONSUMERS_UPDATED":
            updated = bool(step["ok"])
            detail = step.get("detail") or {}
            if isinstance(detail, dict):
                count = detail.get("n")
    if updated is None:
        # infer from overall state progression
        progressed = incident_status in {
            "CONSUMERS_UPDATED", "DEPLOYED", "VERIFIED", "OLD_REVOKED", "CLOSED"
        }
        failed_after_update = incident_status in {"ROLLING_BACK", "ROLLED_BACK", "FAILED"} and any(
            s["step"] == "CONSUMERS_UPDATED" and s["ok"] for s in steps
        )
        updated = progressed or failed_after_update
    state = "actualizados" if updated else "pendientes"
    if incident_status in {"ROLLING_BACK", "ROLLED_BACK"} and updated:
        state = "rollback"
    return {"state": state, "updated": bool(updated), "count": count}


def _select_live_incident(con: sqlite3.Connection) -> sqlite3.Row | None:
    row = con.execute(
        """
        SELECT * FROM incidents
        ORDER BY CASE WHEN status NOT IN ('CLOSED', 'ROLLED_BACK', 'FAILED') THEN 0 ELSE 1 END,
                 id DESC
        LIMIT 1
        """
    ).fetchone()
    return row


@app.get("/")
def index() -> FileResponse:
    return FileResponse(HERE / "index.html")


@app.get("/incidents")
def list_incidents() -> JSONResponse:
    con = _connect()
    try:
        rows = con.execute("SELECT * FROM incidents ORDER BY id DESC").fetchall()
        return JSONResponse([_incident_payload(r) for r in rows])
    finally:
        con.close()


@app.get("/incidents/{incident_id}")
def get_incident(incident_id: int) -> JSONResponse:
    con = _connect()
    try:
        row = con.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Incidente no encontrado")
        payload = _incident_payload(row)
        payload["steps"] = _steps_for(con, incident_id)
        payload["consumers"] = _consumer_status(payload["steps"], payload["status"])
        return JSONResponse(payload)
    finally:
        con.close()


@app.get("/live")
def live() -> JSONResponse:
    con = _connect()
    try:
        row = _select_live_incident(con)
        if row is None:
            return JSONResponse(
                {
                    "active": None,
                    "steps": [],
                    "consumers": {"state": "sin datos", "updated": False, "count": None},
                    "server_time": _now().isoformat(),
                    "states": db.STATES,
                }
            )
        incident = _incident_payload(row)
        steps = _steps_for(con, row["id"])
        return JSONResponse(
            {
                "active": incident,
                "steps": steps,
                "consumers": _consumer_status(steps, incident["status"]),
                "server_time": _now().isoformat(),
                "states": db.STATES,
            }
        )
    finally:
        con.close()


@app.get("/incidents/{incident_id}/report")
def incident_report(incident_id: int, marco: str = Query("chile")) -> JSONResponse:
    if marco not in MARCOS:
        raise HTTPException(status_code=400, detail=f"Marco inválido. Usa: {', '.join(MARCOS)}")
    con = _connect()
    try:
        row = con.execute("SELECT id FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Incidente no encontrado")
        return JSONResponse(
            {
                "incident_id": incident_id,
                "marco": marco,
                "marco_nombre": MARCOS[marco]["nombre"],
                "markdown": draft(con, incident_id, marco),
            }
        )
    finally:
        con.close()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("dashboard.app:app", host="127.0.0.1", port=8800, reload=False)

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

import subprocess
import sys
import threading
import urllib.request

import yaml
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


# --- Control de la demo -------------------------------------------------------
# Botones para correr la demo frente al jurado. Solo se activan con
# ROTAR_DEMO_CONTROLS=1 y el dashboard escucha en 127.0.0.1 por defecto.
# Ningún endpoint devuelve secretos: solo booleanos y el usuario activo.

REPO = HERE.parent
DEMO_SECRET = os.environ.get("ROTAR_DEMO_SECRET", "db_tienda")
APP_HEALTH_URL = os.environ.get("ROTAR_DEMO_APP_URL", "http://localhost:8000/health")
_demo_lock = threading.Lock()
_demo: dict[str, Any] = {"proc": None, "last_exit": None, "action": None}


def _demo_enabled() -> bool:
    return os.environ.get("ROTAR_DEMO_CONTROLS") == "1"


def _require_demo() -> None:
    if not _demo_enabled():
        raise HTTPException(status_code=403, detail="Controles de demo apagados (ROTAR_DEMO_CONTROLS=1 para activarlos)")


def _read_env_file(path: Path) -> dict[str, str]:
    vals: dict[str, str] = {}
    for line in path.read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            vals[k.strip()] = v.strip()
    return vals


def _demo_cfg() -> dict[str, Any]:
    cfg = yaml.safe_load((REPO / "rotar.yaml").read_text())
    return next(s for s in cfg["secrets"] if s["name"] == DEMO_SECRET)


def _leaked() -> dict[str, str]:
    """La clave que "se filtra" en la demo: la del .env.example (pública a propósito)."""
    vals = _read_env_file(REPO / "demo" / "app" / ".env.example")
    return {"user": vals["DB_USER"], "password": vals["DB_PASSWORD"]}


def _leaked_key_works() -> bool | None:
    import psycopg

    conn = _demo_cfg()["connection"]
    leak = _leaked()
    try:
        with psycopg.connect(host=conn["host"], port=conn["port"], dbname=conn["database"],
                             user=leak["user"], password=leak["password"], connect_timeout=2,
                             application_name="rotar-demo-atacante"):
            return True
    except psycopg.OperationalError as exc:
        return False if "password authentication failed" in str(exc) or "not permitted to log in" in str(exc) else None


def _app_health() -> dict[str, Any]:
    try:
        with urllib.request.urlopen(APP_HEALTH_URL, timeout=2) as resp:
            body = json.loads(resp.read().decode() or "{}")
            return {"ok": resp.status == 200, "user": body.get("user")}
    except Exception:
        return {"ok": False, "user": None}


def _busy() -> bool:
    proc = _demo["proc"]
    if proc is not None and proc.poll() is not None:
        _demo["last_exit"] = proc.returncode
        _demo["proc"] = None
    return _demo["proc"] is not None


@app.get("/demo/status")
def demo_status() -> JSONResponse:
    enabled = _demo_enabled()
    data: dict[str, Any] = {"enabled": enabled}
    if enabled:
        with _demo_lock:
            busy = _busy()
            data.update(busy=busy, action=_demo["action"] if busy else None, last_exit=_demo["last_exit"])
        data["app"] = _app_health()
        data["leaked_key_works"] = _leaked_key_works()
    return JSONResponse(data)


@app.post("/demo/rotate")
def demo_rotate() -> JSONResponse:
    _require_demo()
    with _demo_lock:
        if _busy():
            raise HTTPException(status_code=409, detail="Ya hay una rotación en curso")
        cmd = [sys.executable, "-m", "rotar", "rotate", DEMO_SECRET, "--db", str(_db_path())]
        _demo["proc"] = subprocess.Popen(cmd, cwd=REPO, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        _demo["action"] = "rotate"
    return JSONResponse({"started": True})


@app.post("/demo/reset")
def demo_reset() -> JSONResponse:
    """Deja la demo como al principio: app_blue activo con la clave filtrada, app_green sin login."""
    _require_demo()
    import psycopg
    from psycopg import sql

    from rotar.updaters.env_file import EnvFileUpdater

    with _demo_lock:
        if _busy():
            raise HTTPException(status_code=409, detail="Espera a que termine la rotación en curso")
        cfg = _demo_cfg()
        conn = cfg["connection"]
        admin_pw = os.environ.get(conn.get("admin_password_env", "PG_ADMIN_PASSWORD"))
        if not admin_pw:
            raise HTTPException(status_code=400, detail=f"Falta la variable {conn.get('admin_password_env')}")
        leak = _leaked()
        other = "app_green" if leak["user"] == "app_blue" else "app_blue"
        with psycopg.connect(host=conn["host"], port=conn["port"], dbname=conn["database"],
                             user=conn["admin_user"], password=admin_pw, autocommit=True,
                             application_name="rotar") as con:
            con.execute(sql.SQL("ALTER ROLE {} LOGIN PASSWORD {}").format(
                sql.Identifier(leak["user"]), sql.Literal(leak["password"])))
            con.execute(sql.SQL("ALTER ROLE {} NOLOGIN").format(sql.Identifier(other)))
            for role in (leak["user"], other):
                con.execute(sql.SQL("COMMENT ON ROLE {} IS NULL").format(sql.Identifier(role)))
            con.execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = %s", (other,))
        for consumer in cfg.get("consumers", []):
            if consumer.get("type") == "env_file" and consumer.get("enabled", True):
                EnvFileUpdater(str(REPO / consumer["path"]), consumer["keys"]).write(
                    {"id": leak["user"], "secret": leak["password"], "meta": {}})
        _demo["last_exit"] = None
    return JSONResponse({"reset": True})


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("dashboard.app:app", host="127.0.0.1", port=8800, reload=False)

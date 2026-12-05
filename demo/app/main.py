"""App "tienda" de la demo. Dueño: Martín.

Lee DB_USER y DB_PASSWORD de /config/.env y los RE-LEE sola cuando el archivo cambia
(recarga en caliente). Así Rotar cambia la credencial sin reiniciar nada: cero caída.

Endpoints:
  GET /health     -> {"db": "ok", "user": "app_green"} o 503
  GET /productos  -> lista de productos (tráfico "real" para el benchmark)
"""
from __future__ import annotations

import os
import threading
from pathlib import Path

import psycopg
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from psycopg_pool import ConnectionPool

ENV_PATH = Path(os.environ.get("ENV_PATH", "/config/.env"))
DB_HOST = os.environ.get("DB_HOST", "db")
DB_NAME = os.environ.get("DB_NAME", "tienda")

app = FastAPI(title="tienda-demo")
_lock = threading.Lock()
_state = {"mtime": None, "pool": None, "user": None, "fail": False}


def _read_env() -> dict[str, str]:
    vals = {}
    for line in ENV_PATH.read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            vals[k.strip()] = v.strip()
    return vals


def _pool() -> ConnectionPool:
    """Devuelve el pool actual; si el .env cambió, crea uno nuevo con la credencial nueva."""
    mtime = ENV_PATH.stat().st_mtime
    with _lock:
        if mtime != _state["mtime"]:
            vals = _read_env()
            conninfo = (f"host={DB_HOST} dbname={DB_NAME} user={vals['DB_USER']} "
                        f"password={vals['DB_PASSWORD']} connect_timeout=3")
            new_pool = ConnectionPool(conninfo, min_size=1, max_size=5, open=True)
            old_pool = _state["pool"]
            _state.update(mtime=mtime, pool=new_pool, user=vals["DB_USER"],
                          fail=vals.get("FAIL_HEALTH") == "1")
            if old_pool is not None:
                old_pool.close()  # las conexiones viejas se cierran después del cambio
        return _state["pool"]


@app.get("/health")
def health():
    try:
        pool = _pool()
        if _state["fail"]:
            return JSONResponse({"db": "forced_failure", "user": _state["user"]}, status_code=503)
        with pool.connection() as con:
            con.execute("SELECT 1")
        return {"db": "ok", "user": _state["user"]}
    except (psycopg.Error, OSError, KeyError) as exc:
        return JSONResponse({"db": "error", "detail": type(exc).__name__}, status_code=503)


@app.get("/productos")
def productos():
    try:
        with _pool().connection() as con:
            rows = con.execute("SELECT id, nombre, precio FROM productos ORDER BY id").fetchall()
        return [{"id": r[0], "nombre": r[1], "precio": r[2]} for r in rows]
    except (psycopg.Error, OSError, KeyError) as exc:
        return JSONResponse({"error": type(exc).__name__}, status_code=503)

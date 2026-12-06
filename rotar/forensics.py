"""Evidencia forense desde el log de Postgres: quién usó la clave filtrada y quién la sigue intentando.

Requiere log_connections=on y log_line_prefix='%m %h %u %a ' (ver demo/docker-compose.yml).
Nunca maneja secretos: solo roles, IPs y marcas de tiempo.
"""
from __future__ import annotations

import re
import subprocess
from datetime import datetime, timezone

_LINE = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?) \S+ (\S*) (\S*) (\S*) (\w+):\s+(.*)$")
OWN_APP = "rotar"   # application_name de las sondas propias de Rotar (validate): no cuentan como uso externo


def read_log(cmd: list[str]) -> list[str]:
    """Ejecuta el comando de logs (docker logs escribe en stderr: se juntan ambos flujos)."""
    run = subprocess.run(cmd, capture_output=True, text=True)
    return (run.stdout + "\n" + run.stderr).splitlines()


def _parse(line: str):
    m = _LINE.match(line)
    if not m:
        return None
    ts = datetime.fromisoformat(m.group(1)).replace(tzinfo=timezone.utc)
    app, msg = m.group(4), m.group(6)
    # en "connection authorized" el prefijo %a aún sale [unknown]: Postgres lo informa dentro del mensaje
    named = re.search(r"application_name=(\S+)", msg)
    if named:
        app = named.group(1)
    return ts, m.group(2), m.group(3), app, msg


def used_during_window(lines, role, trusted_ips, start: datetime, end: datetime) -> list[dict]:
    """Conexiones autorizadas del rol filtrado desde IPs no confiables entre start y end."""
    trusted = set(trusted_ips or [])
    hits = []
    for line in lines:
        p = _parse(line)
        if not p:
            continue
        ts, ip, user, app, msg = p
        if app == OWN_APP or user != role or not msg.startswith("connection authorized"):
            continue
        if not ip or ip == "[local]" or ip in trusted or not (start <= ts <= end):
            continue
        hits.append({"ts": ts.isoformat(), "ip": ip})
    return hits


def trap_hits(lines, role, after: datetime) -> dict[str, int]:
    """Intentos fallidos con el rol revocado después de `after`: {ip: intentos}."""
    out: dict[str, int] = {}
    for line in lines:
        p = _parse(line)
        if not p:
            continue
        ts, ip, user, app, msg = p
        if app == OWN_APP or ts < after or not ip:
            continue
        failed = f'password authentication failed for user "{role}"' in msg
        blocked = f'role "{role}" is not permitted to log in' in msg
        if failed or blocked:
            out[ip] = out.get(ip, 0) + 1
    return out

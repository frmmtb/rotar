"""Borrador de reporte regulatorio desde rotar.db. Dueño: Joaquín.

Es un BORRADOR para revisión humana: nunca se envía solo, y la empresa decide
si el incidente es reportable. No incluye secretos, solo huellas.

Plazos (verificados el 5-dic-2026):
  chile -> Ley 21.663 art. 9: alerta temprana 3 h, actualización 72 h, informe final 15 días
  nis2  -> UE: alerta temprana 24 h, notificación 72 h, informe final 1 mes
  sec   -> EE.UU. Form 8-K Item 1.05: 4 días hábiles desde que se determina que es material
"""
from __future__ import annotations

import json

MARCOS = {
    "chile": {"nombre": "Ley 21.663 (Chile)", "plazos": "alerta temprana 3 h · actualización 72 h · informe final 15 días"},
    "nis2": {"nombre": "NIS2 (Unión Europea)", "plazos": "alerta temprana 24 h · notificación 72 h · informe final 1 mes"},
    "sec": {"nombre": "SEC Form 8-K Item 1.05 (EE.UU.)", "plazos": "4 días hábiles desde la determinación de materialidad"},
}


def _segundos(valor: float) -> str:
    texto = f"{valor:.2f}" if valor < 10 else f"{valor:.0f}"
    return texto.replace(".", ",") + " s"


def draft(con, incident_id: int, marco: str = "chile") -> str:
    inc = con.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
    steps = con.execute("SELECT ts, step, ok FROM steps WHERE incident_id = ? ORDER BY ts", (incident_id,)).fetchall()
    m = MARCOS[marco]
    src = json.loads(inc["source"])
    forense = {r["step"]: json.loads(r["detail"] or "{}") for r in
               con.execute("SELECT step, detail FROM steps WHERE incident_id = ? AND step IN ('FORENSICS','TRAP') ORDER BY id", (incident_id,))}
    lines = [
        f"# Borrador de reporte de incidente — {m['nombre']}",
        f"Plazos: {m['plazos']}",
        "",
        "> Borrador generado por Rotar para revisión humana. No enviar sin revisar.",
        "",
        f"- Credencial afectada: `{inc['secret_name']}` (huella `{inc['fingerprint'][:12]}`)",
        f"- Origen de la exposición: commit `{src.get('commit', '?')}`, archivo `{src.get('file', '?')}`",
        f"- Filtrada: {inc['leaked_at']} · Detectada: {inc['detected_at']} · Revocada: {inc['revoked_at'] or 'pendiente'}",
        f"- Ventana de exposición: {_segundos(inc['exposure_s'])}" if inc["exposure_s"] is not None else "- Ventana de exposición: pendiente",
        f"- Estado: {inc['status']}",
        "",
        *([f"- Conexiones externas durante la exposición: {forense['FORENSICS'].get('external_connections', 0)}"]
          if "FORENSICS" in forense else []),
        *[f"- Intentos posteriores con la clave revocada: {n} desde {ip}" for ip, n in forense.get("TRAP", {}).get("attempts", {}).items()],
        "",
        "## Medidas de mitigación (cronología)",
        *[f"- {s['ts']} · {s['step']} · {'ok' if s['ok'] else 'falló'}" for s in steps],
    ]
    return "\n".join(lines)

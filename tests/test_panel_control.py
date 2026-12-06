"""Controles de demo del dashboard: apagados por defecto y sin secretos en las respuestas."""
from __future__ import annotations

from fastapi.testclient import TestClient


def _client(tmp_path, monkeypatch, enabled: bool):
    monkeypatch.setenv("ROTAR_DB", str(tmp_path / "rotar.db"))
    if enabled:
        monkeypatch.setenv("ROTAR_DEMO_CONTROLS", "1")
    else:
        monkeypatch.delenv("ROTAR_DEMO_CONTROLS", raising=False)
    import dashboard.app as dash
    return TestClient(dash.app), dash


def test_controles_apagados_por_defecto(tmp_path, monkeypatch):
    client, _ = _client(tmp_path, monkeypatch, enabled=False)
    assert client.get("/demo/status").json() == {"enabled": False}
    assert client.post("/demo/rotate").status_code == 403
    assert client.post("/demo/reset").status_code == 403


def test_status_no_expone_secretos(tmp_path, monkeypatch):
    client, dash = _client(tmp_path, monkeypatch, enabled=True)
    monkeypatch.setattr(dash, "_leaked_key_works", lambda: True)
    monkeypatch.setattr(dash, "_app_health", lambda: {"ok": True, "user": "app_blue"})
    data = client.get("/demo/status").json()
    assert data["enabled"] is True and data["leaked_key_works"] is True and data["busy"] is False
    assert dash._leaked()["password"] not in str(data)


def test_rotate_no_corre_dos_veces(tmp_path, monkeypatch):
    client, dash = _client(tmp_path, monkeypatch, enabled=True)

    class Proc:
        returncode = None
        def poll(self):
            return None

    lanzados = []
    monkeypatch.setattr(dash.subprocess, "Popen", lambda *a, **k: lanzados.append(a) or Proc())
    assert client.post("/demo/rotate").status_code == 200
    assert client.post("/demo/rotate").status_code == 409
    assert len(lanzados) == 1
    dash._demo["proc"] = None

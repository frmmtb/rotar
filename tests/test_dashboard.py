from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from rotar import db


def make_client(tmp_path: Path, monkeypatch):
    db_path = tmp_path / "rotar.db"
    monkeypatch.setenv("ROTAR_DB", str(db_path))
    # Import after env var set so module-level constants don't matter; app reads env on request.
    from dashboard.app import app

    con = db.connect(db_path)
    return TestClient(app), con, db_path


def seed_incident(con, *, status="DETECTED", leaked_at="2026-12-05T10:00:00+00:00", detected_at="2026-12-05T10:00:05+00:00",
                  revoked_at=None, exposure_s=None, source=None, secret_name="db_tienda", fingerprint="fp1234567890"):
    cur = con.execute(
        """
        INSERT INTO incidents (secret_name, fingerprint, source, leaked_at, detected_at, revoked_at, status, exposure_s)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            secret_name,
            fingerprint,
            json.dumps(source or {"commit": "abc123", "file": "config.py"}),
            leaked_at,
            detected_at,
            revoked_at,
            status,
            exposure_s,
        ),
    )
    con.commit()
    return int(cur.lastrowid)


def add_step(con, incident_id, ts, step, ok, detail=None):
    con.execute(
        "INSERT INTO steps (incident_id, ts, step, ok, detail) VALUES (?, ?, ?, ?, ?)",
        (incident_id, ts, step, int(ok), json.dumps(detail or {})),
    )
    con.commit()


def assert_no_secrets(payload: str, secrets: list[str]):
    lowered = payload.lower()
    for secret in secrets:
        assert secret not in payload
        assert secret.lower() not in lowered
    # should not expose common secret field names/values
    assert '"secret"' not in lowered
    assert "db_password" not in lowered


def test_empty_dashboard(tmp_path, monkeypatch):
    client, con, _ = make_client(tmp_path, monkeypatch)
    try:
        r = client.get("/")
        assert r.status_code == 200
        assert "Ventana de exposición" in r.text
        assert "rotar.db" in r.text

        r = client.get("/incidents")
        assert r.status_code == 200
        assert r.json() == []

        r = client.get("/live")
        assert r.status_code == 200
        data = r.json()
        assert data["active"] is None
        assert data["steps"] == []
        assert data["consumers"]["state"] == "sin datos"
    finally:
        con.close()


def test_incident_endpoints_and_no_secret_leak(tmp_path, monkeypatch):
    secret = "SuperSecreto-REAL-123!"
    client, con, _ = make_client(tmp_path, monkeypatch)
    try:
        incident_id = seed_incident(con, status="CLOSED", revoked_at="2026-12-05T10:00:15+00:00", exposure_s=10.0,
                                    source={"commit": "abc123def456", "file": "demo/app.py"})
        add_step(con, incident_id, "2026-12-05T10:00:05+00:00", "DETECTED", True, {"source": "watch"})
        add_step(con, incident_id, "2026-12-05T10:00:07+00:00", "NEW_CREATED", True, {"id": "app_green"})
        add_step(con, incident_id, "2026-12-05T10:00:09+00:00", "CONSUMERS_UPDATED", True, {"n": 2})
        add_step(con, incident_id, "2026-12-05T10:00:11+00:00", "DEPLOYED", True, {})
        add_step(con, incident_id, "2026-12-05T10:00:13+00:00", "VERIFIED", True, {})
        add_step(con, incident_id, "2026-12-05T10:00:15+00:00", "OLD_REVOKED", True, {"id": "app_blue"})

        r = client.get("/incidents")
        assert r.status_code == 200
        items = r.json()
        assert len(items) == 1
        assert items[0]["id"] == incident_id
        assert items[0]["fingerprint"] == "fp1234567890"
        assert items[0]["exposure"]["exposure_seconds"] == 10.0
        assert items[0]["exposure"]["running"] is False
        assert_no_secrets(r.text, [secret])

        r = client.get(f"/incidents/{incident_id}")
        assert r.status_code == 200
        detail = r.json()
        assert detail["status"] == "CLOSED"
        assert len(detail["steps"]) == 6
        assert detail["steps"][1]["latency_ms"] == 2000
        assert detail["consumers"]["updated"] is True
        assert detail["consumers"]["count"] == 2
        assert_no_secrets(r.text, [secret])

        r = client.get("/live")
        assert r.status_code == 200
        live = r.json()
        assert live["active"]["id"] == incident_id
        assert live["consumers"]["state"] == "actualizados"
        assert "CLOSED" in live["states"]
        assert_no_secrets(r.text, [secret])
    finally:
        con.close()


def test_live_running_incident_and_report(tmp_path, monkeypatch):
    secret = "password=NO_DEBE_SALIR"
    client, con, _ = make_client(tmp_path, monkeypatch)
    try:
        incident_id = seed_incident(con, status="DEPLOYED", revoked_at=None, exposure_s=None,
                                    leaked_at="2099-01-01T00:00:00+00:00", detected_at="2099-01-01T00:00:02+00:00")
        add_step(con, incident_id, "2099-01-01T00:00:02+00:00", "DETECTED", True, {})
        add_step(con, incident_id, "2099-01-01T00:00:03+00:00", "NEW_CREATED", True, {"id": "app_green"})
        add_step(con, incident_id, "2099-01-01T00:00:04+00:00", "CONSUMERS_UPDATED", True, {"n": 1})
        add_step(con, incident_id, "2099-01-01T00:00:05+00:00", "DEPLOYED", True, {})

        r = client.get("/live")
        assert r.status_code == 200
        live = r.json()
        assert live["active"]["id"] == incident_id
        assert live["active"]["exposure"]["running"] is True
        assert live["active"]["exposure"]["exposure_ms"] is not None
        assert live["consumers"]["updated"] is True
        assert_no_secrets(r.text, [secret])

        r = client.get(f"/incidents/{incident_id}/report?marco=chile")
        assert r.status_code == 200
        report = r.json()
        assert report["marco"] == "chile"
        assert "Ley 21.663" in report["markdown"]
        assert "fp1234567890" in report["markdown"]
        assert_no_secrets(r.text, [secret])

        r = client.get(f"/incidents/{incident_id}/report?marco=nis2")
        assert r.status_code == 200
        assert "NIS2" in r.json()["markdown"]

        r = client.get(f"/incidents/{incident_id}/report?marco=sec")
        assert r.status_code == 200
        assert "SEC" in r.json()["markdown"]

        r = client.get(f"/incidents/{incident_id}/report?marco=nope")
        assert r.status_code == 400
    finally:
        con.close()


def test_missing_incident_returns_404(tmp_path, monkeypatch):
    client, con, _ = make_client(tmp_path, monkeypatch)
    try:
        assert client.get("/incidents/999").status_code == 404
        assert client.get("/incidents/999/report?marco=chile").status_code == 404
    finally:
        con.close()


def test_huella_se_sirve_y_se_reporta_solo_con_12_caracteres():
    from rotar.report import draft
    full = "ab" * 32
    from dashboard.app import _incident_payload
    import sqlite3
    c = sqlite3.connect(":memory:"); c.row_factory = sqlite3.Row
    c.executescript("CREATE TABLE incidents (id INTEGER, secret_name TEXT, fingerprint TEXT, source TEXT, leaked_at TEXT, detected_at TEXT, revoked_at TEXT, status TEXT, exposure_s REAL);"
                    "CREATE TABLE steps (id INTEGER PRIMARY KEY, incident_id INT, ts TEXT, step TEXT, ok INT, detail TEXT);")
    c.execute("INSERT INTO incidents VALUES (1,'db',?,'{}','2026-12-06T00:00:00Z','2026-12-06T00:00:01Z',NULL,'DETECTED',NULL)", (full,))
    row = c.execute("SELECT * FROM incidents").fetchone()
    assert _incident_payload(row)["fingerprint"] == full[:12]
    md = draft(c, 1, "chile")
    assert full not in md and full[:12] in md

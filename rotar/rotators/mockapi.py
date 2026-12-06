"""Rotador para la API de prueba (demo/mockapi). Dueño: Martín.

Segunda credencial para la demo: crea una key nueva en el mockapi, verifica
que funciona, y revoca la vieja. El "id" es el identificador de la key; el
"secret" solo vive en memoria (nunca se loguea ni se guarda).
"""
from __future__ import annotations

import json
from pathlib import Path

import requests

from ..plugins import Credential


class MockApiRotator:
    def __init__(self, base_url: str, state_file: str):
        self.base_url = base_url.rstrip("/")
        self.state_file = Path(state_file)

    def _load_id(self) -> str:
        if self.state_file.exists():
            data = json.loads(self.state_file.read_text())
            return data.get("id", "")
        return ""

    def _save_id(self, key_id: str) -> None:
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        self.state_file.write_text(json.dumps({"id": key_id}) + "\n")

    def _meta(self) -> dict:
        return {"base_url": self.base_url}

    # -- interfaz Rotator -------------------------------------------------
    def current(self) -> Credential:
        # El secreto no se persiste; solo el id (para saber cuál revocar).
        return {"id": self._load_id(), "secret": "", "meta": self._meta()}

    def create(self) -> Credential:
        self._prev_id = self._load_id()  # por si hay rollback: discard() lo restaura
        r = requests.post(f"{self.base_url}/keys", timeout=5)
        r.raise_for_status()
        data = r.json()
        cred = {"id": data["id"], "secret": data["secret"], "meta": self._meta()}
        self._save_id(cred["id"])
        return cred

    def validate(self, c: Credential) -> bool:
        try:
            r = requests.get(f"{self.base_url}/health", headers={"X-Rotar-Key": c["secret"]}, timeout=5)
            body = r.json()
            # Soporta dos formas: la demo simple (ok/id) y la forma user/db.
            if r.status_code != 200:
                return False
            if body.get("ok") is True:
                return body.get("id") == c["id"]
            return body.get("db") == "ok" and body.get("user") == c["id"]
        except (requests.RequestException, ValueError):
            return False

    def revoke(self, c: Credential) -> None:
        if not c["id"]:
            return
        requests.delete(f"{self.base_url}/keys/{c['id']}", timeout=5)

    def discard(self, c: Credential) -> None:
        # Rollback: la nueva no se usará. Se elimina y el estado vuelve a apuntar
        # a la key vieja, para que current() no quede mirando una key borrada.
        self.revoke(c)
        prev = getattr(self, "_prev_id", "")
        if prev:
            self._save_id(prev)


def build_rotator(secret_cfg: dict) -> MockApiRotator:
    """Fábrica que usa el orquestador (misma convención que postgres.py)."""
    return MockApiRotator(**secret_cfg["connection"])

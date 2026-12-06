"""Verificación. Dueño: Martín.

La app tiene que responder 200 con db=ok usando el usuario esperado.
"""
from __future__ import annotations

import time

import requests

from .plugins import Credential


class HttpHealth:
    def __init__(self, url: str, timeout_s: int = 30):
        self.url, self.timeout_s = url, timeout_s

    def check(self, c: Credential) -> bool:
        deadline = time.time() + self.timeout_s
        while time.time() < deadline:
            try:
                # Se pasan key/user como query params: la app demo los ignora,
                # y el mockapi los usa para validar la credencial.
                r = requests.get(self.url, params={"key": c.get("secret", ""), "user": c.get("id", "")}, timeout=2)
                body = r.json()
                if r.status_code == 200 and body.get("db") == "ok" and body.get("user") == c["id"]:
                    return True
            except (requests.RequestException, ValueError):
                pass
            time.sleep(0.5)
        return False

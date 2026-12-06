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
                # La credencial va en headers, NUNCA en la URL: los servidores web
                # registran la URL completa en sus logs de acceso. La app demo los
                # ignora; el mockapi los usa para validar la key.
                r = requests.get(self.url, timeout=2,
                                 headers={"X-Rotar-Key": c.get("secret", ""), "X-Rotar-User": c.get("id", "")})
                body = r.json()
                if r.status_code == 200 and body.get("db") == "ok" and body.get("user") == c["id"]:
                    return True
            except (requests.RequestException, ValueError):
                pass
            time.sleep(0.5)
        return False


def build_health_checker(health_cfg: dict) -> HttpHealth:
    """Fábrica que usa el orquestador (convención en CONTRACT.md)."""
    return HttpHealth(
        health_cfg.get("url", "http://localhost:8000/health"),
        int(health_cfg.get("timeout_s", 30)),
    )

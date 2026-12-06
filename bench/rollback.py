"""Benchmark de rollback: inyecta un fallo en cada etapa y revisa que todo quede como estaba.

Resultado esperado de Rotar: 100% de corridas consistentes
(app sana con la clave vieja y la credencial nueva desactivada).

Uso: python -m bench.rollback --repeticiones 10
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import requests

from bench.run import APP, ENV_FILE, PG, admin, reset
from rotar.deploy import HotReloadDeployer
from rotar.health import HttpHealth
from rotar.orchestrator import Orchestrator, SecretBundle
from rotar.rotators.postgres import PostgresRotator
from rotar.updaters.env_file import EnvFileUpdater


class FailingHealth(HttpHealth):
    """Falla la verificación de la credencial nueva (simula una app que no levanta)."""

    def __init__(self, url, new_role):
        super().__init__(url, timeout_s=5)
        self.new_role = new_role

    def check(self, c):
        return False if c["id"] == self.new_role else super().check(c)


class FailingUpdater(EnvFileUpdater):
    """Falla al escribir un segundo consumidor (simula GitHub caído)."""

    def write(self, c):
        raise RuntimeError("consumidor caído (inyectado)")


def consistent() -> bool:
    with admin() as con:
        login = dict(con.execute(
            "SELECT rolname, rolcanlogin FROM pg_roles WHERE rolname IN ('app_blue','app_green')").fetchall())
    r = requests.get(f"{APP}/health", timeout=3)
    return r.status_code == 200 and r.json().get("user") == "app_blue" and login == {"app_blue": True, "app_green": False}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--repeticiones", type=int, default=10)
    a = p.parse_args()
    keys = {"user": "DB_USER", "password": "DB_PASSWORD"}
    cases = {
        "falla_verificacion": lambda: ([EnvFileUpdater(str(ENV_FILE), keys)], FailingHealth(f"{APP}/health", "app_green")),
        "falla_segundo_consumidor": lambda: ([EnvFileUpdater(str(ENV_FILE), keys),
                                               FailingUpdater(str(ENV_FILE), keys)], HttpHealth(f"{APP}/health")),
    }
    out = {}
    for name, build in cases.items():
        ok = 0
        for _ in range(a.repeticiones):
            reset()
            updaters, health = build()
            bundle = SecretBundle(
                secret_name="db_tienda",
                config={},
                rotator=PostgresRotator(**PG),
                updaters=[(f"consumer_{i}", u) for i, u in enumerate(updaters)],
                deployer=HotReloadDeployer(),
                health_checker=health,
            )
            orch = Orchestrator(bundle_factory=lambda _: bundle, db_path=Path("bench/bench.db"))
            orch.rotate_manual("db_tienda")
            ok += consistent()
        out[name] = f"{ok}/{a.repeticiones} consistentes"
    print(json.dumps(out, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()

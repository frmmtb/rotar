"""Despliegue. Dueño: Martín.

HotReloadDeployer: la app demo relee el .env sola cuando cambia (cero caída).
ComposeRestartDeployer: para apps que solo leen la config al arrancar.
"""
from __future__ import annotations

import subprocess
import time


class HotReloadDeployer:
    def __init__(self, wait_s: float = 0.2):
        self.wait_s = wait_s

    def deploy(self) -> None:
        time.sleep(self.wait_s)  # la app detecta el cambio de mtime del .env


class ComposeRestartDeployer:
    def __init__(self, file: str, service: str):
        self.file, self.service = file, service

    def deploy(self) -> None:
        subprocess.run(["docker", "compose", "-f", self.file, "restart", self.service], check=True)


def build_deployer(deploy_cfg: dict) -> HotReloadDeployer | ComposeRestartDeployer:
    """Fábrica que usa el orquestador (convención en CONTRACT.md)."""
    if deploy_cfg.get("type") == "hot_reload":
        return HotReloadDeployer()
    return ComposeRestartDeployer(
        deploy_cfg.get("file", "./demo/docker-compose.yml"),
        deploy_cfg.get("service", "app"),
    )

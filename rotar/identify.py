"""Identificador: ¿la clave filtrada es nuestra y sigue viva?

Primero compara la huella con las claves que tienen guardadas los consumidores
registrados en rotar.yaml; después prueba de verdad si la clave todavía entra.
"""
from __future__ import annotations

import importlib
import sys
from pathlib import Path

import yaml

from .plugins import fingerprint
from .updaters.env_file import EnvFileUpdater


def _rotator_for(secret_cfg: dict):
    modulo = importlib.import_module(f"rotar.rotators.{secret_cfg['provider']}")
    return modulo.build_rotator(secret_cfg)


def _huellas_registradas(secret_cfg: dict) -> set[str]:
    huellas = set()
    for consumer in secret_cfg.get("consumers", []):
        if consumer.get("type") != "env_file" or consumer.get("enabled", True) is False:
            continue
        guardada = EnvFileUpdater(consumer["path"], consumer["keys"]).current_credential()
        if guardada:
            huellas.add(fingerprint(guardada["secret"]))
    return huellas


def is_alive(secret_cfg: dict, secret: str | None, user: str | None = None) -> bool:
    """False cierra el incidente sin rotar. Sin secreto (rotación manual) se asume viva."""
    if secret is None:
        return True
    rotator = _rotator_for(secret_cfg)
    cuenta = user or rotator.current()["id"]
    return bool(rotator.validate({"id": cuenta, "secret": secret, "meta": {}}))


def identify(finding, config: Path) -> str | None:
    """Nombre del secreto de rotar.yaml al que pertenece el hallazgo, o None si no es nuestro o ya murió."""
    cfg = yaml.safe_load(Path(config).read_text())
    usuario = getattr(finding, "user", None)
    candidatos = sorted(
        cfg["secrets"],
        key=lambda sec: finding.fingerprint not in _huellas_registradas(sec),
    )
    for sec in candidatos:
        try:
            if is_alive(sec, finding.secret, usuario):
                return sec["name"]
        except Exception as exc:
            print(f"[rotar] no se pudo comprobar {sec.get('name')}: {type(exc).__name__}", file=sys.stderr)
    return None

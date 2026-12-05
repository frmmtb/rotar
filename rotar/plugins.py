"""Interfaces de plugins de Rotar.

Contrato: ver CONTRACT.md. Nadie cambia estas firmas sin avisar al equipo.

Regla de seguridad: un Credential.secret solo vive en memoria. Nunca se loguea,
nunca se guarda en rotar.db, nunca se imprime. Para identificarlo se usa
fingerprint(secret).
"""
from __future__ import annotations

import hashlib
from typing import Protocol, TypedDict


class Credential(TypedDict):
    id: str        # p. ej. "app_green"
    secret: str    # solo en memoria
    meta: dict     # datos no secretos (host, usuario, etc.)


def fingerprint(secret: str) -> str:
    """Huella corta y estable de un secreto. Es lo único que se guarda o se muestra."""
    return hashlib.sha256(secret.encode()).hexdigest()[:12]


class Rotator(Protocol):
    """Sabe crear, validar y revocar credenciales de UN proveedor (Postgres, API, AWS...)."""

    def current(self) -> Credential: ...
    def create(self) -> Credential: ...            # crea o reactiva la credencial nueva
    def validate(self, c: Credential) -> bool: ... # conecta de verdad con ella
    def revoke(self, c: Credential) -> None: ...   # deja inútil la vieja (y corta sus sesiones)
    def discard(self, c: Credential) -> None: ...  # elimina la nueva (rollback)


class Updater(Protocol):
    """Sabe escribir la credencial en UN consumidor (.env, GitHub Actions, Vault...)."""

    def snapshot(self) -> dict: ...                # estado actual, para rollback (sin secretos en logs)
    def write(self, c: Credential) -> None: ...
    def restore(self, snap: dict) -> None: ...
    def verify(self, c: Credential) -> bool: ...


class Deployer(Protocol):
    def deploy(self) -> None: ...                  # recarga o reinicia el servicio


class HealthCheck(Protocol):
    def check(self, c: Credential) -> bool: ...    # la app funciona con la credencial nueva

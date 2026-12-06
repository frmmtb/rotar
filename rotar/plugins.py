"""Interfaces de plugins y utilidades de seguridad para Rotar.

Contrato compartido entre piezas (ver CONTRACT.md).
Regla de seguridad: ningún log, tabla, print ni respuesta HTTP contiene un secreto.
Solo huellas (sha256[:12] en logs/detalles y sha256 completo en incidents.fingerprint).
"""

from __future__ import annotations

import hashlib
from typing import Any, Iterable, Protocol, TypedDict, runtime_checkable

SENSITIVE_KEYS = frozenset({
    "secret",
    "password",
    "token",
    "admin_password",
    "api_key",
    "access_key",
    "secret_key",
    "old_secret",
    "new_secret",
})


class Credential(TypedDict):
    id: str       # p. ej. "app_green"
    secret: str   # solo vive en memoria
    meta: dict[str, Any]


@runtime_checkable
class Rotator(Protocol):
    def current(self) -> Credential: ...
    def create(self) -> Credential: ...                # crea o reactiva la nueva
    def validate(self, c: Credential) -> bool: ...      # conecta de verdad
    def revoke(self, c: Credential) -> None: ...        # deja inútil la vieja
    def discard(self, c: Credential) -> None: ...       # borra la nueva en rollback


@runtime_checkable
class Updater(Protocol):
    def snapshot(self) -> dict[str, Any]: ...           # valor actual, para rollback
    def write(self, c: Credential) -> None: ...
    def restore(self, snap: dict[str, Any]) -> None: ...
    def verify(self, c: Credential) -> bool: ...


@runtime_checkable
class Deployer(Protocol):
    def deploy(self) -> None: ...


@runtime_checkable
class HealthChecker(Protocol):
    def check(self, c: Credential | None = None) -> bool: ...


def read_current(updater: Any) -> Credential | None:
    """Pide al consumidor la credencial que tiene guardada, si sabe leerla."""
    reader = getattr(updater, "current_credential", None)
    if reader is None:
        return None
    try:
        return reader()
    except Exception:
        return None


def fingerprint(secret: str) -> str:
    """Devuelve el SHA-256 completo del secreto (para incidents.fingerprint)."""
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def short_fingerprint(secret: str) -> str:
    """Devuelve la huella corta sha256[:12] (para logs, prints y detalles)."""
    return fingerprint(secret)[:12]


def redact_value(value: str, known_secrets: Iterable[str] = ()) -> str:
    """Reemplaza cualquier secreto conocido dentro de una cadena por su huella corta."""
    redacted = value
    for secret in known_secrets:
        if secret and secret in redacted:
            redacted = redacted.replace(secret, f"sha256:{short_fingerprint(secret)}")
    return redacted


def sanitize_detail(
    data: Any,
    known_secrets: Iterable[str] = (),
) -> Any:
    """Limpia recursivamente secretos de diccionarios/listas antes de guardar en BD o logs."""
    secret_list = [s for s in known_secrets if s]

    if isinstance(data, dict):
        cleaned: dict[str, Any] = {}
        for key, val in data.items():
            key_lower = str(key).lower()
            if key_lower in SENSITIVE_KEYS and isinstance(val, str):
                cleaned[str(key)] = f"sha256:{short_fingerprint(val)}" if val else ""
            else:
                cleaned[str(key)] = sanitize_detail(val, secret_list)
        return cleaned

    if isinstance(data, (list, tuple)):
        return [sanitize_detail(item, secret_list) for item in data]

    if isinstance(data, str):
        return redact_value(data, secret_list)

    return data

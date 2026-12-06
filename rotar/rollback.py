"""Motor de rollback automático para Rotar.

Cuando cualquier paso posterior a NEW_CREATED falla:
1. Cambia el incidente a ROLLING_BACK.
2. Restaura cada consumidor actualizado en orden inverso usando su snapshot.
3. Vuelve a desplegar el servicio.
4. Verifica que la app funcione con la credencial vieja.
5. Elimina o desactiva la credencial nueva (discard).
6. Deja el incidente en ROLLED_BACK y avisa a una persona.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import requests

from rotar import db
from rotar.plugins import (
    Credential,
    Deployer,
    HealthChecker,
    Rotator,
    Updater,
    redact_value,
    short_fingerprint,
)

logger = logging.getLogger("rotar.rollback")


@dataclass
class AppliedUpdate:
    """Representa un consumidor ya modificado junto con su snapshot previo."""

    name: str
    updater: Updater
    snapshot: dict[str, Any]


@dataclass
class RollbackResult:
    """Resultado de ejecutar el rollback de un incidente."""

    incident_id: int
    ok: bool
    restored_consumers: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def notify_human(
    incident_id: int,
    secret_name: str,
    reason: str,
    detail: dict[str, Any] | None = None,
    webhook_url: str | None = None,
) -> None:
    """Emite una alerta para intervención humana sin incluir secretos."""
    message = (
        f"[ALERTA ROTAR] Incidente #{incident_id} ({secret_name}) quedó en ROLLED_BACK. "
        f"La clave vieja sigue filtrada y requiere revisión manual. Motivo: {reason}"
    )
    logger.error(message)

    target_webhook = webhook_url or os.environ.get("ROTAR_ALERT_WEBHOOK")
    if target_webhook:
        try:
            requests.post(
                target_webhook,
                json={
                    "incident_id": incident_id,
                    "secret_name": secret_name,
                    "status": db.STATUS_ROLLED_BACK,
                    "reason": reason,
                    "detail": detail or {},
                },
                timeout=5,
            )
        except Exception as exc:
            logger.warning("No se pudo enviar alerta al webhook: %s", exc)


def perform_rollback(
    incident_id: int,
    secret_name: str,
    rotator: Rotator,
    old_cred: Credential,
    new_cred: Credential | None,
    applied_updates: list[AppliedUpdate],
    deployer: Deployer | None = None,
    health_checker: HealthChecker | None = None,
    reason: str = "verification_failed",
    db_path: str | Path | None = None,
    notifier: Callable[[int, str, str, dict[str, Any] | None], None] | None = None,
) -> RollbackResult:
    """Ejecuta el rollback completo restaurando consumidores en orden inverso."""
    known_secrets = [
        s for s in (old_cred.get("secret"), new_cred.get("secret") if new_cred else None) if s
    ]
    safe_reason = redact_value(reason, known_secrets)
    result = RollbackResult(incident_id=incident_id, ok=True)

    db.update_incident_status(incident_id, db.STATUS_ROLLING_BACK, db_path=db_path)
    db.record_step(
        incident_id,
        db.STATUS_ROLLING_BACK,
        ok=True,
        detail={
            "reason": safe_reason,
            "consumers_to_restore": [item.name for item in reversed(applied_updates)],
        },
        db_path=db_path,
        known_secrets=known_secrets,
    )

    # 1. Restaurar cada consumidor en orden inverso.
    for item in reversed(applied_updates):
        try:
            restore_error: str | None = None
            try:
                item.updater.restore(item.snapshot)
            except Exception as exc:
                restore_error = redact_value(str(exc), known_secrets)

            verified_old = False
            try:
                verified_old = bool(item.updater.verify(old_cred))
            except Exception as exc:
                restore_error = restore_error or redact_value(str(exc), known_secrets)

            # Hay consumidores cuyo snapshot no puede contener el secreto viejo
            # (GitHub Actions no deja leerlo). En ese caso, o si restaurar el snapshot
            # falló, reescribimos la credencial vieja que el orquestador tiene en
            # memoria. El secreto nunca se guarda en disco.
            rewritten = False
            if not verified_old and old_cred.get("secret"):
                item.updater.write(old_cred)
                rewritten = True
                verified_old = bool(item.updater.verify(old_cred))
            elif (
                not verified_old
                and restore_error is None
                and item.snapshot
                and getattr(item.updater, "readable", True)
            ):
                # El proveedor no expone el secreto viejo (Postgres no devuelve
                # contraseñas): old_cred llega con secret="" y verify() no puede
                # compararlo. Reescribirlo dejaría al consumidor con la clave VACÍA.
                # El snapshot ya se restauró sin error: es la fuente de verdad, y el
                # health check posterior con la clave vieja confirma que la app vive.
                verified_old = True

            result.restored_consumers.append(item.name)
            detail = {
                "consumer": item.name,
                "verified_old": verified_old,
                "restored_by": "write_old_credential" if rewritten else "snapshot",
            }
            if restore_error:
                detail["restore_error"] = restore_error
            db.record_step(
                incident_id,
                "ROLLBACK_CONSUMER_RESTORED",
                ok=verified_old,
                detail=detail,
                db_path=db_path,
                known_secrets=known_secrets,
            )
            if not verified_old:
                result.ok = False
                result.errors.append(f"Verificación post-restore falló para {item.name}")
        except Exception as exc:
            err = redact_value(str(exc), known_secrets)
            result.ok = False
            result.errors.append(f"Error restaurando {item.name}: {err}")
            db.record_step(
                incident_id,
                "ROLLBACK_CONSUMER_RESTORED",
                ok=False,
                detail={"consumer": item.name, "error": err},
                db_path=db_path,
                known_secrets=known_secrets,
            )

    # 2. Volver a desplegar para que la app tome la credencial restaurada.
    if deployer is not None:
        try:
            deployer.deploy()
            db.record_step(
                incident_id,
                "ROLLBACK_DEPLOYED",
                ok=True,
                detail={"action": "redeploy_after_restore"},
                db_path=db_path,
                known_secrets=known_secrets,
            )
        except Exception as exc:
            err = redact_value(str(exc), known_secrets)
            result.ok = False
            result.errors.append(f"Error re-desplegando en rollback: {err}")
            db.record_step(
                incident_id,
                "ROLLBACK_DEPLOYED",
                ok=False,
                detail={"error": err},
                db_path=db_path,
                known_secrets=known_secrets,
            )

    # 3. Verificar que la app funcione con la clave vieja.
    direct_ok = False
    health_ok = True
    try:
        direct_ok = bool(rotator.validate(old_cred))
    except Exception as exc:
        err = redact_value(str(exc), known_secrets)
        result.errors.append(f"Error validando clave vieja: {err}")

    if health_checker is not None:
        try:
            health_ok = bool(health_checker.check(old_cred))
        except Exception as exc:
            err = redact_value(str(exc), known_secrets)
            health_ok = False
            result.errors.append(f"Error en health check de rollback: {err}")

    verify_ok = direct_ok and health_ok
    if not verify_ok:
        result.ok = False

    db.record_step(
        incident_id,
        "ROLLBACK_VERIFIED",
        ok=verify_ok,
        detail={
            "direct_ok": direct_ok,
            "health_ok": health_ok,
            "old_id": old_cred["id"],
        },
        db_path=db_path,
        known_secrets=known_secrets,
    )

    # 4. Eliminar o desactivar la credencial nueva.
    if new_cred is not None:
        new_fp = short_fingerprint(new_cred["secret"]) if new_cred.get("secret") else ""
        try:
            rotator.discard(new_cred)
            db.record_step(
                incident_id,
                "ROLLBACK_NEW_DISCARDED",
                ok=True,
                detail={"new_id": new_cred["id"], "new_fp": new_fp},
                db_path=db_path,
                known_secrets=known_secrets,
            )
        except Exception as exc:
            err = redact_value(str(exc), known_secrets)
            result.ok = False
            result.errors.append(f"Error descartando credencial nueva: {err}")
            db.record_step(
                incident_id,
                "ROLLBACK_NEW_DISCARDED",
                ok=False,
                detail={"new_id": new_cred["id"], "error": err},
                db_path=db_path,
                known_secrets=known_secrets,
            )

    # 5. Estado final ROLLED_BACK (clave vieja sigue filtrada) + aviso a humano.
    db.update_incident_status(incident_id, db.STATUS_ROLLED_BACK, db_path=db_path)
    final_detail = {
        "reason": safe_reason,
        "old_still_exposed": True,
        "restored_consumers": result.restored_consumers,
        "errors": result.errors,
    }
    db.record_step(
        incident_id,
        db.STATUS_ROLLED_BACK,
        ok=result.ok,
        detail=final_detail,
        db_path=db_path,
        known_secrets=known_secrets,
    )

    alert_fn = notifier or notify_human
    alert_fn(incident_id, secret_name, safe_reason, final_detail)
    return result

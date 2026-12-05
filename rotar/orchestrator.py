"""Orquestador: máquina de estados de una rotación. Dueño: Nicolás.

Regla de oro: la clave vieja NUNCA se revoca antes de que la nueva esté verificada.
Si algo falla después de crear la nueva, se hace rollback y el sistema queda como estaba.
"""
from __future__ import annotations

from . import db
from .plugins import Deployer, HealthCheck, Rotator, Updater


class RotationFailed(Exception):
    pass


def rotate(con, incident_id: int, rotator: Rotator, updaters: list[Updater],
           deployer: Deployer, health: HealthCheck) -> bool:
    """Ejecuta el ciclo completo. Devuelve True si terminó en CLOSED."""
    old = rotator.current()
    new = None
    snapshots: list[tuple[Updater, dict]] = []
    try:
        new = rotator.create()
        if not rotator.validate(new):
            raise RotationFailed("la credencial nueva no conecta")
        db.add_step(con, incident_id, "NEW_CREATED", True, {"id": new["id"]})
        db.set_status(con, incident_id, "NEW_CREATED")

        for up in updaters:
            snapshots.append((up, up.snapshot()))
            up.write(new)
            if not up.verify(new):
                raise RotationFailed(f"no se pudo verificar {type(up).__name__}")
        db.add_step(con, incident_id, "CONSUMERS_UPDATED", True, {"n": len(updaters)})
        db.set_status(con, incident_id, "CONSUMERS_UPDATED")

        deployer.deploy()
        db.add_step(con, incident_id, "DEPLOYED", True)
        db.set_status(con, incident_id, "DEPLOYED")

        if not health.check(new):
            raise RotationFailed("health check falló")
        db.add_step(con, incident_id, "VERIFIED", True)
        db.set_status(con, incident_id, "VERIFIED")

        rotator.revoke(old)
        db.add_step(con, incident_id, "OLD_REVOKED", True, {"id": old["id"]})
        db.set_status(con, incident_id, "OLD_REVOKED")

        db.set_status(con, incident_id, "CLOSED")
        return True

    except Exception as exc:  # noqa: BLE001 - cualquier fallo dispara rollback
        db.add_step(con, incident_id, "ERROR", False, {"error": str(exc)})
        if new is None:
            db.set_status(con, incident_id, "FAILED")
            return False
        db.set_status(con, incident_id, "ROLLING_BACK")
        # TODO(Nicolás): mover a rollback.py y registrar cada paso
        for up, snap in reversed(snapshots):
            up.restore(snap)
        deployer.deploy()
        rotator.discard(new)
        ok = health.check(old)
        db.add_step(con, incident_id, "ROLLED_BACK", ok)
        db.set_status(con, incident_id, "ROLLED_BACK")
        return False

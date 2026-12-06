"""Orquestador de Rotar: máquina de estados y recuperación ante caídas."""

from __future__ import annotations

import importlib
import logging
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import requests
import yaml

from rotar import db
from rotar.plugins import (
    Credential,
    Deployer,
    HealthChecker,
    Rotator,
    Updater,
    fingerprint,
    read_current,
    redact_value,
    short_fingerprint,
)
from rotar.rollback import AppliedUpdate, RollbackResult, perform_rollback

logger = logging.getLogger("rotar.orchestrator")


@dataclass
class SecretBundle:
    """Conjunto de plugins instanciados para un secreto registrado en rotar.yaml."""

    secret_name: str
    config: dict[str, Any]
    rotator: Rotator
    updaters: list[tuple[str, Updater]]
    deployer: Deployer | None = None
    health_checker: HealthChecker | None = None
    identifier: Callable[[dict[str, Any], str | None], bool] | None = None


@dataclass
class RotationResult:
    """Resultado de ejecutar o retomar la rotación de un incidente."""

    incident_id: int
    secret_name: str
    status: str
    ok: bool
    exposure_s: float | None = None
    error: str | None = None
    rollback: RollbackResult | None = None


class _ComposeDeployer:
    """Adaptador por defecto para docker compose restart cuando deploy.py aún no existe."""

    def __init__(self, deploy_cfg: dict[str, Any]) -> None:
        self.file = str(deploy_cfg.get("file", "./demo/docker-compose.yml"))
        self.service = str(deploy_cfg.get("service", "app"))

    def deploy(self) -> None:
        cmd = ["docker", "compose", "-f", self.file, "restart", self.service]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(
                f"Fallo al desplegar ({' '.join(cmd)}): {proc.stderr.strip() or proc.stdout.strip()}"
            )


class _HttpHealthChecker:
    """Adaptador por defecto para verificación HTTP cuando health.py aún no existe."""

    def __init__(self, health_cfg: dict[str, Any]) -> None:
        self.url = str(health_cfg.get("url", "http://localhost:8000/health"))
        self.expect_status = int(health_cfg.get("expect_status", 200))
        self.timeout_s = float(health_cfg.get("timeout_s", 30))

    def check(self, c: Credential | None = None) -> bool:
        deadline = time.monotonic() + self.timeout_s
        while time.monotonic() < deadline:
            try:
                resp = requests.get(self.url, timeout=3)
                if resp.status_code == self.expect_status:
                    try:
                        body = resp.json()
                        if isinstance(body, dict) and body.get("db") == "ok":
                            return True
                    except ValueError:
                        return True
            except requests.RequestException:
                pass
            time.sleep(0.2)
        return False


class _RestoreByWrite:
    """Envuelve un updater cuyo snapshot se perdió: restaurar es volver a escribir la clave vieja."""

    def __init__(self, updater: Updater, old_cred: Credential) -> None:
        self._updater = updater
        self._old_cred = old_cred
        self.readable = getattr(updater, "readable", True)

    def snapshot(self) -> dict[str, Any]:
        return {}

    def write(self, c: Credential) -> None:
        self._updater.write(c)

    def restore(self, snap: dict[str, Any]) -> None:
        if self._old_cred.get("secret"):
            self._updater.write(self._old_cred)

    def verify(self, c: Credential) -> bool:
        return self._updater.verify(c)


class _FunctionDeployer:
    def __init__(self, fn: Callable[[dict[str, Any]], Any], cfg: dict[str, Any]) -> None:
        self._fn = fn
        self._cfg = cfg

    def deploy(self) -> None:
        self._fn(self._cfg)


class _FunctionHealthChecker:
    def __init__(
        self,
        fn: Callable[..., bool],
        cfg: dict[str, Any],
    ) -> None:
        self._fn = fn
        self._cfg = cfg

    def check(self, c: Credential | None = None) -> bool:
        try:
            return bool(self._fn(self._cfg, c))
        except TypeError:
            return bool(self._fn(self._cfg))


def load_config(config_path: str | Path = "rotar.yaml") -> dict[str, Any]:
    """Carga rotar.yaml desde disco."""
    path = Path(config_path)
    if not path.exists():
        raise FileNotFoundError(f"No se encontró el archivo de configuración: {path}")
    with path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    if "secrets" not in data or not isinstance(data["secrets"], list):
        raise ValueError("rotar.yaml debe contener una lista bajo la clave 'secrets'")
    return data


def get_secret_config(
    secret_name: str,
    config_path: str | Path = "rotar.yaml",
) -> dict[str, Any]:
    """Obtiene la configuración de un secreto específico en rotar.yaml."""
    cfg = load_config(config_path)
    for item in cfg["secrets"]:
        if item.get("name") == secret_name:
            return item
    raise KeyError(f"Secreto '{secret_name}' no está registrado en {config_path}")


def _import_optional(module_name: str) -> Any | None:
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


def _build_rotator(secret_cfg: dict[str, Any]) -> Rotator:
    provider = secret_cfg.get("provider")
    if not provider:
        raise ValueError(f"Secreto '{secret_cfg.get('name')}' no define 'provider'")
    mod = importlib.import_module(f"rotar.rotators.{provider}")
    for attr in ("build_rotator", "create_rotator"):
        if hasattr(mod, attr):
            return getattr(mod, attr)(secret_cfg)
    for cls_name in (f"{provider.capitalize()}Rotator", "PostgresRotator", "MockApiRotator", "Rotator"):
        if hasattr(mod, cls_name):
            cls = getattr(mod, cls_name)
            try:
                return cls(secret_cfg)
            except TypeError:
                return cls(secret_cfg.get("connection", {}))
    raise ImportError(
        f"El módulo rotar.rotators.{provider} debe exponer build_rotator(cfg) o una clase Rotator"
    )


def _build_updaters(secret_cfg: dict[str, Any]) -> list[tuple[str, Updater]]:
    built: list[tuple[str, Updater]] = []
    for idx, consumer_cfg in enumerate(secret_cfg.get("consumers", [])):
        if consumer_cfg.get("enabled", True) is False:
            continue
        ctype = consumer_cfg.get("type")
        if not ctype:
            raise ValueError("Cada consumidor en rotar.yaml debe incluir 'type'")
        mod_name = "github" if ctype == "github_actions" else ctype
        mod = importlib.import_module(f"rotar.updaters.{mod_name}")
        label = _consumer_label(consumer_cfg, idx)
        updater: Updater | None = None
        for attr in ("build_updater", "create_updater"):
            if hasattr(mod, attr):
                updater = getattr(mod, attr)(consumer_cfg)
                break
        if updater is None:
            for cls_name in (
                "EnvFileUpdater",
                "GitHubUpdater",
                "GitHubActionsUpdater",
                "Updater",
            ):
                if hasattr(mod, cls_name):
                    updater = getattr(mod, cls_name)(consumer_cfg)
                    break
        if updater is None:
            raise ImportError(
                f"El módulo rotar.updaters.{mod_name} debe exponer build_updater(cfg) o una clase Updater"
            )
        built.append((label, updater))
    return built


def _consumer_label(consumer_cfg: dict[str, Any], index: int) -> str:
    ctype = consumer_cfg.get("type", f"consumer_{index}")
    target = consumer_cfg.get("path") or consumer_cfg.get("repo") or str(index)
    return f"{ctype}:{target}"


def _build_deployer(secret_cfg: dict[str, Any]) -> Deployer | None:
    deploy_cfg = secret_cfg.get("deploy")
    if not deploy_cfg:
        return None
    mod = _import_optional("rotar.deploy")
    if mod is not None:
        for attr in ("build_deployer", "ComposeDeployer", "Deployer"):
            if hasattr(mod, attr):
                obj = getattr(mod, attr)
                return obj(deploy_cfg) if callable(obj) else obj
        if hasattr(mod, "deploy") and callable(mod.deploy):
            return _FunctionDeployer(mod.deploy, deploy_cfg)
    return _ComposeDeployer(deploy_cfg)


def _build_health_checker(secret_cfg: dict[str, Any]) -> HealthChecker | None:
    health_cfg = secret_cfg.get("health")
    if not health_cfg:
        return None
    mod = _import_optional("rotar.health")
    if mod is not None:
        for attr in ("build_health_checker", "HealthChecker"):
            if hasattr(mod, attr):
                obj = getattr(mod, attr)
                return obj(health_cfg) if callable(obj) else obj
        for fn_name in ("check_health", "verify_health", "check"):
            if hasattr(mod, fn_name) and callable(getattr(mod, fn_name)):
                return _FunctionHealthChecker(getattr(mod, fn_name), health_cfg)
    return _HttpHealthChecker(health_cfg)


def _build_identifier() -> Callable[[dict[str, Any], str | None], bool] | None:
    mod = _import_optional("rotar.identify")
    if mod is None:
        return None
    for fn_name in ("is_alive", "verify_live", "identify_and_check"):
        if hasattr(mod, fn_name) and callable(getattr(mod, fn_name)):
            fn = getattr(mod, fn_name)
            return lambda cfg, secret: bool(fn(cfg, secret))
    return None


def build_bundle(
    secret_name: str,
    config_path: str | Path = "rotar.yaml",
) -> SecretBundle:
    """Construye los plugins reales para un secreto a partir de rotar.yaml."""
    secret_cfg = get_secret_config(secret_name, config_path=config_path)
    return SecretBundle(
        secret_name=secret_name,
        config=secret_cfg,
        rotator=_build_rotator(secret_cfg),
        updaters=_build_updaters(secret_cfg),
        deployer=_build_deployer(secret_cfg),
        health_checker=_build_health_checker(secret_cfg),
        identifier=_build_identifier(),
    )


class Orchestrator:
    """Máquina de estados que ejecuta y retoma rotaciones de extremo a extremo."""

    def __init__(
        self,
        bundle_factory: Callable[[str], SecretBundle] | None = None,
        config_path: str | Path = "rotar.yaml",
        db_path: str | Path | None = None,
        notifier: Callable[[int, str, str, dict[str, Any] | None], None] | None = None,
    ) -> None:
        self.config_path = config_path
        self.db_path = db_path
        self.notifier = notifier
        self._bundle_factory = bundle_factory or (
            lambda name: build_bundle(name, config_path=self.config_path)
        )
        db.init_db(self.db_path)

    def rotate_manual(
        self,
        secret_name: str,
        raw_secret: str | None = None,
        source: dict[str, Any] | None = None,
    ) -> RotationResult:
        """Crea un incidente manual para un secreto registrado y ejecuta la rotación."""
        bundle = self._bundle_factory(secret_name)
        current_cred = bundle.rotator.current()
        secret_to_hash = raw_secret or current_cred.get("secret") or current_cred["id"]
        fp = fingerprint(secret_to_hash)
        now = db.utc_now_iso()
        incident_id = db.create_incident(
            secret_name=secret_name,
            fingerprint=fp,
            source=source or {"trigger": "manual"},
            leaked_at=now,
            detected_at=now,
            status=db.STATUS_DETECTED,
            db_path=self.db_path,
            known_secrets=[secret_to_hash],
        )
        return self.run_incident(
            incident_id,
            raw_secret=raw_secret,
            bundle=bundle,
        )

    def run_incident(
        self,
        incident_id: int,
        raw_secret: str | None = None,
        bundle: SecretBundle | None = None,
    ) -> RotationResult:
        """Ejecuta la máquina de estados completa para un incidente."""
        incident = db.get_incident(incident_id, db_path=self.db_path)
        if incident is None:
            raise KeyError(f"Incidente #{incident_id} no existe")

        secret_name = incident["secret_name"]
        if incident["status"] in db.TERMINAL_STATUSES:
            return RotationResult(
                incident_id=incident_id,
                secret_name=secret_name,
                status=incident["status"],
                ok=(incident["status"] == db.STATUS_CLOSED),
                exposure_s=incident.get("exposure_s"),
            )

        active_bundle = bundle or self._bundle_factory(secret_name)
        if incident["status"] != db.STATUS_DETECTED:
            return self.resume_incident(incident_id, bundle=active_bundle)

        known_secrets: list[str] = [raw_secret] if raw_secret else []

        # 1. IDENTIFIED
        alive = self._check_liveness(active_bundle, raw_secret)
        if not alive:
            db.record_step(
                incident_id,
                db.STATUS_IDENTIFIED,
                ok=False,
                detail={"alive": False, "reason": "dead_or_unmanaged"},
                db_path=self.db_path,
                known_secrets=known_secrets,
            )
            db.update_incident_status(incident_id, db.STATUS_CLOSED, db_path=self.db_path)
            db.record_step(
                incident_id,
                db.STATUS_CLOSED,
                ok=True,
                detail={"reason": "closed_without_rotation"},
                db_path=self.db_path,
                known_secrets=known_secrets,
            )
            return RotationResult(
                incident_id=incident_id,
                secret_name=secret_name,
                status=db.STATUS_CLOSED,
                ok=True,
            )

        db.update_incident_status(incident_id, db.STATUS_IDENTIFIED, db_path=self.db_path)
        db.record_step(
            incident_id,
            db.STATUS_IDENTIFIED,
            ok=True,
            detail={"secret_name": secret_name, "alive": True},
            db_path=self.db_path,
            known_secrets=known_secrets,
        )

        return self._execute_from_new_created(
            incident=incident,
            bundle=active_bundle,
            known_secrets=known_secrets,
        )

    def resume_incident(
        self,
        incident_id: int,
        bundle: SecretBundle | None = None,
    ) -> RotationResult:
        """Retoma un incidente interrumpido si el proceso se cayó a la mitad."""
        incident = db.get_incident(incident_id, db_path=self.db_path)
        if incident is None:
            raise KeyError(f"Incidente #{incident_id} no existe")

        secret_name = incident["secret_name"]
        status = incident["status"]
        if status in db.TERMINAL_STATUSES:
            return RotationResult(
                incident_id=incident_id,
                secret_name=secret_name,
                status=status,
                ok=(status == db.STATUS_CLOSED),
                exposure_s=incident.get("exposure_s"),
            )

        active_bundle = bundle or self._bundle_factory(secret_name)
        db.record_step(
            incident_id,
            "RESUMING",
            ok=True,
            detail={"from_status": status},
            db_path=self.db_path,
        )

        if status == db.STATUS_DETECTED:
            return self.run_incident(incident_id, bundle=active_bundle)

        if status == db.STATUS_IDENTIFIED:
            return self._execute_from_new_created(
                incident=incident,
                bundle=active_bundle,
                known_secrets=[],
            )

        # Si cayó luego de verificar la nueva credencial, solo falta revocar la vieja y cerrar.
        if status == db.STATUS_VERIFIED:
            return self._finish_from_verified(incident, active_bundle)

        if status == db.STATUS_OLD_REVOKED:
            db.update_incident_status(incident_id, db.STATUS_CLOSED, db_path=self.db_path)
            db.record_step(
                incident_id,
                db.STATUS_CLOSED,
                ok=True,
                detail={"resumed": True},
                db_path=self.db_path,
            )
            return RotationResult(
                incident_id=incident_id,
                secret_name=secret_name,
                status=db.STATUS_CLOSED,
                ok=True,
                exposure_s=incident.get("exposure_s"),
            )

        # Si cayó durante ROLLING_BACK, cerramos verificación de rollback y avisamos.
        if status == db.STATUS_ROLLING_BACK:
            old_cred = self._old_credential(active_bundle)
            new_id = self._find_step_detail_value(
                incident.get("steps", []), db.STATUS_NEW_CREATED, "new_id"
            )
            # Sin la clave vieja no se puede restaurar nada: descartar la nueva dejaría
            # a la app sin ninguna clave que funcione, así que solo se avisa a una persona.
            can_restore = bool(old_cred.get("secret"))
            rb_result = perform_rollback(
                incident_id=incident_id,
                secret_name=secret_name,
                rotator=active_bundle.rotator,
                old_cred=old_cred,
                new_cred={"id": new_id, "secret": "", "meta": {}} if new_id and can_restore else None,
                applied_updates=self._restorers_for(active_bundle, old_cred),
                deployer=active_bundle.deployer,
                health_checker=active_bundle.health_checker,
                reason="resumed_from_crash_during_rollback",
                db_path=self.db_path,
                notifier=self.notifier,
            )
            return RotationResult(
                incident_id=incident_id,
                secret_name=secret_name,
                status=db.STATUS_ROLLED_BACK,
                ok=False,
                error="Resumed crashed rollback",
                rollback=rb_result,
            )

        # NEW_CREATED, CONSUMERS_UPDATED, DEPLOYED: la clave nueva de la corrida caída
        # se perdió con el proceso y los consumidores pueden tenerla escrita. Se vuelve
        # primero a la clave vieja (que nunca se revocó) para que los snapshots de la
        # nueva corrida partan del estado original.
        if not self._old_credential(active_bundle).get("secret"):
            db.record_step(
                incident_id,
                "RESUME_RESET",
                ok=True,
                detail={"mode": "forward_recovery", "reason": "old_secret_unknown"},
                db_path=self.db_path,
            )
            return self._execute_from_new_created(
                incident=incident,
                bundle=active_bundle,
                known_secrets=[],
                forward_only=True,
            )
        reset_error = self._reset_to_old(incident, active_bundle)
        if reset_error is not None:
            return reset_error
        return self._execute_from_new_created(
            incident=incident,
            bundle=active_bundle,
            known_secrets=[],
        )

    @staticmethod
    def _old_credential(bundle: SecretBundle) -> Credential:
        """Clave vieja con su secreto, si algún consumidor todavía la tiene guardada.

        Postgres no devuelve contraseñas: sin esto, retomar o hacer rollback escribiría
        una clave vacía en los consumidores.
        """
        old = bundle.rotator.current()
        if old.get("secret"):
            return old
        for _, updater in bundle.updaters:
            held = read_current(updater)
            if held and held["id"] == old["id"]:
                return {**old, "secret": held["secret"]}
        return old

    @staticmethod
    def _restorers_for(bundle: SecretBundle, old_cred: Credential) -> list[AppliedUpdate]:
        if not old_cred.get("secret"):
            return []
        return [
            AppliedUpdate(name=name, updater=_RestoreByWrite(updater, old_cred), snapshot={})
            for name, updater in bundle.updaters
        ]

    def _reset_to_old(self, incident: dict[str, Any], bundle: SecretBundle) -> RotationResult | None:
        """Escribe la clave vieja en todos los consumidores y redespliega.

        Devuelve None si quedó todo bien; si falla, hace rollback y devuelve ese resultado.
        """
        incident_id = incident["id"]
        old_cred = self._old_credential(bundle)
        try:
            for _, updater in reversed(bundle.updaters):
                updater.write(old_cred)
            if bundle.deployer is not None:
                bundle.deployer.deploy()
        except Exception as exc:
            err = redact_value(str(exc), [old_cred.get("secret", "")])
            db.record_step(
                incident_id,
                "RESUME_RESET",
                ok=False,
                detail={"error": err},
                db_path=self.db_path,
            )
            new_id = self._find_step_detail_value(
                incident.get("steps", []), db.STATUS_NEW_CREATED, "new_id"
            )
            rb_result = perform_rollback(
                incident_id=incident_id,
                secret_name=incident["secret_name"],
                rotator=bundle.rotator,
                old_cred=old_cred,
                new_cred={"id": new_id, "secret": "", "meta": {}} if new_id else None,
                applied_updates=self._restorers_for(bundle, old_cred),
                deployer=bundle.deployer,
                health_checker=bundle.health_checker,
                reason=f"RESUME_RESET: {err}",
                db_path=self.db_path,
                notifier=self.notifier,
            )
            return RotationResult(
                incident_id=incident_id,
                secret_name=incident["secret_name"],
                status=db.STATUS_ROLLED_BACK,
                ok=False,
                error=err,
                rollback=rb_result,
            )
        db.record_step(
            incident_id,
            "RESUME_RESET",
            ok=True,
            detail={"restored_to": old_cred["id"]},
            db_path=self.db_path,
        )
        return None

    def resume_pending_incidents(self) -> list[RotationResult]:
        """Busca y retoma todos los incidentes no terminales en rotar.db."""
        pending = db.get_resumable_incidents(db_path=self.db_path)
        results: list[RotationResult] = []
        for inc in pending:
            results.append(self.resume_incident(inc["id"]))
        return results

    def _finish_from_verified(
        self,
        incident: dict[str, Any],
        bundle: SecretBundle,
    ) -> RotationResult:
        incident_id = incident["id"]
        secret_name = incident["secret_name"]
        old_id = self._find_step_detail_value(incident.get("steps", []), db.STATUS_NEW_CREATED, "old_id")
        if old_id:
            old_cred: Credential = {
                "id": old_id,
                "secret": "",
                "meta": {},
            }
        else:
            current_cred = bundle.rotator.current()
            old_cred = {
                "id": current_cred["id"],
                "secret": "",
                "meta": dict(current_cred.get("meta", {})),
            }
        try:
            bundle.rotator.revoke(old_cred)
            revoked_at = db.utc_now_iso()
            exposure_s = db.compute_exposure_s(incident["leaked_at"], revoked_at)
            db.update_incident_status(
                incident_id,
                db.STATUS_OLD_REVOKED,
                revoked_at=revoked_at,
                exposure_s=exposure_s,
                db_path=self.db_path,
            )
            db.record_step(
                incident_id,
                db.STATUS_OLD_REVOKED,
                ok=True,
                detail={"old_id": old_cred["id"], "exposure_s": exposure_s, "resumed": True},
                db_path=self.db_path,
            )
            db.update_incident_status(incident_id, db.STATUS_CLOSED, db_path=self.db_path)
            db.record_step(
                incident_id,
                db.STATUS_CLOSED,
                ok=True,
                detail={"exposure_s": exposure_s, "resumed": True},
                db_path=self.db_path,
            )
            return RotationResult(
                incident_id=incident_id,
                secret_name=secret_name,
                status=db.STATUS_CLOSED,
                ok=True,
                exposure_s=exposure_s,
            )
        except Exception as exc:
            err = redact_value(str(exc))
            db.record_step(
                incident_id,
                db.STATUS_OLD_REVOKED,
                ok=False,
                detail={"error": err, "resumed": True},
                db_path=self.db_path,
            )
            return RotationResult(
                incident_id=incident_id,
                secret_name=secret_name,
                status=incident["status"],
                ok=False,
                error=err,
            )

    def _execute_from_new_created(
        self,
        incident: dict[str, Any],
        bundle: SecretBundle,
        known_secrets: list[str],
        forward_only: bool = False,
    ) -> RotationResult:
        incident_id = incident["id"]
        secret_name = incident["secret_name"]
        rotator = bundle.rotator
        old_cred = self._old_credential(bundle)
        if old_cred.get("secret"):
            known_secrets.append(old_cred["secret"])

        new_cred: Credential | None = None
        applied_updates: list[AppliedUpdate] = []
        current_step = db.STATUS_NEW_CREATED

        try:
            # 2. NEW_CREATED
            new_cred = rotator.create()
            if new_cred.get("secret"):
                known_secrets.append(new_cred["secret"])
            if not rotator.validate(new_cred):
                raise RuntimeError(
                    f"La nueva credencial '{new_cred['id']}' no pasó validate()"
                )
            db.update_incident_status(incident_id, db.STATUS_NEW_CREATED, db_path=self.db_path)
            db.record_step(
                incident_id,
                db.STATUS_NEW_CREATED,
                ok=True,
                detail={
                    "old_id": old_cred["id"],
                    "new_id": new_cred["id"],
                    "new_fp": short_fingerprint(new_cred["secret"]),
                },
                db_path=self.db_path,
                known_secrets=known_secrets,
            )

            # 3. CONSUMERS_UPDATED
            current_step = db.STATUS_CONSUMERS_UPDATED
            updated_names: list[str] = []
            for consumer_name, updater in bundle.updaters:
                snap = updater.snapshot()
                applied_updates.append(
                    AppliedUpdate(name=consumer_name, updater=updater, snapshot=snap)
                )
                updater.write(new_cred)
                if not updater.verify(new_cred):
                    raise RuntimeError(f"verify() falló en consumidor {consumer_name}")
                updated_names.append(consumer_name)

            db.update_incident_status(
                incident_id, db.STATUS_CONSUMERS_UPDATED, db_path=self.db_path
            )
            db.record_step(
                incident_id,
                db.STATUS_CONSUMERS_UPDATED,
                ok=True,
                detail={"consumers": updated_names},
                db_path=self.db_path,
                known_secrets=known_secrets,
            )

            # 4. DEPLOYED
            current_step = db.STATUS_DEPLOYED
            if bundle.deployer is not None:
                bundle.deployer.deploy()
            db.update_incident_status(incident_id, db.STATUS_DEPLOYED, db_path=self.db_path)
            db.record_step(
                incident_id,
                db.STATUS_DEPLOYED,
                ok=True,
                detail={"service": bundle.config.get("deploy", {}).get("service", "app")},
                db_path=self.db_path,
                known_secrets=known_secrets,
            )

            # 5. VERIFIED (conexión directa + /health)
            current_step = db.STATUS_VERIFIED
            direct_ok = bool(rotator.validate(new_cred))
            health_ok = (
                bool(bundle.health_checker.check(new_cred))
                if bundle.health_checker is not None
                else True
            )
            if not (direct_ok and health_ok):
                raise RuntimeError(
                    f"Verificación en producción falló (direct_ok={direct_ok}, health_ok={health_ok})"
                )

            db.update_incident_status(incident_id, db.STATUS_VERIFIED, db_path=self.db_path)
            db.record_step(
                incident_id,
                db.STATUS_VERIFIED,
                ok=True,
                detail={"direct_ok": direct_ok, "health_ok": health_ok, "new_id": new_cred["id"]},
                db_path=self.db_path,
                known_secrets=known_secrets,
            )

            # 6. OLD_REVOKED (solo después de VERIFIED)
            current_step = db.STATUS_OLD_REVOKED
            rotator.revoke(old_cred)
            revoked_at = db.utc_now_iso()
            exposure_s = db.compute_exposure_s(incident["leaked_at"], revoked_at)
            db.update_incident_status(
                incident_id,
                db.STATUS_OLD_REVOKED,
                revoked_at=revoked_at,
                exposure_s=exposure_s,
                db_path=self.db_path,
            )
            db.record_step(
                incident_id,
                db.STATUS_OLD_REVOKED,
                ok=True,
                detail={"old_id": old_cred["id"], "exposure_s": exposure_s},
                db_path=self.db_path,
                known_secrets=known_secrets,
            )

            # 7. CLOSED
            db.update_incident_status(incident_id, db.STATUS_CLOSED, db_path=self.db_path)
            db.record_step(
                incident_id,
                db.STATUS_CLOSED,
                ok=True,
                detail={"exposure_s": exposure_s},
                db_path=self.db_path,
                known_secrets=known_secrets,
            )
            return RotationResult(
                incident_id=incident_id,
                secret_name=secret_name,
                status=db.STATUS_CLOSED,
                ok=True,
                exposure_s=exposure_s,
            )

        except Exception as exc:
            err_msg = redact_value(str(exc), known_secrets)
            db.record_step(
                incident_id,
                current_step,
                ok=False,
                detail={"error": err_msg},
                db_path=self.db_path,
                known_secrets=known_secrets,
            )

            rb_result = perform_rollback(
                incident_id=incident_id,
                secret_name=secret_name,
                rotator=rotator,
                old_cred=old_cred,
                new_cred=None if forward_only else new_cred,
                applied_updates=[] if forward_only else applied_updates,
                deployer=bundle.deployer,
                health_checker=bundle.health_checker,
                reason=f"{current_step}: {err_msg}",
                db_path=self.db_path,
                notifier=self.notifier,
            )
            return RotationResult(
                incident_id=incident_id,
                secret_name=secret_name,
                status=db.STATUS_ROLLED_BACK,
                ok=False,
                error=err_msg,
                rollback=rb_result,
            )

    def _check_liveness(
        self,
        bundle: SecretBundle,
        raw_secret: str | None,
    ) -> bool:
        if bundle.identifier is not None:
            return bool(bundle.identifier(bundle.config, raw_secret))
        if raw_secret is not None:
            current = bundle.rotator.current()
            probe: Credential = {
                "id": current["id"],
                "secret": raw_secret,
                "meta": dict(current.get("meta", {})),
            }
            return bool(bundle.rotator.validate(probe))
        return True

    @staticmethod
    def _find_step_detail_value(
        steps: list[dict[str, Any]],
        step_name: str,
        key: str,
    ) -> Any | None:
        for step in reversed(steps):
            if step.get("step") == step_name and step.get("ok"):
                detail = step.get("detail")
                if isinstance(detail, dict) and key in detail:
                    return detail[key]
        return None

"""Pruebas unitarias y de integración para todas las piezas de Nicolás."""

from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from typer.testing import CliRunner

from rotar import cli, db
from rotar.orchestrator import Orchestrator, SecretBundle, load_config
from rotar.plugins import (
    Credential,
    Deployer,
    HealthChecker,
    Rotator,
    Updater,
    fingerprint,
    sanitize_detail,
    short_fingerprint,
)


class FakeRotator:
    def __init__(self, initial_id: str = "app_blue", initial_secret: str = "s3cr3t_old_value") -> None:
        self.events: list[str] = []
        self.creds: dict[str, str] = {initial_id: initial_secret}
        self.active_id = initial_id
        self.revoked_ids: list[str] = []
        self.discarded_ids: list[str] = []
        self._counter = 0

    def current(self) -> Credential:
        return {
            "id": self.active_id,
            "secret": self.creds[self.active_id],
            "meta": {"role": self.active_id},
        }

    def create(self) -> Credential:
        self._counter += 1
        new_id = "app_green" if self.active_id == "app_blue" else "app_blue"
        new_secret = f"s3cr3t_new_{self._counter}"
        self.creds[new_id] = new_secret
        if new_id in self.revoked_ids:
            self.revoked_ids.remove(new_id)
        self.events.append(f"create:{new_id}")
        return {"id": new_id, "secret": new_secret, "meta": {"role": new_id}}

    def validate(self, c: Credential) -> bool:
        self.events.append(f"validate:{c['id']}")
        return self.creds.get(c["id"]) == c["secret"] and c["id"] not in self.revoked_ids

    def revoke(self, c: Credential) -> None:
        self.events.append(f"revoke:{c['id']}")
        self.revoked_ids.append(c["id"])
        self.creds.pop(c["id"], None)
        if self.active_id == c["id"] and self.creds:
            self.active_id = next(iter(self.creds))

    def discard(self, c: Credential) -> None:
        self.events.append(f"discard:{c['id']}")
        self.discarded_ids.append(c["id"])
        self.creds.pop(c["id"], None)


class FakeUpdater:
    def __init__(self, name: str, log: list[str], initial_cred: Credential, fail_on_write: bool = False) -> None:
        self.name = name
        self.log = log
        self.state: dict[str, Any] = {"id": initial_cred["id"], "secret": initial_cred["secret"]}
        self.fail_on_write = fail_on_write

    def snapshot(self) -> dict[str, Any]:
        self.log.append(f"snapshot:{self.name}")
        return dict(self.state)

    def write(self, c: Credential) -> None:
        self.log.append(f"write:{self.name}:{c['id']}")
        if self.fail_on_write:
            raise RuntimeError(f"Error escribiendo en {self.name} con secreto {c['secret']}")
        self.state = {"id": c["id"], "secret": c["secret"]}

    def restore(self, snap: dict[str, Any]) -> None:
        self.log.append(f"restore:{self.name}:{snap['id']}")
        self.state = dict(snap)

    def verify(self, c: Credential) -> bool:
        self.log.append(f"verify:{self.name}:{c['id']}")
        return self.state.get("id") == c["id"] and self.state.get("secret") == c["secret"]


class FakeDeployer:
    def __init__(self, log: list[str]) -> None:
        self.log = log
        self.count = 0

    def deploy(self) -> None:
        self.count += 1
        self.log.append(f"deploy:{self.count}")


class FakeHealthChecker:
    def __init__(self, log: list[str], fail_new: bool = False) -> None:
        self.log = log
        self.fail_new = fail_new

    def check(self, c: Credential | None = None) -> bool:
        cid = c["id"] if c else "none"
        self.log.append(f"health:{cid}")
        if self.fail_new and c is not None and c["id"] == "app_green":
            return False
        return True


class ProcessCrash(BaseException):
    """Simula que el proceso muere: no la captura el `except Exception` del orquestador."""


class NicolasSuiteTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "rotar.db"
        db.init_db(self.db_path)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def _assert_no_secrets_in_db(self, secrets: list[str]) -> None:
        raw = sqlite3.connect(str(self.db_path))
        rows_inc = raw.execute("SELECT * FROM incidents").fetchall()
        rows_steps = raw.execute("SELECT * FROM steps").fetchall()
        raw.close()
        dump = repr(rows_inc) + repr(rows_steps)
        for sec in secrets:
            self.assertNotIn(sec, dump, f"Secreto filtrado en rotar.db: {sec}")

    def test_plugins_protocols_and_redaction(self) -> None:
        rotator = FakeRotator()
        log: list[str] = []
        updater = FakeUpdater("env", log, rotator.current())
        deployer = FakeDeployer(log)
        health = FakeHealthChecker(log)

        self.assertIsInstance(rotator, Rotator)
        self.assertIsInstance(updater, Updater)
        self.assertIsInstance(deployer, Deployer)
        self.assertIsInstance(health, HealthChecker)

        sec = "super_secret_pg_pass"
        self.assertEqual(len(fingerprint(sec)), 64)
        self.assertEqual(len(short_fingerprint(sec)), 12)
        cleaned = sanitize_detail(
            {"msg": f"falló con {sec}", "password": sec, "nested": [{"token": sec}]},
            known_secrets=[sec],
        )
        self.assertNotIn(sec, repr(cleaned))
        self.assertIn(short_fingerprint(sec), repr(cleaned))

    def test_happy_path_full_rotation_and_no_secret_leaks(self) -> None:
        rotator = FakeRotator(initial_id="app_blue", initial_secret="pg_old_secret_123")
        log: list[str] = []
        env_up = FakeUpdater("env_file", log, rotator.current())
        gh_up = FakeUpdater("github_actions", log, rotator.current())
        deployer = FakeDeployer(log)
        health = FakeHealthChecker(log, fail_new=False)

        bundle = SecretBundle(
            secret_name="db_tienda",
            config={"deploy": {"service": "app"}},
            rotator=rotator,
            updaters=[("env_file", env_up), ("github_actions", gh_up)],
            deployer=deployer,
            health_checker=health,
        )

        orch = Orchestrator(bundle_factory=lambda _: bundle, db_path=self.db_path)
        inc_id = db.create_incident(
            secret_name="db_tienda",
            fingerprint=fingerprint("pg_old_secret_123"),
            source={"commit": "abc123", "file": ".env", "line": 2},
            leaked_at="2026-12-05T19:00:00Z",
            detected_at="2026-12-05T19:00:05Z",
            db_path=self.db_path,
        )

        result = orch.run_incident(inc_id, raw_secret="pg_old_secret_123")
        self.assertTrue(result.ok)
        self.assertEqual(result.status, db.STATUS_CLOSED)
        self.assertIsNotNone(result.exposure_s)
        self.assertEqual(rotator.revoked_ids, ["app_blue"])
        self.assertEqual(env_up.state["id"], "app_green")
        self.assertEqual(gh_up.state["id"], "app_green")

        inc = db.get_incident(inc_id, db_path=self.db_path)
        assert inc is not None
        step_names = [s["step"] for s in inc["steps"]]
        self.assertEqual(
            step_names,
            [
                db.STATUS_DETECTED,
                db.STATUS_IDENTIFIED,
                db.STATUS_NEW_CREATED,
                db.STATUS_CONSUMERS_UPDATED,
                db.STATUS_DEPLOYED,
                db.STATUS_VERIFIED,
                db.STATUS_OLD_REVOKED,
                db.STATUS_CLOSED,
            ],
        )
        # Regla central: revoke ocurre después de verify
        self.assertLess(rotator.events.index("validate:app_green"), rotator.events.index("revoke:app_blue"))
        self._assert_no_secrets_in_db(["pg_old_secret_123", "s3cr3t_new_1"])

    def test_dead_secret_closes_without_rotating(self) -> None:
        rotator = FakeRotator(initial_id="app_blue", initial_secret="real_live_secret")
        log: list[str] = []
        bundle = SecretBundle(
            secret_name="db_tienda",
            config={},
            rotator=rotator,
            updaters=[("env_file", FakeUpdater("env_file", log, rotator.current()))],
        )
        orch = Orchestrator(bundle_factory=lambda _: bundle, db_path=self.db_path)
        inc_id = db.create_incident(
            secret_name="db_tienda",
            fingerprint=fingerprint("dead_old_secret"),
            source={"commit": "def456", "file": "notes.txt", "line": 1},
            leaked_at="2026-12-05T19:10:00Z",
            db_path=self.db_path,
        )

        result = orch.run_incident(inc_id, raw_secret="dead_old_secret")
        self.assertTrue(result.ok)
        self.assertEqual(result.status, db.STATUS_CLOSED)
        self.assertEqual(rotator.revoked_ids, [])
        self.assertNotIn("create:app_green", rotator.events)

    def test_health_failure_triggers_reverse_rollback_and_human_alert(self) -> None:
        rotator = FakeRotator(initial_id="app_blue", initial_secret="pg_old_secret_xyz")
        log: list[str] = []
        env_up = FakeUpdater("env_file", log, rotator.current())
        gh_up = FakeUpdater("github_actions", log, rotator.current())
        deployer = FakeDeployer(log)
        health = FakeHealthChecker(log, fail_new=True)
        alerts: list[tuple[int, str, str]] = []

        bundle = SecretBundle(
            secret_name="db_tienda",
            config={"deploy": {"service": "app"}},
            rotator=rotator,
            updaters=[("env_file", env_up), ("github_actions", gh_up)],
            deployer=deployer,
            health_checker=health,
        )

        orch = Orchestrator(
            bundle_factory=lambda _: bundle,
            db_path=self.db_path,
            notifier=lambda iid, sname, reason, detail: alerts.append((iid, sname, reason)),
        )
        inc_id = db.create_incident(
            secret_name="db_tienda",
            fingerprint=fingerprint("pg_old_secret_xyz"),
            source={"commit": "fail999", "file": ".env", "line": 1},
            leaked_at="2026-12-05T19:20:00Z",
            db_path=self.db_path,
        )

        result = orch.run_incident(inc_id, raw_secret="pg_old_secret_xyz")
        self.assertFalse(result.ok)
        self.assertEqual(result.status, db.STATUS_ROLLED_BACK)
        self.assertIsNotNone(result.rollback)
        assert result.rollback is not None
        self.assertTrue(result.rollback.ok)
        # Consumidores restaurados en orden inverso: github_actions antes que env_file
        self.assertEqual(result.rollback.restored_consumers, ["github_actions", "env_file"])
        # Clave vieja NUNCA revocada; clave nueva descartada
        self.assertEqual(rotator.revoked_ids, [])
        self.assertEqual(rotator.discarded_ids, ["app_green"])
        # Consumidores volvieron a app_blue con secreto viejo
        self.assertEqual(env_up.state["id"], "app_blue")
        self.assertEqual(gh_up.state["id"], "app_blue")
        self.assertEqual(len(alerts), 1)
        self._assert_no_secrets_in_db(["pg_old_secret_xyz", "s3cr3t_new_1"])

    def test_consumer_failure_triggers_partial_reverse_rollback(self) -> None:
        rotator = FakeRotator(initial_id="app_blue", initial_secret="pg_old_secret_abc")
        log: list[str] = []
        env_up = FakeUpdater("env_file", log, rotator.current())
        gh_up = FakeUpdater("github_actions", log, rotator.current(), fail_on_write=True)
        deployer = FakeDeployer(log)
        health = FakeHealthChecker(log, fail_new=False)

        bundle = SecretBundle(
            secret_name="db_tienda",
            config={},
            rotator=rotator,
            updaters=[("env_file", env_up), ("github_actions", gh_up)],
            deployer=deployer,
            health_checker=health,
        )
        orch = Orchestrator(
            bundle_factory=lambda _: bundle,
            db_path=self.db_path,
            notifier=lambda *_: None,
        )
        inc_id = db.create_incident(
            secret_name="db_tienda",
            fingerprint=fingerprint("pg_old_secret_abc"),
            source={"commit": "c1", "file": ".env", "line": 1},
            leaked_at="2026-12-05T19:25:00Z",
            db_path=self.db_path,
        )

        result = orch.run_incident(inc_id, raw_secret="pg_old_secret_abc")
        self.assertFalse(result.ok)
        self.assertEqual(result.status, db.STATUS_ROLLED_BACK)
        self.assertEqual(env_up.state["id"], "app_blue")
        self.assertEqual(rotator.discarded_ids, ["app_green"])
        self.assertEqual(rotator.revoked_ids, [])
        self._assert_no_secrets_in_db(["pg_old_secret_abc", "s3cr3t_new_1"])

    def test_resume_after_crash_mid_rotation_and_from_verified(self) -> None:
        rotator = FakeRotator(initial_id="app_blue", initial_secret="pg_old_resume")
        log: list[str] = []
        env_up = FakeUpdater("env_file", log, rotator.current())
        bundle = SecretBundle(
            secret_name="db_tienda",
            config={},
            rotator=rotator,
            updaters=[("env_file", env_up)],
            deployer=FakeDeployer(log),
            health_checker=FakeHealthChecker(log),
        )
        orch = Orchestrator(bundle_factory=lambda _: bundle, db_path=self.db_path)

        # Caso A: se cayó en DEPLOYED
        inc_a = db.create_incident(
            secret_name="db_tienda",
            fingerprint=fingerprint("pg_old_resume"),
            source={"commit": "crash1", "file": ".env", "line": 1},
            leaked_at="2026-12-05T19:30:00Z",
            status=db.STATUS_DEPLOYED,
            db_path=self.db_path,
        )
        # Caso B: se cayó justo después de VERIFIED (antes de revocar)
        inc_b = db.create_incident(
            secret_name="db_tienda",
            fingerprint=fingerprint("pg_old_resume"),
            source={"commit": "crash2", "file": ".env", "line": 1},
            leaked_at="2026-12-05T19:31:00Z",
            status=db.STATUS_VERIFIED,
            db_path=self.db_path,
        )
        db.record_step(
            inc_b,
            db.STATUS_NEW_CREATED,
            ok=True,
            detail={"old_id": "app_green", "new_id": "app_blue"},
            db_path=self.db_path,
        )

        results = orch.resume_pending_incidents()
        self.assertEqual(len(results), 2)
        self.assertTrue(all(r.ok and r.status == db.STATUS_CLOSED for r in results))
        self.assertEqual(db.get_resumable_incidents(db_path=self.db_path), [])

    def _bundle_con_caida_en_deploy(self, health: FakeHealthChecker | None = None):
        rotator = FakeRotator(initial_secret="pg_old_crash")
        log: list[str] = []
        env_up = FakeUpdater("env_file", log, rotator.current())
        deployer = FakeDeployer(log)
        health = health or FakeHealthChecker(log)
        original_deploy = deployer.deploy
        estado = {"cae": True}

        def deploy_que_cae() -> None:
            if estado["cae"]:
                estado["cae"] = False
                raise ProcessCrash()
            original_deploy()

        deployer.deploy = deploy_que_cae  # type: ignore[method-assign]
        bundle = SecretBundle(
            secret_name="db_tienda",
            config={},
            rotator=rotator,
            updaters=[("env_file", env_up)],
            deployer=deployer,
            health_checker=health,
        )
        return bundle, rotator, env_up, health

    def test_resume_real_crash_then_failure_leaves_consumers_on_old_key(self) -> None:
        bundle, rotator, env_up, health = self._bundle_con_caida_en_deploy()
        orch = Orchestrator(bundle_factory=lambda _: bundle, db_path=self.db_path)

        with self.assertRaises(ProcessCrash):
            orch.rotate_manual("db_tienda")
        self.assertEqual(env_up.state["id"], "app_green")

        health.fail_new = True
        result = orch.resume_pending_incidents()[0]

        self.assertEqual(result.status, db.STATUS_ROLLED_BACK)
        self.assertEqual(env_up.state, {"id": "app_blue", "secret": "pg_old_crash"})
        self.assertIn("app_blue", rotator.creds)
        self.assertNotIn("app_green", rotator.creds)

    def test_resume_real_crash_then_success_closes_incident(self) -> None:
        bundle, rotator, env_up, _ = self._bundle_con_caida_en_deploy()
        orch = Orchestrator(bundle_factory=lambda _: bundle, db_path=self.db_path)

        with self.assertRaises(ProcessCrash):
            orch.rotate_manual("db_tienda")
        result = orch.resume_pending_incidents()[0]

        self.assertTrue(result.ok)
        self.assertEqual(result.status, db.STATUS_CLOSED)
        self.assertEqual(env_up.state["id"], "app_green")
        self.assertNotIn("app_blue", rotator.creds)

    def test_partial_write_failure_is_restored(self) -> None:
        rotator = FakeRotator(initial_secret="pg_old_partial")
        log: list[str] = []

        class EscrituraParcial(FakeUpdater):
            def write(self, c: Credential) -> None:
                self.state = {"id": c["id"], "secret": c["secret"]}
                raise RuntimeError("timeout de red después de escribir")

        env_up = EscrituraParcial("github", log, rotator.current())
        bundle = SecretBundle(
            secret_name="db_tienda",
            config={},
            rotator=rotator,
            updaters=[("github", env_up)],
            deployer=FakeDeployer(log),
            health_checker=FakeHealthChecker(log),
        )
        orch = Orchestrator(bundle_factory=lambda _: bundle, db_path=self.db_path)

        result = orch.rotate_manual("db_tienda")

        self.assertEqual(result.status, db.STATUS_ROLLED_BACK)
        self.assertEqual(env_up.state, {"id": "app_blue", "secret": "pg_old_partial"})

    def test_resume_interrupted_rollback_restores_and_discards_new(self) -> None:
        rotator = FakeRotator(initial_secret="pg_old_rb")
        log: list[str] = []
        env_up = FakeUpdater("env_file", log, rotator.current())
        bundle = SecretBundle(
            secret_name="db_tienda",
            config={},
            rotator=rotator,
            updaters=[("env_file", env_up)],
            deployer=FakeDeployer(log),
            health_checker=FakeHealthChecker(log),
        )
        orch = Orchestrator(bundle_factory=lambda _: bundle, db_path=self.db_path)

        nueva = rotator.create()
        env_up.write(nueva)
        incident_id = db.create_incident(
            secret_name="db_tienda",
            fingerprint=fingerprint("pg_old_rb"),
            source={"trigger": "manual"},
            leaked_at="2026-12-05T19:30:00Z",
            status=db.STATUS_ROLLING_BACK,
            db_path=self.db_path,
        )
        db.record_step(
            incident_id,
            db.STATUS_NEW_CREATED,
            ok=True,
            detail={"old_id": "app_blue", "new_id": nueva["id"]},
            db_path=self.db_path,
        )

        result = orch.resume_incident(incident_id)

        self.assertEqual(result.status, db.STATUS_ROLLED_BACK)
        self.assertEqual(env_up.state, {"id": "app_blue", "secret": "pg_old_rb"})
        self.assertEqual(rotator.discarded_ids, ["app_green"])

    def test_live_incident_and_ordering(self) -> None:
        id1 = db.create_incident(
            secret_name="db_tienda",
            fingerprint=fingerprint("s1"),
            source={"commit": "1", "file": ".env", "line": 1},
            leaked_at="2026-12-05T19:00:00Z",
            status=db.STATUS_CLOSED,
            db_path=self.db_path,
        )
        id2 = db.create_incident(
            secret_name="db_tienda",
            fingerprint=fingerprint("s2"),
            source={"commit": "2", "file": ".env", "line": 2},
            leaked_at="2026-12-05T19:05:00Z",
            status=db.STATUS_DEPLOYED,
            db_path=self.db_path,
        )
        listed = db.list_incidents(db_path=self.db_path)
        self.assertEqual([x["id"] for x in listed], [id2, id1])
        live = db.get_live_incident(db_path=self.db_path)
        self.assertIsNotNone(live)
        assert live is not None
        self.assertEqual(live["id"], id2)
        self.assertGreaterEqual(live["exposure_s"], 0.0)

    def test_cli_incidents_show_and_rotate(self) -> None:
        runner = CliRunner()
        inc_id = db.create_incident(
            secret_name="db_tienda",
            fingerprint=fingerprint("cli_secret"),
            source={"commit": "cli1", "file": ".env", "line": 4},
            leaked_at="2026-12-05T19:40:00Z",
            status=db.STATUS_CLOSED,
            db_path=self.db_path,
        )

        res_list = runner.invoke(cli.app, ["incidents", "--db", str(self.db_path)])
        self.assertEqual(res_list.exit_code, 0)
        self.assertIn("db_tienda", res_list.stdout)
        self.assertIn(short_fingerprint("cli_secret"), res_list.stdout)

        res_show = runner.invoke(cli.app, ["show", str(inc_id), "--db", str(self.db_path)])
        self.assertEqual(res_show.exit_code, 0)
        self.assertIn(f"Incidente #{inc_id}", res_show.stdout)
        self.assertIn("CLOSED", res_show.stdout)

        rotator = FakeRotator(initial_id="app_blue", initial_secret="cli_old")
        log: list[str] = []
        bundle = SecretBundle(
            secret_name="db_tienda",
            config={},
            rotator=rotator,
            updaters=[("env_file", FakeUpdater("env_file", log, rotator.current()))],
            deployer=FakeDeployer(log),
            health_checker=FakeHealthChecker(log),
        )
        with patch("rotar.cli.Orchestrator") as mock_orch_cls:
            mock_orch = Orchestrator(bundle_factory=lambda _: bundle, db_path=self.db_path)
            mock_orch_cls.return_value = mock_orch
            res_rot = runner.invoke(cli.app, ["rotate", "db_tienda", "--db", str(self.db_path)])
            self.assertEqual(res_rot.exit_code, 0)
            self.assertIn("CLOSED", res_rot.stdout)

            # Probar watch --once procesando un incidente DETECTED pendiente
            db.create_incident(
                secret_name="db_tienda",
                fingerprint=fingerprint("watch_old"),
                source={"commit": "w1", "file": ".env", "line": 1},
                leaked_at="2026-12-05T19:45:00Z",
                status=db.STATUS_DETECTED,
                db_path=self.db_path,
            )
            # scan_once no debe tocar el repo real (.git/rotar_last) ni Postgres
            with patch("rotar.detect.scan_once", return_value=[]):
                res_watch = runner.invoke(
                    cli.app,
                    ["watch", ".", "--once", "--db", str(self.db_path)],
                )
            self.assertEqual(res_watch.exit_code, 0)
            self.assertIn("CLOSED", res_watch.stdout)

    def test_rollback_rewrites_old_secret_when_snapshot_cannot_restore(self) -> None:
        rotator = FakeRotator(initial_secret="pg_old_gh")
        log: list[str] = []

        class UpdaterSinSecretoEnSnapshot(FakeUpdater):
            """Imita GitHub Actions: el snapshot no puede contener el secreto viejo."""

            def snapshot(self) -> dict[str, Any]:
                self.log.append(f"snapshot:{self.name}")
                return {"remote_updated_at": "2026-12-05T19:00:00Z"}

            def restore(self, snap: dict[str, Any]) -> None:
                self.log.append(f"restore:{self.name}:noop")

        gh_up = UpdaterSinSecretoEnSnapshot("github_actions", log, rotator.current())
        bundle = SecretBundle(
            secret_name="db_tienda",
            config={},
            rotator=rotator,
            updaters=[("github_actions", gh_up)],
            deployer=FakeDeployer(log),
            health_checker=FakeHealthChecker(log, fail_new=True),
        )
        orch = Orchestrator(
            bundle_factory=lambda _: bundle,
            db_path=self.db_path,
            notifier=lambda *_: None,
        )

        result = orch.rotate_manual("db_tienda")

        self.assertEqual(result.status, db.STATUS_ROLLED_BACK)
        self.assertIsNotNone(result.rollback)
        assert result.rollback is not None
        self.assertTrue(result.rollback.ok)
        self.assertEqual(gh_up.state, {"id": "app_blue", "secret": "pg_old_gh"})

        inc = db.get_incident(result.incident_id, db_path=self.db_path)
        assert inc is not None
        restore_steps = [
            step for step in inc["steps"] if step["step"] == "ROLLBACK_CONSUMER_RESTORED"
        ]
        self.assertEqual(len(restore_steps), 1)
        self.assertEqual(restore_steps[0]["detail"]["restored_by"], "write_old_credential")
        self._assert_no_secrets_in_db(["pg_old_gh", "s3cr3t_new_1"])

    def test_rotar_yaml_loads_cleanly(self) -> None:
        yaml_path = Path(__file__).resolve().parent.parent / "rotar.yaml"
        cfg = load_config(yaml_path)
        self.assertEqual(cfg["secrets"][0]["name"], "db_tienda")
        self.assertEqual(cfg["secrets"][0]["provider"], "postgres")


if __name__ == "__main__":
    unittest.main()

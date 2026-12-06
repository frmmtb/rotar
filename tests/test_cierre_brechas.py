"""Regresiones de los huecos que dejó la primera versión: retomar con Postgres, rollback de GitHub,
rol activo ambiguo, identificador del contrato, consumidores desactivados y reporte."""
from __future__ import annotations

import os
import re
import sys
import tempfile
import types
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

try:
    import psycopg  # noqa: F401
except ImportError:   # entorno sin Postgres: se simula lo justo para importar el rotador
    class _Texto(str):
        def as_string(self, contexto=None):
            return str(self)

    class _SQL:
        def __init__(self, plantilla):
            self.plantilla = plantilla

        def format(self, *partes):
            return _Texto(self.plantilla.format(*partes))

    falso_sql = types.SimpleNamespace(
        SQL=_SQL, Identifier=lambda nombre: _Texto(nombre), Literal=lambda valor: _Texto(f"'{valor}'")
    )
    falso = types.ModuleType("psycopg")
    falso.sql, falso.Error, falso.connect = falso_sql, Exception, None
    sys.modules["psycopg"] = falso

from rotar import db, identify, report
from rotar.orchestrator import Orchestrator, SecretBundle, _build_updaters
from rotar.plugins import fingerprint
from rotar.rotators import postgres
from rotar.updaters.env_file import EnvFileUpdater

CLAVES = {"user": "DB_USER", "password": "DB_PASSWORD"}


class RotadorComoPostgres:
    """No devuelve contraseñas; la vieja sigue siendo 'current' hasta que se revoca."""

    def __init__(self, activo="app_blue", clave_vieja="pw_vieja"):
        self.activo = activo
        self.claves = {activo: clave_vieja}
        self.vivos = {activo}
        self.revocadas, self.descartadas, self.creadas = [], [], 0

    def current(self):
        return {"id": self.activo, "secret": "", "meta": {}}

    def create(self):
        nuevo = "app_green" if self.activo == "app_blue" else "app_blue"
        self.creadas += 1
        self.claves[nuevo] = f"pw_nueva_{self.creadas}"
        self.vivos.add(nuevo)
        return {"id": nuevo, "secret": self.claves[nuevo], "meta": {}}

    def validate(self, c):
        return c["id"] in self.vivos and self.claves.get(c["id"]) == c["secret"]

    def revoke(self, c):
        self.vivos.discard(c["id"])
        self.revocadas.append(c["id"])
        self.activo = "app_green" if c["id"] == "app_blue" else "app_blue"

    def discard(self, c):
        self.vivos.discard(c["id"])
        self.descartadas.append(c["id"])


class ConsumidorOculto:
    """Imita GitHub Actions: se puede escribir pero no leer."""

    readable = False

    def __init__(self):
        self.estado = None

    def snapshot(self):
        return {"updated_at": 1}

    def write(self, c):
        self.estado = {"id": c["id"], "secret": c["secret"]}

    def restore(self, snap):
        pass

    def verify(self, c):
        return self.estado == {"id": c["id"], "secret": c["secret"]}


class SinDespliegue:
    def deploy(self):
        pass


class AppFalsa:
    """La app 'vive' si el .env tiene la credencial que se le pregunta; con sana=False solo acepta la vieja."""

    def __init__(self, env: EnvFileUpdater, sana=True):
        self.env, self.sana = env, sana

    def check(self, c=None):
        return self.env.verify(c) and (self.sana or c["id"] == "app_blue")


class BaseConEnv(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.db_path = self.dir / "rotar.db"
        self.env_path = self.dir / ".env"
        self.env = EnvFileUpdater(str(self.env_path), CLAVES)
        self.alertas = []

    def escribir_env(self, usuario, clave):
        self.env_path.write_text(f"DB_USER={usuario}\nDB_PASSWORD={clave}\n")

    def orquestador(self, rotador, extras=(), sana=True):
        bundle = SecretBundle(
            secret_name="db_tienda",
            config={},
            rotator=rotador,
            updaters=[("env", self.env), *extras],
            deployer=SinDespliegue(),
            health_checker=AppFalsa(self.env, sana),
        )
        orq = Orchestrator(
            bundle_factory=lambda _: bundle,
            db_path=self.db_path,
            notifier=lambda *a: self.alertas.append(a),
        )
        return orq, bundle

    def incidente_en(self, estado, nuevo_id="app_green"):
        inc = db.create_incident("db_tienda", "huella", {"test": 1}, db.utc_now_iso(), db_path=self.db_path)
        if estado != db.STATUS_DETECTED:
            db.update_incident_status(inc, estado, db_path=self.db_path)
            db.record_step(inc, db.STATUS_NEW_CREATED, ok=True,
                           detail={"old_id": "app_blue", "new_id": nuevo_id}, db_path=self.db_path)
        return inc


class RetomarConPostgres(BaseConEnv):
    def test_retoma_sin_dejar_la_clave_vacia(self):
        rotador = RotadorComoPostgres()
        self.escribir_env("app_blue", "pw_vieja")
        orq, _ = self.orquestador(rotador)
        inc = self.incidente_en(db.STATUS_NEW_CREATED)

        res = orq.resume_incident(inc)

        self.assertEqual(res.status, db.STATUS_CLOSED)
        vigente = self.env.current_credential()
        self.assertEqual(vigente["id"], "app_green")
        self.assertEqual(vigente["secret"], "pw_nueva_1")
        self.assertEqual(rotador.revocadas, ["app_blue"])

    def test_si_la_vieja_se_perdio_recupera_hacia_adelante(self):
        rotador = RotadorComoPostgres()
        rotador.claves["app_green"] = "pw_perdida"
        rotador.vivos.add("app_green")
        self.escribir_env("app_green", "pw_perdida")
        orq, _ = self.orquestador(rotador)
        inc = self.incidente_en(db.STATUS_CONSUMERS_UPDATED)

        res = orq.resume_incident(inc)

        self.assertEqual(res.status, db.STATUS_CLOSED)
        self.assertEqual(self.env.current_credential()["secret"], "pw_nueva_1")
        pasos = db.get_incident(inc, db_path=self.db_path)["steps"]
        modos = [p["detail"].get("mode") for p in pasos if p["step"] == "RESUME_RESET"]
        self.assertEqual(modos, ["forward_recovery"])

    def test_recuperacion_hacia_adelante_fallida_no_descarta_la_clave_nueva(self):
        rotador = RotadorComoPostgres()
        rotador.claves["app_green"] = "pw_perdida"
        rotador.vivos.add("app_green")
        self.escribir_env("app_green", "pw_perdida")
        orq, _ = self.orquestador(rotador, sana=False)
        inc = self.incidente_en(db.STATUS_DEPLOYED)

        res = orq.resume_incident(inc)

        self.assertEqual(res.status, db.STATUS_ROLLED_BACK)
        self.assertEqual(rotador.descartadas, [])
        self.assertEqual(len(self.alertas), 1)


class RollbackConGitHub(BaseConEnv):
    def test_github_recibe_la_clave_vieja_aunque_postgres_no_la_devuelva(self):
        rotador = RotadorComoPostgres()
        self.escribir_env("app_blue", "pw_vieja")
        github = ConsumidorOculto()
        orq, _ = self.orquestador(rotador, extras=[("github", github)], sana=False)

        res = orq.rotate_manual("db_tienda")

        self.assertEqual(res.status, db.STATUS_ROLLED_BACK)
        self.assertTrue(res.rollback.ok)
        self.assertEqual(github.estado, {"id": "app_blue", "secret": "pw_vieja"})
        self.assertEqual(self.env.current_credential()["secret"], "pw_vieja")

    def test_consumidor_ilegible_sin_clave_vieja_no_se_da_por_restaurado(self):
        rotador = RotadorComoPostgres()
        github = ConsumidorOculto()
        bundle = SecretBundle("db_tienda", {}, rotador, [("github", github)],
                              SinDespliegue(), SimpleNamespace(check=lambda c=None: False))
        orq = Orchestrator(bundle_factory=lambda _: bundle, db_path=self.db_path,
                           notifier=lambda *a: self.alertas.append(a))

        res = orq.rotate_manual("db_tienda")

        self.assertEqual(res.status, db.STATUS_ROLLED_BACK)
        self.assertFalse(res.rollback.ok)
        self.assertEqual(len(self.alertas), 1)


class BaseFalsa:
    """Simula lo justo de Postgres: roles, login y comentarios."""

    def __init__(self):
        self.roles = {
            "app_blue": {"login": True, "nota": None},
            "app_green": {"login": False, "nota": None},
        }

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, consulta, params=None):
        texto = consulta.as_string(None) if hasattr(consulta, "as_string") else consulta
        if texto.startswith("SELECT rolname"):
            filas = [(n, r["nota"]) for n, r in self.roles.items() if r["login"]]
            return SimpleNamespace(fetchall=lambda: filas)
        if m := re.match(r'ALTER ROLE "?(\w+)"? (NO)?LOGIN', texto):
            self.roles[m[1]]["login"] = m[2] is None
        elif m := re.match(r'COMMENT ON ROLE "?(\w+)"? IS (NULL|\'(.*)\')', texto):
            self.roles[m[1]]["nota"] = m[3]
        return SimpleNamespace(fetchall=lambda: [])


class RolActivoDePostgres(unittest.TestCase):
    def setUp(self):
        patcher = patch.dict(os.environ, {"PG_ADMIN_PASSWORD": "x"})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.base = BaseFalsa()
        self.rotador = postgres.PostgresRotator("localhost", 5432, "tienda", "postgres", "PG_ADMIN_PASSWORD")
        patcher = patch.object(postgres.PostgresRotator, "_admin", lambda _self: self.base)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_elegir_activo_ignora_el_rol_pendiente(self):
        filas = [("app_blue", None), ("app_green", postgres.PENDIENTE)]
        self.assertEqual(postgres.elegir_activo(filas), "app_blue")
        self.assertEqual(postgres.elegir_activo(list(reversed(filas))), "app_blue")

    def test_la_vieja_sigue_siendo_current_hasta_revocarla(self):
        vieja = self.rotador.current()
        nueva = self.rotador.create()
        self.assertEqual(nueva["id"], "app_green")
        self.assertEqual(self.rotador.current()["id"], "app_blue")

        self.rotador.revoke(vieja)

        self.assertEqual(self.rotador.current()["id"], "app_green")
        self.assertFalse(self.base.roles["app_blue"]["login"])
        self.assertIsNone(self.base.roles["app_green"]["nota"])

    def test_descartar_deja_todo_como_estaba(self):
        nueva = self.rotador.create()
        self.rotador.discard(nueva)
        self.assertEqual(self.rotador.current()["id"], "app_blue")
        self.assertIsNone(self.base.roles["app_green"]["nota"])


class Identificador(BaseConEnv):
    def setUp(self):
        super().setUp()
        self.escribir_env("app_blue", "clave_filtrada")
        self.config = self.dir / "rotar.yaml"
        self.config.write_text(
            "secrets:\n"
            "  - name: db_tienda\n    provider: fake\n"
            f"    consumers:\n      - type: env_file\n        path: {self.env_path}\n"
            "        keys: {user: DB_USER, password: DB_PASSWORD}\n"
        )

    def hallazgo(self, secreto="clave_filtrada"):
        return SimpleNamespace(secret=secreto, fingerprint=fingerprint(secreto), user=None)

    def con_rotador(self, viva):
        rotador = SimpleNamespace(current=lambda: {"id": "app_blue"}, validate=lambda c: viva)
        return patch.object(identify, "_rotator_for", lambda cfg: rotador)

    def test_clave_nuestra_y_viva(self):
        with self.con_rotador(True):
            self.assertEqual(identify.identify(self.hallazgo(), self.config), "db_tienda")

    def test_clave_muerta_cierra_sin_rotar(self):
        with self.con_rotador(False):
            self.assertIsNone(identify.identify(self.hallazgo(), self.config))

    def test_is_alive_sin_secreto_asume_viva(self):
        self.assertTrue(identify.is_alive({"provider": "fake"}, None))


class ConsumidoresYReporte(BaseConEnv):
    def test_consumidor_desactivado_no_se_construye(self):
        self.escribir_env("app_blue", "x")
        cfg = {"consumers": [
            {"type": "env_file", "path": str(self.env_path), "keys": CLAVES},
            {"type": "github_actions", "enabled": False, "repo": "a/b", "secret": "DB_PASSWORD"},
        ]}
        construidos = _build_updaters(cfg)
        self.assertEqual(len(construidos), 1)

    def test_reporte_muestra_exposicion_menor_a_un_segundo(self):
        inc = db.create_incident("db_tienda", "a" * 64, {"commit": "abc", "file": ".env"},
                                 db.utc_now_iso(), db_path=self.db_path)
        db.update_incident_status(inc, db.STATUS_CLOSED, revoked_at=db.utc_now_iso(),
                                  exposure_s=0.44, db_path=self.db_path)
        con = db.get_connection(self.db_path)
        try:
            texto = report.draft(con, inc, "chile")
        finally:
            con.close()
        self.assertIn("Ventana de exposición: 0,44 s", texto)


if __name__ == "__main__":
    unittest.main()

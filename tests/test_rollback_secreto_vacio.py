"""Regresión: el rollback no debe dejar el .env con la contraseña vacía.

Postgres no devuelve contraseñas, así que la credencial vieja llega con secret="".
Antes del fix, verify(old_cred) fallaba y el rollback reescribía el .env con esa
clave vacía: la app quedaba caída justo cuando el rollback debía protegerla.
"""
from rotar import db
from rotar.rollback import AppliedUpdate, perform_rollback
from rotar.updaters.env_file import EnvFileUpdater

KEYS = {"user": "DB_USER", "password": "DB_PASSWORD"}


class RotadorFalso:
    def discard(self, c):
        self.descartada = c["id"]


def test_rollback_restaura_snapshot_aunque_el_secreto_viejo_sea_desconocido(tmp_path):
    env = tmp_path / ".env"
    env.write_text("DB_USER=app_blue\nDB_PASSWORD=clave_vieja\n")
    db_path = tmp_path / "rotar.db"

    updater = EnvFileUpdater(str(env), KEYS)
    snap = updater.snapshot()
    updater.write({"id": "app_green", "secret": "clave_nueva", "meta": {}})

    inc = db.create_incident("db_tienda", "huella", {"test": True}, db.utc_now_iso(), db_path=db_path)
    perform_rollback(
        incident_id=inc,
        secret_name="db_tienda",
        rotator=RotadorFalso(),
        old_cred={"id": "app_blue", "secret": "", "meta": {}},   # lo que entrega Postgres
        new_cred={"id": "app_green", "secret": "clave_nueva", "meta": {}},
        applied_updates=[AppliedUpdate(name="env", updater=updater, snapshot=snap)],
        db_path=db_path,
        notifier=lambda *a, **k: None,
    )

    texto = env.read_text()
    assert "DB_USER=app_blue" in texto
    assert "DB_PASSWORD=clave_vieja" in texto      # no vacía, no la nueva

"""Rotador de Postgres con usuarios alternados (app_blue <-> app_green). Dueño: Martín.

Por qué alternados: si cambiáramos la contraseña del mismo usuario, la vieja dejaría
de servir en el mismo instante y la app se caería mientras se actualizan los
consumidores. Con dos usuarios, la credencial vieja sigue viva hasta que la nueva
está verificada (cero caída de servicio).
"""
from __future__ import annotations

import os
import secrets

import psycopg
from psycopg import sql

from ..plugins import Credential

ROLES = ("app_blue", "app_green")
PENDIENTE = "rotar:pendiente"   # marca de la clave nueva mientras no está verificada


def elegir_activo(filas: list[tuple[str, str | None]]) -> str:
    """De los roles con login, el activo es el que no está marcado como pendiente."""
    estables = sorted(nombre for nombre, nota in filas if nota != PENDIENTE)
    if estables:
        return estables[0]
    return sorted(nombre for nombre, _ in filas)[0] if filas else ROLES[0]


class PostgresRotator:
    def __init__(self, host: str, port: int, database: str, admin_user: str, admin_password_env: str):
        self.host, self.port, self.database = host, port, database
        self.admin_user = admin_user
        self.admin_password = os.environ[admin_password_env]

    # -- utilidades -------------------------------------------------------
    def _admin(self):
        return psycopg.connect(host=self.host, port=self.port, dbname=self.database,
                               user=self.admin_user, password=self.admin_password, autocommit=True)

    def _meta(self, role: str) -> dict:
        return {"host": self.host, "port": self.port, "database": self.database, "user": role}

    def _marcar(self, con, role: str, nota: str | None) -> None:
        if nota is None:
            con.execute(sql.SQL("COMMENT ON ROLE {} IS NULL").format(sql.Identifier(role)))
        else:
            con.execute(sql.SQL("COMMENT ON ROLE {} IS {}").format(sql.Identifier(role), sql.Literal(nota)))

    def _disable(self, role: str) -> None:
        with self._admin() as con:
            # contraseña aleatoria que nadie conoce + sin login + cortar sesiones abiertas
            con.execute(sql.SQL("ALTER ROLE {} NOLOGIN PASSWORD {}").format(
                sql.Identifier(role), sql.Literal(secrets.token_urlsafe(32))))
            con.execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = %s", (role,))
            self._marcar(con, role, None)

    # -- interfaz Rotator -------------------------------------------------
    def current(self) -> Credential:
        with self._admin() as con:
            rows = con.execute(
                "SELECT rolname, shobj_description(oid, 'pg_authid') FROM pg_roles "
                "WHERE rolname = ANY(%s) AND rolcanlogin", (list(ROLES),)
            ).fetchall()
        active = elegir_activo([(fila[0], fila[1]) for fila in rows])
        return {"id": active, "secret": "", "meta": self._meta(active)}

    def create(self) -> Credential:
        old = self.current()["id"]
        new_role = ROLES[1] if old == ROLES[0] else ROLES[0]
        new_secret = secrets.token_urlsafe(24)
        with self._admin() as con:
            self._marcar(con, new_role, PENDIENTE)
            con.execute(sql.SQL("ALTER ROLE {} LOGIN PASSWORD {}").format(
                sql.Identifier(new_role), sql.Literal(new_secret)))
        return {"id": new_role, "secret": new_secret, "meta": self._meta(new_role)}

    def validate(self, c: Credential) -> bool:
        try:
            with psycopg.connect(host=self.host, port=self.port, dbname=self.database,
                                 user=c["id"], password=c["secret"], connect_timeout=3,
                                 application_name="rotar") as con:
                con.execute("SELECT 1")
            return True
        except psycopg.Error:
            return False

    def revoke(self, c: Credential) -> None:
        self._disable(c["id"])
        with self._admin() as con:
            for role in ROLES:
                self._marcar(con, role, None)

    def discard(self, c: Credential) -> None:
        self._disable(c["id"])


def build_rotator(secret_cfg: dict) -> PostgresRotator:
    """Fábrica que usa el orquestador (convención en CONTRACT.md)."""
    return PostgresRotator(**secret_cfg["connection"])

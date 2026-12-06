"""Benchmark de Rotar contra las estrategias que usa hoy la industria. Dueños: Diego y Nicolás.

Mide, con tráfico real contra la app demo:
  - errores que ven los usuarios durante la rotación
  - segundos de caída
  - ventana de exposición: desde que se detecta la filtración hasta que la clave
    filtrada deja de servir (lo mide un "atacante" que intenta conectarse cada 0,2 s)
  - pasos humanos necesarios
  - si el sistema queda consistente cuando algo falla (rollback)

Estrategias comparadas (se emula la ESTRATEGIA, no el producto de cada empresa):
  revocar_primero  -> el flujo de GitGuardian: botón "Revoke" que invalida el secreto al
                      instante, y después una persona cambia el valor en el vault/config.
                      La app queda caída hasta que la clave nueva llega.
  cambio_en_lugar  -> script típico: cambia la contraseña del mismo usuario y después
                      actualiza el .env. Hay una ventana con la clave nueva aún no desplegada.
  aws_usuarios_alternados -> la rotación "alternating users" de AWS Secrets Manager:
                      activa el otro usuario con clave nueva y actualiza la app, pero según
                      la documentación de AWS, después de rotar AMBAS credenciales siguen
                      válidas. Sin caída, pero la clave filtrada sigue viva.
                      (La rotación "single user" de AWS y los roles estáticos de Vault cambian
                      la clave del mismo usuario: es la estrategia cambio_en_lugar.)
  rotar            -> Rotar: usuario alternado, consumidores, verificación y recién
                      ahí revoca la vieja.

Uso (con el entorno demo levantado):
  python -m bench.run --estrategia todas --repeticiones 5 --rps 40
Resultados: bench/results.json y una tabla markdown en pantalla.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import statistics
import threading
import time
from pathlib import Path

import psycopg
from psycopg import sql
import requests

from rotar.deploy import HotReloadDeployer
from rotar.health import HttpHealth
from rotar.orchestrator import Orchestrator, SecretBundle
from rotar.rotators.postgres import PostgresRotator
from rotar.updaters.env_file import EnvFileUpdater

APP = os.environ.get("BENCH_APP_URL", "http://localhost:8000")
ENV_FILE = Path(os.environ.get("BENCH_ENV_FILE", "demo/app/.env"))
PG = dict(host="localhost", port=5432, database="tienda", admin_user="postgres",
          admin_password_env="PG_ADMIN_PASSWORD")
HUMAN_DELAY_S = float(os.environ.get("BENCH_HUMAN_DELAY_S", "60"))  # tiempo que tarda una persona


# --------------------------------------------------------------------------- carga
class Load:
    """Genera tráfico constante contra /productos y registra cada respuesta."""

    def __init__(self, rps: int):
        self.rps, self.samples, self._stop = rps, [], threading.Event()

    def _worker(self, interval: float):
        s = requests.Session()
        while not self._stop.is_set():
            t0 = time.time()
            try:
                ok = s.get(f"{APP}/productos", timeout=2).status_code == 200
            except requests.RequestException:
                ok = False
            self.samples.append((t0, ok, time.time() - t0))
            time.sleep(max(0.0, interval - (time.time() - t0)))

    def start(self):
        workers = max(1, self.rps // 10)
        self.threads = [threading.Thread(target=self._worker, args=(workers / self.rps,), daemon=True)
                        for _ in range(workers)]
        for t in self.threads:
            t.start()

    def stop(self):
        self._stop.set()
        for t in self.threads:
            t.join(timeout=3)


class Attacker:
    """Intenta conectarse con la clave filtrada cada 0,2 s y anota cuándo deja de servir."""

    def __init__(self, user: str, password: str):
        self.user, self.password = user, password
        self.denied_at, self._stop = None, threading.Event()

    def _run(self):
        while not self._stop.is_set() and self.denied_at is None:
            try:
                with psycopg.connect(host=PG["host"], port=PG["port"], dbname=PG["database"],
                                     user=self.user, password=self.password, connect_timeout=2) as c:
                    c.execute("SELECT 1")
            except psycopg.Error:
                self.denied_at = time.time()
            time.sleep(0.2)

    def start(self):
        self.t = threading.Thread(target=self._run, daemon=True)
        self.t.start()

    def stop(self):
        self._stop.set()
        self.t.join(timeout=3)


# ---------------------------------------------------------------------- utilidades
def admin():
    return psycopg.connect(host=PG["host"], port=PG["port"], dbname=PG["database"],
                           user=PG["admin_user"], password=os.environ[PG["admin_password_env"]],
                           autocommit=True)


def read_env() -> dict:
    return dict(l.split("=", 1) for l in ENV_FILE.read_text().splitlines() if "=" in l and not l.startswith("#"))


def kill_sessions(con, role: str):
    con.execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = %s", (role,))


def downtime(samples) -> float:
    """Suma de los tramos con solo errores (aprox. por muestras consecutivas fallidas)."""
    total, start = 0.0, None
    for t, ok, _ in sorted(samples):
        if not ok and start is None:
            start = t
        elif ok and start is not None:
            total += t - start
            start = None
    if start is not None:
        total += sorted(samples)[-1][0] - start
    return total


# -------------------------------------------------------------------- estrategias
def revocar_primero(updater: EnvFileUpdater) -> int:
    """Revoca la clave filtrada al instante y la app queda caída hasta que una persona actúa."""
    current = read_env()["DB_USER"]
    with admin() as con:
        con.execute(sql.SQL("ALTER ROLE {} NOLOGIN").format(sql.Identifier(current)))
        kill_sessions(con, current)
    time.sleep(HUMAN_DELAY_S)  # una persona se entera, crea una clave nueva y la despliega
    new = secrets.token_urlsafe(24)
    with admin() as con:
        con.execute(sql.SQL("ALTER ROLE {} LOGIN PASSWORD {}").format(sql.Identifier(current), sql.Literal(new)))
    updater.write({"id": current, "secret": new, "meta": {}})
    return 3  # pasos humanos: enterarse, crear clave, actualizar consumidores


def cambio_en_lugar(updater: EnvFileUpdater) -> int:
    """Cambia la contraseña del mismo usuario y después actualiza el .env."""
    current = read_env()["DB_USER"]
    new = secrets.token_urlsafe(24)
    with admin() as con:
        con.execute(sql.SQL("ALTER ROLE {} PASSWORD {}").format(sql.Identifier(current), sql.Literal(new)))
        kill_sessions(con, current)  # sin esto el atacante con sesión abierta sigue dentro
    time.sleep(2)  # tiempo típico entre cambiar la clave y desplegar la config
    updater.write({"id": current, "secret": new, "meta": {}})
    return 1  # alguien tiene que correr el script


def aws_usuarios_alternados(updater: EnvFileUpdater) -> int:
    """Rotación "alternating users" de AWS Secrets Manager: el otro usuario recibe una clave nueva
    y la app pasa a usarlo, pero la credencial anterior NO se revoca (AWS la deja válida hasta la
    próxima rotación). Se emula en el mejor caso para AWS: rota en el instante de la detección."""
    current = read_env()["DB_USER"]
    other = "app_green" if current == "app_blue" else "app_blue"
    new = secrets.token_urlsafe(24)
    with admin() as con:
        con.execute(sql.SQL("ALTER ROLE {} LOGIN PASSWORD {}").format(sql.Identifier(other), sql.Literal(new)))
    updater.write({"id": other, "secret": new, "meta": {}})
    time.sleep(0.2)  # la app relee el .env (misma recarga en caliente que usa Rotar)
    return 0  # rotación automática programada


def rotar(updater: EnvFileUpdater) -> int:
    bundle = SecretBundle(
        secret_name="db_tienda",
        config={},
        rotator=PostgresRotator(**PG),
        updaters=[("env_file", updater)],
        deployer=HotReloadDeployer(),
        health_checker=HttpHealth(f"{APP}/health"),
    )
    orch = Orchestrator(bundle_factory=lambda _: bundle, db_path=Path("bench/bench.db"))
    result = orch.rotate_manual("db_tienda")
    if not result.ok:
        raise RuntimeError(f"Rotar no cerró el incidente: {result.status} ({result.error})")
    return 0


STRATEGIES = {"revocar_primero": revocar_primero, "cambio_en_lugar": cambio_en_lugar,
              "aws_usuarios_alternados": aws_usuarios_alternados, "rotar": rotar}


# --------------------------------------------------------------------- ejecución
def run_once(name: str, rps: int) -> dict:
    env = read_env()
    updater = EnvFileUpdater(str(ENV_FILE), {"user": "DB_USER", "password": "DB_PASSWORD"})
    load, attacker = Load(rps), Attacker(env["DB_USER"], env["DB_PASSWORD"])
    load.start()
    time.sleep(3)  # tráfico estable antes de la filtración
    detected_at = time.time()
    attacker.start()
    human_steps = STRATEGIES[name](updater)
    finished_at = time.time()
    time.sleep(5)  # seguir midiendo después del cambio
    load.stop()
    attacker.stop()
    window = [s for s in load.samples if s[0] >= detected_at]
    failed = sum(1 for s in window if not s[1])
    lat = [s[2] for s in window if s[1]]
    healthy = requests.get(f"{APP}/health", timeout=3).status_code == 200
    return {
        "estrategia": name,
        "requests": len(window),
        "errores": failed,
        "tasa_error_pct": round(100 * failed / max(1, len(window)), 2),
        "caida_s": round(downtime(window), 2),
        "exposicion_s": round(attacker.denied_at - detected_at, 2) if attacker.denied_at else None,
        "duracion_s": round(finished_at - detected_at, 2),
        "latencia_p95_ms": round(1000 * statistics.quantiles(lat, n=20)[18], 1) if len(lat) > 20 else None,
        "pasos_humanos": human_steps,
        "clave_filtrada_viva_al_final": attacker.denied_at is None,
        "app_sana_al_final": healthy,
    }


def reset():
    """Deja el entorno como al principio: app_blue activo con la clave filtrada conocida."""
    with admin() as con:
        con.execute("ALTER ROLE app_blue LOGIN PASSWORD 'clave_filtrada_demo_123'")
        con.execute("ALTER ROLE app_green NOLOGIN")
    EnvFileUpdater(str(ENV_FILE), {"user": "DB_USER", "password": "DB_PASSWORD"}).restore(
        {"DB_USER": "app_blue", "DB_PASSWORD": "clave_filtrada_demo_123"})
    time.sleep(2)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--estrategia", default="todas", choices=["todas", *STRATEGIES])
    p.add_argument("--repeticiones", type=int, default=3)
    p.add_argument("--rps", type=int, default=40)
    a = p.parse_args()
    names = list(STRATEGIES) if a.estrategia == "todas" else [a.estrategia]
    results = []
    for name in names:
        for i in range(a.repeticiones):
            reset()
            r = run_once(name, a.rps)
            r["corrida"] = i + 1
            results.append(r)
            print(json.dumps(r, ensure_ascii=False))
    Path("bench/results.json").write_text(json.dumps(results, indent=2, ensure_ascii=False))

    print("\n| Estrategia | Errores (mediana) | Caída s (mediana) | Exposición s (mediana) | Pasos humanos |")
    print("| --- | --- | --- | --- | --- |")
    for name in names:
        rs = [r for r in results if r["estrategia"] == name]
        med = lambda k: statistics.median([r[k] for r in rs if r[k] is not None] or [float("nan")])
        print(f"| {name} | {med('errores')} | {med('caida_s')} | {med('exposicion_s')} | {rs[0]['pasos_humanos']} |")


if __name__ == "__main__":
    main()

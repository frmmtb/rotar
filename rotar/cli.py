"""CLI de Rotar. Dueño: Nicolás.

  rotar rotate db_tienda          rotación manual
  rotar incidents                 incidentes y su ventana de exposición
  rotar report <id> --marco chile borrador de reporte regulatorio
  rotar watch ./repo              (TODO Diego) vigila commits y rota solo
"""
from __future__ import annotations

from pathlib import Path

import typer
import yaml

from . import db
from .deploy import ComposeRestartDeployer, HotReloadDeployer
from .health import HttpHealth
from .orchestrator import rotate
from .report import draft
from .rotators.mockapi import MockApiRotator
from .rotators.postgres import PostgresRotator
from .updaters.env_file import EnvFileUpdater
from .updaters.github import GitHubActionsUpdater

app = typer.Typer(help="Rotar: la clave filtrada se arregla sola.")


def load_secret(name: str, config: Path) -> dict:
    cfg = yaml.safe_load(config.read_text())
    return next(s for s in cfg["secrets"] if s["name"] == name)


def build(sec: dict):
    provider = sec.get("provider", "postgres")
    if provider == "postgres":
        rotator = PostgresRotator(**sec["connection"])
    elif provider == "mockapi":
        rotator = MockApiRotator(**sec["connection"])
    else:
        raise ValueError(f"Proveedor no soportado: {provider}")

    updaters = []
    for c in sec.get("consumers", []):
        if c["type"] == "env_file":
            updaters.append(EnvFileUpdater(c["path"], c["keys"]))
        elif c["type"] == "github_actions":
            updaters.append(GitHubActionsUpdater(c["repo"], c["secret"], c.get("token_env", "GITHUB_TOKEN")))
        else:
            raise ValueError(f"Tipo de consumidor no soportado: {c['type']}")

    d = sec["deploy"]
    deployer = HotReloadDeployer() if d["type"] == "hot_reload" else ComposeRestartDeployer(d["file"], d["service"])
    health = HttpHealth(sec["health"]["url"], sec["health"].get("timeout_s", 30))
    return rotator, updaters, deployer, health


def rotate_cmd(name: str = typer.Argument(..., help="nombre del secreto en rotar.yaml"),
               config: Path = Path("rotar.yaml")):
    """Rota un secreto ahora."""
    sec = load_secret(name, config)
    con = db.connect()
    inc = db.create_incident(con, name, "manual", {"manual": True}, db.now())
    ok = rotate(con, inc, *build(sec))
    typer.echo(f"incidente {inc}: {'CERRADO' if ok else 'ROLLBACK'}")


@app.command()
def incidents():
    """Lista los incidentes."""
    for r in db.connect().execute("SELECT id, secret_name, status, exposure_s FROM incidents ORDER BY id DESC"):
        exp = f"{r['exposure_s']:.1f} s" if r["exposure_s"] else "-"
        typer.echo(f"#{r['id']}  {r['secret_name']:<12} {r['status']:<14} exposición {exp}")


@app.command()
def report(incident_id: int, marco: str = typer.Option("chile", help="chile | nis2 | sec")):
    """Borrador de reporte regulatorio."""
    typer.echo(draft(db.connect(), incident_id, marco))


app.command("rotate")(rotate_cmd)

if __name__ == "__main__":
    app()

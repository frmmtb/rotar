"""CLI principal de Rotar construido con Typer."""

from __future__ import annotations

import importlib
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import typer
import uvicorn
from rich.console import Console
from rich.table import Table

from rotar import db
from rotar.orchestrator import Orchestrator, RotationResult

app = typer.Typer(
    name="rotar",
    help="Rotación automática de secretos filtrados con verificación y rollback.",
    no_args_is_help=True,
)
console = Console()


def _format_exposure(incident: dict[str, Any]) -> str:
    exposure = incident.get("exposure_s")
    if exposure is None and incident.get("status") not in db.TERMINAL_STATUSES:
        exposure = db.compute_exposure_s(incident["leaked_at"])
        return f"{exposure:.2f}s (en curso)"
    if exposure is None:
        return "-"
    return f"{float(exposure):.2f}s"


def _print_result(result: RotationResult) -> None:
    if result.ok:
        exp = f"{result.exposure_s:.2f}s" if result.exposure_s is not None else "-"
        console.print(
            f"[green]OK[/green] Incidente #{result.incident_id} ({result.secret_name}) "
            f"-> [bold]{result.status}[/bold] | ventana de exposición: {exp}"
        )
    else:
        console.print(
            f"[red]ROLLBACK[/red] Incidente #{result.incident_id} ({result.secret_name}) "
            f"-> [bold]{result.status}[/bold] | motivo: {result.error or 'desconocido'}"
        )


@app.command()
def watch(
    repo: Path = typer.Argument(..., help="Ruta al repositorio git a vigilar."),
    config: Path = typer.Option(Path("rotar.yaml"), "--config", "-c", help="Ruta a rotar.yaml."),
    db_path: Optional[Path] = typer.Option(None, "--db", help="Ruta a rotar.db."),
    interval: float = typer.Option(5.0, "--interval", "-i", help="Intervalo de sondeo en segundos."),
    once: bool = typer.Option(False, "--once", help="Ejecuta una sola pasada y termina."),
) -> None:
    """Vigila commits nuevos en un repo y dispara la rotación automática."""
    db.init_db(db_path)
    orchestrator = Orchestrator(config_path=config, db_path=db_path)

    # Al arrancar, retoma cualquier incidente que haya quedado a la mitad.
    resumed = orchestrator.resume_pending_incidents()
    for res in resumed:
        _print_result(res)

    detect_mod: Any | None = None
    try:
        detect_mod = importlib.import_module("rotar.detect")
    except ModuleNotFoundError:
        console.print(
            "[yellow]Aviso:[/yellow] rotar/detect.py aún no está disponible; "
            "se procesarán incidentes pendientes registrados en rotar.db."
        )

    console.print(f"[bold]Vigilando[/bold] {repo} cada {interval}s (Ctrl+C para salir)...")

    try:
        while True:
            if detect_mod is not None:
                findings = _run_detector_tick(detect_mod, repo, config, db_path)
                for item in findings:
                    if isinstance(item, dict) and "incident_id" in item:
                        res = orchestrator.run_incident(
                            int(item["incident_id"]),
                            raw_secret=item.get("secret"),
                        )
                        _print_result(res)

            # Procesar cualquier incidente DETECTED creado externamente por detect.py.
            for inc in db.get_resumable_incidents(db_path=db_path):
                if inc["status"] == db.STATUS_DETECTED:
                    res = orchestrator.run_incident(inc["id"])
                    _print_result(res)

            if once:
                break
            time.sleep(interval)
    except KeyboardInterrupt:
        console.print("\nVigilancia detenida.")


def _run_detector_tick(
    detect_mod: Any,
    repo: Path,
    config: Path,
    db_path: Path | None,
) -> list[dict[str, Any]]:
    for fn_name in ("scan_once", "detect_once", "poll_repo", "check_repo"):
        if hasattr(detect_mod, fn_name) and callable(getattr(detect_mod, fn_name)):
            fn = getattr(detect_mod, fn_name)
            try:
                out = fn(str(repo), config_path=str(config), db_path=str(db_path) if db_path else None)
            except TypeError:
                out = fn(str(repo))
            return list(out) if isinstance(out, (list, tuple)) else []
    return []


@app.command()
def rotate(
    secret_name: str = typer.Argument(..., help="Nombre del secreto en rotar.yaml (ej. db_tienda)."),
    config: Path = typer.Option(Path("rotar.yaml"), "--config", "-c", help="Ruta a rotar.yaml."),
    db_path: Optional[Path] = typer.Option(None, "--db", help="Ruta a rotar.db."),
) -> None:
    """Ejecuta una rotación manual de punta a punta para un secreto."""
    orchestrator = Orchestrator(config_path=config, db_path=db_path)
    try:
        result = orchestrator.rotate_manual(secret_name)
    except Exception as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1)

    _print_result(result)
    if not result.ok:
        raise typer.Exit(code=1)


@app.command()
def incidents(
    db_path: Optional[Path] = typer.Option(None, "--db", help="Ruta a rotar.db."),
) -> None:
    """Lista los incidentes del más nuevo al más viejo con su ventana de exposición."""
    rows = db.list_incidents(db_path=db_path)
    if not rows:
        console.print("No hay incidentes registrados.")
        return

    table = Table(title="Incidentes de Rotar")
    table.add_column("ID", justify="right", style="cyan")
    table.add_column("Secreto", style="bold")
    table.add_column("Huella")
    table.add_column("Estado")
    table.add_column("Detectado")
    table.add_column("Exposición", justify="right")

    for inc in rows:
        status = inc["status"]
        style = "green" if status == db.STATUS_CLOSED else ("red" if status == db.STATUS_ROLLED_BACK else "yellow")
        table.add_row(
            str(inc["id"]),
            inc["secret_name"],
            inc["fingerprint"][:12],
            f"[{style}]{status}[/{style}]",
            inc["detected_at"],
            _format_exposure(inc),
        )

    console.print(table)


@app.command()
def show(
    incident_id: int = typer.Argument(..., help="ID del incidente."),
    db_path: Optional[Path] = typer.Option(None, "--db", help="Ruta a rotar.db."),
) -> None:
    """Muestra los detalles y pasos de un incidente."""
    inc = db.get_incident(incident_id, db_path=db_path)
    if inc is None:
        console.print(f"[red]Incidente #{incident_id} no encontrado.[/red]")
        raise typer.Exit(code=1)

    console.print(f"[bold]Incidente #{inc['id']}[/bold] · {inc['secret_name']}")
    console.print(f"  Estado:      {inc['status']}")
    console.print(f"  Huella:      {inc['fingerprint'][:12]}")
    console.print(f"  Origen:      {json.dumps(inc['source'], ensure_ascii=False)}")
    console.print(f"  Filtrado:    {inc['leaked_at']}")
    console.print(f"  Detectado:   {inc['detected_at']}")
    console.print(f"  Revocado:    {inc['revoked_at'] or '-'}")
    console.print(f"  Exposición:  {_format_exposure(inc)}")

    steps = inc.get("steps", [])
    if not steps:
        console.print("\nSin pasos registrados.")
        return

    table = Table(title=f"Pasos del incidente #{incident_id}")
    table.add_column("#", justify="right")
    table.add_column("Timestamp")
    table.add_column("Paso", style="bold")
    table.add_column("OK")
    table.add_column("Detalle")

    for idx, step in enumerate(steps, start=1):
        ok_label = "[green]✔[/green]" if step["ok"] else "[red]✘[/red]"
        detail_str = json.dumps(step["detail"], ensure_ascii=False) if step["detail"] is not None else "-"
        table.add_row(str(idx), step["ts"], step["step"], ok_label, detail_str)

    console.print(table)


@app.command()
def resume(
    incident_id: Optional[int] = typer.Argument(None, help="ID del incidente a retomar (opcional)."),
    config: Path = typer.Option(Path("rotar.yaml"), "--config", "-c", help="Ruta a rotar.yaml."),
    db_path: Optional[Path] = typer.Option(None, "--db", help="Ruta a rotar.db."),
) -> None:
    """Retoma un incidente específico o todos los que quedaron interrumpidos."""
    orchestrator = Orchestrator(config_path=config, db_path=db_path)
    if incident_id is not None:
        results = [orchestrator.resume_incident(incident_id)]
    else:
        results = orchestrator.resume_pending_incidents()

    if not results:
        console.print("No hay incidentes pendientes por retomar.")
        return

    for res in results:
        _print_result(res)


@app.command()
def evidence(
    incident_id: int = typer.Argument(..., help="ID del incidente."),
    config: Path = typer.Option(Path("rotar.yaml"), "--config", "-c", help="Ruta a rotar.yaml."),
    db_path: Optional[Path] = typer.Option(None, "--db", help="Ruta a rotar.db."),
) -> None:
    """Evidencia forense desde el log de Postgres: uso externo durante la exposición e intentos tras revocar."""
    import yaml
    from rotar import forensics

    inc = db.get_incident(incident_id, db_path=db_path)
    if inc is None:
        console.print(f"[red]Incidente #{incident_id} no encontrado.[/red]")
        raise typer.Exit(code=1)
    sec = next((s for s in yaml.safe_load(Path(config).read_text())["secrets"] if s["name"] == inc["secret_name"]), {})
    cmd = (sec.get("logs") or {}).get("cmd")
    if not cmd:
        console.print("[red]Error:[/red] falta logs.cmd para este secreto en rotar.yaml.")
        raise typer.Exit(code=1)
    role = next((s["detail"].get("old_id") for s in inc["steps"] if s["step"] in ("OLD_REVOKED", "NEW_CREATED")
                 and isinstance(s["detail"], dict) and s["detail"].get("old_id")), None)
    if not role:
        console.print("[red]Error:[/red] el incidente aún no revocó ninguna credencial; no hay rol que investigar.")
        raise typer.Exit(code=1)
    lines = forensics.read_log(cmd)
    start = db.parse_iso(inc["leaked_at"])
    end = db.parse_iso(inc["revoked_at"]) if inc["revoked_at"] else datetime.now(timezone.utc)
    used = forensics.used_during_window(lines, role, sec.get("trusted_clients", []), start, end)
    traps = forensics.trap_hits(lines, role, end)
    db.record_step(incident_id, "FORENSICS", True, {"role": role, "external_connections": len(used),
                                                     "ips": sorted({u["ip"] for u in used})}, db_path=db_path)
    db.record_step(incident_id, "TRAP", True, {"role": role, "attempts": traps}, db_path=db_path)
    console.print(f"Conexiones externas durante la exposición: [bold]{len(used)}[/bold]")
    for ip, n in traps.items():
        console.print(f"Intentos posteriores con la clave revocada: [bold]{n}[/bold] desde {ip}")
    if not traps:
        console.print("Intentos posteriores con la clave revocada: 0")


@app.command()
def report(
    incident_id: int = typer.Argument(..., help="ID del incidente."),
    marco: str = typer.Option("chile", "--marco", help="Marco regulatorio: chile | nis2 | sec."),
    db_path: Optional[Path] = typer.Option(None, "--db", help="Ruta a rotar.db."),
) -> None:
    """Genera un borrador de reporte regulatorio a partir de rotar.db."""
    try:
        from rotar.report import draft
    except ModuleNotFoundError:
        console.print("[red]Error:[/red] No se encontró rotar/report.py (módulo de Joaquín).")
        raise typer.Exit(code=1)

    con = db.get_connection(db_path)
    try:
        console.print(draft(con, incident_id, marco))
    except Exception as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1)
    finally:
        con.close()


@app.command()
def dashboard(
    host: str = typer.Option("127.0.0.1", "--host", help="Host donde escuchar."),
    port: int = typer.Option(8800, "--port", "-p", help="Puerto del dashboard (8800 por contrato)."),
) -> None:
    """Levanta el dashboard FastAPI en el puerto 8800."""
    try:
        importlib.import_module("dashboard.app")
    except ModuleNotFoundError as exc:
        console.print(
            "[red]Error:[/red] No se encontró dashboard/app.py (módulo de Joaquín). "
            f"Detalle: {exc}"
        )
        raise typer.Exit(code=1)

    console.print(f"Levantando dashboard en http://{host}:{port}")
    uvicorn.run("dashboard.app:app", host=host, port=port, reload=False)


def main() -> None:
    app()


if __name__ == "__main__":
    main()

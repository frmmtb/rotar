"""Detector de claves filtradas. Dueño: Diego.

Plan A: gitleaks sobre los commits nuevos. Plan B: estas reglas regex.
Nunca guarda el secreto: devuelve su huella y dónde apareció.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field

from .plugins import fingerprint

RULES = {
    "postgres_url": re.compile(r"postgres(?:ql)?://(?P<user>[^:\s]+):(?P<secret>[^@\s]+)@"),
    "env_db_password": re.compile(r"^\+?\s*DB_PASSWORD\s*=\s*(?P<secret>\S+)", re.M),
    "generic_sk": re.compile(r"\b(?P<secret>sk_(?:live|test)_[A-Za-z0-9]{16,})\b"),
}


@dataclass
class Finding:
    rule: str
    fingerprint: str
    commit: str
    file: str
    secret: str = field(repr=False)  # solo en memoria: nunca aparece al imprimir
    user: str | None = None


def scan_diff(diff: str, commit: str) -> list[Finding]:
    """Busca secretos en las líneas agregadas de un diff de git."""
    findings, current_file = [], "?"
    for line in diff.splitlines():
        if line.startswith("+++ b/"):
            current_file = line[6:]
        if not line.startswith("+") or line.startswith("+++"):
            continue
        for name, rx in RULES.items():
            for m in rx.finditer(line):
                s = m.group("secret")
                findings.append(Finding(name, fingerprint(s), commit, current_file, s, user=m.groupdict().get("user")))
    return findings


def new_commits(repo: str, since: str | None) -> list[str]:
    rng = f"{since}..HEAD" if since else "-1"
    out = subprocess.run(["git", "-C", repo, "rev-list", rng], capture_output=True, text=True, check=True)
    return out.stdout.split()


def _gitleaks(repo: str, commit: str) -> list[Finding]:
    """Plan A: gitleaks sobre un commit. Si no está instalado o falla, devuelve []."""
    if not shutil.which("gitleaks"):
        return []
    with tempfile.TemporaryDirectory() as tmp:
        report = os.path.join(tmp, "r.json")
        run = subprocess.run(["gitleaks", "git", repo, f"--log-opts=-1 {commit}", "--report-format", "json",
                              "--report-path", report, "--no-banner", "--exit-code", "0"],
                             capture_output=True, text=True)
        if run.returncode != 0 or not os.path.exists(report):
            return []
        try:
            items = json.loads(open(report).read() or "[]")
        except ValueError:
            return []
    out = []
    for it in items:
        s = it.get("Secret")
        if s:
            out.append(Finding(f"gitleaks:{it.get('RuleID', '?')}", fingerprint(s), commit, it.get("File", "?"), s))
    return out


def scan_commit(repo: str, commit: str) -> list[Finding]:
    diff = subprocess.run(["git", "-C", repo, "show", "--format=", commit],
                          capture_output=True, text=True, check=True).stdout
    found, seen = [], set()
    # las regex van primero: traen `user` (postgres_url), que identify necesita
    for f in scan_diff(diff, commit) + _gitleaks(repo, commit):
        if f.fingerprint not in seen:
            seen.add(f.fingerprint)
            found.append(f)
    return found

# TODO(Diego): rotar watch -> cada 5 s: git pull, new_commits(), scan_commit(),
#              identify(), db.create_incident() y llamar al orquestador.


from datetime import datetime, timezone
from pathlib import Path
from . import db

def _git(repo: str, *args: str) -> str:
    return subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True, check=True).stdout.strip()

def scan_once(repo: str, config_path: str | None = None, db_path: str | None = None) -> list[dict]:
    """Una pasada: commits nuevos -> hallazgos -> incidentes. La llama `rotar watch` (cli.py, de Nicolás)."""
    p = Path(_git(repo, "rev-parse", "--git-path", "rotar_last"))   # dentro de .git (también en worktrees): nunca se commitea
    state = p if p.is_absolute() else Path(repo) / p
    head = _git(repo, "rev-parse", "HEAD")
    if not state.exists():                          # primera vez: no re-escanear la historia
        state.write_text(head)
        return []
    if _git(repo, "remote"):
        try:
            subprocess.run(["git", "-C", repo, "pull", "--ff-only", "-q"], check=True, capture_output=True)
            head = _git(repo, "rev-parse", "HEAD")
        except Exception as exc:   # sin red, sin ff, etc.: se sigue con lo local; no se imprime la salida de git (puede traer la URL del remoto)
            print(f"[rotar] git pull falló ({type(exc).__name__}); se escanea lo que hay en local", file=sys.stderr)
    out = []
    for c in reversed(new_commits(repo, state.read_text().strip())):
        for f in scan_commit(repo, c):
            try:
                from .identify import identify       # aquí adentro: evita import circular
                name = identify(f, Path(config_path or "rotar.yaml"))
                if not name:
                    continue
                ts = _git(repo, "show", "-s", "--format=%ct", c)
                leaked_at = datetime.fromtimestamp(int(ts), timezone.utc).isoformat()   # exposición real: desde el commit
                inc = db.create_incident(name, f.fingerprint, {"commit": c, "file": f.file, "rule": f.rule},
                                         leaked_at, db_path=db_path, known_secrets=[f.secret])
                out.append({"incident_id": inc, "secret": f.secret})
            except Exception as exc:                 # un hallazgo roto no debe frenar a los demás; NUNCA se imprime el secreto
                print(f"[rotar] no se pudo procesar {f.rule} en {f.file} (huella {f.fingerprint[:12]}): {type(exc).__name__}",
                      file=sys.stderr)
    state.write_text(head)
    return out

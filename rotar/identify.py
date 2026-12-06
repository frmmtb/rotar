from __future__ import annotations
from pathlib import Path
import yaml
from .rotators.postgres import PostgresRotator

def identify(finding, config: Path) -> str | None:
    """Dice a qué secreto de rotar.yaml pertenece un hallazgo: intenta entrar con la clave filtrada."""
    cfg = yaml.safe_load(Path(config).read_text())
    for sec in cfg["secrets"]:
        if sec.get("provider") != "postgres":
            continue
        rotator = PostgresRotator(**sec["connection"])
        user = getattr(finding, "user", None) or rotator.current()["id"]
        if rotator.validate({"id": user, "secret": finding.secret, "meta": {}}):
            return sec["name"]
    return None   # no es nuestra o ya está muerta

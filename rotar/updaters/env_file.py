"""Actualizador de archivos .env. Dueño: Joaquín.

Reemplaza solo las líneas de las claves indicadas y deja el resto intacto.
La escritura es atómica (archivo temporal + rename) para que la app nunca lea
un .env a medio escribir.
"""
from __future__ import annotations

import os
import tempfile
from pathlib import Path

from ..plugins import Credential


class EnvFileUpdater:
    readable = True

    def __init__(self, path: str, keys: dict):
        self.path = Path(path)
        self.user_key = keys["user"]
        self.password_key = keys["password"]

    def _read(self) -> dict[str, str]:
        out = {}
        for line in self.path.read_text().splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1)
                out[k.strip()] = v
        return out

    def _write_values(self, values: dict[str, str]) -> None:
        lines, seen = [], set()
        for line in self.path.read_text().splitlines():
            key = line.split("=", 1)[0].strip() if "=" in line else None
            if key in values:
                lines.append(f"{key}={values[key]}")
                seen.add(key)
            else:
                lines.append(line)
        lines += [f"{k}={v}" for k, v in values.items() if k not in seen]
        fd, tmp = tempfile.mkstemp(dir=self.path.parent)
        with os.fdopen(fd, "w") as f:
            f.write("\n".join(lines) + "\n")
        os.replace(tmp, self.path)

    def snapshot(self) -> dict:
        vals = self._read()
        return {self.user_key: vals.get(self.user_key, ""), self.password_key: vals.get(self.password_key, "")}

    def write(self, c: Credential) -> None:
        self._write_values({self.user_key: c["id"], self.password_key: c["secret"]})

    def restore(self, snap: dict) -> None:
        self._write_values(snap)

    def current_credential(self) -> Credential | None:
        try:
            vals = self._read()
        except FileNotFoundError:
            return None
        user, password = vals.get(self.user_key), vals.get(self.password_key)
        if not user or not password:
            return None
        return {"id": user, "secret": password, "meta": {}}

    def verify(self, c: Credential) -> bool:
        vals = self._read()
        return vals.get(self.user_key) == c["id"] and vals.get(self.password_key) == c["secret"]


def build_updater(consumer_cfg: dict) -> EnvFileUpdater:
    """Fábrica que usa el orquestador (convención en CONTRACT.md)."""
    return EnvFileUpdater(consumer_cfg["path"], consumer_cfg["keys"])

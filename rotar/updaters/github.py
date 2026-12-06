"""Actualizador de secretos de GitHub Actions. Dueño: Joaquín.

GitHub exige cifrar el valor con la clave pública del repo (sealed box de libsodium).
Docs: https://docs.github.com/en/rest/actions/secrets
"""
from __future__ import annotations

import base64
import os

import requests
from nacl import encoding, public

from ..plugins import Credential

API = "https://api.github.com"


class GitHubActionsUpdater:
    readable = False   # GitHub nunca devuelve el valor de un secreto

    def __init__(self, repo: str, secret: str, token_env: str = "GITHUB_TOKEN"):
        self.repo, self.secret = repo, secret
        self.h = {
            "Authorization": f"Bearer {os.environ[token_env]}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    def _updated_at(self) -> str | None:
        r = requests.get(f"{API}/repos/{self.repo}/actions/secrets/{self.secret}", headers=self.h, timeout=10)
        return r.json().get("updated_at") if r.ok else None

    def _put(self, value: str) -> None:
        key = requests.get(f"{API}/repos/{self.repo}/actions/secrets/public-key", headers=self.h, timeout=10).json()
        box = public.SealedBox(public.PublicKey(key["key"].encode(), encoding.Base64Encoder()))
        enc = base64.b64encode(box.encrypt(value.encode())).decode()
        r = requests.put(f"{API}/repos/{self.repo}/actions/secrets/{self.secret}", headers=self.h,
                         json={"encrypted_value": enc, "key_id": key["key_id"]}, timeout=10)
        r.raise_for_status()

    def snapshot(self) -> dict:
        # GitHub no deja leer el valor de un secreto. Si el orquestador tiene la
        # credencial vieja en memoria puede incluirla en el snapshot ("secret");
        # si no, el motor de rollback la reescribe con write().
        return {"updated_at": self._updated_at()}

    def write(self, c: Credential) -> None:
        self._before = self._updated_at()
        self._put(c["secret"])

    def restore(self, snap: dict) -> None:
        old_secret = snap.get("secret")
        if old_secret:
            self._put(old_secret)

    def verify(self, c: Credential) -> bool:
        after = self._updated_at()
        return after is not None and after != getattr(self, "_before", None)


def build_updater(consumer_cfg: dict) -> GitHubActionsUpdater:
    """Fábrica que usa el orquestador (convención en CONTRACT.md)."""
    return GitHubActionsUpdater(
        consumer_cfg["repo"],
        consumer_cfg["secret"],
        consumer_cfg.get("token_env", "GITHUB_TOKEN"),
    )

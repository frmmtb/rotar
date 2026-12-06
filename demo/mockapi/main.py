"""API de prueba (mock) para demostrar una segunda credencial.

- POST /keys      -> crea una key nueva y la devuelve (solo una vez en claro)
- DELETE /keys/{id} -> revoca una key
- GET /health (header X-Rotar-Key) -> 200 si la key es válida, 401 si no
  (la key va en un header y no en la URL, porque las URLs quedan en los logs)

Sin secretos en logs ni en respuestas de error.
"""
from __future__ import annotations

import secrets
import uuid

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

app = FastAPI(title="mockapi")

# Almacén en memoria: {key_id: secret}. Se pierde al reiniciar (solo demo).
KEYS: dict[str, str] = {}


class KeyOut(BaseModel):
    id: str
    secret: str


@app.post("/keys", response_model=KeyOut)
def create_key():
    key_id = "key_" + uuid.uuid4().hex[:8]
    secret = "sk_" + secrets.token_urlsafe(24)
    KEYS[key_id] = secret
    return {"id": key_id, "secret": secret}


@app.delete("/keys/{key_id}")
def delete_key(key_id: str):
    if key_id not in KEYS:
        raise HTTPException(status_code=404, detail="not found")
    del KEYS[key_id]
    return {"deleted": key_id}


@app.get("/health")
def health(x_rotar_key: str = Header(default="")):
    key = x_rotar_key
    # Válida si la key existe y coincide con su secreto.
    # La respuesta NUNCA incluye el secreto.
    # Devuelve db/user para ser compatible con el verificador HTTP de Rotar.
    for key_id, secret in KEYS.items():
        if secret == key:
            return {"db": "ok", "user": key_id, "ok": True, "id": key_id}
    raise HTTPException(status_code=401, detail="invalid key")


@app.get("/")
def root():
    return {"service": "mockapi", "keys": len(KEYS)}

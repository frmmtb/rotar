# Contrato entre piezas (`CONTRACT.md`)

> Nadie cambia este contrato sin avisar al resto del equipo.

## Regla central y regla de seguridad

- **Regla central:** la clave vieja nunca se revoca hasta que la nueva está verificada en producción. Si algo falla después de crear la clave nueva, el sistema vuelve todo atrás automáticamente (`ROLLING_BACK -> ROLLED_BACK`) sin botar producción.
- **Regla de seguridad:** ningún log, tabla, `print` ni respuesta HTTP contiene un secreto. Solo huellas (`sha256[:12]`, o `sha256` completo en `incidents.fingerprint`). El `.env` real nunca se sube al repositorio.

---

## Configuración (`rotar.yaml`)

```yaml
secrets:
  - name: db_tienda
    provider: postgres
    connection:
      host: localhost
      port: 5432
      database: tienda
      admin_user: postgres
      admin_password_env: PG_ADMIN_PASSWORD  # se lee del entorno, nunca del yaml
    strategy: alternating                    # app_blue <-> app_green
    consumers:
      - type: env_file
        path: ./demo/app/.env
        keys: {user: DB_USER, password: DB_PASSWORD}
      - type: github_actions
        repo: equipo/tienda-demo
        secret: DB_PASSWORD
        token_env: GITHUB_TOKEN
    deploy: {type: compose, file: ./demo/docker-compose.yml, service: app}
    health: {url: http://localhost:8000/health, expect_status: 200, timeout_s: 30}
```

---

## Tablas de `rotar.db` (SQLite)

```sql
CREATE TABLE incidents (
    id          INTEGER PRIMARY KEY,
    secret_name TEXT NOT NULL,
    fingerprint TEXT NOT NULL,   -- sha256 del secreto, nunca el secreto
    source      TEXT NOT NULL,   -- JSON {commit, file, line}
    leaked_at   TEXT NOT NULL,   -- hora del commit
    detected_at TEXT NOT NULL,
    revoked_at  TEXT,
    status      TEXT NOT NULL,   -- estados del orquestador
    exposure_s  REAL             -- revoked_at - leaked_at
);

CREATE TABLE steps (
    id          INTEGER PRIMARY KEY,
    incident_id INTEGER REFERENCES incidents(id),
    ts          TEXT NOT NULL,
    step        TEXT NOT NULL,   -- NEW_CREATED, CONSUMERS_UPDATED, ...
    ok          INTEGER NOT NULL, -- 1 o 0
    detail      TEXT             -- JSON, sin secretos
);
```

---

## Máquina de estados del orquestador (`rotar/orchestrator.py`)

Flujo normal:

```text
DETECTED -> IDENTIFIED -> NEW_CREATED -> CONSUMERS_UPDATED -> DEPLOYED -> VERIFIED -> OLD_REVOKED -> CLOSED
```

- Si el identificador determina que la clave está muerta o no corresponde a un secreto registrado, el incidente se cierra sin rotar (`CLOSED`).
- Si algo falla después de `NEW_CREATED`:

```text
ROLLING_BACK -> ROLLED_BACK
```

y se avisa a una persona.

---

## Interfaces de plugins (`rotar/plugins.py`)

```python
from typing import Protocol, TypedDict


class Credential(TypedDict):
    id: str       # p. ej. "app_green"
    secret: str   # solo vive en memoria
    meta: dict


class Rotator(Protocol):
    def current(self) -> Credential: ...
    def create(self) -> Credential: ...                # crea o reactiva la nueva
    def validate(self, c: Credential) -> bool: ...      # conecta de verdad
    def revoke(self, c: Credential) -> None: ...        # deja inútil la vieja
    def discard(self, c: Credential) -> None: ...       # borra la nueva en rollback


class Updater(Protocol):
    def snapshot(self) -> dict: ...                     # valor actual, para rollback
    def write(self, c: Credential) -> None: ...
    def restore(self, snap: dict) -> None: ...
    def verify(self, c: Credential) -> bool: ...
```

---

## Comandos (`rotar/cli.py`, con Typer)

```bash
rotar watch ./tienda-demo   # vigila commits y dispara la rotación
rotar rotate db_tienda      # rotación manual
rotar incidents             # lista incidentes con su ventana de exposición
rotar show <id>             # pasos de un incidente
rotar dashboard             # levanta el dashboard en :8800
```

---

## API del dashboard (FastAPI, puerto 8800)

| Método y ruta | Devuelve |
|---|---|
| `GET /incidents` | Incidentes, del más nuevo al más viejo |
| `GET /incidents/{id}` | Incidente con sus pasos |
| `GET /live` | Incidente en curso y segundos de exposición hasta ahora |

---

## Módulos de las otras piezas que el orquestador carga

Cada módulo expone una función fábrica que recibe su bloque de `rotar.yaml`:

| Módulo | Función | Devuelve |
|---|---|---|
| `rotar/rotators/<provider>.py` | `build_rotator(secret_cfg)` | objeto `Rotator` |
| `rotar/updaters/<type>.py` (`github_actions` -> `github.py`) | `build_updater(consumer_cfg)` | objeto `Updater` |
| `rotar/deploy.py` | `build_deployer(deploy_cfg)` | objeto con `deploy() -> None` (lanza excepción si falla) |
| `rotar/health.py` | `build_health_checker(health_cfg)` | objeto con `check(c: Credential \| None = None) -> bool` |
| `rotar/identify.py` | `is_alive(secret_cfg, secret: str \| None) -> bool` | `False` cierra el incidente sin rotar |
| `rotar/detect.py` | `scan_once(repo, config_path=None, db_path=None)` | lista de `{"incident_id": int, "secret": str}` |

Si un módulo no expone la fábrica, el orquestador intenta los nombres de clase habituales, pero lo acordado es lo de esta tabla.

## Retomar incidentes

- `VERIFIED`: solo se revoca la vieja y se cierra.
- `NEW_CREATED`, `CONSUMERS_UPDATED`, `DEPLOYED`: se escribe `rotator.current()` (la clave vieja, nunca revocada hasta `VERIFIED`) en todos los consumidores, se redespliega y se repite el ciclo. Por eso `Rotator.current()` debe seguir devolviendo la clave vieja hasta que se llame a `revoke`.
- `ROLLING_BACK`: se termina el rollback escribiendo la clave vieja en los consumidores y descartando la credencial nueva por su `id`.

## Extensiones opcionales (compatibles con lo anterior)

Nada de esto rompe a quien no lo use.

- `rotar.yaml`: cada consumidor acepta `enabled: false` para dejarlo registrado sin activarlo. El orquestador lo salta y no exige su token. Es lo que usa `github_actions` hasta que exista el repo de prueba.
- `Updater.current_credential() -> Credential | None` (opcional): devuelve la credencial que el consumidor tiene guardada ahora. `env_file` lo implementa. El orquestador lo usa para recuperar la clave vieja cuando el proveedor no la entrega (Postgres), así que retomar y hacer rollback nunca escriben una clave vacía.
- `Updater.readable` (opcional, por defecto `True`): `False` si el consumidor no deja leer su valor (GitHub Actions). El rollback no da por restaurado un consumidor ilegible si no conoce la clave vieja.
- `identify.is_alive(secret_cfg, secret, user=None)`: `user` es opcional. Sin secreto (rotación manual) devuelve `True`.
- Postgres: la clave nueva se marca con el comentario de rol `rotar:pendiente` hasta que se revoca la vieja o se descarta la nueva. `current()` devuelve el rol con login que no está pendiente, así que sigue siendo la clave vieja hasta `revoke`.
- Retomar sin clave vieja disponible (todos los consumidores ya tienen una clave nueva que se perdió con el proceso): el orquestador sigue hacia adelante (`RESUME_RESET` con `mode: forward_recovery`). Si eso falla no descarta la clave nueva, porque la app podría estar usándola, y avisa a una persona.

# Contrato entre piezas

Nadie cambia esto sin avisar al equipo.

1. **Interfaces:** `rotar/plugins.py` (`Rotator`, `Updater`, `Deployer`, `HealthCheck`, `Credential`).
2. **Diario:** `rotar/db.py`. Tablas `incidents` y `steps`. Estados en `db.STATES`.
3. **Configuración:** `rotar.yaml`. Contraseñas de admin y tokens se leen del entorno, nunca del yaml.
4. **Regla de oro:** la clave vieja nunca se revoca antes de que la nueva esté verificada.
5. **Seguridad:** ningún log, tabla, print ni respuesta HTTP lleva un secreto. Solo `fingerprint()`.
6. **App demo:** `GET /health` responde `{"db": "ok", "user": "<rol>"}`; relee `.env` cuando cambia.
7. **Ramas:** cada uno en la suya, PR a `main`, nunca push directo a `main` después del primer commit.

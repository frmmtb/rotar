# Arquitectura de Rotar

![Arquitectura de Rotar](arquitectura.svg)

**El core es una regla:** la clave vieja nunca se revoca antes de que la nueva esté verificada.
Se cumple con tres piezas: usuarios alternados (`app_blue` ↔ `app_green`), verificación real
(`/health` + conexión directa) y rollback automático si cualquier paso falla.

## Flujo de una rotación

| # | Paso | Pieza | Tiempo medido (mediana de 5) |
| --- | --- | --- | --- |
| 1 | Detectar la clave en un commit nuevo (gitleaks + regex) y guardar solo su huella | `rotar/detect.py` (`rotar watch`) | cada 5 s |
| 2 | Confirmar que es nuestra y que sigue viva (intenta entrar con ella) | `rotar/identify.py` | incluido en los ~1,2 s de punta a punta |
| 3 | Crear o activar la credencial nueva y probar que conecta | `rotar/rotators/postgres.py` | 24 ms |
| 4 | Escribirla en cada consumidor registrado | `rotar/updaters/` | 3 ms |
| 5 | Desplegar: la app relee el `.env` sola | `rotar/deploy.py` | 202 ms |
| 6 | Verificar: `/health` responde con el usuario nuevo | `rotar/health.py` | 5 ms |
| 7 | Revocar la vieja y cortar sus sesiones abiertas | `rotar/rotators/postgres.py` | 8 ms |
| | **Total de la rotación** | `rotar/orchestrator.py` | **~240 ms** |

Si falla cualquier paso desde el 3: se restauran los consumidores en orden inverso, se vuelve a
desplegar, se desactiva la credencial nueva y se verifica que la app funcione con la vieja.
Medido: 10/10 corridas con fallos inyectados terminaron consistentes (`bench/rollback.py`).

## Estado de cada pieza

| Pieza | Estado | Dueño |
| --- | --- | --- |
| Orquestador con rollback y reanudación (`rotar resume`) | ✔ medido | Nicolás |
| Rotador Postgres (usuarios alternados) | ✔ medido | Martín |
| Actualizador `.env` | ✔ medido | Joaquín |
| Actualizador GitHub Actions | Código listo, por probar | Joaquín |
| Despliegue por recarga en caliente | ✔ medido | Martín |
| Despliegue con `docker compose restart` | Código listo, por probar | Martín |
| Verificación `/health` + conexión directa | ✔ medido | Martín |
| Detector (`rotar watch`: gitleaks + regex, dedup por huella) | ✔ probado de punta a punta: commit → CLOSED en ~1,2 s | Diego |
| Identificador | ✔ probado contra Postgres | Diego |
| Forense (`rotar evidence`: uso externo durante la exposición + trampa post-revocación) | ✔ con tests | Diego |
| Segunda credencial: mockapi | ✔ rotación probada | Martín |
| Entorno demo con Docker (`./demo.sh`) | ✔ probado | Martín |
| Reporte regulatorio (Chile, NIS2, SEC) | ✔ genera borrador | Joaquín |
| Dashboard (`rotar dashboard`, puerto 8800) | ✔ con tests | Joaquín |
| Fuentes: alertas de secret scanning, logs y CI | Próximo conector | — |
| Rotadores AWS IAM, Vault; actualizadores Kubernetes, Vault | Próximo conector | — |

## Piezas y responsabilidades

```
fuentes ──▶ detector ──▶ identificador ──▶ ORQUESTADOR ──▶ rotar.db (diario)
                                               │                  │
                 ┌──────────────┬──────────────┼──────────────┐   └─▶ salidas:
                 ▼              ▼              ▼              ▼       atacante (demo)
             rotadores    actualizadores   despliegue    verificación  dashboard
             (proveedor)  (consumidores)   (recarga)     (/health)     reporte
                                                              │        benchmarks
                                       falla ─── rollback ◀───┘
```

- **Plugins** (`rotar/plugins.py`): `Rotator`, `Updater`, `Deployer`, `HealthCheck`.
  Agregar un proveedor o consumidor nuevo es implementar su interfaz; el orquestador no cambia.
- **Diario** (`rotar/db.py`): cada paso con su hora. Nunca guarda secretos, solo huellas.
- **Configuración** (`rotar.yaml`): qué secretos existen y dónde se usan. Contraseñas y tokens,
  siempre desde variables de entorno.

## Decisiones de diseño

| Decisión | Por qué |
| --- | --- |
| Usuarios alternados en vez de cambiar la contraseña del mismo usuario | Cambiar la del mismo usuario mata la vieja al instante y bota la app (medido: 3,9% de errores) |
| Recarga en caliente del `.env` | Reiniciar la app causa caída; recargar no (medido: 0 errores) |
| Verificar antes de revocar | Revocar primero bota la app hasta que alguien la arregla (medido: 22,5% de errores) |
| Cortar sesiones abiertas al revocar | Sin esto, un atacante con una conexión abierta sigue dentro |
| Escritura atómica del `.env` | La app nunca lee un archivo a medio escribir |
| Solo huellas en logs y diario | El sistema que protege claves no puede filtrarlas |

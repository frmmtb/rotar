# Rotar — la clave filtrada se arregla sola

Rota claves filtradas de punta a punta: crea la nueva, actualiza dónde se usa, verifica y revoca
la vieja, con rollback si algo falla. Hecho en Hack Infra Futuro 2026, track Infraestructura y Dev Tools.

## Por qué

- El 64% de las claves válidas filtradas en 2022 seguía activa en 2026 (GitGuardian).
- Atacantes con agentes de IA pasaron de encontrar un secreto en GitHub a sacar datos de Azure Key Vault
  en **5 minutos** (Microsoft, nov. 2026).
- Nadie rota porque rotar a mano bota producción. Rotar lo hace sin caída y vuelve atrás si algo falla.

## Resultados medidos (40 req/s de tráfico real)

| | Errores | Caída | Exposición | Pasos humanos | Rollback |
| --- | --- | --- | --- | --- | --- |
| Revocar primero | 59 (22,5%) | 28,1 s | 0,2 s | 3 | — |
| Cambio en el lugar | 8 (3,9%) | 2,1 s | 0,2 s | 1 | No |
| **Rotar** | **0** | **0 s** | **0,42 s** | **0** | **10/10** |

Detalle y método: [bench/RESULTADOS.md](bench/RESULTADOS.md).

## Cómo funciona

```
commit filtrado → detector → identificador → ORQUESTADOR
                                               ├─ crea credencial nueva (app_blue ↔ app_green)
                                               ├─ actualiza consumidores (.env, GitHub Actions)
                                               ├─ despliega (recarga en caliente)
                                               ├─ verifica (/health + conexión directa)
                                               ├─ revoca la vieja y corta sus sesiones
                                               └─ si algo falla: rollback, todo queda como estaba
```

Cada proveedor y cada consumidor es un plugin (`rotar/plugins.py`). Reglas: [CONTRACT.md](CONTRACT.md).

## Probarlo

```bash
pip install -e ".[dev]"
cp demo/app/.env.example demo/app/.env
docker compose -f demo/docker-compose.yml up -d --build      # Postgres + app tienda
export PG_ADMIN_PASSWORD=admin_demo
python demo/attacker.py &                                      # el atacante con la clave filtrada
rotar rotate db_tienda                                         # rota: el atacante pasa a ✘
rotar incidents
rotar report 1 --marco chile                                   # borrador para la Ley 21.663
```

Sin Docker: Postgres 16 local + `cd demo/app && ENV_PATH=$PWD/.env DB_HOST=localhost uvicorn main:app`.

## Equipo

Diego (detección, ataque, benchmarks) · Nicolás (orquestador, rollback, CLI) ·
Martín (entorno demo, Postgres, despliegue) · Joaquín (consumidores, dashboard, reporte, pitch).
Tareas: [docs/TAREAS.md](docs/TAREAS.md).

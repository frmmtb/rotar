# Rotar — la clave filtrada se arregla sola

Rota claves filtradas de punta a punta: crea la nueva, actualiza dónde se usa, verifica y revoca
la vieja, con rollback si algo falla. Hecho en Hack Infra Futuro 2026, track Infraestructura y Dev Tools.

## Por qué

- El 64% de las claves válidas filtradas en 2022 seguía activa en 2026 (GitGuardian).
- Atacantes con agentes de IA pasaron de encontrar un secreto en GitHub a sacar datos de Azure Key Vault
  en **5 minutos** (Microsoft, nov. 2026).
- Nadie rota porque rotar a mano bota producción. Rotar lo hace sin caída y vuelve atrás si algo falla.

## Resultados medidos (40 req/s de tráfico real, 5-dic-2026)

| | Errores | Caída | Exposición | Pasos humanos | Rollback |
| --- | --- | --- | --- | --- | --- |
| GitGuardian (revocar en un clic) | 60 (23%) | 28,1 s | 0,23 s | 3 | — |
| Cambio en el lugar (AWS single user, Vault) | 8 (3,9%) | 2,1 s | 0,24 s | 1 | No |
| AWS Secrets Manager (usuarios alternados) | 0 | 0 s | **nunca: la filtrada sigue viva** | 0 | — |
| **Rotar** | **0** | **0 s** | **0,45 s** | **0** | **10/10** |

![Rotar vs. la competencia](bench/competencia.png)

De punta a punta con `rotar watch` (commit con la clave → clave muerta): **~1,2 s**.

Detalle y método: [bench/RESULTADOS.md](bench/RESULTADOS.md).

## Cómo funciona

![Arquitectura de Rotar](docs/arquitectura.svg)

**El core:** la clave vieja nunca se revoca antes de que la nueva esté verificada. Una rotación
completa dura ~240 ms. Cada proveedor y cada consumidor es un plugin (`rotar/plugins.py`).

Detalle, tiempos por paso, estado de cada pieza y decisiones de diseño:
[docs/ARQUITECTURA.md](docs/ARQUITECTURA.md). Reglas entre piezas: [CONTRACT.md](CONTRACT.md).

## Probarlo

```bash
pip install -e ".[dev]"
./demo.sh                                   # Postgres + app tienda + mockapi (o: make demo)
export PG_ADMIN_PASSWORD=admin_demo

# Rotación manual
python demo/attacker.py &                   # el atacante con la clave filtrada
rotar rotate db_tienda                      # rota: el atacante pasa a ✘, la app sigue arriba
rotar rotate mockapi_demo                   # segunda credencial

# Detección automática: un commit con la clave dispara la rotación
mkdir /tmp/victima && cd /tmp/victima && git init -q && echo t > README.md && git add . && git commit -qm init && cd -
rotar watch /tmp/victima & sleep 2           # vigila cada 5 s (la 1.ª pasada guarda el punto de partida)
echo "DB_PASSWORD=clave_filtrada_demo_123" > /tmp/victima/.env
git -C /tmp/victima add . && git -C /tmp/victima commit -qm oops    # → incidente CLOSED en ~1 s

# Evidencia, reporte y dashboard
rotar incidents
rotar evidence 1                            # ¿alguien externo usó la clave? ¿quién la sigue intentando?
rotar report 1 --marco chile                # borrador para la Ley 21.663 (también nis2 | sec)
rotar dashboard                             # http://localhost:8800
ROTAR_DEMO_CONTROLS=1 rotar dashboard      # panel con botones: Rotar ahora, Reiniciar demo y el atacante en vivo
```

Para `rotar evidence`, pon en `rotar.yaml` → `trusted_clients` la IP de la app que imprime `./demo.sh`.
Sin Docker: Postgres 16 local + `cd demo/app && ENV_PATH=$PWD/.env DB_HOST=localhost uvicorn main:app`.

## Equipo

Diego (detección, forense, ataque, benchmarks) · Nicolás (orquestador, rollback, reanudación, CLI) ·
Martín (entorno demo, Postgres, mockapi, despliegue) · Joaquín (consumidores, dashboard, reporte, pitch).
Tareas: [docs/TAREAS.md](docs/TAREAS.md).

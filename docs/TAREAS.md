# Tareas por persona

Estado al 6-dic, 00:55. En main: rotación de punta a punta (Postgres + mockapi), detección automática
(`rotar watch`), rollback y reanudación, forense (`rotar evidence`), dashboard, reporte regulatorio y
benchmarks. 33 tests en verde.

## Martín (MaRetamal) · entorno demo, Postgres y despliegue
- [x] `demo/docker-compose.yml`, `demo/db/init.sql`, app tienda con recarga en caliente
- [x] `rotar/rotators/postgres.py` (usuarios alternados) y `rotar/deploy.py`, `rotar/health.py`
- [x] `docker compose` probado en su máquina: rotaciones de Postgres y mockapi en CLOSED
- [x] `rotar/rotators/mockapi.py` + servicio `demo/mockapi/` como segunda credencial
- [x] Demo con un solo comando (`./demo.sh` / `make demo`)
- [x] Log de conexiones de Postgres para la forense
- [ ] Ensayo completo de la demo en el computador del pitch, con cronómetro

## Diego · detección, forense, ataque y benchmarks
- [x] `rotar/detect.py` con reglas regex y `demo/attacker.py`
- [x] `bench/run.py` y `bench/rollback.py` con resultados en `bench/RESULTADOS.md`
- [x] `rotar watch <repo>`: commit nuevo → incidente → rotación automática (`scan_once` + `identify`)
- [x] gitleaks como plan A, regex como respaldo, dedup por huella
- [x] Ningún secreto en repr, logs ni base de datos (`tests/test_no_secrets.py`)
- [x] `rotar evidence`: uso externo durante la exposición y trampa post-revocación
- [ ] Día de la demo: poner la IP de la app en `trusted_clients` (la imprime `./demo.sh`)

## Nicolás · orquestador, rollback y CLI
- [x] `rotar/orchestrator.py` con rollback básico y `rotar/cli.py`
- [x] Mover el rollback a `rotar/rollback.py` registrando cada paso
- [x] Retomar un incidente si el proceso se cae a la mitad
- [x] Rollback de GitHub Actions: como GitHub no deja leer el secreto viejo, el motor de
  rollback reescribe la credencial vieja desde el orquestador si el snapshot no alcanza

## Joaquín · consumidores, dashboard, reporte y pitch
- [x] `rotar/updaters/env_file.py`, `rotar/updaters/github.py`, `rotar/report.py`
- [x] Dashboard con línea de tiempo y contador de exposición (`rotar dashboard`)
- [ ] Repo de prueba `rotar-demo-tienda` y activar el consumidor de GitHub en `rotar.yaml`
- [ ] Pitch de 90 s y video de respaldo

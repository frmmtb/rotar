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
- [x] Consumidor de GitHub registrado en `rotar.yaml` con `enabled: false` y workflow listo en `demo/github-actions/ci.yml`
- [ ] Crear el repo de prueba `rotar-demo-tienda`, exportar `GITHUB_TOKEN` y cambiar `enabled` a `true`
- [ ] Pitch de 90 s y video de respaldo

## Cierre de brechas (6-dic)
- [x] Retomar un incidente con Postgres ya no escribe una clave vacía (`Orchestrator._old_credential` y recuperación hacia adelante)
- [x] El rollback de GitHub Actions escribe la clave vieja aunque Postgres no la devuelva, y no da por restaurado lo que no pudo leer
- [x] `current()` de Postgres es determinista tras `create()` (marca `rotar:pendiente`)
- [x] `identify.py` cumple el contrato (`is_alive`), compara huellas con los consumidores y sirve para cualquier proveedor
- [x] El reporte muestra exposiciones menores a un segundo (0,44 s en vez de 0 s)
- [x] `tests/test_cierre_brechas.py` cubre cada arreglo
- [ ] Volver a medir `bench/run.py` y unificar las cifras del PDF con las del README (59/8/0,42 s contra 60/7/0,44 s)
